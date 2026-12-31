/*
 * Riptide - PPP and SLIP/CSLIP over serial.device (or any driver that
 * works like it: the A1200's own port, an ESP32 bridge on it, a
 * Silversurfer, an emulator's port mapped to a host tty).
 *
 *   interface NAME serial=serial.device [unit=N] [baud=115200]
 *       [protocol=ppp|slip|cslip|auto] [flow=rtscts|xonxoff|none]
 *       [user=NAME password=TEXT] [address=A.B.C.D] [peer=A.B.C.D]
 *       [mtu=N] [vj=on|off] [dns=on|off] [defaultroute=on|off] [cd=on|off]
 *
 * The protocols are host independent (src/core/ppp.c, slip.c); this
 * moves bytes. Reading: one byte is always asked for; when it comes,
 * SDCMD_QUERY says how much more is waiting in serial.device's buffer
 * and one read takes it all, so a frame costs a few requests, not one
 * per byte. Writing: frames go into a ring, and two writes are kept in
 * flight so the port never waits for the next one to be sent.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "amiga_priv.h"
#include "rt/rt_ppp.h"
#include "rt/rt_slip.h"
#include "rt/rt_ip.h"
#include "rt/rt_ctl.h"

#define SER_RBUF      16384u     /* serial.device's own read buffer */
#define SER_READ_MAX  2048u      /* one read takes at most this */
#define SER_TXQ       8192u      /* ring of bytes for the line (~0.7 s at 115200) */
#define SER_WRITE_MAX 2048u
#define SER_CD_MS     1000u

enum { SP_PPP, SP_SLIP, SP_CSLIP, SP_AUTO };
enum { SF_RTSCTS, SF_XONXOFF, SF_NONE };

struct serif {
	struct amiga_if ai;
	char   device[64];
	ULONG  unit, baud;
	u8     proto, flow, cd, vj, dns, defroute;
	u32    addr, peer;           /* SLIP: ours and the far end's (host order) */
	struct MsgPort *port;
	struct IOExtSer *ctl;        /* open, SETPARAMS, QUERY (synchronous) */
	struct IOExtSer *rd;         /* the one-byte read always waiting */
	struct IOExtSer *wr[2];
	u8     rd_busy, wr_busy[2], open;
	u32    wr_len[2];
	u8     rdbuf[SER_READ_MAX];
	u8     txq[SER_TXQ];
	u32    q_done, q_sent, q_end; /* ring positions, counting up */
	u8     carrier;
	struct rt_timer cdt;
	struct rt_drv_stats drv;
	u32    overruns, reads, writes, tx_full, cd_drops;
	struct rt_slip slip;
	struct rt_ppp ppp;
	u8     enc[RT_SLIP_ENCODED_MAX(RT_SLIP_MTU_MAX)];
};

static void ser_kick(struct serif *si);

/* ---- the ring ---- */

static int ser_put(struct serif *si, const u8 *d, u32 n)
{
	u32 at, k;

	if (n > SER_TXQ - (si->q_end - si->q_done)) {
		si->tx_full++;
		si->drv.tx_full++;
		return -RT_ENOBUFS;
	}
	at = si->q_end % SER_TXQ;
	k = RT_MIN(n, SER_TXQ - at);
	memcpy(si->txq + at, d, k);
	memcpy(si->txq, d + k, n - k);
	si->q_end += n;
	ser_kick(si);
	return 0;
}

static void ser_kick(struct serif *si)
{
	int w;

	for (w = 0; w < 2 && si->q_sent != si->q_end; w++) {
		u32 at, n;
		if (si->wr_busy[w])
			continue;
		at = si->q_sent % SER_TXQ;
		n = RT_MIN(si->q_end - si->q_sent, SER_TXQ - at);
		n = RT_MIN(n, SER_WRITE_MAX);
		si->wr[w]->IOSer.io_Command = CMD_WRITE;
		si->wr[w]->IOSer.io_Data = si->txq + at;
		si->wr[w]->IOSer.io_Length = n;
		si->wr_len[w] = n;
		si->q_sent += n;
		si->wr_busy[w] = 1;
		si->writes++;
		SendIO((struct IORequest *)si->wr[w]);
	}
}

/* ---- from the protocols ---- */

static void ppp_xmit(struct rt_ppp *p, const u8 *f, u32 n)
{
	struct serif *si = p->drv;

	if (ser_put(si, f, n) == 0) {
		si->drv.tx_frames++;
		si->drv.tx_bytes += n;
	}
}

static int ser_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	struct serif *si = nif->driver;
	int r = -RT_ENETDOWN;

	(void)dsthw;
	if (et != RT_ETH_P_IP) {
		r = -RT_EAFNOSUPPORT;
	} else if (si->proto == SP_PPP) {
		r = rt_ppp_output(&si->ppp, b);
	} else if (si->ai.online && si->carrier) {
		u32 n = rt_slip_output(&si->slip, b, si->enc);
		r = n ? ser_put(si, si->enc, n) : -RT_EINVAL;
		if (!r) {
			si->drv.tx_frames++;
			si->drv.tx_bytes += n;
		}
	}
	if (r)
		nif->stats.oerrors++;
	rt_buf_free(b);
	return r;
}

/* ---- reading ---- */

static void ser_read1(struct serif *si)
{
	if (si->rd_busy || !si->open)
		return;
	si->rd->IOSer.io_Command = CMD_READ;
	si->rd->IOSer.io_Data = si->rdbuf;
	si->rd->IOSer.io_Length = 1;
	si->rd_busy = 1;
	SendIO((struct IORequest *)si->rd);
}

static void ser_feed(struct serif *si, const u8 *d, u32 n)
{
	si->drv.rx_bytes += n;
	if (si->proto == SP_PPP)
		rt_ppp_input(&si->ppp, d, n);
	else
		rt_slip_input(&si->slip, d, n);
}

/* the line's state; 0 if it cannot be asked */
static int ser_query(struct serif *si, ULONG *waiting)
{
	si->ctl->IOSer.io_Command = SDCMD_QUERY;
	if (DoIO((struct IORequest *)si->ctl))
		return -1;
	if (si->ctl->io_Status & IO_STATF_OVERRUN)
		si->overruns++;
	if (waiting)
		*waiting = si->ctl->IOSer.io_Actual;
	return 0;
}

/* lock held: what completed */
static void ser_poll(struct amiga_if *ai)
{
	struct serif *si = (struct serif *)ai;
	struct IORequest *io;
	int w;

	while ((io = (struct IORequest *)GetMsg(si->port)) != NULL) {
		if (io == (struct IORequest *)si->rd) {
			si->rd_busy = 0;
			if (!io->io_Error && si->rd->IOSer.io_Actual == 1) {
				ULONG more = 0;
				u32 n = 1;
				si->reads++;
				/* the rest of what is waiting, in one go */
				if (ser_query(si, &more) == 0 && more) {
					si->ctl->IOSer.io_Command = CMD_READ;
					si->ctl->IOSer.io_Data = si->rdbuf + 1;
					si->ctl->IOSer.io_Length = RT_MIN(more, SER_READ_MAX - 1);
					if (DoIO((struct IORequest *)si->ctl) == 0)
						n += si->ctl->IOSer.io_Actual;
				}
				ser_feed(si, si->rdbuf, n);
			} else if (io->io_Error && io->io_Error != IOERR_ABORTED) {
				si->drv.rx_errors++;
				ai->nif.stats.ierrors++;
			}
			ser_read1(si);
			continue;
		}
		for (w = 0; w < 2; w++)
			if (io == (struct IORequest *)si->wr[w]) {
				si->wr_busy[w] = 0;
				if (io->io_Error)
					si->drv.tx_errors++;
				break;
			}
	}
	/* writes finish in order: what they took is free again */
	{
		u32 busy = 0;
		for (w = 0; w < 2; w++)
			if (si->wr_busy[w])
				busy += si->wr_len[w];
		si->q_done = si->q_sent - busy;
	}
	ser_kick(si);
}

/* ---- the link ---- */

static void slip_updown(struct serif *si, int up)
{
	struct rt_netif *nif = &si->ai.nif;

	rt_netif_link_change(nif, up);
	if (up && si->defroute)
		rt_route_add(0, 0, rt_htonl(si->peer), nif, RT_RTF_UP | RT_RTF_DHCP, nif->metric);
}

static void link_set(struct serif *si, int up)
{
	if (si->proto == SP_PPP) {
		if (up && si->ppp.phase == RT_PPP_DEAD)
			rt_ppp_start(&si->ppp);
		else if (!up && si->ppp.phase != RT_PPP_DEAD)
			rt_ppp_lower_down(&si->ppp);
	} else
		slip_updown(si, up);
}

static void ser_cd_timer(void *arg)
{
	struct serif *si = arg;
	int cd;

	rt_timer_after(&si->cdt, SER_CD_MS);
	if (ser_query(si, NULL))
		return;
	cd = !(si->ctl->io_Status & 0x20);   /* bit 5: carrier detect, active low */
	if (cd == si->carrier)
		return;
	si->carrier = (u8)cd;
	if (!cd)
		si->cd_drops++;
	rt_log(RT_LOG_INFO, "%s: carrier %s", si->ai.nif.name, cd ? "back" : "lost");
	if (si->ai.online)
		link_set(si, cd);
}

static void ser_set_online(struct amiga_if *ai, int online)
{
	struct serif *si = (struct serif *)ai;

	if (ai->online == online)
		return;
	ai->online = online;
	if (si->proto == SP_PPP) {
		if (online) {
			if (si->ppp.phase == RT_PPP_TERMINATE)
				rt_ppp_lower_down(&si->ppp);   /* still hanging up: never mind */
			if (si->carrier && si->ppp.phase == RT_PPP_DEAD)
				rt_ppp_start(&si->ppp);
		} else
			rt_ppp_stop(&si->ppp);   /* hang up politely */
	} else
		slip_updown(si, online && si->carrier);
}

static const char *proto_name(int p)
{
	return p == SP_PPP ? "PPP" : p == SP_SLIP ? "SLIP" : p == SP_CSLIP ? "CSLIP" : "SLIP (CSLIP if the peer does)";
}

static int ser_status(struct amiga_if *ai, char *buf, u32 len)
{
	struct serif *si = (struct serif *)ai;
	char st[120];

	/* frames lost on the line show up as bad (FCS, escape) or too long */
	if (si->proto == SP_PPP)
		rt_snprintf(st, sizeof(st), "PPP %s%s, %lu frames in, %lu bad, %lu too long",
		            rt_ppp_phase_name(si->ppp.phase), si->ppp.tx_vj || si->ppp.rx_vj ? ", VJ" : "",
		            (unsigned long)si->ppp.rx_frames, (unsigned long)si->ppp.rx_bad_fcs,
		            (unsigned long)si->ppp.rx_overruns);
	else
		rt_snprintf(st, sizeof(st), "%s%s, %lu frames in, %lu bad, %lu too long, %lu VJ errors",
		            si->slip.vj_on ? "CSLIP" : "SLIP", si->carrier ? "" : ", no carrier",
		            (unsigned long)si->slip.rx_frames, (unsigned long)si->slip.rx_bad_esc,
		            (unsigned long)si->slip.rx_overruns, (unsigned long)si->slip.vj.i_errors);
	return rt_snprintf(buf, len, "%s unit %lu, %lu baud, %s flow control, %s, %lu reads, %lu writes, "
	                   "%lu overruns, %lu dropped (line busy)",
	                   si->device, (unsigned long)si->unit, (unsigned long)si->baud,
	                   si->flow == SF_RTSCTS ? "RTS/CTS" : si->flow == SF_XONXOFF ? "XON/XOFF" : "no",
	                   st, (unsigned long)si->reads, (unsigned long)si->writes,
	                   (unsigned long)si->overruns, (unsigned long)si->tx_full);
}

static void ser_drv_info(struct rt_netif *nif, struct rt_ctl_driver *r)
{
	struct serif *si = nif->driver;

	rt_strlcpy(r->kind, "serial", sizeof(r->kind));
	rt_strlcpy(r->driver, si->device, sizeof(r->driver));
	r->unit = si->unit;
	r->dq_mtu = nif->mtu;
	r->dq_bps = si->baud;
	r->drv_drops = si->overruns;
	r->flags |= RT_CTL_DRVF_DROPS;
}

static void ser_close(struct amiga_if *ai)
{
	struct serif *si = (struct serif *)ai;
	int w;

	rt_lock();
	rt_timer_del(&si->cdt);
	if (si->proto == SP_PPP) {
		rt_ppp_lower_down(&si->ppp);
		rt_ppp_free(&si->ppp);
	} else
		rt_slip_free(&si->slip);
	if (ai->nif.index)
		rt_netif_remove(&ai->nif);
	rt_unlock();
	if (si->rd_busy) {
		AbortIO((struct IORequest *)si->rd);
		WaitIO((struct IORequest *)si->rd);
	}
	for (w = 0; w < 2; w++)
		if (si->wr_busy[w]) {
			AbortIO((struct IORequest *)si->wr[w]);
			WaitIO((struct IORequest *)si->wr[w]);
		}
	if (si->open) {
		CloseDevice((struct IORequest *)si->ctl);
		amiga_drv_opens--;
	}
	if (si->rd)
		DeleteIORequest((struct IORequest *)si->rd);
	for (w = 0; w < 2; w++)
		if (si->wr[w])
			DeleteIORequest((struct IORequest *)si->wr[w]);
	if (si->ctl)
		DeleteIORequest((struct IORequest *)si->ctl);
	if (si->port)
		DeleteMsgPort(si->port);
	rt_free(si);
}

static const char *kv(const char *arg, const char *key)
{
	size_t n = strlen(key);

	return !rt_strncasecmp(arg, key, n) && arg[n] == '=' ? arg + n + 1 : NULL;
}

static int onoff(const char *v, const char *what, char *err, u32 errlen)
{
	if (!rt_strcasecmp(v, "on") || !rt_strcasecmp(v, "yes") || !strcmp(v, "1"))
		return 1;
	if (!rt_strcasecmp(v, "off") || !rt_strcasecmp(v, "no") || !strcmp(v, "0"))
		return 0;
	rt_snprintf(err, errlen, "interface: %s= is on or off", what);
	return -1;
}

/* another request on the same unit, as serial.device wants */
static struct IOExtSer *ser_clone(struct serif *si)
{
	struct IOExtSer *r = (struct IOExtSer *)CreateIORequest(si->port, sizeof(struct IOExtSer));

	if (r) {
		r->IOSer.io_Device = si->ctl->IOSer.io_Device;
		r->IOSer.io_Unit = si->ctl->IOSer.io_Unit;
	}
	return r;
}

int serial_open_if(const char *name, int argc, char **argv, char *err, u32 errlen)
{
	struct serif *si;
	struct rt_netif *nif;
	const char *v, *user = "", *pass = "";
	int i, r, mtu = 0;
	LONG e;

	si = rt_zalloc(sizeof(*si));
	if (!si)
		return -RT_ENOMEM;
	si->baud = 115200;
	si->vj = si->dns = si->defroute = 1;
	for (i = 0; i < argc; i++) {
		int o;
		if ((v = kv(argv[i], "serial")) != NULL)
			rt_strlcpy(si->device, v, sizeof(si->device));
		else if ((v = kv(argv[i], "unit")) != NULL)
			si->unit = rt_strtoul(v, NULL, 0);
		else if ((v = kv(argv[i], "baud")) != NULL)
			si->baud = rt_strtoul(v, NULL, 0);
		else if ((v = kv(argv[i], "mtu")) != NULL)
			mtu = (int)rt_strtoul(v, NULL, 0);
		else if ((v = kv(argv[i], "protocol")) != NULL) {
			if (!rt_strcasecmp(v, "ppp"))
				si->proto = SP_PPP;
			else if (!rt_strcasecmp(v, "slip"))
				si->proto = SP_SLIP;
			else if (!rt_strcasecmp(v, "cslip"))
				si->proto = SP_CSLIP;
			else if (!rt_strcasecmp(v, "auto"))
				si->proto = SP_AUTO;
			else {
				rt_snprintf(err, errlen, "interface: protocol= is ppp, slip, cslip or auto");
				goto bad;
			}
		} else if ((v = kv(argv[i], "flow")) != NULL) {
			if (!rt_strcasecmp(v, "rtscts") || !rt_strcasecmp(v, "hardware"))
				si->flow = SF_RTSCTS;
			else if (!rt_strcasecmp(v, "xonxoff") || !rt_strcasecmp(v, "software"))
				si->flow = SF_XONXOFF;
			else if (!rt_strcasecmp(v, "none"))
				si->flow = SF_NONE;
			else {
				rt_snprintf(err, errlen, "interface: flow= is rtscts, xonxoff or none");
				goto bad;
			}
		} else if ((v = kv(argv[i], "user")) != NULL)
			user = v;
		else if ((v = kv(argv[i], "password")) != NULL)
			pass = v;
		else if ((v = kv(argv[i], "address")) != NULL || (v = kv(argv[i], "peer")) != NULL) {
			u32 a;
			if (rt_parse_ipv4(v, &a) != 0) {
				rt_snprintf(err, errlen, "interface: '%s' is not an IPv4 address", v);
				goto bad;
			}
			if (!rt_strncasecmp(argv[i], "peer", 4))
				si->peer = rt_ntohl(a);
			else
				si->addr = rt_ntohl(a);
		} else if ((v = kv(argv[i], "vj")) != NULL) {
			if ((o = onoff(v, "vj", err, errlen)) < 0)
				goto bad;
			si->vj = (u8)o;
		} else if ((v = kv(argv[i], "dns")) != NULL) {
			if ((o = onoff(v, "dns", err, errlen)) < 0)
				goto bad;
			si->dns = (u8)o;
		} else if ((v = kv(argv[i], "defaultroute")) != NULL) {
			if ((o = onoff(v, "defaultroute", err, errlen)) < 0)
				goto bad;
			si->defroute = (u8)o;
		} else if ((v = kv(argv[i], "cd")) != NULL) {
			if ((o = onoff(v, "cd", err, errlen)) < 0)
				goto bad;
			si->cd = (u8)o;
		} else {
			rt_snprintf(err, errlen, "interface: unknown option '%s' for a serial line", argv[i]);
			goto bad;
		}
	}
	if (si->baud < 110 || si->baud > 4000000) {
		rt_snprintf(err, errlen, "interface: baud= from 110 to 4000000");
		goto bad;
	}
	if (si->proto != SP_PPP && (!si->addr || !si->peer)) {
		rt_snprintf(err, errlen, "interface: SLIP needs address= and peer= (it has no way to learn them)");
		goto bad;
	}
	if (strlen(user) >= sizeof(si->ppp.user) || strlen(pass) >= sizeof(si->ppp.pass)) {
		rt_snprintf(err, errlen, "interface: user= and password= are up to 63 characters");
		goto bad;
	}

	nif = &si->ai.nif;
	rt_strlcpy(nif->name, name, sizeof(nif->name));
	rt_snprintf(nif->descr, sizeof(nif->descr), "%s unit %lu, %s", amiga_basename(si->device),
	            (unsigned long)si->unit, proto_name(si->proto));
	si->ai.poll = ser_poll;
	si->ai.set_online = ser_set_online;
	si->ai.close = ser_close;
	si->ai.status = ser_status;
	si->ai.drv = si;
	rt_timer_init(&si->cdt, ser_cd_timer, si);

	si->port = CreateMsgPort();
	si->ctl = si->port ? (struct IOExtSer *)CreateIORequest(si->port, sizeof(struct IOExtSer)) : NULL;
	if (!si->ctl) {
		ser_close(&si->ai);
		return -RT_ENOMEM;
	}
	si->ai.sigmask = 1UL << si->port->mp_SigBit;
	/* 7-wire (RTS/CTS) is chosen when the unit is opened */
	si->ctl->io_SerFlags = (UBYTE)(si->flow == SF_RTSCTS ? SERF_7WIRE : 0);
	si->ctl->io_RBufLen = SER_RBUF;
	si->ctl->io_Baud = si->baud;
	si->ctl->io_ReadLen = si->ctl->io_WriteLen = 8;
	si->ctl->io_StopBits = 1;
	si->ctl->io_CtlChar = SER_DEFAULT_CTLCHAR;
	e = OpenDevice((STRPTR)si->device, si->unit, (struct IORequest *)si->ctl, 0);
	if (e) {
		rt_snprintf(err, errlen, "cannot open %s unit %lu (error %ld%s)", si->device, (unsigned long)si->unit,
		            (long)e, e == 1 ? ": in use by another program" :
		            e == -1 ? ": is it in DEVS:? Kickstart 3.1.4 and later keep it on disk" : "");
		ser_close(&si->ai);
		return -RT_ENXIO;
	}
	si->open = 1;
	amiga_drv_opens++;
	si->ctl->io_Baud = si->baud;
	si->ctl->io_ReadLen = si->ctl->io_WriteLen = 8;
	si->ctl->io_StopBits = 1;
	si->ctl->io_RBufLen = SER_RBUF;
	si->ctl->io_CtlChar = SER_DEFAULT_CTLCHAR;
	si->ctl->io_ExtFlags = 0;
	/* no XON/XOFF: serial.device can skip looking at every byte */
	si->ctl->io_SerFlags = (UBYTE)(si->flow == SF_XONXOFF ? 0 : SERF_XDISABLED | SERF_RAD_BOOGIE);
	if (si->flow == SF_RTSCTS)
		si->ctl->io_SerFlags |= SERF_7WIRE;
	si->ctl->IOSer.io_Command = SDCMD_SETPARAMS;
	e = DoIO((struct IORequest *)si->ctl);
	if (e) {
		rt_snprintf(err, errlen, "%s unit %lu: cannot set %lu baud 8N1 (error %ld)", si->device,
		            (unsigned long)si->unit, (unsigned long)si->baud, (long)e);
		ser_close(&si->ai);
		return -RT_EINVAL;
	}
	si->rd = ser_clone(si);
	si->wr[0] = ser_clone(si);
	si->wr[1] = ser_clone(si);
	if (!si->rd || !si->wr[0] || !si->wr[1]) {
		ser_close(&si->ai);
		return -RT_ENOMEM;
	}

	nif->link_output = ser_output;
	nif->driver = si;
	if (mtu > 0)
		nif->mtu = (u16)RT_MIN(mtu, si->proto == SP_PPP ? RT_PPP_MRU : RT_SLIP_MTU_MAX);
	rt_lock();
	if (si->proto == SP_PPP) {
		r = rt_ppp_init(&si->ppp, nif);
		si->ppp.xmit = ppp_xmit;
		si->ppp.drv = si;
		si->ppp.vj = si->vj;
		si->ppp.dns = si->dns;
		si->ppp.defroute = si->defroute;
		si->ppp.want_addr = si->addr;
		/* XON/XOFF bytes are flow control: the peer must escape them */
		si->ppp.rx_accm = si->flow == SF_XONXOFF ? 0x000a0000u : 0;
		if (mtu > 0 && mtu < RT_PPP_MRU)
			si->ppp.mru = (u16)RT_MAX(mtu, RT_PPP_MRU_MIN);
		rt_strlcpy(si->ppp.user, user, sizeof(si->ppp.user));
		rt_strlcpy(si->ppp.pass, pass, sizeof(si->ppp.pass));
	} else {
		r = rt_slip_init(&si->slip, nif, si->proto == SP_SLIP ? RT_SLIP_MODE_SLIP :
		                 si->proto == SP_CSLIP ? RT_SLIP_MODE_CSLIP : RT_SLIP_MODE_AUTO);
		if (r == 0 && !si->vj && si->proto != SP_SLIP)
			si->slip.mode = RT_SLIP_MODE_SLIP;
	}
	if (r == 0) {
		si->drv.info = ser_drv_info;
		si->drv.tx_slots = 2;
		rt_drv_attach(nif, &si->drv);
		r = rt_netif_add(nif);
	}
	if (r == 0) {
		si->ai.next = amiga_ifs;
		amiga_ifs = &si->ai;
		si->carrier = 1;
		si->ai.online = 1;
		if (si->proto != SP_PPP) {
			rt_netif_set_addr(nif, rt_htonl(si->addr), 0xffffffffu, rt_htonl(si->peer));
			rt_netif_up(nif);
			if (si->defroute)
				rt_route_add(0, 0, rt_htonl(si->peer), nif, RT_RTF_UP | RT_RTF_DHCP, nif->metric);
		} else {
			rt_netif_up(nif);
			rt_ppp_start(&si->ppp);
		}
		if (si->cd)
			rt_timer_after(&si->cdt, 0);
		ser_read1(si);
	}
	rt_unlock();
	if (r) {
		rt_snprintf(err, errlen, "cannot add interface %s", name);
		ser_close(&si->ai);
		return r;
	}
	rt_log(RT_LOG_INFO, "%s: %s on %s unit %lu at %lu baud, %s flow control, mtu %u", name,
	       proto_name(si->proto), si->device, (unsigned long)si->unit, (unsigned long)si->baud,
	       si->flow == SF_RTSCTS ? "RTS/CTS" : si->flow == SF_XONXOFF ? "XON/XOFF" : "no",
	       (unsigned)nif->mtu);
	return 0;
bad:
	rt_free(si);
	return -RT_EINVAL;
}
