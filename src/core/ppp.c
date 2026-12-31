/*
 * Riptide - PPP client over a serial line, see include/rt/rt_ppp.h.
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Written from RFC 1661 (LCP and the option automaton), RFC 1662 (the
 * framing), RFC 1334 (PAP), RFC 1332 (IPCP, VJ), RFC 1877 (name
 * servers). The automaton is the RFC's, cut down to what an end that
 * is always "open" needs: it never sits passive, and when the peer goes
 * away or says stop it tries again a few seconds later.
 */
#include "infra.h"
#include "rt/rt_ppp.h"

#define PPP_FLAG   0x7e
#define PPP_ESC    0x7d
#define PPP_TRANS  0x20
#define PPP_GOODFCS 0xf0b8

#define CONFREQ  1
#define CONFACK  2
#define CONFNAK  3
#define CONFREJ  4
#define TERMREQ  5
#define TERMACK  6
#define CODEREJ  7
#define PROTREJ  8
#define ECHOREQ  9
#define ECHOREP  10
#define DISCREQ  11

#define RESTART_MS   3000u
#define RETRY_MS     4000u     /* after the peer stopped us */
#define ECHO_MS      30000u
#define ECHO_FAILS   4
#define MAX_FAILURE  5         /* Configure-Naks before rejecting instead */
#define MAX_TERMINATE 2
#define PAP_TRIES    10
#define PEER_UNKNOWN 0x0a404040u  /* 10.64.64.64: a peer that gave no address */

/* LCP options */
#define LO_MRU   1
#define LO_ACCM  2
#define LO_AUTH  3
#define LO_MAGIC 5
#define LO_PFC   7
#define LO_ACFC  8
/* IPCP options; the bit in fsm.rej for each we send */
#define IO_VJ    2
#define IO_ADDR  3
#define IO_DNS1  129
#define IO_DNS2  131
#define IR_VJ    0x01
#define IR_ADDR  0x02
#define IR_DNS1  0x04
#define IR_DNS2  0x08

/* the bit in lcp.rej for an option we send (ACFC, 8, takes the unused 0) */
#define LREJ(t) ((u8)((t) == LO_ACFC ? 1u : 1u << (t)))

static u16 fcstab[256];

static void fcs_init(void)
{
	u32 b, i;

	if (fcstab[1])
		return;
	for (b = 0; b < 256; b++) {
		u32 v = b;
		for (i = 0; i < 8; i++)
			v = v & 1 ? (v >> 1) ^ 0x8408u : v >> 1;
		fcstab[b] = (u16)v;
	}
}

u16 rt_ppp_fcs(u16 fcs, const u8 *d, u32 n)
{
	fcs_init();
	while (n--)
		fcs = (u16)((fcs >> 8) ^ fcstab[(fcs ^ *d++) & 0xff]);
	return fcs;
}

const char *rt_ppp_phase_name(int phase)
{
	static const char *const n[] = { "dead", "establish", "authenticate", "network", "running", "terminate" };
	return phase >= 0 && phase < (int)RT_ARRAY_SIZE(n) ? n[phase] : "?";
}

/* ---- framing ---- */

/* one byte, escaped when it must be */
#define PUT(o, c, accm) do { u8 c_ = (c); \
	if (c_ == PPP_FLAG || c_ == PPP_ESC || (c_ < 0x20 && ((accm) >> c_ & 1))) { \
		*(o)++ = PPP_ESC; *(o)++ = (u8)(c_ ^ PPP_TRANS); } else *(o)++ = c_; } while (0)

static u8 *put_run(u8 *o, const u8 *d, u32 n, u32 accm, u16 *fcs)
{
	u16 f = *fcs;

	while (n--) {
		u8 c = *d++;
		f = (u16)((f >> 8) ^ fcstab[(f ^ c) & 0xff]);
		PUT(o, c, accm);
	}
	*fcs = f;
	return o;
}

/* proto + a + b as one frame to the line */
static void ppp_send(struct rt_ppp *p, u16 proto, const u8 *a, u32 an, const u8 *b, u32 bn)
{
	u8 h[4], *o = p->tx_buf;
	u32 hn = 0, accm = proto == RT_PPP_LCP ? 0xffffffffu : p->tx_accm;
	u16 fcs = 0xffff;

	if (an + bn > p->peer_mru + RT_VJ_HDRMAX)
		return;
	/* LCP always carries the address and control fields (RFC 1661 6.6) */
	if (!p->tx_acfc || proto == RT_PPP_LCP) {
		h[hn++] = 0xff;
		h[hn++] = 0x03;
	}
	if (!p->tx_pfc || proto >= 0x100)
		h[hn++] = (u8)(proto >> 8);
	h[hn++] = (u8)proto;
	*o++ = PPP_FLAG;
	o = put_run(o, h, hn, accm, &fcs);
	o = put_run(o, a, an, accm, &fcs);
	o = put_run(o, b, bn, accm, &fcs);
	fcs ^= 0xffff;
	PUT(o, (u8)fcs, accm);
	PUT(o, (u8)(fcs >> 8), accm);
	*o++ = PPP_FLAG;
	p->tx_frames++;
	p->tx_bytes += (u32)(o - p->tx_buf);
	if (p->xmit)
		p->xmit(p, p->tx_buf, (u32)(o - p->tx_buf));
}

/* a control packet: code, id, length, data */
static void ctl_send(struct rt_ppp *p, u16 proto, u8 code, u8 id, const u8 *d, u32 n)
{
	u8 h[4];

	h[0] = code;
	h[1] = id;
	rt_put_be16(h + 2, (u16)(4 + n));
	ppp_send(p, proto, h, 4, d, n);
}

/* ---- the option automaton ---- */

struct fsm_ops {
	const char *name;
	u32  (*build)(struct rt_ppp *p, u8 *out);
	/* the peer's request: response code, the options for it in out */
	u8   (*req)(struct rt_ppp *p, const u8 *d, u32 n, u8 *out, u32 *on, int commit);
	void (*ack)(struct rt_ppp *p);
	void (*nak)(struct rt_ppp *p, const u8 *d, u32 n, int rej);
	void (*up)(struct rt_ppp *p);
	void (*down)(struct rt_ppp *p);
};

static const struct fsm_ops lcp_ops, ipcp_ops;

static const struct fsm_ops *ops_of(struct rt_ppp_fsm *f)
{
	return f->proto == RT_PPP_LCP ? &lcp_ops : &ipcp_ops;
}

static void fsm_scr(struct rt_ppp_fsm *f)
{
	u8 opt[64];
	u32 n = ops_of(f)->build(f->ppp, opt);

	f->id = f->next_id++;
	if (f->tries++ == 10)
		rt_log(RT_LOG_INFO, "ppp: %s: no answer to %s yet, still asking", f->ppp->nif->name, ops_of(f)->name);
	ctl_send(f->ppp, f->proto, CONFREQ, f->id, opt, n);
	rt_timer_after(&f->timer, RESTART_MS);
}

static void fsm_open(struct rt_ppp_fsm *f)
{
	f->tries = 0;
	f->naks = 0;
	f->rej = 0;
	f->state = RT_PPP_REQSENT;
	fsm_scr(f);
}

static void fsm_tlu(struct rt_ppp_fsm *f)
{
	f->state = RT_PPP_OPENED;
	rt_timer_del(&f->timer);
	ops_of(f)->up(f->ppp);
}

static void fsm_tld(struct rt_ppp_fsm *f)
{
	if (f->state == RT_PPP_OPENED)
		ops_of(f)->down(f->ppp);
}

/* down without a word: the line went, or LCP below us did */
static void fsm_lower_down(struct rt_ppp_fsm *f)
{
	fsm_tld(f);
	f->state = RT_PPP_INITIAL;
	rt_timer_del(&f->timer);
}

static void fsm_timeout(void *arg)
{
	struct rt_ppp_fsm *f = arg;

	switch (f->state) {
	case RT_PPP_CLOSING:
		if (f->tries++ < MAX_TERMINATE) {
			ctl_send(f->ppp, f->proto, TERMREQ, f->next_id++, NULL, 0);
			rt_timer_after(&f->timer, RESTART_MS);
		} else {
			f->state = RT_PPP_INITIAL;
			if (f == &f->ppp->lcp)
				f->ppp->phase = RT_PPP_DEAD;
		}
		break;
	case RT_PPP_ACKRCVD:
		f->state = RT_PPP_REQSENT;
		/* fall through */
	case RT_PPP_REQSENT:
	case RT_PPP_ACKSENT:
		fsm_scr(f);
		break;
	case RT_PPP_STOPPED:          /* the peer stopped us a while ago: again */
		fsm_open(f);
		break;
	default:
		break;
	}
}

static void fsm_init(struct rt_ppp *p, struct rt_ppp_fsm *f, u16 proto)
{
	memset(f, 0, sizeof(*f));
	f->ppp = p;
	f->proto = proto;
	f->next_id = (u8)rt_random32();
	rt_timer_init(&f->timer, fsm_timeout, f);
}

static void fsm_input(struct rt_ppp_fsm *f, u8 code, u8 id, const u8 *d, u32 n)
{
	struct rt_ppp *p = f->ppp;
	const struct fsm_ops *o = ops_of(f);
	u8 out[256];
	u32 on = 0;

	if (f->state == RT_PPP_INITIAL)
		return;
	switch (code) {
	case CONFREQ: {
		u8 rc;
		if (f->state == RT_PPP_CLOSING)
			return;
		rc = o->req(p, d, n, out, &on, 0);
		if (rc == CONFNAK && ++f->naks > MAX_FAILURE)
			rc = o->req(p, d, n, out, &on, -1);   /* reject what we would nak */
		if (rc == CONFACK) {
			f->naks = 0;
			if (f->state == RT_PPP_OPENED) {
				fsm_tld(f);
				fsm_scr(f);
				f->state = RT_PPP_ACKSENT;
			}
			o->req(p, d, n, out, &on, 1);      /* take its values */
			ctl_send(p, f->proto, CONFACK, id, d, n);
			if (f->state == RT_PPP_ACKRCVD)
				fsm_tlu(f);
			else if (f->state == RT_PPP_REQSENT || f->state == RT_PPP_STOPPED) {
				if (f->state == RT_PPP_STOPPED)
					fsm_scr(f);
				f->state = RT_PPP_ACKSENT;
			}
		} else {
			if (f->state == RT_PPP_OPENED) {
				fsm_tld(f);
				fsm_scr(f);
				f->state = RT_PPP_REQSENT;
			} else if (f->state == RT_PPP_ACKSENT)
				f->state = RT_PPP_REQSENT;
			else if (f->state == RT_PPP_STOPPED) {
				fsm_scr(f);
				f->state = RT_PPP_REQSENT;
			}
			ctl_send(p, f->proto, rc, id, out, on);
		}
		break;
	}
	case CONFACK:
		if (id != f->id || f->state < RT_PPP_REQSENT)
			return;
		o->ack(p);
		f->tries = 0;
		if (f->state == RT_PPP_REQSENT)
			f->state = RT_PPP_ACKRCVD;
		else if (f->state == RT_PPP_ACKSENT)
			fsm_tlu(f);
		else {                    /* Ack-Rcvd or Opened: start again */
			fsm_tld(f);
			fsm_scr(f);
			f->state = RT_PPP_REQSENT;
		}
		break;
	case CONFNAK:
	case CONFREJ:
		if (id != f->id || f->state < RT_PPP_REQSENT)
			return;
		o->nak(p, d, n, code == CONFREJ);
		f->tries = 0;
		fsm_tld(f);
		if (f->state != RT_PPP_ACKSENT)
			f->state = RT_PPP_REQSENT;
		fsm_scr(f);
		break;
	case TERMREQ:
		ctl_send(p, f->proto, TERMACK, id, NULL, 0);
		if (f->state == RT_PPP_CLOSING)
			return;
		rt_log(RT_LOG_INFO, "ppp: %s: the peer ended %s", p->nif->name, o->name);
		fsm_tld(f);
		f->state = RT_PPP_STOPPED;
		rt_timer_after(&f->timer, RETRY_MS);
		break;
	case TERMACK:
		if (f->state == RT_PPP_CLOSING) {
			f->state = RT_PPP_INITIAL;
			rt_timer_del(&f->timer);
			if (f == &p->lcp)
				p->phase = RT_PPP_DEAD;
		} else if (f->state == RT_PPP_OPENED) {
			fsm_tld(f);
			fsm_scr(f);
			f->state = RT_PPP_REQSENT;
		} else if (f->state == RT_PPP_ACKRCVD)
			f->state = RT_PPP_REQSENT;
		break;
	case CODEREJ:
		break;
	default: {                    /* a code we do not know: Code-Reject */
		u32 k = n < sizeof(out) - 4 ? n : (u32)sizeof(out) - 4;
		out[0] = code;
		out[1] = id;
		rt_put_be16(out + 2, (u16)(n + 4));
		memcpy(out + 4, d, k);
		ctl_send(p, f->proto, CODEREJ, f->next_id++, out, 4 + k);
		break;
	}
	}
}

/* walk options: type, length, value; 0 when the list is malformed */
static int opts_ok(const u8 *d, u32 n)
{
	while (n) {
		if (n < 2 || d[1] < 2 || d[1] > n)
			return 0;
		n -= d[1];
		d += d[1];
	}
	return 1;
}

static u8 *put_opt32(u8 *o, u8 type, u32 v)
{
	o[0] = type;
	o[1] = 6;
	rt_put_be32(o + 2, v);
	return o + 6;
}

/* ---- LCP ---- */

static void network_start(struct rt_ppp *p)
{
	p->phase = RT_PPP_NETWORK;
	fsm_open(&p->ipcp);
}

static void pap_send(struct rt_ppp *p)
{
	u8 d[2 + sizeof(p->user) + sizeof(p->pass)];
	u32 ul = (u32)strlen(p->user), pl = (u32)strlen(p->pass), n = 0;

	d[n++] = (u8)ul;
	memcpy(d + n, p->user, ul);
	n += ul;
	d[n++] = (u8)pl;
	memcpy(d + n, p->pass, pl);
	n += pl;
	ctl_send(p, RT_PPP_PAP, 1, ++p->pap_id, d, n);
	rt_timer_after(&p->pap_timer, RESTART_MS);
}

static void pap_timeout(void *arg)
{
	struct rt_ppp *p = arg;

	if (p->phase != RT_PPP_AUTH)
		return;
	if (++p->pap_tries >= PAP_TRIES) {
		rt_log(RT_LOG_WARN, "ppp: %s: the peer never answered our PAP login", p->nif->name);
		rt_ppp_stop(p);
		return;
	}
	pap_send(p);
}

static void echo_timeout(void *arg)
{
	struct rt_ppp *p = arg;
	u8 m[4];

	if (p->lcp.state != RT_PPP_OPENED)
		return;
	if (p->echo_fails >= ECHO_FAILS) {
		rt_log(RT_LOG_WARN, "ppp: %s: the peer stopped answering, starting again", p->nif->name);
		fsm_lower_down(&p->lcp);
		p->restarts++;
		p->phase = RT_PPP_ESTABLISH;
		fsm_open(&p->lcp);
		return;
	}
	p->echo_fails++;
	rt_put_be32(m, p->magic);
	ctl_send(p, RT_PPP_LCP, ECHOREQ, ++p->echo_id, m, 4);
	p->lcp_echo_sent++;
	rt_timer_after(&p->echo_timer, ECHO_MS);
}

static u32 lcp_build(struct rt_ppp *p, u8 *o0)
{
	u8 *o = o0;
	u8 rej = p->lcp.rej;

	if (p->mru != RT_PPP_MRU && !(rej & LREJ(LO_MRU))) {
		o[0] = LO_MRU;
		o[1] = 4;
		rt_put_be16(o + 2, p->mru);
		o += 4;
	}
	if (!(rej & LREJ(LO_ACCM)))
		o = put_opt32(o, LO_ACCM, p->rx_accm);
	if (!(rej & LREJ(LO_MAGIC)))
		o = put_opt32(o, LO_MAGIC, p->magic);
	if (p->pfc && !(rej & LREJ(LO_PFC))) {
		o[0] = LO_PFC;
		o[1] = 2;
		o += 2;
	}
	if (p->pfc && !(rej & LREJ(LO_ACFC))) {
		o[0] = LO_ACFC;
		o[1] = 2;
		o += 2;
	}
	return (u32)(o - o0);
}

static void lcp_ack(struct rt_ppp *p)
{
	(void)p;
}

static void lcp_nak(struct rt_ppp *p, const u8 *d, u32 n, int rej)
{
	if (!opts_ok(d, n))
		return;
	for (; n; n -= d[1], d += d[1]) {
		if (rej) {
			if (d[0] == LO_MRU || d[0] == LO_ACCM || d[0] == LO_MAGIC || d[0] == LO_PFC || d[0] == LO_ACFC)
				p->lcp.rej |= LREJ(d[0]);
			continue;
		}
		switch (d[0]) {
		case LO_MRU:
			if (d[1] == 4) {
				u16 m = rt_get_be16(d + 2);
				if (m >= RT_PPP_MRU_MIN && m < p->mru)
					p->mru = m;
			}
			break;
		case LO_ACCM:
			if (d[1] == 6)
				p->rx_accm |= rt_get_be32(d + 2);
			break;
		case LO_MAGIC:
			p->magic = rt_random32() | 1;
			break;
		default:
			break;
		}
	}
}

/* commit: 0 = decide only, 1 = take the values (the request is acked),
 * -1 = decide, rejecting instead of naking */
static u8 lcp_req(struct rt_ppp *p, const u8 *d, u32 n, u8 *out, u32 *on, int commit)
{
	u8 nak[64], rej[256];
	u32 nn = 0, rn = 0;

	if (commit == 1) {            /* the defaults for what is not said */
		p->tx_accm = 0xffffffffu;
		p->peer_mru = RT_PPP_MRU;
		p->tx_pfc = p->tx_acfc = 0;
		p->pap = 0;
	}
	if (!opts_ok(d, n)) {
		*on = 0;
		return CONFREJ;
	}
	for (; n; n -= d[1], d += d[1]) {
		int ok = 1, bad = 0;
		switch (d[0]) {
		case LO_MRU:
			if (d[1] != 4)
				bad = 1;
			else if (commit == 1) {
				u16 m = rt_get_be16(d + 2);
				p->peer_mru = m < RT_PPP_MRU_MIN ? RT_PPP_MRU_MIN : m > RT_PPP_MRU ? RT_PPP_MRU : m;
			}
			break;
		case LO_ACCM:
			if (d[1] != 6)
				bad = 1;
			else if (commit == 1)
				p->tx_accm = rt_get_be32(d + 2);
			break;
		case LO_AUTH:
			if (d[1] == 4 && rt_get_be16(d + 2) == RT_PPP_PAP) {
				if (commit == 1)
					p->pap = 1;
			} else if (d[1] < 4)
				bad = 1;
			else
				ok = 0;           /* CHAP and the rest: we can do PAP */
			if (!ok && commit != -1 && nn + 4 <= sizeof(nak)) {
				nak[nn] = LO_AUTH;
				nak[nn + 1] = 4;
				rt_put_be16(nak + nn + 2, RT_PPP_PAP);
				nn += 4;
				continue;
			}
			break;
		case LO_MAGIC:
			if (d[1] != 6)
				bad = 1;
			else if (rt_get_be32(d + 2) == p->magic && p->magic) {
				ok = 0;           /* our own: a looped-back line, or bad luck */
				if (commit != -1 && nn + 6 <= sizeof(nak)) {
					put_opt32(nak + nn, LO_MAGIC, rt_random32() | 1);
					nn += 6;
					continue;
				}
			} else if (commit == 1)
				p->peer_magic = rt_get_be32(d + 2);
			break;
		case LO_PFC:
			if (d[1] != 2)
				bad = 1;
			else if (commit == 1)
				p->tx_pfc = 1;
			break;
		case LO_ACFC:
			if (d[1] != 2)
				bad = 1;
			else if (commit == 1)
				p->tx_acfc = 1;
			break;
		default:
			bad = 1;
			break;
		}
		if ((bad || !ok) && rn + d[1] <= sizeof(rej)) {
			memcpy(rej + rn, d, d[1]);
			rn += d[1];
		}
	}
	if (rn) {
		memcpy(out, rej, rn);
		*on = rn;
		return CONFREJ;
	}
	if (nn) {
		memcpy(out, nak, nn);
		*on = nn;
		return CONFNAK;
	}
	*on = 0;
	return CONFACK;
}

static void lcp_up(struct rt_ppp *p)
{
	struct rt_netif *nif = p->nif;
	u16 mtu = p->peer_mru < p->mru ? p->peer_mru : p->mru;

	nif->mtu = mtu;
	p->echo_fails = 0;
	rt_timer_after(&p->echo_timer, ECHO_MS);
	rt_log(RT_LOG_INFO, "ppp: %s: link up (MTU %u%s%s)", nif->name, (unsigned)mtu,
	       p->pap ? ", PAP" : "", p->tx_pfc && p->tx_acfc ? ", compressed fields" : "");
	if (p->pap) {
		p->phase = RT_PPP_AUTH;
		p->pap_tries = 0;
		pap_send(p);
	} else
		network_start(p);
}

static void lcp_down(struct rt_ppp *p)
{
	fsm_lower_down(&p->ipcp);
	rt_timer_del(&p->pap_timer);
	rt_timer_del(&p->echo_timer);
	p->tx_accm = 0xffffffffu;
	p->tx_pfc = p->tx_acfc = 0;
	p->peer_mru = RT_PPP_MRU;
	p->phase = RT_PPP_ESTABLISH;
}

static const struct fsm_ops lcp_ops = { "LCP", lcp_build, lcp_req, lcp_ack, lcp_nak, lcp_up, lcp_down };

/* ---- IPCP ---- */

static u32 ipcp_build(struct rt_ppp *p, u8 *o0)
{
	u8 *o = o0, rej = p->ipcp.rej;

	if (p->vj && !(rej & IR_VJ)) {
		o[0] = IO_VJ;
		o[1] = 6;
		rt_put_be16(o + 2, RT_PPP_VJC_COMP);
		o[4] = RT_VJ_SLOTS - 1;   /* we keep 16 */
		o[5] = 1;                 /* and take a left-out connection number */
		o += 6;
	}
	if (!(rej & IR_ADDR))
		o = put_opt32(o, IO_ADDR, p->addr);
	if (p->dns && !(rej & IR_DNS1))
		o = put_opt32(o, IO_DNS1, p->dns_got[0]);
	if (p->dns && !(rej & IR_DNS2))
		o = put_opt32(o, IO_DNS2, p->dns_got[1]);
	return (u32)(o - o0);
}

static void ipcp_ack(struct rt_ppp *p)
{
	p->rx_vj = p->vj && !(p->ipcp.rej & IR_VJ);
}

static void ipcp_nak(struct rt_ppp *p, const u8 *d, u32 n, int rej)
{
	if (!opts_ok(d, n))
		return;
	for (; n; n -= d[1], d += d[1]) {
		u8 bit = d[0] == IO_VJ ? IR_VJ : d[0] == IO_ADDR ? IR_ADDR :
		         d[0] == IO_DNS1 ? IR_DNS1 : d[0] == IO_DNS2 ? IR_DNS2 : 0;
		if (rej) {
			p->ipcp.rej |= bit;
			continue;
		}
		if (d[1] == 6 && d[0] == IO_ADDR)
			p->addr = rt_get_be32(d + 2);
		else if (d[1] == 6 && d[0] == IO_DNS1)
			p->dns_got[0] = rt_get_be32(d + 2);
		else if (d[1] == 6 && d[0] == IO_DNS2)
			p->dns_got[1] = rt_get_be32(d + 2);
		else if (d[0] == IO_VJ && (d[1] < 4 || rt_get_be16(d + 2) != RT_PPP_VJC_COMP))
			p->ipcp.rej |= IR_VJ;     /* something other than VJ: go without */
	}
}

static u8 ipcp_req(struct rt_ppp *p, const u8 *d, u32 n, u8 *out, u32 *on, int commit)
{
	u8 rej[256];
	u32 rn = 0;

	if (commit == 1) {
		p->peer = 0;
		p->tx_vj = 0;
	}
	if (!opts_ok(d, n)) {
		*on = 0;
		return CONFREJ;
	}
	for (; n; n -= d[1], d += d[1]) {
		int bad = 0;
		switch (d[0]) {
		case IO_ADDR:
			/* 0.0.0.0: the peer wants us to name one; we have none */
			if (d[1] != 6 || !rt_get_be32(d + 2))
				bad = 1;
			else if (commit == 1)
				p->peer = rt_get_be32(d + 2);
			break;
		case IO_VJ:
			if (d[1] < 4 || rt_get_be16(d + 2) != RT_PPP_VJC_COMP)
				bad = 1;
			else if (commit == 1) {
				u32 slots = d[1] >= 6 ? (u32)d[4] + 1u : RT_VJ_SLOTS;
				rt_vj_init(&p->vjs, d[1] >= 6 ? d[5] : 0);
				p->vjs.tx_slots = (u8)(slots > RT_VJ_SLOTS ? RT_VJ_SLOTS : slots);
				p->tx_vj = 1;
			}
			break;
		default:
			bad = 1;
			break;
		}
		if (bad && rn + d[1] <= sizeof(rej)) {
			memcpy(rej + rn, d, d[1]);
			rn += d[1];
		}
	}
	if (rn) {
		memcpy(out, rej, rn);
		*on = rn;
		return CONFREJ;
	}
	*on = 0;
	return CONFACK;
}

static void ipcp_up(struct rt_ppp *p)
{
	struct rt_netif *nif = p->nif;
	char a[16], b[16];
	u32 peer = p->peer ? p->peer : PEER_UNKNOWN, i;

	if (!p->addr) {
		rt_log(RT_LOG_WARN, "ppp: %s: the peer gave us no address", nif->name);
		return;
	}
	if (!p->tx_vj)                /* (else ipcp_req set it up for the peer) */
		rt_vj_init(&p->vjs, 1);
	nif->tcp_nots = p->tx_vj;     /* timestamps would undo the compression */
	rt_netif_set_addr(nif, rt_htonl(p->addr), 0xffffffffu, rt_htonl(peer));
	if (!(nif->flags & RT_IFF_UP))
		rt_netif_up(nif);
	if (p->defroute)
		rt_route_add(0, 0, rt_htonl(peer), nif, RT_RTF_UP | RT_RTF_DHCP, nif->metric);
	p->ndns = 0;
	if (p->dns)
		for (i = 0; i < 2; i++)
			if (p->dns_got[i] && rt_dns_add_server(rt_htonl(p->dns_got[i])) == 0)
				p->dns_got[p->ndns++] = p->dns_got[i];
	p->phase = RT_PPP_RUNNING;
	rt_log(RT_LOG_INFO, "ppp: %s: up, %s to %s%s%s", nif->name,
	       rt_format_ipv4(rt_htonl(p->addr), a), rt_format_ipv4(rt_htonl(peer), b),
	       p->ndns ? ", name servers from the peer" : "",
	       p->tx_vj || p->rx_vj ? ", VJ compression" : "");
	if (p->updown)
		p->updown(p, 1);
}

static void ipcp_down(struct rt_ppp *p)
{
	struct rt_netif *nif = p->nif;
	u32 peer = p->peer ? p->peer : PEER_UNKNOWN, i;

	if (p->phase == RT_PPP_RUNNING)
		p->phase = RT_PPP_NETWORK;
	for (i = 0; i < p->ndns; i++)
		rt_dns_remove_server(rt_htonl(p->dns_got[i]));
	p->ndns = 0;
	if (!p->addr)
		return;
	if (p->defroute)
		rt_route_delete_match(0, 0, rt_htonl(peer), nif, RT_RTF_DHCP);
	rt_netif_set_addr(nif, 0, 0, 0);
	rt_log(RT_LOG_INFO, "ppp: %s: down", nif->name);
	if (p->updown)
		p->updown(p, 0);
}

static const struct fsm_ops ipcp_ops = { "IPCP", ipcp_build, ipcp_req, ipcp_ack, ipcp_nak, ipcp_up, ipcp_down };

/* ---- received frames ---- */

static void lcp_input(struct rt_ppp *p, const u8 *d, u32 n)
{
	u8 code, id;
	u32 len;

	if (n < 4)
		return;
	code = d[0];
	id = d[1];
	len = rt_get_be16(d + 2);
	if (len < 4 || len > n)
		return;
	n = len - 4;
	d += 4;
	switch (code) {
	case PROTREJ:
		if (n >= 2 && rt_get_be16(d) == RT_PPP_IPCP) {
			rt_log(RT_LOG_WARN, "ppp: %s: the peer does not do IP", p->nif->name);
			fsm_lower_down(&p->ipcp);
		}
		return;
	case ECHOREQ:
		if (p->lcp.state == RT_PPP_OPENED && n >= 4) {
			u8 r[4];
			rt_put_be32(r, p->magic);
			ctl_send(p, RT_PPP_LCP, ECHOREP, id, r, 4);
			/* (the rest of the data back too would be nicer; nobody checks) */
		}
		return;
	case ECHOREP:
		p->lcp_echo_replies++;
		return;
	case DISCREQ:
		return;
	default:
		fsm_input(&p->lcp, code, id, d, n);
	}
}

static void pap_input(struct rt_ppp *p, const u8 *d, u32 n)
{
	u32 len;

	if (n < 4 || p->phase != RT_PPP_AUTH || d[1] != p->pap_id)
		return;
	len = rt_get_be16(d + 2);
	if (len < 4 || len > n)
		return;
	if (d[0] == 2) {
		rt_timer_del(&p->pap_timer);
		network_start(p);
	} else if (d[0] == 3) {
		char msg[64];
		u32 ml = len > 4 ? d[4] : 0;
		if (ml > len - 5u)
			ml = len > 5 ? len - 5u : 0;
		if (ml >= sizeof(msg))
			ml = sizeof(msg) - 1;
		memcpy(msg, d + 5, ml);
		msg[ml] = 0;
		rt_log(RT_LOG_WARN, "ppp: %s: the peer refused our login%s%s", p->nif->name,
		       ml ? ": " : "", msg);
		rt_timer_del(&p->pap_timer);
		rt_ppp_stop(p);
	}
}

static void ctl_input(struct rt_ppp *p, struct rt_ppp_fsm *f, const u8 *d, u32 n)
{
	u32 len;

	if (n < 4)
		return;
	len = rt_get_be16(d + 2);
	if (len < 4 || len > n)
		return;
	fsm_input(f, d[0], d[1], d + 4, len - 4);
}

static int rx_buf(struct rt_ppp *p)
{
	/* see slip_rx_buf(): room for a restored header, the skew */
	p->rx = rt_buf_alloc(RT_VJ_HDRMAX + RT_BUF_HEADROOM + p->rx_skew, p->rx_max + 4);
	if (!p->rx)
		return -RT_ENOBUFS;
	p->rx->len = 0;
	return 0;
}

static void deliver(struct rt_ppp *p, struct rt_buf *b)
{
	struct rt_netif *nif = p->nif;
	u32 m = (u32)((uintptr_t)b->data & 3);

	if (m) {                          /* see slip_frame() */
		memmove(b->data - m, b->data, b->len);
		b->data -= m;
		p->rx_skew = (u8)((p->rx_skew - m) & 3);
		p->rx_realigned++;
	}
	if (rx_buf(p) < 0) {
		p->rx = b;
		p->rx_nobuf++;
		nif->stats.iqdrops++;
		b->data = b->head + RT_VJ_HDRMAX + RT_BUF_HEADROOM + p->rx_skew;
		b->len = 0;
		return;
	}
	b->netif = nif;
	if (p->input)
		p->input(nif, b);
	else
		rt_netif_input(nif, b, RT_ETH_P_IP, NULL, 0);
}

/* a good frame is in p->rx, its FCS taken off */
static void ppp_frame(struct rt_ppp *p)
{
	struct rt_buf *b = p->rx;
	u8 *d = b->data;
	u32 n = b->len;
	u16 proto;

	p->rx_frames++;
	p->echo_fails = 0;                /* anything from the peer will do */
	if (n >= 2 && d[0] == 0xff && d[1] == 0x03) {
		d += 2;
		n -= 2;
	}
	if (!n)
		return;
	if (d[0] & 1) {                   /* a compressed protocol field */
		proto = d[0];
		d++;
		n--;
	} else {
		if (n < 2)
			return;
		proto = (u16)(d[0] << 8 | d[1]);
		d += 2;
		n -= 2;
	}
	switch (proto) {
	case RT_PPP_LCP:
		lcp_input(p, d, n);
		return;
	case RT_PPP_PAP:
		pap_input(p, d, n);
		return;
	case RT_PPP_IPCP:
		if (p->phase >= RT_PPP_NETWORK)
			ctl_input(p, &p->ipcp, d, n);
		return;
	case RT_PPP_IP:
	case RT_PPP_VJC_COMP:
	case RT_PPP_VJC_UNC:
		if (p->phase != RT_PPP_RUNNING)
			return;
		if (proto != RT_PPP_IP) {
			u32 len = n;
			if (!p->vj || rt_vj_uncompress(&p->vjs, proto == RT_PPP_VJC_COMP ?
			              RT_VJ_TYPE_COMPRESSED : RT_VJ_TYPE_UNCOMPRESSED, &d, &len) < 0) {
				p->nif->stats.ierrors++;
				return;
			}
			n = len;
		} else if (n < 20 || (d[0] & 0xf0) != 0x40)
			return;
		b->data = d;
		b->len = n;
		deliver(p, b);
		return;
	default:
		p->rx_unknown++;
		if (p->lcp.state == RT_PPP_OPENED) {    /* Protocol-Reject (RFC 1661 5.7) */
			u32 k = n > (u32)p->peer_mru - 10 ? (u32)p->peer_mru - 10 : n;
			u8 tmp[6];
			tmp[0] = PROTREJ;
			tmp[1] = p->lcp.next_id++;
			rt_put_be16(tmp + 2, (u16)(4 + 2 + k));
			rt_put_be16(tmp + 4, proto);
			ppp_send(p, RT_PPP_LCP, tmp, 6, d, k);
		}
		return;
	}
}

void rt_ppp_input(struct rt_ppp *p, const u8 *in, u32 n)
{
	const u8 *end = in + n;
	struct rt_buf *b;
	u16 fcs;

	p->rx_bytes += n;
	if (!p->rx && rx_buf(p) < 0)
		return;
	b = p->rx;
	fcs = p->fcs;
	while (in < end) {
		u8 c = *in++;
		if (c == PPP_FLAG) {
			if (!p->drop && !p->esc && b->len >= 3) {
				if (fcs == PPP_GOODFCS) {
					b->len -= 2;
					ppp_frame(p);
					if (!p->rx && rx_buf(p) < 0) {
						p->rx_nobuf++;
						p->drop = 1;
						return;
					}
					b = p->rx;
				} else {
					p->rx_bad_fcs++;
					p->nif->stats.ierrors++;
					if (p->vj)
						rt_vj_toss(&p->vjs);
				}
			} else if (p->esc && b->len) {
				p->nif->stats.ierrors++;    /* 7d 7e: the sender gave up on it */
				if (p->vj)
					rt_vj_toss(&p->vjs);
			}
			b->data = b->head + RT_VJ_HDRMAX + RT_BUF_HEADROOM + p->rx_skew;
			b->len = 0;
			fcs = 0xffff;
			p->esc = 0;
			p->drop = 0;
			continue;
		}
		if (p->drop)
			continue;
		if (c < 0x20 && (p->rx_accm >> c & 1))
			continue;                   /* put in by a modem or flow control */
		if (c == PPP_ESC) {
			p->esc = 1;
			continue;
		}
		if (p->esc) {
			c ^= PPP_TRANS;
			p->esc = 0;
		}
		if (b->len >= p->rx_max) {
			p->rx_overruns++;
			p->nif->stats.ierrors++;
			p->drop = 1;
			continue;
		}
		b->data[b->len++] = c;
		fcs = (u16)((fcs >> 8) ^ fcstab[(fcs ^ c) & 0xff]);
	}
	p->fcs = fcs;
}

int rt_ppp_output(struct rt_ppp *p, const struct rt_buf *b)
{
	u8 hdr[RT_VJ_HDRMAX];
	u32 hl = 0, skip = 0;
	u16 proto = RT_PPP_IP;

	if (p->phase != RT_PPP_RUNNING)
		return -RT_ENETDOWN;
	if (b->len < 20 || (b->data[0] & 0xf0) != 0x40)
		return -RT_EAFNOSUPPORT;
	if (p->tx_vj) {
		int t = rt_vj_compress(&p->vjs, b->data, b->len, hdr, &hl, &skip);
		if (t == RT_VJ_TYPE_COMPRESSED) {
			hdr[0] &= 0x7f;           /* the protocol says it; the byte is the change mask */
			proto = RT_PPP_VJC_COMP;
		} else if (t == RT_VJ_TYPE_UNCOMPRESSED) {
			hdr[0] = (u8)((hdr[0] & 0x0f) | 0x40);
			proto = RT_PPP_VJC_UNC;
		}
	}
	ppp_send(p, proto, hdr, hl, b->data + skip, b->len - skip);
	return 0;
}

/* ---- the link ---- */

int rt_ppp_init(struct rt_ppp *p, struct rt_netif *nif)
{
	memset(p, 0, sizeof(*p));
	fcs_init();
	p->nif = nif;
	p->mru = RT_PPP_MRU;
	p->peer_mru = RT_PPP_MRU;
	p->tx_accm = 0xffffffffu;
	p->dns = 1;
	p->defroute = 1;
	p->pfc = 1;
	p->vj = 1;
	fsm_init(p, &p->lcp, RT_PPP_LCP);
	fsm_init(p, &p->ipcp, RT_PPP_IPCP);
	rt_timer_init(&p->pap_timer, pap_timeout, p);
	rt_timer_init(&p->echo_timer, echo_timeout, p);
	rt_vj_init(&p->vjs, 1);
	if (!nif->mtu || nif->mtu > RT_PPP_MRU)
		nif->mtu = RT_PPP_MRU;
	nif->type = RT_IFT_PTP;
	nif->flags = RT_IFF_POINTOPOINT | RT_IFF_NOARP;
	nif->hwlen = 0;
	nif->ip6_disabled = 1;            /* no IPV6CP */
	p->rx_max = RT_PPP_MRU + 4 + 2;   /* address, control, protocol, FCS */
	p->fcs = 0xffff;
	/* not dropping up to the first flag: a sender that flagged recently
	 * leaves the opening one out (lwIP does, on its first frame too),
	 * and anything else on the line before it fails the FCS */
	return rx_buf(p);
}

void rt_ppp_free(struct rt_ppp *p)
{
	rt_timer_del(&p->lcp.timer);
	rt_timer_del(&p->ipcp.timer);
	rt_timer_del(&p->pap_timer);
	rt_timer_del(&p->echo_timer);
	rt_buf_free(p->rx);
	p->rx = NULL;
}

void rt_ppp_start(struct rt_ppp *p)
{
	if (p->mru < RT_PPP_MRU_MIN || p->mru > RT_PPP_MRU)
		p->mru = RT_PPP_MRU;
	p->rx_max = RT_PPP_MRU + 6;       /* a full frame, even after asking for less */
	p->magic = rt_random32() | 1;
	p->addr = p->want_addr;
	p->dns_got[0] = p->dns_got[1] = 0;
	p->phase = RT_PPP_ESTABLISH;
	fsm_open(&p->lcp);
}

void rt_ppp_stop(struct rt_ppp *p)
{
	fsm_lower_down(&p->ipcp);
	rt_timer_del(&p->pap_timer);
	rt_timer_del(&p->echo_timer);
	if (p->lcp.state == RT_PPP_INITIAL)
		return;
	fsm_tld(&p->lcp);
	p->phase = RT_PPP_TERMINATE;
	p->lcp.state = RT_PPP_CLOSING;
	p->lcp.tries = 0;
	ctl_send(p, RT_PPP_LCP, TERMREQ, p->lcp.next_id++, NULL, 0);
	rt_timer_after(&p->lcp.timer, RESTART_MS);
}

void rt_ppp_lower_down(struct rt_ppp *p)
{
	fsm_lower_down(&p->lcp);
	fsm_lower_down(&p->ipcp);
	rt_timer_del(&p->pap_timer);
	rt_timer_del(&p->echo_timer);
	p->phase = RT_PPP_DEAD;
}
