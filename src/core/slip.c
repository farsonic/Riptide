/*
 * Riptide - SLIP (RFC 1055) and Van Jacobson TCP/IP header compression
 * (RFC 1144), see include/rt/rt_slip.h.
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Written from the RFCs. A serial line is slow and the CPU is not the
 * limit, so the aim is fewer bytes on the line and little work per byte:
 * the encoder and decoder copy runs of ordinary bytes with memcpy and
 * look only for the two special values, and compression turns the 40
 * byte header of a TCP segment into 3 to 5 bytes, often 3 (type,
 * checksum) when the connection number repeats.
 */
#include "infra.h"
#include "rt/rt_slip.h"

/* change mask of a compressed header (RFC 1144, 3.2) */
#define VJ_C 0x40                /* connection number follows */
#define VJ_I 0x20                /* IP ID delta */
#define VJ_P 0x10                /* TCP PUSH */
#define VJ_S 0x08
#define VJ_A 0x04
#define VJ_W 0x02
#define VJ_U 0x01
#define VJ_SPECIAL_I (VJ_S | VJ_W | VJ_U)          /* echoed interactive */
#define VJ_SPECIAL_D (VJ_S | VJ_A | VJ_W | VJ_U)   /* unidirectional data */
#define VJ_SPECIALS  (VJ_S | VJ_A | VJ_W | VJ_U)

#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PSH 0x08
#define TH_ACK 0x10
#define TH_URG 0x20

/* ---- VJ compression ---- */

void rt_vj_init(struct rt_vj *vj, int compress_cid)
{
	int i;

	memset(vj, 0, sizeof(*vj));
	for (i = 0; i < RT_VJ_SLOTS; i++) {
		vj->tx[i].id = (u8)i;
		vj->rx[i].id = (u8)i;
		vj->lru[i] = (u8)i;
	}
	vj->tx_last_id = 0xff;
	vj->rx_toss = 1;             /* nothing compressed makes sense before a number */
	vj->compress_cid = (u8)(compress_cid != 0);
	vj->tx_slots = RT_VJ_SLOTS;
}

void rt_vj_toss(struct rt_vj *vj)
{
	vj->rx_toss = 1;
}

/* 1..255 in one byte, else 0 and two bytes (n never 0 here) */
static u8 *vj_put(u8 *cp, u32 n)
{
	if (n >= 256) {
		*cp++ = 0;
		*cp++ = (u8)(n >> 8);
		*cp++ = (u8)n;
	} else {
		*cp++ = (u8)n;
	}
	return cp;
}

/* the same, for a value that may be 0 (a lone 0 means two bytes follow) */
static u8 *vj_putz(u8 *cp, u32 n)
{
	n &= 0xffff;
	if (n >= 256 || n == 0) {
		*cp++ = 0;
		*cp++ = (u8)(n >> 8);
		*cp++ = (u8)n;
	} else {
		*cp++ = (u8)n;
	}
	return cp;
}

/* read one encoded number; -1 past the end */
static long vj_get(const u8 **cpp, const u8 *end)
{
	const u8 *cp = *cpp;
	long v;

	if (cp >= end)
		return -1;
	if (*cp)
		v = *cp++;
	else {
		if (end - cp < 3)
			return -1;
		v = ((long)cp[1] << 8) | cp[2];
		cp += 3;
	}
	*cpp = cp;
	return v;
}

int rt_vj_compress(struct rt_vj *vj, const u8 *ip, u32 len, u8 *hdr, u32 *hlen, u32 *skip)
{
	struct rt_vj_slot *s = NULL;
	const u8 *th, *oip, *oth;
	u8 deltas[16], *cp, *o, changes = 0;
	u32 ihl, thl, hl, d_a, d_s, olen;
	int i, pos = 0;
	u16 d;

	*hlen = *skip = 0;
	if (len < 40 || ip[9] != RT_IPPROTO_TCP || (ip[0] & 0xf0) != 0x40)
		return RT_VJ_TYPE_IP;
	ihl = (u32)(ip[0] & 15) * 4;
	if (ihl < 20 || (rt_get_be16(ip + 6) & 0x3fff) || rt_get_be16(ip + 2) != len)
		return RT_VJ_TYPE_IP;         /* fragment, or padded */
	th = ip + ihl;
	thl = (u32)(th[12] >> 4) * 4;
	hl = ihl + thl;
	if (thl < 20 || hl > len || hl > RT_VJ_HDRMAX)
		return RT_VJ_TYPE_IP;
	if ((th[13] & (TH_SYN | TH_FIN | TH_RST | TH_ACK)) != TH_ACK)
		return RT_VJ_TYPE_IP;
	vj->o_tcp++;

	/* the connection's slot, most recently used first */
	vj->o_searches++;
	for (i = 0; i < vj->tx_slots; i++) {
		struct rt_vj_slot *t = &vj->tx[vj->lru[i]];
		if (!t->hlen)
			break;                    /* the empty ones are all at the end */
		if (!memcmp(t->hdr + 12, ip + 12, 8) &&
		    !memcmp(t->hdr + (t->hdr[0] & 15) * 4, th, 4)) {
			s = t;
			pos = i;
			break;
		}
	}
	if (!s) {
		vj->o_misses++;
		pos = i < vj->tx_slots ? i : vj->tx_slots - 1u;   /* an empty one, else the oldest */
		s = &vj->tx[vj->lru[pos]];
		s->hlen = 0;                  /* not to be compared below */
	}
	if (pos) {                        /* to the front */
		u8 id = vj->lru[pos];
		memmove(vj->lru + 1, vj->lru, (size_t)pos);
		vj->lru[0] = id;
	}
	if (!s->hlen)
		goto uncompressed;

	oip = s->hdr;
	oth = oip + ihl;
	/* what must not change: version, header length, TOS, fragment
	 * field, TTL, protocol, TCP header length, all options */
	if (rt_get_be16(ip) != rt_get_be16(oip) || rt_get_be16(ip + 6) != rt_get_be16(oip + 6) ||
	    rt_get_be16(ip + 8) != rt_get_be16(oip + 8) || (th[12] >> 4) != (oth[12] >> 4) ||
	    (ihl > 20 && memcmp(ip + 20, oip + 20, ihl - 20)) ||
	    (thl > 20 && memcmp(th + 20, oth + 20, thl - 20)))
		goto uncompressed;

	cp = deltas;
	if (th[13] & TH_URG) {
		cp = vj_putz(cp, rt_get_be16(th + 18));
		changes |= VJ_U;
	} else if (rt_get_be16(th + 18) != rt_get_be16(oth + 18)) {
		goto uncompressed;            /* urgent pointer moved without URG */
	}
	d = (u16)(rt_get_be16(th + 14) - rt_get_be16(oth + 14));
	if (d) {
		cp = vj_put(cp, d);
		changes |= VJ_W;
	}
	d_a = rt_get_be32(th + 8) - rt_get_be32(oth + 8);
	if (d_a) {
		if (d_a > 0xffff)
			goto uncompressed;
		cp = vj_put(cp, d_a);
		changes |= VJ_A;
	}
	d_s = rt_get_be32(th + 4) - rt_get_be32(oth + 4);
	if (d_s) {
		if (d_s > 0xffff)
			goto uncompressed;
		cp = vj_put(cp, d_s);
		changes |= VJ_S;
	}
	olen = rt_get_be16(oip + 2);
	switch (changes) {
	case 0:
		/* nothing moved: data after a bare ACK goes compressed; a
		 * repeat (retransmission, window probe) goes as it is */
		if (len != olen && olen == hl)
			break;
		goto uncompressed;
	case VJ_SPECIAL_I:
	case VJ_SPECIAL_D:
		goto uncompressed;            /* would read as the special cases */
	case VJ_S | VJ_A:
		if (d_s == d_a && d_s == olen - hl) {
			changes = VJ_SPECIAL_I;
			cp = deltas;
		}
		break;
	case VJ_S:
		if (d_s == olen - hl) {
			changes = VJ_SPECIAL_D;
			cp = deltas;
		}
		break;
	}
	d = (u16)(rt_get_be16(ip + 4) - rt_get_be16(oip + 4));
	if (d != 1) {
		cp = vj_putz(cp, d);
		changes |= VJ_I;
	}
	if (th[13] & TH_PSH)
		changes |= VJ_P;
	memcpy(s->hdr, ip, hl);

	o = hdr;
	if (vj->compress_cid && s->id == vj->tx_last_id) {
		*o++ = (u8)(RT_VJ_TYPE_COMPRESSED | changes);
	} else {
		*o++ = (u8)(RT_VJ_TYPE_COMPRESSED | VJ_C | changes);
		*o++ = s->id;
		vj->tx_last_id = s->id;
	}
	*o++ = th[16];                    /* the TCP checksum goes as it is */
	*o++ = th[17];
	memcpy(o, deltas, (size_t)(cp - deltas));
	o += cp - deltas;
	*hlen = (u32)(o - hdr);
	*skip = hl;
	vj->o_compressed++;
	return RT_VJ_TYPE_COMPRESSED;

uncompressed:
	/* the receiver learns the header: the IP protocol field carries the
	 * connection number; the IP checksum stays the original's */
	memcpy(s->hdr, ip, hl);
	s->hlen = (u16)hl;
	memcpy(hdr, ip, 10);
	hdr[0] = (u8)((ip[0] & 0x0f) | RT_VJ_TYPE_UNCOMPRESSED);
	hdr[9] = s->id;
	*hlen = 10;
	*skip = 10;
	vj->tx_last_id = s->id;
	vj->o_uncompressed++;
	return RT_VJ_TYPE_UNCOMPRESSED;
}

int rt_vj_uncompress(struct rt_vj *vj, int type, u8 **fp, u32 *lenp)
{
	u8 *f = *fp, *ip, *th, changes;
	const u8 *cp, *end = f + *lenp;
	struct rt_vj_slot *s;
	u32 ihl, thl, hl, dlen, total;
	long v;

	if (type == RT_VJ_TYPE_UNCOMPRESSED) {
		u8 id;
		if (*lenp < 40)
			goto bad;
		id = f[9];
		f[0] = (u8)((f[0] & 0x0f) | 0x40);
		f[9] = RT_IPPROTO_TCP;
		ihl = (u32)(f[0] & 15) * 4;
		if (id >= RT_VJ_SLOTS || ihl < 20 || rt_inet_csum(f, ihl) != 0)
			goto bad;
		thl = (u32)(f[ihl + 12] >> 4) * 4;
		hl = ihl + thl;
		if (thl < 20 || hl > *lenp || hl > RT_VJ_HDRMAX)
			goto bad;
		s = &vj->rx[id];
		memcpy(s->hdr, f, hl);
		s->hlen = (u16)hl;
		vj->rx_last_id = id;
		vj->rx_toss = 0;
		vj->i_uncompressed++;
		return 0;
	}
	if (type != RT_VJ_TYPE_COMPRESSED || *lenp < 3)
		goto bad;
	cp = f;
	changes = *cp++;
	if (changes & VJ_C) {
		if (*cp >= RT_VJ_SLOTS)
			goto bad;
		vj->rx_last_id = *cp++;
		vj->rx_toss = 0;
	} else if (vj->rx_toss) {
		vj->i_tossed++;
		return -1;
	}
	s = &vj->rx[vj->rx_last_id];
	if (!s->hlen || end - cp < 2)
		goto bad;
	ip = s->hdr;
	ihl = (u32)(ip[0] & 15) * 4;
	th = ip + ihl;
	hl = s->hlen;
	th[16] = cp[0];
	th[17] = cp[1];
	cp += 2;
	if (changes & VJ_P)
		th[13] |= TH_PSH;
	else
		th[13] &= (u8)~TH_PSH;
	switch (changes & VJ_SPECIALS) {
	case VJ_SPECIAL_I: {
		u32 n = (u32)rt_get_be16(ip + 2) - hl;
		rt_put_be32(th + 8, rt_get_be32(th + 8) + n);
		rt_put_be32(th + 4, rt_get_be32(th + 4) + n);
		break;
	}
	case VJ_SPECIAL_D:
		rt_put_be32(th + 4, rt_get_be32(th + 4) + ((u32)rt_get_be16(ip + 2) - hl));
		break;
	default:
		if (changes & VJ_U) {
			th[13] |= TH_URG;
			if ((v = vj_get(&cp, end)) < 0)
				goto bad;
			rt_put_be16(th + 18, (u16)v);
		} else {
			th[13] &= (u8)~TH_URG;
		}
		if (changes & VJ_W) {
			if ((v = vj_get(&cp, end)) < 0)
				goto bad;
			rt_put_be16(th + 14, (u16)(rt_get_be16(th + 14) + (u16)v));
		}
		if (changes & VJ_A) {
			if ((v = vj_get(&cp, end)) < 0)
				goto bad;
			rt_put_be32(th + 8, rt_get_be32(th + 8) + (u32)v);
		}
		if (changes & VJ_S) {
			if ((v = vj_get(&cp, end)) < 0)
				goto bad;
			rt_put_be32(th + 4, rt_get_be32(th + 4) + (u32)v);
		}
		break;
	}
	if (changes & VJ_I) {
		if ((v = vj_get(&cp, end)) < 0)
			goto bad;
		rt_put_be16(ip + 4, (u16)(rt_get_be16(ip + 4) + (u16)v));
	} else {
		rt_put_be16(ip + 4, (u16)(rt_get_be16(ip + 4) + 1));
	}
	dlen = (u32)(end - cp);
	total = hl + dlen;
	if (total > 0xffff)
		goto bad;
	rt_put_be16(ip + 2, (u16)total);
	ip[10] = ip[11] = 0;
	{
		u16 c = rt_inet_csum(ip, ihl);
		memcpy(ip + 10, &c, 2);
	}
	f = (u8 *)cp - hl;                /* the caller left RT_VJ_HDRMAX in front */
	memcpy(f, ip, hl);
	*fp = f;
	*lenp = total;
	vj->i_compressed++;
	return 0;
bad:
	vj->i_errors++;
	vj->rx_toss = 1;
	return -1;
}

/* ---- framing ---- */

static u8 *slip_esc(u8 *o, const u8 *p, u32 n)
{
	const u8 *end = p + n;

	while (p < end) {
		const u8 *run = p;
		while (p < end && *p != RT_SLIP_END && *p != RT_SLIP_ESC)
			p++;
		if (p > run) {
			memcpy(o, run, (size_t)(p - run));
			o += p - run;
		}
		if (p < end) {
			*o++ = RT_SLIP_ESC;
			*o++ = *p++ == RT_SLIP_END ? RT_SLIP_ESC_END : RT_SLIP_ESC_ESC;
		}
	}
	return o;
}

u32 rt_slip_encode2(u8 *out, const u8 *a, u32 an, const u8 *b, u32 bn)
{
	u8 *o = out;

	*o++ = RT_SLIP_END;
	o = slip_esc(o, a, an);
	o = slip_esc(o, b, bn);
	*o++ = RT_SLIP_END;
	return (u32)(o - out);
}

/* ---- the interface ---- */

static int slip_rx_buf(struct rt_slip *s)
{
	/* room in front for a restored header, the frame, one byte past
	 * the MTU so an overlong frame is seen, and 3 for a buffer kept
	 * when the skew changes */
	s->rx = rt_buf_alloc(RT_VJ_HDRMAX + RT_BUF_HEADROOM + s->rx_skew, s->rx_max + 4);
	if (!s->rx)
		return -RT_ENOBUFS;
	s->rx->len = 0;
	return 0;
}

int rt_slip_init(struct rt_slip *s, struct rt_netif *nif, int mode)
{
	memset(s, 0, sizeof(*s));
	s->nif = nif;
	s->mode = (u8)mode;
	s->vj_on = mode == RT_SLIP_MODE_CSLIP;
	rt_vj_init(&s->vj, 1);
	if (!nif->mtu)
		nif->mtu = RT_SLIP_MTU;
	if (nif->mtu > RT_SLIP_MTU_MAX)
		nif->mtu = RT_SLIP_MTU_MAX;
	/* take what a peer with a bigger MTU sends: we only choose our own */
	s->rx_max = RT_SLIP_MTU_MAX;
	nif->type = RT_IFT_PTP;
	nif->flags = RT_IFF_POINTOPOINT | RT_IFF_NOARP;
	nif->hwlen = 0;
	nif->ip6_disabled = 1;            /* SLIP carries IPv4 only */
	/* compressed headers need fixed TCP options: no timestamps */
	nif->tcp_nots = mode != RT_SLIP_MODE_SLIP;
	s->drop = 1;                      /* whatever is on the line before the first END */
	return slip_rx_buf(s);
}

void rt_slip_free(struct rt_slip *s)
{
	rt_buf_free(s->rx);
	s->rx = NULL;
}

u32 rt_slip_output(struct rt_slip *s, const struct rt_buf *b, u8 *out)
{
	u8 hdr[RT_VJ_HDRMAX];
	u32 hlen = 0, skip = 0, n;

	if (b->len < 20 || (b->data[0] & 0xf0) != 0x40)
		return 0;
	if (s->vj_on)
		rt_vj_compress(&s->vj, b->data, b->len, hdr, &hlen, &skip);
	n = rt_slip_encode2(out, hdr, hlen, b->data + skip, b->len - skip);
	s->tx_frames++;
	s->tx_bytes += n;
	return n;
}

/* a whole frame is in s->rx */
static void slip_frame(struct rt_slip *s)
{
	struct rt_buf *b = s->rx;
	struct rt_netif *nif = s->nif;
	u8 c = b->data[0];
	int type = c & 0x80 ? RT_VJ_TYPE_COMPRESSED :
	           c >= RT_VJ_TYPE_UNCOMPRESSED ? RT_VJ_TYPE_UNCOMPRESSED : RT_VJ_TYPE_IP;

	if (type != RT_VJ_TYPE_IP) {
		u8 *f = b->data;
		u32 len = b->len;
		if (!s->vj_on && s->mode == RT_SLIP_MODE_AUTO) {
			s->vj_on = 1;             /* the peer talks CSLIP: so do we */
			nif->tcp_nots = 1;
			rt_log(RT_LOG_INFO, "%s: the peer compresses headers: CSLIP", nif->name);
		}
		if (!s->vj_on || rt_vj_uncompress(&s->vj, type, &f, &len) < 0) {
			nif->stats.ierrors++;
			b->len = 0;
			return;
		}
		b->data = f;
		b->len = len;
	}
	/* IPv4 input wants its header on a 4-byte boundary (a 68000 would
	 * fault, a 68020 pays for every unaligned access). A restored
	 * header lands wherever the compressed one ended, so move the frame
	 * back when it is off, and start the next one where this one would
	 * have been aligned: bulk TCP repeats the same compressed length,
	 * so the move is rare. */
	{
		u32 m = (u32)((uintptr_t)b->data & 3);
		if (m) {
			memmove(b->data - m, b->data, b->len);
			b->data -= m;
			s->rx_skew = (u8)((s->rx_skew - m) & 3);
			s->rx_realigned++;
		}
	}
	if (slip_rx_buf(s) < 0) {         /* no buffer: keep this one, drop the frame */
		s->rx = b;
		s->rx_nobuf++;
		nif->stats.iqdrops++;
		b->data = b->head + RT_VJ_HDRMAX + RT_BUF_HEADROOM + s->rx_skew;
		b->len = 0;
		return;
	}
	s->rx_frames++;
	b->netif = nif;
	if (s->input)
		s->input(nif, b);
	else
		rt_netif_input(nif, b, RT_ETH_P_IP, NULL, 0);
}

void rt_slip_input(struct rt_slip *s, const u8 *in, u32 n)
{
	const u8 *end = in + n;

	s->rx_bytes += n;
	if (!s->rx && slip_rx_buf(s) < 0)
		return;
	while (in < end) {
		struct rt_buf *b = s->rx;
		const u8 *run;
		u8 c;

		if (s->drop) {                    /* skip to the next END */
			while (in < end && *in != RT_SLIP_END)
				in++;
			if (in == end)
				break;
			in++;
			s->drop = 0;
			s->esc = 0;
			b->len = 0;
			continue;
		}
		if (s->esc) {
			c = *in++;
			s->esc = 0;
			if (c == RT_SLIP_ESC_END)
				c = RT_SLIP_END;
			else if (c == RT_SLIP_ESC_ESC)
				c = RT_SLIP_ESC;
			else {                        /* not a SLIP escape: the frame is bad */
				s->rx_bad_esc++;
				s->nif->stats.ierrors++;
				if (s->vj_on)
					rt_vj_toss(&s->vj);
				s->drop = c != RT_SLIP_END;
				b->len = 0;
				continue;
			}
			if (b->len >= s->rx_max)
				goto overrun;
			b->data[b->len++] = c;
			continue;
		}
		run = in;
		while (in < end && *in != RT_SLIP_END && *in != RT_SLIP_ESC)
			in++;
		if (in > run) {
			u32 k = (u32)(in - run);
			if (b->len + k > s->rx_max)
				goto overrun;
			memcpy(b->data + b->len, run, k);
			b->len += k;
		}
		if (in == end)
			break;
		if (*in++ == RT_SLIP_ESC) {
			s->esc = 1;
			continue;
		}
		/* END */
		if (b->len)
			slip_frame(s);
		else
			s->rx_empty++;
		if (!s->rx && slip_rx_buf(s) < 0) {
			s->rx_nobuf++;
			s->drop = 1;
			return;
		}
		continue;
overrun:
		s->rx_overruns++;
		s->nif->stats.ierrors++;
		if (s->vj_on)
			rt_vj_toss(&s->vj);
		b->len = 0;
		s->drop = 1;
	}
}
