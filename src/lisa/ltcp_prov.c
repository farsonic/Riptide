/*
 * Riptide - LisaTCP's card provider: the Lisa's network card answers LisaTCP exchanges
 * (docs/LISATCP.md; the codec is ltcp.c).
 *
 * Backstory (15 December 2026). The owner asked whether Riptide gives Lisa programs "a standard way
 * ... to leverage TCP", one an FPGA Lisa with another network card could use too, and then for the
 * specification, and then to "finish the ... TCP work". This is the first step of the
 * specification's plan (section 15): the provider that Aurora68's card runs. It keeps the
 * specification's rules:
 *
 *   - no exchange waits for the network: every answer is done, an error, or nwWait;
 *   - the card runs by itself: lookups, connections by name and echoes move on in ltcp_poll(),
 *     between exchanges, as the stack's own timers do;
 *   - each program is a client with its own sockets, numbered from 1; a client's sockets end with
 *     it (BYE, the same process saying HELLO again, or the end of the transport).
 *
 * Every socket is an IPv6 socket of the stack's (IPV6_V6ONLY off unless the program asked for
 * IPv6 alone), so one socket reaches both families, as the Mac's .IPP6 does (src/mac/ipp6.c); an
 * IPv4 peer travels as an IPv4-mapped address inside the card and as family 4 on the wire.
 *
 * The transport here is the interim one: until Aurora68's kernel carries exchanges itself (T1,
 * step 2 of the plan), a tool that wants LisaTCP opens the card with a version-3 block, and one
 * exchange travels in the block's extension (lisacard.h, struct lisacard_ltcp). ltcp_main() below
 * is the card's life for such a tool. ltcp_answer() is the transport-independent part, the same for
 * T1 and the others when they come.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"
#include "ltcp.h"
#include "rt/rt_ip6.h"

#ifndef LP_CLIENTS                     /* 15 December 2026: smaller for the Lisa's own 68000 (lisa68.c) */
#define LP_CLIENTS  8
#endif
/* where the stack runs, for INFO's and HELLO's provider name (15 December 2026: the 68000 build says
   it is in the program, so the Network tool does not claim a card that is not there) */
#ifndef LP_WHERE
#ifdef CARD_MS_CLOCK
#define LP_WHERE    "in this program on the Lisa's 68000"
#else
#define LP_WHERE    "the Lisa's network card"
#endif
#endif
#ifndef LP_SOCKS
#define LP_SOCKS    16                  /* sockets a client may have: maxSock */
#endif
#ifndef LP_QUERIES
#define LP_QUERIES  8                   /* lookups and echoes a client may have going */
#endif
#define LP_NFDS     (LP_CLIENTS * (LP_SOCKS + LP_QUERIES) + 16)  /* the lookups' own sockets too */
#define LP_PING_MS  5000
#define LP_NAME_MS  30000               /* a connection by name: lookups and attempts */
#define LP_LOOK_MS  10000

#ifdef CARD_FILES
#define LP_CAPS_F LTCP_C_FILES
#else
#define LP_CAPS_F 0
#endif
#define LP_CAPS (LTCP_C_IPV4 | LTCP_C_IPV6 | LTCP_C_TCP | LTCP_C_UDP | LTCP_C_DNS | LTCP_C_BYNAME | LTCP_C_ECHO | \
                 LTCP_C_LISTEN | LTCP_C_CONFIG | LP_CAPS_F)

struct lp_sock {
	u8  used, kind, fam;                /* fam: what SOCKET asked for, 0 (either), 4 or 6 */
	u8  listening, connecting, shut, closing;
	int fd;                             /* -1 while a connection by name runs */
	struct rt_he_conn *he;
	u16 port;                           /* CONNNAME's, for the peer's address */
	s16 error;                          /* why nsFailed */
	s32 keepal, linger;                 /* what SETOPT gave, for GETOPT */
	struct ltcp_addr peer;
	u32 sig;                            /* what STATE showed when last looked at */
};

struct lp_query {
	u8  kind;                           /* 0 free, 1 a lookup, 2 an echo */
	u8  done;
	s16 result;
	struct rt_dns_lookup *l;
	u8  n;                              /* addresses found */
	struct ltcp_addr a[8];
	int fd;                             /* the echo's */
	u16 ident, seq, hop;
	u64 t0;
	u32 ms;
};

struct lp_client {
	u8  used;
	u32 id, pid, events, dsize;
	char name[32];
	struct lp_sock s[LP_SOCKS];
	struct lp_query q[LP_QUERIES];
};

static struct rt_sockctx ctx;
static int ctx_ok;
static struct lp_client cl[LP_CLIENTS];
static u8 gen[LP_CLIENTS];
static u16 epoch;                       /* this start's: a client of an earlier one gets neGone */

#ifdef CARD_FILES
/* 28 December 2026: the file service carried by LisaTCP (docs/LISATCP.md, section 16). The owner asked to "Share
   Lagoon's card": Lagoon's tool loaded the card's program for itself, and while it did no other program had the
   network. Now the card that serves every LisaTCP program carries the file service too: Lagoon's file service
   (lisa_share.c) runs as the card's main loop, its mailboxes are fbox below instead of a tool's block, and one
   client at a time, the owner, puts its asks in and takes the says out with FILES exchanges. The exchanges are
   answered inside every turn (card_os.c), so they go on while the file service waits for a server. */
#define LP_FILES_LEASE_MS 10000         /* an owner that has not asked for this long may be replaced */
static struct lisacard_files fbox;      /* the file service's mailboxes */
static u32 f_owner;                     /* the owning client's id, 0 none */
static u32 f_seen_ms;                   /* the owner's last FILES */
static u32 f_session;                   /* one more for each new owner */
static u16 f_tool_seq;                  /* the owner's number for its last ask */
static u16 f_card_seq;                  /* the number that ask has in the box */
static u16 f_say_base;                  /* say_seq when the owner came: earlier says are not its */
static u16 f_gone_seq;                  /* the GONE ask not yet answered, 0 none */
static int f_pend;                      /* a FILES exchange waits for the turn's end */
static struct ltcp_msg f_msg;

struct lisacard_files *ltcp_files_box(void)
{
	fbox.magic = rt_htonl(LISACARD_FILES_MAGIC);
	return &fbox;
}

static void files_put_ask(u16 kind, s32 arg, const u8 *data, u32 len)
{
	u16 seq = (u16)(rt_ntohs(fbox.ask_seq) + 1);
	if (!seq)
		seq = 1;
	if (len > LISACARD_FILES_DATA)
		len = LISACARD_FILES_DATA;
	if (len)
		memcpy(fbox.ask_data, data, len);
	fbox.ask = rt_htons(kind);
	fbox.ask_arg = rt_htonl((u32)arg);
	fbox.ask_len = rt_htons((u16)len);
	fbox.ask_seq = rt_htons(seq);
	f_card_seq = seq;
}

/* the owner has gone: what it was doing is stopped and its server forgotten (lisacard.h, LISACARD_FILES_GONE) */
static void files_release(void)
{
	if (!f_owner)
		return;
	f_owner = 0;
	files_put_ask(LISACARD_FILES_GONE, 0, NULL, 0);
	f_gone_seq = f_card_seq;
	con_keys_in(NULL, 0, 1);            /* a server that is still being waited for is given up */
}

/* the file service is working for its owner (or forgetting the last one): it wants turns soon */
static int files_busy(void)
{
	return (f_owner || f_gone_seq) && fbox.say_answer != fbox.ask_seq;
}
#endif

/* ---- addresses ---- */
static int linklocal(const rt_in6_addr *a) { return a->b[0] == 0xfe && (a->b[1] & 0xc0) == 0x80; }

static int to_sa(const struct ltcp_addr *a, u8 fam, struct rt_sockaddr_in6 *s)
{
	memset(s, 0, sizeof *s);
	s->sin6_len = RT_SIN6_LEN;
	s->sin6_family = RT_AF_INET6;
	s->sin6_port = rt_htons(a->port);
	if (a->family == LTCP_FAM_IPV4) {
		if (fam == LTCP_FAM_IPV6)
			return LTCP_NE_BADADDR;
		s->sin6_addr.b[10] = s->sin6_addr.b[11] = 0xff;
		memcpy(s->sin6_addr.b + 12, a->b, 4);
	} else if (a->family == LTCP_FAM_IPV6) {
		if (fam == LTCP_FAM_IPV4)
			return LTCP_NE_BADADDR;
		memcpy(s->sin6_addr.b, a->b, 16);
		if (linklocal(&s->sin6_addr) && card_nif())
			s->sin6_scope_id = card_nif()->index;
	} else if (a->family != LTCP_FAM_NONE)
		return LTCP_NE_BADADDR;
	return 0;                           /* family none: any address, the port given */
}

static void from_in6(const rt_in6_addr *in, u16 port, struct ltcp_addr *a)
{
	memset(a, 0, sizeof *a);
	a->port = port;
	if (rt_in6_is_v4mapped(in)) {
		a->family = LTCP_FAM_IPV4;
		memcpy(a->b, in->b + 12, 4);
	} else {
		a->family = LTCP_FAM_IPV6;
		memcpy(a->b, in->b, 16);
	}
}

static void from_sa(const struct rt_sockaddr_in6 *s, struct ltcp_addr *a)
{
	if (s->sin6_family == RT_AF_INET) {
		const struct rt_sockaddr_in *s4 = (const void *)s;
		memset(a, 0, sizeof *a);
		a->family = LTCP_FAM_IPV4;
		a->port = rt_ntohs(s4->sin_port);
		memcpy(a->b, &s4->sin_addr, 4);
		return;
	}
	from_in6(&s->sin6_addr, rt_ntohs(s->sin6_port), a);
}

static void from_v4(u32 net, struct ltcp_addr *a)
{
	memset(a, 0, sizeof *a);
	if (!net)
		return;
	a->family = LTCP_FAM_IPV4;
	memcpy(a->b, &net, 4);
}

/* ---- errors: the stack's errno (positive) to LisaTCP's ---- */
static s16 err_of(int e)
{
	if (e < 0)
		e = -e;
	switch (e) {
	case RT_ECONNREFUSED: return LTCP_NE_REFUSED;
	case RT_ETIMEDOUT:    return LTCP_NE_TIMEOUT;
	case RT_ENETUNREACH: case RT_EHOSTUNREACH: case RT_EHOSTDOWN:
		return card_link() ? LTCP_NE_UNREACH : LTCP_NE_NONET;
	case RT_ENETDOWN:     return LTCP_NE_NONET;
	case RT_ECONNRESET: case RT_ECONNABORTED: return LTCP_NE_RESET;
	case RT_EADDRINUSE:   return LTCP_NE_INUSE;
	case RT_EADDRNOTAVAIL: case RT_EAFNOSUPPORT: return LTCP_NE_BADADDR;
	case RT_ENOMEM: case RT_ENOBUFS: return LTCP_NE_NOMEM;
	case RT_ENOTCONN: case RT_EDESTADDRREQ: return LTCP_NE_NOTCONN;
	case RT_EPIPE:        return LTCP_NE_SHUT;
	case RT_EMSGSIZE:     return LTCP_NE_TOOBIG;
	case RT_EMFILE:       return LTCP_NE_NOSOCK;
	case RT_EOPNOTSUPP:   return LTCP_NE_NOCAP;
	case RT_ENXIO:        return LTCP_NE_NODNS;
	}
	return LTCP_NE_BADARG;
}

static s16 herr_of(int h)              /* a lookup's -h_errno */
{
	if (h < 0)
		h = -h;
	if (h == RT_HOST_NOT_FOUND || h == RT_NO_DATA)
		return LTCP_NE_NONAME;
	if (h == RT_TRY_AGAIN)
		return LTCP_NE_TIMEOUT;
	return LTCP_NE_NODNS;
}

/* ---- the stack's sockets, without waiting ---- */
static void nonblock(int fd)
{
	int one = 1;
	rt_api_ioctl(&ctx, fd, RT_FIONBIO, &one);
}

static int ready(int fd, int wr)
{
	u32 set[(LP_NFDS + 31) / 32];
	if (fd < 0 || fd >= LP_NFDS)
		return 0;
	memset(set, 0, sizeof set);
	set[fd >> 5] = 1u << (fd & 31);
	return rt_api_select(&ctx, fd + 1, wr ? NULL : set, wr ? set : NULL, NULL, 0, NULL) > 0;
}

static u32 ioc(int fd, u32 req)
{
	s32 n = 0;
	if (fd < 0 || rt_api_ioctl(&ctx, fd, req, &n) < 0 || n < 0)
		return 0;
	return (u32)n;
}

static int so_error(int fd)
{
	s32 e = 0;
	u32 len = sizeof e;
	if (fd < 0 || rt_api_getsockopt(&ctx, fd, RT_SOL_SOCKET, RT_SO_ERROR, &e, &len) < 0)
		return 0;
	return e;
}

static int new_fd(u8 kind, u8 fam)
{
	int fd = rt_api_socket(&ctx, RT_AF_INET6, kind == LTCP_TCP ? RT_SOCK_STREAM : RT_SOCK_DGRAM, 0);
	s32 v6only = fam == LTCP_FAM_IPV6;
	if (fd < 0)
		return fd;
	nonblock(fd);
	rt_api_setsockopt(&ctx, fd, RT_IPPROTO_IPV6, RT_IPV6_V6ONLY, &v6only, sizeof v6only);
	return fd;
}

/* ---- clients, sockets, queries ---- */
static struct lp_client *client_of(u32 id, s16 *why)
{
	u32 slot = (id & 0xff) - 1;
	if (slot >= LP_CLIENTS || !cl[slot].used || cl[slot].id != id) {
		*why = LTCP_NE_GONE;
		return NULL;
	}
	return &cl[slot];
}

static struct lp_sock *sock_of(struct lp_client *c, u32 n)
{
	if (n < 1 || n > LP_SOCKS || !c->s[n - 1].used)
		return NULL;
	return &c->s[n - 1];
}

static void sock_free(struct lp_client *c, struct lp_sock *s, int abort)
{
	if (s->he)
		rt_he_conn_free(s->he);
	if (s->fd >= 0) {
		if (abort) {
			struct rt_linger lg = { 1, 0 };
			rt_api_setsockopt(&ctx, s->fd, RT_SOL_SOCKET, RT_SO_LINGER, &lg, sizeof lg);
		}
		rt_api_close(&ctx, s->fd);
	}
	memset(s, 0, sizeof *s);
	s->fd = -1;
	c->events++;
}

static void query_free(struct lp_query *q)
{
	if (q->l)
		rt_dns_lookup_free(q->l);
	if (q->kind == 2 && q->fd >= 0)
		rt_api_close(&ctx, q->fd);
	memset(q, 0, sizeof *q);
	q->fd = -1;
}

static void client_free(struct lp_client *c)
{
	u32 i;
	for (i = 0; i < LP_SOCKS; i++)
		if (c->s[i].used)
			sock_free(c, &c->s[i], 0);
	for (i = 0; i < LP_QUERIES; i++)
		query_free(&c->q[i]);
#ifdef CARD_FILES
	if (c->id && c->id == f_owner)
		files_release();
#endif
	c->used = 0;
	c->id = 0;
}

/* ---- what a socket is now: its state, the bytes waiting, the room to send ---- */
static void he_moved(struct lp_client *c, struct lp_sock *s)
{
	struct rt_he_result res;
	int r = rt_he_conn_poll(s->he);
	if (r > 0)
		return;
	if (r == 0) {
		s->fd = rt_he_conn_take(s->he, &res);
		if (s->fd >= 0) {
			nonblock(s->fd);
			from_in6(&res.addr, s->port, &s->peer);
		} else
			s->error = err_of(s->fd);
	} else
		s->error = r == RT_HE_LOOKUP_FAILED ? herr_of(rt_he_conn_dns_error(s->he)) : err_of(r);
	rt_he_conn_free(s->he);
	s->he = NULL;
	c->events++;
}

static u32 sock_look(struct lp_client *c, struct lp_sock *s, u32 *readable, u32 *room)
{
	u32 st, rd = 0, rm = 0;
	int e;

	if (s->he)
		he_moved(c, s);
	if (s->connecting && s->fd >= 0) {
		e = so_error(s->fd);
		if (e) {
			s->error = err_of(e);
			s->connecting = 0;
		} else if (ready(s->fd, 1)) {
			struct rt_sockaddr_in6 sa;
			u32 len = sizeof sa;
			s->connecting = 0;
			if (rt_api_getpeername(&ctx, s->fd, &sa, &len) >= 0)
				from_sa(&sa, &s->peer);
			else {
				e = so_error(s->fd);
				s->error = e ? err_of(e) : LTCP_NE_REFUSED;
			}
		}
	}
	if (s->error)
		st = LTCP_S_FAILED;
	else if (s->he) {
		struct rt_he_result res;
		rt_he_conn_info(s->he, &res);
		st = res.naddrs ? LTCP_S_CONNECT : LTCP_S_LOOKUP;
	} else if (s->kind == LTCP_UDP) {
		st = LTCP_S_OPEN;
		rd = ioc(s->fd, RT_FIONREAD);
		rm = ready(s->fd, 1) ? c->dsize : 0;
	} else if (s->listening) {
		st = LTCP_S_LISTEN;
		rd = ready(s->fd, 0) ? 1 : 0;   /* a connection waits */
	} else if (s->connecting)
		st = LTCP_S_CONNECT;
	else if (!s->peer.family)
		st = LTCP_S_CLOSED;
	else {
		st = LTCP_S_OPEN;
		rd = ioc(s->fd, RT_FIONREAD);
		if (!rd && !s->closing && ready(s->fd, 0)) {        /* readable with nothing: the end, or an error */
			e = so_error(s->fd);
			if (e)
				s->error = err_of(e);
			else
				s->closing = 1;
		}
		if (s->error)
			st = LTCP_S_FAILED;
		else if (s->closing)
			st = LTCP_S_CLOSING;
		if (!s->shut && !s->error && ready(s->fd, 1)) {
			s32 buf = 0;
			u32 len = sizeof buf, out = ioc(s->fd, RT_FIONWRITE);
			rt_api_getsockopt(&ctx, s->fd, RT_SOL_SOCKET, RT_SO_SNDBUF, &buf, &len);
			rm = buf > 0 && (u32)buf > out ? (u32)buf - out : 1;
		}
	}
	*readable = rd;
	*room = rm;
	return st;
}

static void sock_update(struct lp_client *c, struct lp_sock *s)
{
	u32 rd, rm, st = sock_look(c, s, &rd, &rm);
	u32 sig = st ^ ((u32)s->error << 4) ^ (rd * 2654435761u) ^ (rm * 40503u) ^ (rd ? 0x80000000u : 0) ^
	          (rm ? 0x40000000u : 0);
	if (sig != s->sig) {
		s->sig = sig;
		c->events++;
	}
}

static void ping_moved(struct lp_client *c, struct lp_query *q)
{
	u8 buf[1100];
	struct rt_sockaddr_in6 from;

	for (;;) {
		u32 fl = sizeof from;
		const u8 *ic = buf;
		int n = rt_api_recvfrom(&ctx, q->fd, buf, sizeof buf, RT_MSG_DONTWAIT, &from, &fl);
		if (n < 0)
			break;
		if (q->hop == 0xffff) {         /* IPv4: the IP header comes too */
			u32 hl = (u32)(buf[0] & 0x0f) * 4;
			if ((u32)n < hl + 8)
				continue;
			ic = buf + hl;
			if (ic[0] != RT_ICMP_ECHOREPLY || rt_get_be16(ic + 4) != q->ident || rt_get_be16(ic + 6) != q->seq)
				continue;
			q->hop = buf[8];
		} else {
			if (n < 8 || ic[0] != RT_ICMP6_ECHO_REPLY || rt_get_be16(ic + 4) != q->ident ||
			    rt_get_be16(ic + 6) != q->seq)
				continue;
			q->hop = 0;             /* not known for IPv6 here */
		}
		q->ms = (u32)((rt_now_us() - q->t0 + 500) / 1000);
		q->done = 1;
		q->result = 0;
		break;
	}
	if (!q->done && rt_now_us() - q->t0 >= (u64)LP_PING_MS * 1000u) {
		q->done = 1;
		q->result = LTCP_NE_TIMEOUT;
	}
	if (q->done) {
		rt_api_close(&ctx, q->fd);
		q->fd = -1;
		c->events++;
	}
}

static void lookup_moved(struct lp_client *c, struct lp_query *q)
{
	u32 a4[8];
	rt_in6_addr a6[8];
	int n4 = 8, n6 = 8, i, r = rt_dns_lookup_poll(q->l);
	if (r == 0)
		return;
	q->done = 1;
	if (r < 0)
		q->result = herr_of(r);
	else {
		rt_dns_lookup_get(q->l, a4, &n4, a6, &n6, NULL, 0);
		q->n = 0;
		/* RFC 6724 in short: IPv6 first when it reaches beyond the link */
		if (rt_he_v6_usable())
			for (i = 0; i < n6 && q->n < 8; i++)
				from_in6(&a6[i], 0, &q->a[q->n++]);
		for (i = 0; i < n4 && q->n < 8; i++)
			from_v4(a4[i], &q->a[q->n++]);
		if (!rt_he_v6_usable())
			for (i = 0; i < n6 && q->n < 8; i++)
				from_in6(&a6[i], 0, &q->a[q->n++]);
		q->result = q->n ? 0 : LTCP_NE_NONAME;
	}
	rt_dns_lookup_free(q->l);
	q->l = NULL;
	c->events++;
}

static void client_update(struct lp_client *c)
{
	u32 i;
	for (i = 0; i < LP_SOCKS; i++)
		if (c->s[i].used)
			sock_update(c, &c->s[i]);
	for (i = 0; i < LP_QUERIES; i++) {
		struct lp_query *q = &c->q[i];
		if (q->kind == 1 && !q->done)
			lookup_moved(c, q);
		else if (q->kind == 2 && !q->done)
			ping_moved(c, q);
	}
}

/* ---- the operations ---- */
static void put_name(u8 *x, struct ltcp_msg *m, const char *s, u32 max)
{
	u32 n = (u32)strlen(s);
	if (n > max)
		n = max;
	memcpy(x + LTCP_HEAD, s, n);
	m->count = (u16)n;
}

static void get_name(const u8 *x, const struct ltcp_msg *m, char *out, u32 room)
{
	u32 n = m->count < room - 1 ? m->count : room - 1;
	memcpy(out, x + LTCP_HEAD, n);
	out[n] = 0;
}

static s16 op_hello(u8 *x, struct ltcp_msg *m, u32 room)
{
	u32 i, slot = LP_CLIENTS, want = m->a[2];
	char prov[64];

	for (i = 0; i < LP_CLIENTS; i++)    /* the same process again: its earlier client is over */
		if (cl[i].used && m->a[1] && cl[i].pid == m->a[1])
			client_free(&cl[i]);
	for (i = 0; i < LP_CLIENTS && slot == LP_CLIENTS; i++)
		if (!cl[i].used)
			slot = i;
	if (slot == LP_CLIENTS)
		return LTCP_NE_BUSY;
	if (++gen[slot] == 0)
		gen[slot] = 1;
	memset(&cl[slot], 0, sizeof cl[slot]);
	for (i = 0; i < LP_SOCKS; i++)
		cl[slot].s[i].fd = -1;
	for (i = 0; i < LP_QUERIES; i++)
		cl[slot].q[i].fd = -1;
	cl[slot].used = 1;
	cl[slot].id = ((u32)epoch << 16) | ((u32)gen[slot] << 8) | (slot + 1);
	cl[slot].pid = m->a[1];
	get_name(x, m, cl[slot].name, sizeof cl[slot].name);
	if (want < LTCP_DATA_MIN)
		want = LTCP_DATA_MIN;
	if (want > LTCP_DATA_MAX)
		want = LTCP_DATA_MAX;
	if (want > room - LTCP_HEAD)
		want = room - LTCP_HEAD;
	cl[slot].dsize = want;
	m->client = cl[slot].id;
	m->a[0] = LTCP_VERSION;
	m->a[1] = LP_CAPS;
	m->a[2] = want;
	m->a[3] = LP_SOCKS;
	rt_snprintf(prov, sizeof prov, "Riptide %s, " LP_WHERE, RIPTIDE_VERSION_STRING);
	put_name(x, m, prov, want);
	return 0;
}

/* the gateway of the interface's default route, or 0 */
static u32 default_router(struct rt_netif *n)
{
	struct rt_route *r;

	for (r = rt_route_list(); r; r = r->next)
		if (r->dst == 0 && r->mask == 0 && r->netif == n && r->gateway)
			return r->gateway;
	return 0;
}

/* an IPv4 address from the data area (20 bytes at at), network order; 0 if it is none */
static u32 data_v4(const u8 *x, u32 at, int *bad)
{
	struct ltcp_addr a;
	u32 v;

	ltcp_get_addr(x + LTCP_HEAD + at, &a);
	if (a.family == LTCP_FAM_NONE)
		return 0;
	if (a.family != LTCP_FAM_IPV4)
		*bad = 1;
	memcpy(&v, a.b, 4);
	return v;
}

/* CONFIG (16 December 2026, docs/LISATCP.md section 8.1): the card's IPv4 address by DHCP (a0 0) or by hand
 * (a0 1; the data: address, mask, router, name server, 20 bytes each). For every client, as Aurora68 Network
 * sets it; a serial line's addresses are its own settings, so neNoCap there. */
static s16 op_config(u8 *x, struct ltcp_msg *m)
{
	struct rt_netif *n = card_nif();
	struct rt_dhcp_info di;
	u32 addr, mask, router, dns, host;
	int bad = 0;

	if (!n)
		return LTCP_NE_NONET;
	if (n->type == RT_IFT_PTP)
		return LTCP_NE_NOCAP;
	if (m->a[0] == 0) {
		rt_lock();
		if (rt_dhcp_get_info(n, &di) == RT_DHCPS_NONE) {
			rt_route_delete_match(0, 0, 0, n, RT_RTF_STATIC);
			rt_dns_clear_servers();
			n->nalias = 0;
			rt_netif_set_addr(n, 0, 0, 0);
			rt_dhcp_start(n, NULL);
			rt_route_changed();
		}
		rt_unlock();
		return 0;
	}
	if (m->a[0] != 1)
		return LTCP_NE_BADARG;
	if (m->count < 4 * LTCP_ADDR_BYTES)
		return LTCP_NE_BADARG;
	addr = data_v4(x, 0, &bad);
	mask = data_v4(x, 20, &bad);
	router = data_v4(x, 40, &bad);
	dns = data_v4(x, 60, &bad);
	host = rt_ntohl(mask);
	/* the mask: 8 to 30 ones from the top; the address: not the net's first or last, not 0, 127, D or E */
	if (bad || !addr || !host || (host & (~host >> 1)) != 0 || (host & 0xff000000u) != 0xff000000u ||
	    (host & 3u) != 0)
		return LTCP_NE_BADADDR;
	if ((addr & ~mask) == 0 || (addr & ~mask) == ~mask)
		return LTCP_NE_BADADDR;
	host = rt_ntohl(addr) >> 24;
	if (host == 0 || host == 127 || host >= 224)
		return LTCP_NE_BADADDR;
	if (router && ((router & mask) != (addr & mask) || router == addr))
		return LTCP_NE_BADADDR;
	rt_lock();
	if (rt_dhcp_get_info(n, &di) == RT_DHCPS_NONE && n->addr == addr && n->netmask == mask &&
	    default_router(n) == router) {
		u32 sv[2];
		int k = rt_dns_get_servers(sv, 2);
		if ((dns == 0 && k == 0) || (dns != 0 && k == 1 && sv[0] == dns)) {
			rt_unlock();
			return 0;               /* as it is already: each program's NetStart sends it (section 11.3) */
		}
	}
	if (rt_dhcp_get_info(n, &di) != RT_DHCPS_NONE)
		rt_dhcp_stop(n);
	rt_route_delete_match(0, 0, 0, n, 0);
	n->nalias = 0;
	rt_netif_set_addr(n, addr, mask, 0);
	if (router)
		rt_route_add(0, 0, router, n, RT_RTF_UP | RT_RTF_GATEWAY | RT_RTF_STATIC, n->metric);
	rt_dns_clear_servers();
	if (dns)
		rt_dns_add_server(dns);
	rt_route_changed();
	rt_unlock();
	return 0;
}

static s16 op_info(u8 *x, struct ltcp_msg *m)
{
	struct ltcp_info in;
	struct rt_netif *n = card_nif();
	u32 dns[1];

	memset(&in, 0, sizeof in);
	rt_lock();
	in.link = (u16)card_link();
	if (n) {
		struct rt_in6_ifaddr_info a6[8];
		struct rt_dhcp_info di;
		int k, i;
		in.medium = 1;                  /* the card's interface is Ethernet frames, whatever the host's link */
		memcpy(in.hw, n->hwaddr, n->hwlen < 6 ? n->hwlen : 6);
		from_v4(n->addr, &in.v4);
		if (n->addr)
			from_v4(n->netmask, &in.mask);
		if (n->type == RT_IFT_PTP) {
			in.medium = 3;          /* a serial line (SLIP, 15 December 2026): the other end is the way out */
			from_v4(n->dstaddr, &in.router);
			in.how = LTCP_HOW_SERIAL;
		} else if (rt_dhcp_get_info(n, &di) != RT_DHCPS_NONE) {
			from_v4(di.router, &in.router);
			in.how = LTCP_HOW_DHCP;
		} else {
			from_v4(default_router(n), &in.router);
			in.how = n->addr ? LTCP_HOW_HAND : LTCP_HOW_UNKNOWN;
		}
		k = rt_in6_addr_list(n, a6, 8);
		for (i = 0; i < k && in.n6 < 4; i++)
			if (!(a6[i].flags & (RT_IN6_IFF_TENTATIVE | RT_IN6_IFF_DUPLICATED)))
				from_in6(&a6[i].addr, 0, &in.v6[in.n6++]);
	}
	if (rt_dns_get_servers(dns, 1) > 0)
		from_v4(dns[0], &in.dns);
	else {
		rt_in6_addr d6[1];
		u32 idx[1];
		u8 src[1];
		if (rt_dns_get_servers6(d6, idx, src, 1) > 0)
			from_in6(&d6[0], 0, &in.dns);
	}
	rt_unlock();
	rt_strlcpy(in.host, rt_hostname, sizeof in.host);
	rt_snprintf(in.prov, sizeof in.prov, "Riptide %s, " LP_WHERE, RIPTIDE_VERSION_STRING);
	in.caps = LP_CAPS;
	in.version = LTCP_VERSION;
	in.maxsock = LP_SOCKS;
	ltcp_put_info(x + LTCP_HEAD, &in);
	m->count = LTCP_INFO_BYTES;
	return 0;
}

static s16 op_socket(struct lp_client *c, struct ltcp_msg *m)
{
	u32 i, kind = m->a[0], fam = m->a[1];
	struct lp_sock *s = NULL;
	int fd;

	if ((kind != LTCP_TCP && kind != LTCP_UDP) || (fam != 0 && fam != 4 && fam != 6))
		return LTCP_NE_BADARG;
	for (i = 0; i < LP_SOCKS && !s; i++)
		if (!c->s[i].used)
			s = &c->s[i];
	if (!s)
		return LTCP_NE_NOSOCK;
	fd = new_fd((u8)kind, (u8)fam);
	if (fd < 0)
		return fd == -RT_EMFILE ? LTCP_NE_NOMEM : err_of(fd);
	memset(s, 0, sizeof *s);
	s->used = 1;
	s->kind = (u8)kind;
	s->fam = (u8)fam;
	s->fd = fd;
	m->sock = (u16)(s - c->s + 1);
	c->events++;
	return 0;
}

static s16 op_bind(struct lp_sock *s, struct ltcp_msg *m)
{
	struct rt_sockaddr_in6 sa;
	s16 e = to_sa(&m->addr, s->fam, &sa);
	int r;
	if (e)
		return e;
	if (s->fd < 0)
		return LTCP_NE_BADARG;
	r = rt_api_bind(&ctx, s->fd, &sa, sizeof sa);
	return r < 0 ? err_of(r) : 0;
}

static s16 op_connect(struct lp_sock *s, struct ltcp_msg *m)
{
	struct rt_sockaddr_in6 sa;
	s16 e;
	int r;

	if (!m->addr.family)
		return LTCP_NE_BADADDR;
	e = to_sa(&m->addr, s->fam, &sa);
	if (e)
		return e;
	if (s->fd < 0 || s->listening || s->error)
		return LTCP_NE_BADARG;
	r = rt_api_connect(&ctx, s->fd, &sa, sizeof sa);
	if (s->kind == LTCP_UDP)
		return r < 0 ? err_of(r) : 0;
	if (r == 0 || r == -RT_EISCONN) {
		s->peer = m->addr;
		return 0;
	}
	if (r == -RT_EINPROGRESS || r == -RT_EALREADY) {
		s->connecting = 1;
		s->peer = m->addr;              /* until getpeername says it, once connected */
		return LTCP_NW_WAIT;
	}
	s->error = err_of(r);
	return s->error;
}

static s16 op_connname(struct lp_client *c, struct lp_sock *s, u8 *x, struct ltcp_msg *m)
{
	char name[256];
	int err = 0, fam = m->a[1] == 4 ? RT_AF_INET : m->a[1] == 6 ? RT_AF_INET6 : RT_AF_UNSPEC;

	if (s->kind != LTCP_TCP || s->listening || s->connecting || s->he || s->peer.family || s->error)
		return LTCP_NE_BADARG;
	if (m->a[0] < 1 || m->a[0] > 65535 || m->count < 1)
		return LTCP_NE_BADARG;
	if ((s->fam == 4 && fam == RT_AF_INET6) || (s->fam == 6 && fam == RT_AF_INET))
		return LTCP_NE_BADADDR;
	if (s->fam == 4)
		fam = RT_AF_INET;
	else if (s->fam == 6)
		fam = RT_AF_INET6;
	get_name(x, m, name, sizeof name);
	s->he = rt_he_conn_start(&ctx, name, (u16)m->a[0], fam, RT_HE_V6SOCK, -1, LP_NAME_MS, &err);
	if (!s->he)
		return err == -RT_EINVAL ? LTCP_NE_NONAME : err_of(err);
	rt_api_close(&ctx, s->fd);          /* the race makes sockets of its own; the winner becomes this one */
	s->fd = -1;
	s->port = (u16)m->a[0];
	c->events++;
	return LTCP_NW_WAIT;
}

static s16 op_send(struct lp_sock *s, u8 *x, struct ltcp_msg *m, int to)
{
	struct rt_sockaddr_in6 sa;
	int r;

	m->a[0] = 0;
	if (s->error)
		return s->error;
	if (s->he || s->connecting)
		return LTCP_NW_WAIT;
	if (s->shut)
		return LTCP_NE_SHUT;
	if (to) {
		s16 e;
		if (s->kind != LTCP_UDP)
			return LTCP_NE_BADARG;
		e = to_sa(&m->addr, s->fam, &sa);
		if (e || !m->addr.family)
			return e ? e : LTCP_NE_BADADDR;
		r = rt_api_sendto(&ctx, s->fd, x + LTCP_HEAD, m->count, RT_MSG_DONTWAIT, &sa, sizeof sa);
	} else {
		if (s->kind == LTCP_TCP && !s->peer.family)
			return LTCP_NE_NOTCONN;
		if (!m->count)
			return 0;
		r = rt_api_send(&ctx, s->fd, x + LTCP_HEAD, m->count, RT_MSG_DONTWAIT);
	}
	m->count = 0;
	if (r == -RT_EAGAIN)
		return LTCP_NW_WAIT;
	if (r < 0)
		return err_of(r);
	m->a[0] = (u32)r;
	return r == 0 && !to ? LTCP_NW_WAIT : 0;
}

static s16 op_recv(struct lp_client *c, struct lp_sock *s, u8 *x, struct ltcp_msg *m, int from)
{
	struct rt_sockaddr_in6 sa;
	u32 want = m->a[0], fl = sizeof sa;
	int r;

	m->count = 0;
	if (want > c->dsize)
		want = c->dsize;
	if (s->error)                       /* nsFailed: the socket is dead */
		return s->error;
	if (s->he || s->connecting)
		return LTCP_NW_WAIT;
	if (s->listening)
		return LTCP_NE_BADARG;
	if (from) {
		if (s->kind != LTCP_UDP)
			return LTCP_NE_BADARG;
		memset(&sa, 0, sizeof sa);
		r = rt_api_recvfrom(&ctx, s->fd, x + LTCP_HEAD, want, RT_MSG_DONTWAIT, &sa, &fl);
		if (r >= 0)
			from_sa(&sa, &m->addr);
	} else {
		if (s->kind == LTCP_TCP && !s->peer.family)
			return s->error ? s->error : LTCP_NE_NOTCONN;
		if (!want)
			return 0;
		r = rt_api_recv(&ctx, s->fd, x + LTCP_HEAD, want, RT_MSG_DONTWAIT);
	}
	if (r == -RT_EAGAIN)
		return s->error ? s->error : LTCP_NW_WAIT;
	if (r < 0) {
		if (s->kind == LTCP_TCP)
			s->error = err_of(r);
		return err_of(r);
	}
	if (r == 0 && s->kind == LTCP_TCP) {
		s->closing = 1;
		return LTCP_NW_CLOSED;
	}
	m->count = (u16)r;
	return 0;
}

static s16 op_accept(struct lp_client *c, struct lp_sock *s, struct ltcp_msg *m)
{
	struct rt_sockaddr_in6 sa;
	struct lp_sock *n = NULL;
	u32 i, fl = sizeof sa;
	int fd;

	if (!s->listening)
		return LTCP_NE_BADARG;
	for (i = 0; i < LP_SOCKS && !n; i++)
		if (!c->s[i].used)
			n = &c->s[i];
	if (!n)
		return ready(s->fd, 0) ? LTCP_NE_NOSOCK : LTCP_NW_WAIT;
	fd = rt_api_accept(&ctx, s->fd, &sa, &fl);
	if (fd == -RT_EAGAIN)
		return LTCP_NW_WAIT;
	if (fd < 0)
		return err_of(fd);
	nonblock(fd);
	memset(n, 0, sizeof *n);
	n->used = 1;
	n->kind = LTCP_TCP;
	n->fam = s->fam;
	n->fd = fd;
	from_sa(&sa, &n->peer);
	m->a[0] = (u32)(n - c->s + 1);
	m->addr = n->peer;
	c->events++;
	return 0;
}

static s16 opt_level(struct lp_sock *s, u32 opt, int *level, int *name)
{
	switch (opt) {
	case LTCP_O_NODELAY: *level = RT_IPPROTO_TCP; *name = RT_TCP_NODELAY; return s->kind == LTCP_TCP ? 0 : LTCP_NE_NOCAP;
	case LTCP_O_RCVBUF:  *level = RT_SOL_SOCKET; *name = RT_SO_RCVBUF; return 0;
	case LTCP_O_SNDBUF:  *level = RT_SOL_SOCKET; *name = RT_SO_SNDBUF; return 0;
	case LTCP_O_REUSE:   *level = RT_SOL_SOCKET; *name = RT_SO_REUSEADDR; return 0;
	case LTCP_O_BCAST:   *level = RT_SOL_SOCKET; *name = RT_SO_BROADCAST; return s->kind == LTCP_UDP ? 0 : LTCP_NE_NOCAP;
	case LTCP_O_TTL:     *level = RT_IPPROTO_IPV6; *name = RT_IPV6_UNICAST_HOPS; return 0;
	}
	return LTCP_NE_NOCAP;
}

static s16 op_setopt(struct lp_sock *s, struct ltcp_msg *m)
{
	s32 v = (s32)m->a[1];
	int level, name, r;
	s16 e;

	if (s->fd < 0)
		return LTCP_NW_WAIT;            /* a connection by name: not yet a socket */
	if (m->a[0] == LTCP_O_KEEPAL) {
		s32 on = v > 0;
		if (v < 0 || s->kind != LTCP_TCP)
			return v < 0 ? LTCP_NE_BADARG : LTCP_NE_NOCAP;
		r = rt_api_setsockopt(&ctx, s->fd, RT_SOL_SOCKET, RT_SO_KEEPALIVE, &on, sizeof on);
		if (r >= 0 && on)
			r = rt_api_setsockopt(&ctx, s->fd, RT_IPPROTO_TCP, RT_TCP_KEEPIDLE, &v, sizeof v);
		if (r >= 0)
			s->keepal = v;
		return r < 0 ? err_of(r) : 0;
	}
	if (m->a[0] == LTCP_O_LINGER) {
		struct rt_linger lg;
		if (v < 0)
			return LTCP_NE_BADARG;
		lg.l_onoff = v > 0;
		lg.l_linger = v;
		r = rt_api_setsockopt(&ctx, s->fd, RT_SOL_SOCKET, RT_SO_LINGER, &lg, sizeof lg);
		if (r >= 0)
			s->linger = v;
		return r < 0 ? err_of(r) : 0;
	}
	e = opt_level(s, m->a[0], &level, &name);
	if (e)
		return e;
	if (v < 0 || (m->a[0] == LTCP_O_TTL && (v < 1 || v > 255)))
		return LTCP_NE_BADARG;
	r = rt_api_setsockopt(&ctx, s->fd, level, name, &v, sizeof v);
	if (r >= 0 && m->a[0] == LTCP_O_TTL)       /* an IPv4 peer's packets too */
		rt_api_setsockopt(&ctx, s->fd, RT_IPPROTO_IP, RT_IP_TTL, &v, sizeof v);
	return r < 0 ? err_of(r) : 0;
}

static s16 op_getopt(struct lp_sock *s, struct ltcp_msg *m)
{
	s32 v = 0;
	u32 len = sizeof v;
	int level, name, r;
	s16 e;

	if (m->a[0] == LTCP_O_KEEPAL) {
		m->a[1] = (u32)s->keepal;
		return s->kind == LTCP_TCP ? 0 : LTCP_NE_NOCAP;
	}
	if (m->a[0] == LTCP_O_LINGER) {
		m->a[1] = (u32)s->linger;
		return 0;
	}
	e = opt_level(s, m->a[0], &level, &name);
	if (e)
		return e;
	if (s->fd < 0)
		return LTCP_NW_WAIT;
	r = rt_api_getsockopt(&ctx, s->fd, level, name, &v, &len);
	if (r < 0)
		return err_of(r);
	m->a[1] = (u32)(v != 0 && (m->a[0] == LTCP_O_NODELAY || m->a[0] == LTCP_O_REUSE || m->a[0] == LTCP_O_BCAST) ? 1 : v);
	return 0;
}

static struct lp_query *query_new(struct lp_client *c, struct ltcp_msg *m)
{
	u32 i;
	for (i = 0; i < LP_QUERIES; i++)
		if (!c->q[i].kind) {
			memset(&c->q[i], 0, sizeof c->q[i]);
			c->q[i].fd = -1;
			m->a[0] = i + 1;
			return &c->q[i];
		}
	return NULL;
}

static struct lp_query *query_of(struct lp_client *c, u32 n, u8 kind)
{
	if (n < 1 || n > LP_QUERIES || c->q[n - 1].kind != kind)
		return NULL;
	return &c->q[n - 1];
}

static s16 op_lookup(struct lp_client *c, u8 *x, struct ltcp_msg *m)
{
	char name[256];
	struct lp_query *q;
	u32 v4;
	rt_in6_addr v6;
	int err = 0, fam = m->a[0] == 4 ? RT_AF_INET : m->a[0] == 6 ? RT_AF_INET6 : RT_AF_UNSPEC;

	if (m->count < 1 || (m->a[0] != 0 && m->a[0] != 4 && m->a[0] != 6))
		return LTCP_NE_BADARG;
	get_name(x, m, name, sizeof name);
	q = query_new(c, m);
	if (!q)
		return LTCP_NE_BUSY;
	q->kind = 1;
	if (rt_parse_ipv4(name, &v4) == 0 && fam != RT_AF_INET6) {      /* a literal is its own answer */
		q->done = 1;
		from_v4(v4, &q->a[q->n++]);
	} else if (rt_inet6_pton(name, &v6) == 0 && fam != RT_AF_INET) {
		q->done = 1;
		from_in6(&v6, 0, &q->a[q->n++]);
	} else {
		q->l = rt_dns_lookup_start(&ctx, name, fam, 0, LP_LOOK_MS, &err);
		if (!q->l) {
			query_free(q);
			m->a[0] = 0;
			return err == -RT_EINVAL ? LTCP_NE_NONAME : err_of(err);
		}
		lookup_moved(c, q);             /* the hosts table, the cache: perhaps already */
	}
	m->count = 0;
	return 0;
}

static s16 op_found(struct lp_client *c, u8 *x, struct ltcp_msg *m)
{
	struct lp_query *q = query_of(c, m->a[0], 1);
	u32 i;
	s16 r;

	m->count = 0;
	if (!q)
		return LTCP_NE_BADARG;
	if (!q->done)
		lookup_moved(c, q);
	if (!q->done)
		return LTCP_NW_WAIT;
	r = q->result;
	m->a[0] = r ? 0 : q->n;
	for (i = 0; !r && i < q->n; i++)
		ltcp_put_addr(x + LTCP_HEAD + LTCP_ADDR_BYTES * i, &q->a[i]);
	if (!r)
		m->count = (u16)(q->n * LTCP_ADDR_BYTES);
	query_free(q);                      /* read: forgotten */
	return r;
}

static s16 op_ping(struct lp_client *c, struct ltcp_msg *m)
{
	struct rt_sockaddr_in6 sa;
	struct rt_sockaddr_in s4;
	struct lp_query *q;
	u8 pkt[1024];
	u32 size = m->a[0], i, slot = (c->id & 0xff) - 1;
	int r, v4 = m->addr.family == LTCP_FAM_IPV4;

	if (size < 8 || size > 1024)
		return LTCP_NE_BADARG;
	if (!v4 && m->addr.family != LTCP_FAM_IPV6)
		return LTCP_NE_BADADDR;
	if (!card_link())
		return LTCP_NE_NONET;
	q = query_new(c, m);
	if (!q)
		return LTCP_NE_BUSY;
	q->kind = 2;
	q->fd = v4 ? rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_RAW, RT_IPPROTO_ICMP)
	           : rt_api_socket(&ctx, RT_AF_INET6, RT_SOCK_RAW, RT_IPPROTO_ICMPV6);
	if (q->fd < 0) {
		r = q->fd;
		query_free(q);
		m->a[0] = 0;
		return err_of(r);
	}
	nonblock(q->fd);
	q->ident = (u16)(0x4C00 | (slot << 3) | (u32)(q - c->q));
	q->seq = (u16)(rt_random32() | 1);
	q->hop = v4 ? 0xffff : 0;           /* 0xffff: the answer comes with its IPv4 header */
	memset(pkt, 0, 8);
	pkt[0] = v4 ? RT_ICMP_ECHO : RT_ICMP6_ECHO_REQUEST;
	rt_put_be16(pkt + 4, q->ident);
	rt_put_be16(pkt + 6, q->seq);
	for (i = 8; i < size; i++)
		pkt[i] = (u8)i;
	q->t0 = rt_now_us();
	if (v4) {
		u16 sum = rt_inet_csum(pkt, size);
		memcpy(pkt + 2, &sum, 2);
		memset(&s4, 0, sizeof s4);
		s4.sin_len = sizeof s4;
		s4.sin_family = RT_AF_INET;
		memcpy(&s4.sin_addr, m->addr.b, 4);
		r = rt_api_sendto(&ctx, q->fd, pkt, size, RT_MSG_DONTWAIT, &s4, sizeof s4);
	} else {                            /* the stack fills in ICMPv6's checksum */
		to_sa(&m->addr, 6, &sa);
		sa.sin6_port = 0;
		r = rt_api_sendto(&ctx, q->fd, pkt, size, RT_MSG_DONTWAIT, &sa, sizeof sa);
	}
	if (r < 0) {
		query_free(q);
		m->a[0] = 0;
		return err_of(r);
	}
	return 0;
}

static s16 op_pingres(struct lp_client *c, struct ltcp_msg *m)
{
	struct lp_query *q = query_of(c, m->a[0], 2);
	s16 r;

	if (!q)
		return LTCP_NE_BADARG;
	if (!q->done)
		ping_moved(c, q);
	if (!q->done)
		return LTCP_NW_WAIT;
	r = q->result;
	m->a[0] = r ? 0 : q->ms;
	m->a[1] = r ? 0 : q->hop;
	query_free(q);
	return r;
}

static s16 op_poll(struct lp_client *c, u8 *x, struct ltcp_msg *m)
{
	u8 list[LP_SOCKS * 2], *o = x + LTCP_HEAD;
	u32 i, n = 0, max = c->dsize / LTCP_POLL_REC, asked = m->count / 2;

	if (asked > LP_SOCKS)
		return LTCP_NE_BADARG;
	memcpy(list, x + LTCP_HEAD, asked * 2);
	client_update(c);
	for (i = 0; i < (asked ? asked : LP_SOCKS) && n < max; i++) {
		u32 sn = asked ? ltcp_get16(list + 2 * i) : i + 1, rd = 0, rm = 0, st = LTCP_S_CLOSED;
		struct lp_sock *s = sock_of(c, sn);
		if (!asked && !s)
			continue;
		if (s)
			st = sock_look(c, s, &rd, &rm);
		ltcp_put16(o, sn);
		ltcp_put16(o + 2, st);
		ltcp_put32(o + 4, rd);
		ltcp_put32(o + 8, rm);
		o += LTCP_POLL_REC;
		n++;
	}
	m->a[0] = n;
	m->a[1] = c->events;
	m->count = (u16)(n * LTCP_POLL_REC);
	return 0;
}

#ifdef CARD_FILES
/* FILES (docs/LISATCP.md, section 16.2). The request: a[0] the client's number for its ask (a new number is a new
   ask, with its data), a[1] the ask, a[2] its argument, a[3] the say_seq the client last took, a[4] 1 to stop what
   the service is doing. 0 when the client became the owner or the ask was put in the box; the answer itself is
   made at the turn's end (files_answer), after the service has had the turn to work on it. */
static s16 op_files(struct lp_client *c, u8 *x, struct ltcp_msg *m)
{
	u32 now = rt_now_ms();
	if (f_owner && f_owner != c->id && now - f_seen_ms > LP_FILES_LEASE_MS)
		files_release();                /* its program stopped asking without saying BYE */
	if (f_gone_seq && fbox.say_answer == rt_htons(f_gone_seq))
		f_gone_seq = 0;                 /* the service has forgotten the last owner */
	if (f_owner != c->id) {
		if (f_owner)
			return LTCP_NE_BUSY;        /* another program has the file service */
		if (f_gone_seq)
			return LTCP_NW_WAIT;        /* still ending the last owner's work */
		f_owner = c->id;
		f_session++;
		f_tool_seq = 0;
		f_card_seq = 0;
		f_say_base = rt_ntohs(fbox.say_seq);
	}
	f_seen_ms = now;
	if (m->a[4] & 1)
		con_keys_in(NULL, 0, 1);
	if (m->a[0] && (u16)m->a[0] != f_tool_seq) {
		f_tool_seq = (u16)m->a[0];
		files_put_ask((u16)m->a[1], (s32)m->a[2], x + LTCP_HEAD, m->count);
	}
	return 0;
}

/* the answer to a FILES exchange: a[0] the box's say_seq (0: nothing said to this owner yet), a[1] the say, a[2]
   the client's number of the ask it answers (0 for one nobody asked for), a[3] its argument, a[4] the session,
   and the say's data when the client has not had it */
static void files_answer(u8 *x, struct ltcp_msg *m)
{
	u16 seq = rt_ntohs(fbox.say_seq), len = rt_ntohs(fbox.say_len);
	u32 seen = m->a[3];
	memset(m->a, 0, sizeof m->a);
	m->count = 0;
	if (f_owner == m->client && seq != f_say_base) {
		m->a[0] = seq;
		m->a[1] = rt_ntohs(fbox.say);
		m->a[2] = fbox.say_answer == rt_htons(f_card_seq) && f_card_seq ? f_tool_seq : 0;
		m->a[3] = rt_ntohl((u32)fbox.say_arg);
		if (seq != (u16)seen && len) {
			if (len > LISACARD_FILES_DATA)
				len = LISACARD_FILES_DATA;
			memcpy(x + LTCP_HEAD, fbox.say_data, len);
			m->count = len;
		}
	}
	m->a[4] = f_session;
	m->magic = LTCP_MAGIC;
	m->version = LTCP_VERSION;
	m->result = 0;
	ltcp_put_msg(x, m);
}

/* the turn's end: the FILES exchange taken in at its start is answered now; 1 if there was one */
int ltcp_files_end(u8 *x)
{
	if (!f_pend)
		return 0;
	f_pend = 0;
	files_answer(x, &f_msg);
	return 1;
}
#endif

/* One exchange, answered in place: x is LTCP_HEAD + the data area, room bytes in all. 1 when the answer is
   made at the turn's end instead (FILES, ltcp_files_end). */
int ltcp_answer(u8 *x, u32 room)
{
	struct ltcp_msg m;
	struct lp_client *c = NULL;
	struct lp_sock *s = NULL;
	s16 r = 0;

	if (!ctx_ok) {
		if (rt_ctx_init(&ctx, LP_NFDS, NULL) < 0)
			return 0;
		ctx_ok = 1;
		if (!epoch)
			epoch = (u16)(rt_random32() | 1);
	}
	if (room < LTCP_HEAD + LTCP_DATA_MIN)
		return 0;
	ltcp_get_msg(x, &m);
	if (m.count > room - LTCP_HEAD)
		m.count = (u16)(room - LTCP_HEAD);
	if (m.magic != LTCP_MAGIC) {
		r = LTCP_NE_PROTO;
		goto answer;
	}
	if (m.version != LTCP_VERSION) {
		r = LTCP_NE_VERS;
		goto answer;
	}
	if (m.op == LTCP_HELLO) {
		r = op_hello(x, &m, room);
		goto answer;
	}
	c = client_of(m.client, &r);
	if (!c)
		goto answer;
	if (m.count > c->dsize)
		m.count = (u16)c->dsize;
	switch (m.op) {
	case LTCP_BIND: case LTCP_LISTEN: case LTCP_ACCEPT: case LTCP_CONNECT: case LTCP_CONNNAME: case LTCP_SEND:
	case LTCP_RECV: case LTCP_SENDTO: case LTCP_RECVFROM: case LTCP_SHUTDOWN: case LTCP_CLOSE: case LTCP_STATE:
	case LTCP_SETOPT: case LTCP_GETOPT: case LTCP_MYADDR:
		s = sock_of(c, m.sock);
		if (!s) {
			r = LTCP_NE_BADSOCK;
			m.count = 0;
			goto answer;
		}
	}
	switch (m.op) {
	case LTCP_BYE:
		client_free(c);
		m.count = 0;
		break;
	case LTCP_INFO:     r = op_info(x, &m); break;
	case LTCP_CONFIG:   r = op_config(x, &m); m.count = 0; break;
	case LTCP_SOCKET:   m.count = 0; r = op_socket(c, &m); break;
	case LTCP_BIND:     m.count = 0; r = op_bind(s, &m); break;
	case LTCP_LISTEN:
		m.count = 0;
		if (s->kind != LTCP_TCP || s->fd < 0 || s->peer.family || s->connecting)
			r = LTCP_NE_BADARG;
		else {
			int bl = m.a[0] < 1 ? 1 : m.a[0] > 8 ? 8 : (int)m.a[0], k = rt_api_listen(&ctx, s->fd, bl);
			r = k < 0 ? err_of(k) : 0;
			if (!r)
				s->listening = 1;
		}
		break;
	case LTCP_ACCEPT:   m.count = 0; r = op_accept(c, s, &m); break;
	case LTCP_CONNECT:  m.count = 0; r = op_connect(s, &m); break;
	case LTCP_CONNNAME: r = op_connname(c, s, x, &m); m.count = 0; break;
	case LTCP_SEND:     r = op_send(s, x, &m, 0); break;
	case LTCP_SENDTO:   r = op_send(s, x, &m, 1); break;
	case LTCP_RECV:     r = op_recv(c, s, x, &m, 0); break;
	case LTCP_RECVFROM: r = op_recv(c, s, x, &m, 1); break;
	case LTCP_SHUTDOWN:
		m.count = 0;
		if (s->kind != LTCP_TCP || s->fd < 0 || !s->peer.family || s->connecting)
			r = LTCP_NE_NOTCONN;
		else {
			int k = rt_api_shutdown(&ctx, s->fd, 1);
			r = k < 0 ? err_of(k) : 0;
			s->shut = 1;
		}
		break;
	case LTCP_CLOSE:    m.count = 0; sock_free(c, s, m.a[0] == 1); break;
	case LTCP_STATE: {
		u32 rd, rm, st;
		m.count = 0;
		sock_update(c, s);
		st = sock_look(c, s, &rd, &rm);
		m.a[0] = st;
		m.a[1] = rd;
		m.a[2] = rm;
		m.a[3] = (u32)(s32)s->error;
		m.addr = s->peer;
		break;
	}
	case LTCP_POLL:     r = op_poll(c, x, &m); break;
	case LTCP_SETOPT:   m.count = 0; r = op_setopt(s, &m); break;
	case LTCP_GETOPT:   m.count = 0; r = op_getopt(s, &m); break;
	case LTCP_LOOKUP:   r = op_lookup(c, x, &m); break;
	case LTCP_FOUND:    r = op_found(c, x, &m); break;
	case LTCP_PING:     m.count = 0; r = op_ping(c, &m); break;
	case LTCP_PINGRES:  m.count = 0; r = op_pingres(c, &m); break;
#ifdef CARD_FILES
	case LTCP_FILES:
		r = op_files(c, x, &m);
		if (!r) {
			f_msg = m;
			f_pend = 1;
			return 1;
		}
		break;
#endif
	case LTCP_MYADDR: {
		struct rt_sockaddr_in6 sa;
		u32 len = sizeof sa;
		int k;
		m.count = 0;
		if (s->fd < 0) {
			r = LTCP_NW_WAIT;
			break;
		}
		memset(&sa, 0, sizeof sa);
		k = rt_api_getsockname(&ctx, s->fd, &sa, &len);
		if (k < 0)
			r = err_of(k);
		else
			from_sa(&sa, &m.addr);
		break;
	}
	default:                            /* SECURE, WAIT and what a later minor version adds */
		m.count = 0;
		r = LTCP_NE_NOCAP;
	}
answer:
	if (r)                              /* an answer with a warning or an error carries no data */
		m.count = 0;
	m.magic = LTCP_MAGIC;
	m.version = LTCP_VERSION;
	m.result = r;
	ltcp_put_msg(x, &m);
	return 0;
}

/* Between exchanges: lookups, connections by name and echoes move on, and the event counts with them. */
void ltcp_poll(void)
{
	u32 i;
	if (!ctx_ok)
		return;
	for (i = 0; i < LP_CLIENTS; i++)
		if (cl[i].used)
			client_update(&cl[i]);
}

/* Something is under way that needs the card's turns soon. */
int ltcp_busy(void)
{
	u32 i, k;
	for (i = 0; i < LP_CLIENTS; i++) {
		if (!cl[i].used)
			continue;
		for (k = 0; k < LP_SOCKS; k++)
			if (cl[i].s[k].used && (cl[i].s[k].he || cl[i].s[k].connecting))
				return 1;
		for (k = 0; k < LP_QUERIES; k++)
			if (cl[i].q[k].kind && !cl[i].q[k].done)
				return 1;
	}
	return 0;
}

/* Every client ends: the transport has gone. */
void ltcp_reset(void)
{
	u32 i;
	for (i = 0; i < LP_CLIENTS; i++)
		if (cl[i].used)
			client_free(&cl[i]);
	epoch = (u16)(rt_random32() | 1);   /* a client of before is told neGone */
}

/* A turn's start and end while the block is a LisaTCP one (card_os.c): each new exchange in the block's
   extension is answered in the turn it arrives (FILES at the turn's end), and the card works between them. Since
   28 December 2026 this is done in every turn, wherever the turn is ended from, so that the exchanges go on while
   the file service waits for a server. */
void ltcp_turn_begin(struct lisacard_ltcp *t)
{
	if (rt_ntohs(t->req_seq) != rt_ntohs(t->ans_seq) && !ltcp_answer(t->exch, sizeof t->exch))
		t->ans_seq = t->req_seq;
	ltcp_poll();
}

void ltcp_turn_end(struct lisacard_ltcp *t)
{
#ifdef CARD_FILES
	if (ltcp_files_end(t->exch))
		t->ans_seq = t->req_seq;
	card_hurry = ltcp_busy() || files_busy();
#else
	card_hurry = ltcp_busy();
#endif
}

/* The card for a LisaTCP terminal (a version-3 block), from its first turn to its last. Built with Lagoon, the
   file service is the card's main loop (its mailboxes are fbox); without, the card only takes turns. */
int ltcp_main(void)
{
#ifdef CARD_FILES
	files_main();
#else
	while (!card_ending && card_ltcp())
		card_turn();
#endif
	ltcp_reset();
	card_hurry = 0;
	return 0;
}
