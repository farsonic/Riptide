/*
 * Riptide - LisaTCP's exchange: the codec (ltcp.h; docs/LISATCP.md, sections 4, 8 and 8.2).
 *
 * Backstory (15 December 2026): the first piece of LisaTCP's plan, written with the card's provider
 * (ltcp_prov.c) and checked offset by offset against the document by tests/lisa/t_ltcp.c.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "ltcp.h"

void ltcp_get_addr(const u8 *p, struct ltcp_addr *a)
{
	u32 i;

	a->family = p[0];
	a->flags = p[1];
	a->port = ltcp_get16(p + 2);
	for (i = 0; i < 16; i++) a->b[i] = p[4 + i];
}

void ltcp_put_addr(u8 *p, const struct ltcp_addr *a)
{
	u32 i;

	p[0] = a->family;
	p[1] = a->flags;
	ltcp_put16(p + 2, a->port);
	for (i = 0; i < 16; i++) p[4 + i] = a->b[i];
}

void ltcp_get_msg(const u8 *x, struct ltcp_msg *m)
{
	u32 i;

	m->magic = ltcp_get32(x + LTCP_O_MAGIC);
	m->version = ltcp_get16(x + LTCP_O_VERSION);
	m->op = ltcp_get16(x + LTCP_O_OP);
	m->client = ltcp_get32(x + LTCP_O_CLIENT);
	m->seq = ltcp_get16(x + LTCP_O_SEQ);
	m->result = (s16)ltcp_get16(x + LTCP_O_RESULT);
	m->sock = ltcp_get16(x + LTCP_O_SOCK);
	m->count = ltcp_get16(x + LTCP_O_COUNT);
	for (i = 0; i < 6; i++) m->a[i] = ltcp_get32(x + LTCP_O_ARGS + 4 * i);
	ltcp_get_addr(x + LTCP_O_ADDR, &m->addr);
}

void ltcp_put_msg(u8 *x, const struct ltcp_msg *m)
{
	u32 i;

	ltcp_put32(x + LTCP_O_MAGIC, m->magic);
	ltcp_put16(x + LTCP_O_VERSION, m->version);
	ltcp_put16(x + LTCP_O_OP, m->op);
	ltcp_put32(x + LTCP_O_CLIENT, m->client);
	ltcp_put16(x + LTCP_O_SEQ, m->seq);
	ltcp_put16(x + LTCP_O_RESULT, (u16)m->result);
	ltcp_put16(x + LTCP_O_SOCK, m->sock);
	ltcp_put16(x + LTCP_O_COUNT, m->count);
	for (i = 0; i < 6; i++) ltcp_put32(x + LTCP_O_ARGS + 4 * i, m->a[i]);
	ltcp_put_addr(x + LTCP_O_ADDR, &m->addr);
}

u32 ltcp_put_pstr(u8 *out, const char *s, u32 room)
{
	u32 n = 0;

	if (!room) return 0;
	while (s && s[n] && n + 1 < room && n < 255) {
		out[1 + n] = (u8)s[n];
		n++;
	}
	out[0] = (u8)n;
	return n + 1;
}

void ltcp_get_pstr(const u8 *in, char *s, u32 room)
{
	u32 i, n = in[0];

	if (!room) return;
	if (n > room - 1) n = room - 1;
	for (i = 0; i < n; i++) s[i] = (char)in[1 + i];
	s[n] = 0;
}

void ltcp_put_info(u8 *o, const struct ltcp_info *in)
{
	u32 i;

	for (i = 0; i < LTCP_INFO_BYTES; i++) o[i] = 0;
	ltcp_put16(o + 0, in->link);
	ltcp_put16(o + 2, in->medium);
	for (i = 0; i < 6; i++) o[4 + i] = in->hw[i];
	ltcp_put16(o + 10, in->n6 > 4 ? 4 : in->n6);
	ltcp_put_addr(o + 12, &in->v4);
	ltcp_put_addr(o + 32, &in->mask);
	ltcp_put_addr(o + 52, &in->router);
	ltcp_put_addr(o + 72, &in->dns);
	for (i = 0; i < 4; i++) ltcp_put_addr(o + 92 + 20 * i, &in->v6[i]);
	ltcp_put_pstr(o + 172, in->host, 64);
	ltcp_put_pstr(o + 236, in->prov, 64);
	ltcp_put32(o + 300, in->caps);
	ltcp_put32(o + 304, in->version);
	ltcp_put16(o + 308, in->maxsock);
}

void ltcp_get_info(const u8 *o, struct ltcp_info *in)
{
	u32 i;

	in->link = ltcp_get16(o + 0);
	in->medium = ltcp_get16(o + 2);
	for (i = 0; i < 6; i++) in->hw[i] = o[4 + i];
	in->n6 = ltcp_get16(o + 10);
	ltcp_get_addr(o + 12, &in->v4);
	ltcp_get_addr(o + 32, &in->mask);
	ltcp_get_addr(o + 52, &in->router);
	ltcp_get_addr(o + 72, &in->dns);
	for (i = 0; i < 4; i++) ltcp_get_addr(o + 92 + 20 * i, &in->v6[i]);
	ltcp_get_pstr(o + 172, in->host, sizeof in->host);
	ltcp_get_pstr(o + 236, in->prov, sizeof in->prov);
	in->caps = ltcp_get32(o + 300);
	in->version = ltcp_get32(o + 304);
	in->maxsock = ltcp_get16(o + 308);
}

static const char *const op_names[LTCP_OPS_END] = {
	"?", "HELLO", "BYE", "INFO", "SOCKET", "BIND", "LISTEN", "ACCEPT", "CONNECT", "CONNNAME", "SEND",
	"RECV", "SENDTO", "RECVFROM", "SHUTDOWN", "CLOSE", "STATE", "POLL", "SETOPT", "GETOPT", "LOOKUP",
	"FOUND", "PING", "PINGRES", "SECURE", "WAIT", "MYADDR"
};

const char *ltcp_op_name(u32 op)
{
	return op < LTCP_OPS_END ? op_names[op] : "?";
}

static const char *const err_names[] = {
	"neNoProv", "neVers", "neNoSock", "neBadSock", "neBadAddr", "neRefused", "neReset", "neTimeout",
	"neUnreach", "neNoName", "neNoDNS", "neInUse", "neNotConn", "neShut", "neNoCap", "neCert", "neNoMem",
	"neBusy", "neProto", "neBadArg", "neNoNet", "neGone", "neTooBig"
};

const char *ltcp_result_name(s32 r)
{
	if (r == 0) return "done";
	if (r == LTCP_NW_WAIT) return "nwWait";
	if (r == LTCP_NW_CLOSED) return "nwClosed";
	if (r >= LTCP_NE_NOPROV && r <= LTCP_NE_TOOBIG) return err_names[r - LTCP_NE_NOPROV];
	return "?";
}
