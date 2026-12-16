/*
 * Riptide - LisaTCP's exchange: the codec (ltcp.h; docs/LISATCP.md, sections 4, 8 and 8.2).
 *
 * Backstory (15 December 2026): the first piece of LisaTCP's plan, written with the card's provider
 * (ltcp_prov.c) and checked offset by offset against the document by tests/lisa/t_ltcp.c.
 * Licence (15 December 2026, the owner's decision; docs/LISATCP.md, section 16): this file and ltcp.h
 * are MIT, so that any provider or program can take them whatever its own licence; the rest of
 * Riptide, the providers included, stays GPL-2.0-only. The text is in docs/LISATCP-LICENSE.txt.
 * SPDX-License-Identifier: MIT
 */
#include "ltcp.h"

void ltcp_get_addr(const uint8_t *p, struct ltcp_addr *a)
{
	uint32_t i;

	a->family = p[0];
	a->flags = p[1];
	a->port = ltcp_get16(p + 2);
	for (i = 0; i < 16; i++) a->b[i] = p[4 + i];
}

void ltcp_put_addr(uint8_t *p, const struct ltcp_addr *a)
{
	uint32_t i;

	p[0] = a->family;
	p[1] = a->flags;
	ltcp_put16(p + 2, a->port);
	for (i = 0; i < 16; i++) p[4 + i] = a->b[i];
}

void ltcp_get_msg(const uint8_t *x, struct ltcp_msg *m)
{
	uint32_t i;

	m->magic = ltcp_get32(x + LTCP_O_MAGIC);
	m->version = ltcp_get16(x + LTCP_O_VERSION);
	m->op = ltcp_get16(x + LTCP_O_OP);
	m->client = ltcp_get32(x + LTCP_O_CLIENT);
	m->seq = ltcp_get16(x + LTCP_O_SEQ);
	m->result = (int16_t)ltcp_get16(x + LTCP_O_RESULT);
	m->sock = ltcp_get16(x + LTCP_O_SOCK);
	m->count = ltcp_get16(x + LTCP_O_COUNT);
	for (i = 0; i < 6; i++) m->a[i] = ltcp_get32(x + LTCP_O_ARGS + 4 * i);
	ltcp_get_addr(x + LTCP_O_ADDR, &m->addr);
}

void ltcp_put_msg(uint8_t *x, const struct ltcp_msg *m)
{
	uint32_t i;

	ltcp_put32(x + LTCP_O_MAGIC, m->magic);
	ltcp_put16(x + LTCP_O_VERSION, m->version);
	ltcp_put16(x + LTCP_O_OP, m->op);
	ltcp_put32(x + LTCP_O_CLIENT, m->client);
	ltcp_put16(x + LTCP_O_SEQ, m->seq);
	ltcp_put16(x + LTCP_O_RESULT, (uint16_t)m->result);
	ltcp_put16(x + LTCP_O_SOCK, m->sock);
	ltcp_put16(x + LTCP_O_COUNT, m->count);
	for (i = 0; i < 6; i++) ltcp_put32(x + LTCP_O_ARGS + 4 * i, m->a[i]);
	ltcp_put_addr(x + LTCP_O_ADDR, &m->addr);
}

uint32_t ltcp_put_pstr(uint8_t *out, const char *s, uint32_t room)
{
	uint32_t n = 0;

	if (!room) return 0;
	while (s && s[n] && n + 1 < room && n < 255) {
		out[1 + n] = (uint8_t)s[n];
		n++;
	}
	out[0] = (uint8_t)n;
	return n + 1;
}

void ltcp_get_pstr(const uint8_t *in, char *s, uint32_t room)
{
	uint32_t i, n = in[0];

	if (!room) return;
	if (n > room - 1) n = room - 1;
	for (i = 0; i < n; i++) s[i] = (char)in[1 + i];
	s[n] = 0;
}

void ltcp_put_info(uint8_t *o, const struct ltcp_info *in)
{
	uint32_t i;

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
	ltcp_put16(o + 310, in->how);
}

void ltcp_get_info(const uint8_t *o, struct ltcp_info *in)
{
	uint32_t i;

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
	in->how = ltcp_get16(o + 310);
}

static const char *const op_names[LTCP_OPS_END] = {
	"?", "HELLO", "BYE", "INFO", "SOCKET", "BIND", "LISTEN", "ACCEPT", "CONNECT", "CONNNAME", "SEND",
	"RECV", "SENDTO", "RECVFROM", "SHUTDOWN", "CLOSE", "STATE", "POLL", "SETOPT", "GETOPT", "LOOKUP",
	"FOUND", "PING", "PINGRES", "SECURE", "WAIT", "MYADDR", "CONFIG"
};

const char *ltcp_op_name(uint32_t op)
{
	return op < LTCP_OPS_END ? op_names[op] : "?";
}

static const char *const err_names[] = {
	"neNoProv", "neVers", "neNoSock", "neBadSock", "neBadAddr", "neRefused", "neReset", "neTimeout",
	"neUnreach", "neNoName", "neNoDNS", "neInUse", "neNotConn", "neShut", "neNoCap", "neCert", "neNoMem",
	"neBusy", "neProto", "neBadArg", "neNoNet", "neGone", "neTooBig"
};

const char *ltcp_result_name(int32_t r)
{
	if (r == 0) return "done";
	if (r == LTCP_NW_WAIT) return "nwWait";
	if (r == LTCP_NW_CLOSED) return "nwClosed";
	if (r >= LTCP_NE_NOPROV && r <= LTCP_NE_TOOBIG) return err_names[r - LTCP_NE_NOPROV];
	return "?";
}
