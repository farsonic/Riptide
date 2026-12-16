/*
 * Riptide - tests of LisaTCP's codec (src/lisa/ltcp.c) against docs/LISATCP.md.
 *
 * Backstory (15 December 2026): section 14 of the specification promises "host tests of every
 * operation's layout against this document". Besides fixed checks of every offset, this test reads
 * the document itself: the Pascal constants of section 5, the result codes of section 7 and the
 * operations of section 8.1, so the header and the document cannot drift apart unnoticed.
 *
 *   cc -Iinclude/rt -Isrc/lisa tests/lisa/t_ltcp.c src/lisa/ltcp.c && ./a.out docs/LISATCP.md
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rt_types.h"
#include "ltcp.h"

static int checks, failed;

#define CHECK(c) do { checks++; if (!(c)) { failed++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define CHECKV(name, got, want) do { checks++; if ((long)(got) != (long)(want)) { failed++; \
	printf("FAIL %s: %ld, the document says %ld\n", name, (long)(got), (long)(want)); } } while (0)

/* ---- the document's own numbers ---- */
struct named { const char *name; long value; };
static const struct named consts[] = {
	{ "nkTCP", LTCP_TCP }, { "nkUDP", LTCP_UDP }, { "nfNone", LTCP_FAM_NONE }, { "nfIPv4", LTCP_FAM_IPV4 },
	{ "nfIPv6", LTCP_FAM_IPV6 }, { "nfAny", 0 },
	{ "nsClosed", LTCP_S_CLOSED }, { "nsLookup", LTCP_S_LOOKUP }, { "nsConnect", LTCP_S_CONNECT },
	{ "nsOpen", LTCP_S_OPEN }, { "nsListen", LTCP_S_LISTEN }, { "nsClosing", LTCP_S_CLOSING },
	{ "nsFailed", LTCP_S_FAILED }, { "nsTLS", LTCP_S_TLS },
	{ "noNoDelay", LTCP_O_NODELAY }, { "noKeepAl", LTCP_O_KEEPAL }, { "noRcvBuf", LTCP_O_RCVBUF },
	{ "noSndBuf", LTCP_O_SNDBUF }, { "noLinger", LTCP_O_LINGER }, { "noReuse", LTCP_O_REUSE },
	{ "noBcast", LTCP_O_BCAST }, { "noTTL", LTCP_O_TTL },
	{ "ncIPv4", LTCP_C_IPV4 }, { "ncIPv6", LTCP_C_IPV6 }, { "ncTCP", LTCP_C_TCP }, { "ncUDP", LTCP_C_UDP },
	{ "ncDNS", LTCP_C_DNS }, { "ncByName", LTCP_C_BYNAME }, { "ncEcho", LTCP_C_ECHO },
	{ "ncListen", LTCP_C_LISTEN }, { "ncTLS", LTCP_C_TLS }, { "ncWait", LTCP_C_WAIT }, { "ncLocal", LTCP_C_LOCAL },
	{ "ncConfig", LTCP_C_CONFIG }, { "nhUnknown", LTCP_HOW_UNKNOWN }, { "nhDHCP", LTCP_HOW_DHCP },
	{ "nhHand", LTCP_HOW_HAND }, { "nhSerial", LTCP_HOW_SERIAL },
	{ "nwWait", LTCP_NW_WAIT }, { "nwClosed", LTCP_NW_CLOSED },
	{ "neNoProv", LTCP_NE_NOPROV }, { "neVers", LTCP_NE_VERS }, { "neNoSock", LTCP_NE_NOSOCK },
	{ "neBadSock", LTCP_NE_BADSOCK }, { "neBadAddr", LTCP_NE_BADADDR }, { "neRefused", LTCP_NE_REFUSED },
	{ "neReset", LTCP_NE_RESET }, { "neTimeout", LTCP_NE_TIMEOUT }, { "neUnreach", LTCP_NE_UNREACH },
	{ "neNoName", LTCP_NE_NONAME }, { "neNoDNS", LTCP_NE_NODNS }, { "neInUse", LTCP_NE_INUSE },
	{ "neNotConn", LTCP_NE_NOTCONN }, { "neShut", LTCP_NE_SHUT }, { "neNoCap", LTCP_NE_NOCAP },
	{ "neCert", LTCP_NE_CERT }, { "neNoMem", LTCP_NE_NOMEM }, { "neBusy", LTCP_NE_BUSY },
	{ "neProto", LTCP_NE_PROTO }, { "neBadArg", LTCP_NE_BADARG }, { "neNoNet", LTCP_NE_NONET },
	{ "neGone", LTCP_NE_GONE }, { "neTooBig", LTCP_NE_TOOBIG },
};

static char *slurp(const char *path)
{
	FILE *f = fopen(path, "rb");
	long n;
	char *s;

	if (!f) return NULL;
	fseek(f, 0, SEEK_END);
	n = ftell(f);
	fseek(f, 0, SEEK_SET);
	s = malloc(n + 1);
	if (fread(s, 1, n, f) != (size_t)n) n = 0;
	s[n] = 0;
	fclose(f);
	return s;
}

/* "name = value;" inside the Pascal block */
static int pascal_value(const char *doc, const char *name, long *v)
{
	const char *p = doc;
	size_t n = strlen(name);

	while ((p = strstr(p, name))) {
		const char *q = p + n;
		if ((p == doc || p[-1] == ' ' || p[-1] == ';' || p[-1] == '\n') && *q == ' ') {
			while (*q == ' ') q++;
			if (*q == '=') { *v = strtol(q + 1, NULL, 10); return 1; }
		}
		p = q;
	}
	return 0;
}

static void check_document(const char *path)
{
	char *doc = slurp(path), *p, *t;
	u32 i, ops = 0;

	if (!doc) { printf("FAIL cannot read %s\n", path); failed++; return; }
	for (i = 0; i < sizeof consts / sizeof consts[0]; i++) {
		long v;
		checks++;
		if (!pascal_value(doc, consts[i].name, &v)) { failed++; printf("FAIL %s not in the document\n", consts[i].name); continue; }
		CHECKV(consts[i].name, consts[i].value, v);
	}
	/* section 7's table: "| 8606 | neRefused |" */
	for (i = 0; i < sizeof consts / sizeof consts[0]; i++) {
		char want[64];
		if (strncmp(consts[i].name, "ne", 2) && strncmp(consts[i].name, "nw", 2)) continue;
		snprintf(want, sizeof want, "| %ld | %s |", consts[i].value, consts[i].name);
		checks++;
		if (!strstr(doc, want)) { failed++; printf("FAIL section 7 has no row %s\n", want); }
	}
	/* section 8.1's table: "| 9 | CONNNAME |" for every operation, and no others */
	p = strstr(doc, "### 8.1 Operations");
	t = p ? strstr(p, "### 8.2") : NULL;
	CHECK(p && t);
	if (p && t) {
		for (i = 1; i < LTCP_OPS_END; i++) {
			char want[64];
			snprintf(want, sizeof want, "| %u | %s |", i, ltcp_op_name(i));
			checks++;
			if (!strstr(p, want) || strstr(p, want) > t) { failed++; printf("FAIL section 8.1 has no row %s\n", want); }
		}
		for (; p < t; p++) if (p[0] == '\n' && p[1] == '|' && p[2] == ' ' && p[3] >= '0' && p[3] <= '9') ops++;
		CHECKV("operations in section 8.1", ops, LTCP_OPS_END - 1);
	}
	/* the header's and the record's tables: "| 44 | 20 | addr |", "| 300 | 4 | capabilities |" */
	{
		static const char *const rows[] = {
			"| 0 | 4 | magic |", "| 4 | 2 | version |", "| 6 | 2 | op |", "| 8 | 4 | client |", "| 12 | 2 | seq |",
			"| 14 | 2 | result |", "| 16 | 2 | sock |", "| 18 | 2 | count |", "| 20 | 24 | a[0..5] |",
			"| 44 | 20 | addr |", "| 64 | count | data |",
			"| 0 | 2 | link (0, 1) |", "| 2 | 2 | medium", "| 4 | 6 | hardware address |", "| 10 | 2 | number of IPv6",
			"| 12 | 20 | IPv4 address |", "| 32 | 20 | IPv4 mask", "| 52 | 20 | router |", "| 72 | 20 | name server |",
			"| 92 | 80 | four IPv6 addresses |", "| 172 | 64 | host name", "| 236 | 64 | provider", "| 300 | 4 | capabilities |",
			"| 304 | 4 | version |", "| 308 | 2 | sockets a client may have |", "| 310 | 2 | how the IPv4 address was set",
		};
		for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
			checks++;
			if (!strstr(doc, rows[i])) { failed++; printf("FAIL the document has no row %s\n", rows[i]); }
		}
	}
	free(doc);
}

/* ---- the codec ---- */
static void check_header(void)
{
	u8 x[LTCP_HEAD + 8];
	struct ltcp_msg m, b;
	u32 i;

	memset(&m, 0, sizeof m);
	memset(x, 0xEE, sizeof x);
	m.magic = LTCP_MAGIC;
	m.version = LTCP_VERSION;
	m.op = LTCP_CONNNAME;
	m.client = 0x01020304;
	m.seq = 0xBEEF;
	m.result = LTCP_NW_WAIT;
	m.sock = 0x0A0B;
	m.count = 0x0C0D;
	for (i = 0; i < 6; i++) m.a[i] = 0x10203040u + i;
	m.addr.family = LTCP_FAM_IPV6;
	m.addr.port = 0x1F90;
	for (i = 0; i < 16; i++) m.addr.b[i] = (u8)(0xA0 + i);
	ltcp_put_msg(x, &m);

	CHECK(!memcmp(x + 0, "LTCP", 4));
	CHECK(x[4] == 0 && x[5] == 1);
	CHECK(x[6] == 0 && x[7] == 9);
	CHECK(x[8] == 1 && x[9] == 2 && x[10] == 3 && x[11] == 4);
	CHECK(x[12] == 0xBE && x[13] == 0xEF);
	CHECK(x[14] == 0xDE && x[15] == 0x36);          /* -8650 = $DE36 */
	CHECK(x[16] == 0x0A && x[17] == 0x0B);
	CHECK(x[18] == 0x0C && x[19] == 0x0D);
	CHECK(x[20] == 0x10 && x[23] == 0x40 && x[24 + 20 - 1] == 0x45);    /* a5 ends at 43 */
	CHECK(x[44] == 6 && x[45] == 0 && x[46] == 0x1F && x[47] == 0x90);
	CHECK(x[48] == 0xA0 && x[63] == 0xAF);
	CHECK(x[64] == 0xEE);                          /* nothing past the header */

	ltcp_get_msg(x, &b);
	CHECK(!memcmp(&b, &m, sizeof m) || (b.magic == m.magic && b.op == m.op && b.result == m.result &&
	      b.addr.port == m.addr.port && b.a[5] == m.a[5] && !memcmp(b.addr.b, m.addr.b, 16)));
	CHECK(b.result == -8650);
	CHECK(sizeof(struct ltcp_addr) == LTCP_ADDR_BYTES);
}

static void check_info(void)
{
	u8 o[LTCP_INFO_BYTES + 4];
	struct ltcp_info in, b;
	u32 i;

	memset(&in, 0, sizeof in);
	memset(o, 0xEE, sizeof o);
	in.link = 1;
	in.medium = 2;
	for (i = 0; i < 6; i++) in.hw[i] = (u8)(0x02 + i);
	in.n6 = 2;
	in.v4.family = 4;
	in.v4.b[0] = 192; in.v4.b[1] = 0; in.v4.b[2] = 2; in.v4.b[3] = 10;
	in.mask.family = 4;
	in.mask.b[0] = in.mask.b[1] = in.mask.b[2] = 255;
	in.router.family = 4;
	in.router.b[3] = 1;
	in.dns.family = 6;
	in.dns.b[15] = 0x53;
	in.v6[0].family = 6;
	in.v6[0].b[0] = 0xFE;
	in.v6[1].family = 6;
	in.v6[1].b[15] = 0x77;
	strcpy(in.host, "lisa");
	strcpy(in.prov, "Riptide card 1");
	in.caps = LTCP_C_IPV4 | LTCP_C_TCP | LTCP_C_LISTEN;
	in.version = 1;
	in.maxsock = 16;
	in.how = LTCP_HOW_HAND;
	ltcp_put_info(o, &in);

	CHECK(o[1] == 1 && o[3] == 2);
	CHECK(o[4] == 0x02 && o[9] == 0x07);
	CHECK(o[11] == 2);
	CHECK(o[12] == 4 && o[16] == 192 && o[19] == 10);
	CHECK(o[32] == 4 && o[36] == 255 && o[39] == 0);
	CHECK(o[52] == 4 && o[59] == 1);
	CHECK(o[72] == 6 && o[91] == 0x53);
	CHECK(o[92] == 6 && o[96] == 0xFE);
	CHECK(o[112] == 6 && o[131] == 0x77);
	CHECK(o[132] == 0 && o[152] == 0);              /* the third and fourth are empty */
	CHECK(o[172] == 4 && !memcmp(o + 173, "lisa", 4) && o[177] == 0);
	CHECK(o[236] == 14 && !memcmp(o + 237, "Riptide card 1", 14));
	CHECK(o[300] == 0 && o[301] == 0 && o[302] == 0 && o[303] == 0x85);
	CHECK(o[307] == 1);
	CHECK(o[308] == 0 && o[309] == 16);
	CHECK(o[310] == 0 && o[311] == 2);
	CHECK(o[312] == 0xEE);

	ltcp_get_info(o, &b);
	CHECK(b.link == 1 && b.medium == 2 && b.n6 == 2 && b.maxsock == 16 && b.caps == in.caps);
	CHECK(!strcmp(b.host, "lisa") && !strcmp(b.prov, "Riptide card 1") && b.how == LTCP_HOW_HAND);
	CHECK(b.v6[1].b[15] == 0x77 && b.dns.family == 6);
}

static void check_strings(void)
{
	u8 o[80];
	char s[300];
	u32 n;

	memset(s, 'x', 299);
	s[299] = 0;
	n = ltcp_put_pstr(o, s, 64);                    /* a long name stops at the field */
	CHECK(n == 64 && o[0] == 63);
	n = ltcp_put_pstr(o, "", 64);
	CHECK(n == 1 && o[0] == 0);
	ltcp_put_pstr(o, "abc", 64);
	ltcp_get_pstr(o, s, 3);
	CHECK(!strcmp(s, "ab"));
	CHECK(!strcmp(ltcp_op_name(LTCP_MYADDR), "MYADDR") && !strcmp(ltcp_op_name(LTCP_CONFIG), "CONFIG") && !strcmp(ltcp_op_name(99), "?"));
	CHECK(!strcmp(ltcp_result_name(LTCP_NE_TOOBIG), "neTooBig") && !strcmp(ltcp_result_name(LTCP_NW_CLOSED), "nwClosed"));
	CHECK(!strcmp(ltcp_result_name(LTCP_NE_NOPROV), "neNoProv") && !strcmp(ltcp_result_name(1), "?"));
}

int main(int argc, char **argv)
{
	check_header();
	check_info();
	check_strings();
	check_document(argc > 1 ? argv[1] : "docs/LISATCP.md");
	printf("t_ltcp: %d checks, %d failed\n", checks, failed);
	return failed != 0;
}
