/*
 * Riptide - LisaTCP's exchange: the codec (docs/LISATCP.md, sections 4, 7 and 8).
 *
 * Backstory (15 December 2026). The owner asked whether Riptide gives Lisa programs a standard way
 * to use TCP, one that an FPGA Lisa with another network card could carry too, and then for the
 * specification (docs/LISATCP.md, draft 1). Its plan's first step is this: the exchange's layout in
 * C, tested against the document (tests/lisa/t_ltcp.c), and a provider on the card that answers
 * exchanges (ltcp_prov.c). Anyone writing a provider for another card can take these two files.
 *
 * The exchange is a 64-byte header and a data area, big-endian, the same bytes for every provider
 * and every transport. Nothing here touches the stack: these are plain functions on byte arrays.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_LISA_LTCP_H
#define RT_LISA_LTCP_H
#include "rt_types.h"

#define LTCP_MAGIC      0x4C544350u     /* 'LTCP' */
#define LTCP_VERSION    1
#define LTCP_HEAD       64
#define LTCP_DATA_MIN   1024
#define LTCP_DATA_MAX   4096
#define LTCP_ADDR_BYTES 20
#define LTCP_INFO_BYTES 310             /* the status record, section 8.2 */
#define LTCP_POLL_REC   12              /* one record of POLL's answer */

/* header offsets (section 8) */
#define LTCP_O_MAGIC    0
#define LTCP_O_VERSION  4
#define LTCP_O_OP       6
#define LTCP_O_CLIENT   8
#define LTCP_O_SEQ      12
#define LTCP_O_RESULT   14
#define LTCP_O_SOCK     16
#define LTCP_O_COUNT    18
#define LTCP_O_ARGS     20
#define LTCP_O_ADDR     44
#define LTCP_O_DATA     64

/* operations (section 8.1) */
enum {
	LTCP_HELLO = 1, LTCP_BYE, LTCP_INFO, LTCP_SOCKET, LTCP_BIND, LTCP_LISTEN, LTCP_ACCEPT, LTCP_CONNECT,
	LTCP_CONNNAME, LTCP_SEND, LTCP_RECV, LTCP_SENDTO, LTCP_RECVFROM, LTCP_SHUTDOWN, LTCP_CLOSE, LTCP_STATE,
	LTCP_POLL, LTCP_SETOPT, LTCP_GETOPT, LTCP_LOOKUP, LTCP_FOUND, LTCP_PING, LTCP_PINGRES, LTCP_SECURE,
	LTCP_WAIT, LTCP_MYADDR, LTCP_OPS_END
};

/* results (section 7): 0 done, positive errors, negative warnings */
#define LTCP_NW_WAIT    (-8650)
#define LTCP_NW_CLOSED  (-8651)
#define LTCP_NE_NOPROV  8601
#define LTCP_NE_VERS    8602
#define LTCP_NE_NOSOCK  8603
#define LTCP_NE_BADSOCK 8604
#define LTCP_NE_BADADDR 8605
#define LTCP_NE_REFUSED 8606
#define LTCP_NE_RESET   8607
#define LTCP_NE_TIMEOUT 8608
#define LTCP_NE_UNREACH 8609
#define LTCP_NE_NONAME  8610
#define LTCP_NE_NODNS   8611
#define LTCP_NE_INUSE   8612
#define LTCP_NE_NOTCONN 8613
#define LTCP_NE_SHUT    8614
#define LTCP_NE_NOCAP   8615
#define LTCP_NE_CERT    8616
#define LTCP_NE_NOMEM   8617
#define LTCP_NE_BUSY    8618
#define LTCP_NE_PROTO   8619
#define LTCP_NE_BADARG  8620
#define LTCP_NE_NONET   8621
#define LTCP_NE_GONE    8622
#define LTCP_NE_TOOBIG  8623

/* kinds, families, states, options, capabilities (section 5) */
#define LTCP_TCP 1
#define LTCP_UDP 2
#define LTCP_FAM_NONE 0
#define LTCP_FAM_IPV4 4
#define LTCP_FAM_IPV6 6
enum { LTCP_S_CLOSED, LTCP_S_LOOKUP, LTCP_S_CONNECT, LTCP_S_OPEN, LTCP_S_LISTEN, LTCP_S_CLOSING, LTCP_S_FAILED,
       LTCP_S_TLS };
enum { LTCP_O_NODELAY = 1, LTCP_O_KEEPAL, LTCP_O_RCVBUF, LTCP_O_SNDBUF, LTCP_O_LINGER, LTCP_O_REUSE,
       LTCP_O_BCAST, LTCP_O_TTL };
#define LTCP_C_IPV4   0x0001
#define LTCP_C_IPV6   0x0002
#define LTCP_C_TCP    0x0004
#define LTCP_C_UDP    0x0008
#define LTCP_C_DNS    0x0010
#define LTCP_C_BYNAME 0x0020
#define LTCP_C_ECHO   0x0040
#define LTCP_C_LISTEN 0x0080
#define LTCP_C_TLS    0x0100
#define LTCP_C_WAIT   0x0200
#define LTCP_C_LOCAL  0x0400

/* an address on the wire: family, a flags byte (0), the port, 16 bytes (IPv4 in the first 4) */
struct ltcp_addr {
	u8  family;
	u8  flags;
	u16 port;
	u8  b[16];
};

/* the header, as numbers */
struct ltcp_msg {
	u32 magic;
	u16 version, op;
	u32 client;
	u16 seq;
	s16 result;
	u16 sock, count;
	u32 a[6];
	struct ltcp_addr addr;
};

/* the status record (section 8.2), as numbers */
struct ltcp_info {
	u16 link, medium;
	u8  hw[6];
	u16 n6;
	struct ltcp_addr v4, mask, router, dns;
	struct ltcp_addr v6[4];
	char host[64];                  /* C strings here; Pascal strings on the wire */
	char prov[64];
	u32 caps, version;
	u16 maxsock;
};

static inline u16 ltcp_get16(const u8 *p) { return (u16)((p[0] << 8) | p[1]); }
static inline u32 ltcp_get32(const u8 *p) { return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3]; }
static inline void ltcp_put16(u8 *p, u32 v) { p[0] = (u8)(v >> 8); p[1] = (u8)v; }
static inline void ltcp_put32(u8 *p, u32 v) { p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v; }

void ltcp_get_addr(const u8 *p, struct ltcp_addr *a);
void ltcp_put_addr(u8 *p, const struct ltcp_addr *a);
void ltcp_get_msg(const u8 *x, struct ltcp_msg *m);     /* the 64-byte header */
void ltcp_put_msg(u8 *x, const struct ltcp_msg *m);
void ltcp_put_info(u8 *out, const struct ltcp_info *i); /* LTCP_INFO_BYTES */
void ltcp_get_info(const u8 *in, struct ltcp_info *i);
u32  ltcp_put_pstr(u8 *out, const char *s, u32 room);   /* a Pascal string; the bytes used */
void ltcp_get_pstr(const u8 *in, char *s, u32 room);
const char *ltcp_op_name(u32 op);
const char *ltcp_result_name(s32 r);
#endif
