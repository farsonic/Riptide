/*
 * Riptide - PPP over a serial line, the client end: HDLC-like framing
 * (RFC 1662), LCP (RFC 1661), PAP (RFC 1334), IPCP (RFC 1332) with name
 * servers (RFC 1877) and Van Jacobson compression (shared with CSLIP,
 * rt_slip.h). Host independent: the driver moves the bytes, calling
 * rt_ppp_input() with what came off the line; frames for the line go
 * to the xmit callback.
 *
 * Built for what an Amiga meets on a serial port: a Linux pppd, an
 * ESP32 or other lwIP box acting as a WiFi bridge (passive, no
 * authentication), an ISP that wants PAP. No CHAP, no CCP, no IPv6CP,
 * no multilink: those are refused cleanly and the link comes up without
 * them. Riptide keeps asking until the peer answers, so the peer may be
 * switched on later.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_PPP_H
#define RT_PPP_H

#include "rt/riptide.h"
#include "rt/rt_netif.h"
#include "rt/rt_timer.h"
#include "rt/rt_slip.h"

#define RT_PPP_MRU       1500
#define RT_PPP_MRU_MIN   128
/* the most bytes one frame can take on the line: every byte escaped */
#define RT_PPP_LINE_MAX  (2 * (RT_PPP_MRU + RT_VJ_HDRMAX + 8) + 2)

/* PPP protocol numbers */
#define RT_PPP_IP        0x0021
#define RT_PPP_VJC_COMP  0x002d
#define RT_PPP_VJC_UNC   0x002f
#define RT_PPP_IPCP      0x8021
#define RT_PPP_LCP       0xc021
#define RT_PPP_PAP       0xc023

/* automaton states (RFC 1661 4.2, the ones an always-open client needs) */
enum {
	RT_PPP_INITIAL = 0,   /* lower layer down */
	RT_PPP_STOPPED,       /* gave up or was told to stop; waiting to try again */
	RT_PPP_CLOSING,       /* Terminate-Request sent */
	RT_PPP_REQSENT,
	RT_PPP_ACKRCVD,
	RT_PPP_ACKSENT,
	RT_PPP_OPENED
};

/* phases */
enum { RT_PPP_DEAD = 0, RT_PPP_ESTABLISH, RT_PPP_AUTH, RT_PPP_NETWORK, RT_PPP_RUNNING, RT_PPP_TERMINATE };

struct rt_ppp;

struct rt_ppp_fsm {
	struct rt_ppp *ppp;
	struct rt_timer timer;
	u16 proto;
	u8  state;
	u8  id;               /* of our last Configure-Request */
	u8  next_id;
	u8  tries;            /* Configure-Requests since the last answer */
	u8  naks;             /* Configure-Naks in a row (RFC 1661 Max-Failure) */
	u8  rej;              /* options the peer rejected: bit per option we send */
};

struct rt_ppp {
	struct rt_netif *nif;
	/* to the line: an encoded frame (the driver may queue or write it) */
	void (*xmit)(struct rt_ppp *p, const u8 *frame, u32 n);
	void *drv;
	/* told when the network comes up (1) or goes down (0) */
	void (*updown)(struct rt_ppp *p, int up);
	/* where IP packets go: NULL = rt_netif_input() (tests set it) */
	void (*input)(struct rt_netif *nif, struct rt_buf *b);

	/* settings (before rt_ppp_start) */
	char user[64], pass[64];  /* PAP, if the peer asks */
	u32  want_addr;           /* our address to ask for, 0: the peer's choice */
	u32  rx_accm;             /* control characters the peer must escape:
	                           * 0, or 0x000A0000 with XON/XOFF flow control */
	u16  mru;                 /* what we take (default 1500) */
	u8   vj;                  /* offer and take VJ compression */
	u8   dns;                 /* ask for name servers and use them */
	u8   defroute;            /* default route through the peer */
	u8   pfc;                 /* offer protocol and address field compression */

	/* negotiated */
	u32  tx_accm;             /* what we escape when sending */
	u16  peer_mru;
	u8   tx_pfc, tx_acfc;     /* the peer takes compressed fields */
	u8   pap;                 /* the peer wants us to authenticate */
	u8   tx_vj;               /* we compress: the peer asked for it */
	u8   rx_vj;               /* the peer compresses: it acked our offer */
	u8   phase;
	u32  magic, peer_magic;
	u32  addr, peer, dns_got[2];
	u8   ndns;

	struct rt_ppp_fsm lcp, ipcp;
	struct rt_timer pap_timer, echo_timer;
	u8   pap_id, pap_tries;
	u8   echo_fails, echo_id;
	u8   restarts;            /* times the link went down and back */

	struct rt_vj vjs;

	/* receive */
	struct rt_buf *rx;
	u16  fcs;
	u8   esc, drop;
	u8   rx_skew;             /* see rt_slip: alignment of the next frame */
	u32  rx_max;

	/* counters */
	u32  rx_frames, rx_bad_fcs, rx_overruns, rx_nobuf, rx_unknown, rx_realigned;
	u32  tx_frames, tx_bytes, rx_bytes;
	u32  lcp_echo_sent, lcp_echo_replies;

	u8   tx_buf[RT_PPP_LINE_MAX];
};

/* Set up p for nif (point-to-point, no address until IPCP is up).
 * Settings may be changed after this and before rt_ppp_start(). */
int  rt_ppp_init(struct rt_ppp *p, struct rt_netif *nif);
void rt_ppp_free(struct rt_ppp *p);
/* the line is there: start negotiating (and keep at it) */
void rt_ppp_start(struct rt_ppp *p);
/* hang up politely: Terminate-Request, then down */
void rt_ppp_stop(struct rt_ppp *p);
/* the line went away (carrier lost, device closed): down at once */
void rt_ppp_lower_down(struct rt_ppp *p);
/* bytes off the line (stack lock held) */
void rt_ppp_input(struct rt_ppp *p, const u8 *in, u32 n);
/* an IPv4 packet to send; 0, or -RT_ENETDOWN if IPCP is not up */
int  rt_ppp_output(struct rt_ppp *p, const struct rt_buf *b);
/* the FCS-16 of RFC 1662 */
u16  rt_ppp_fcs(u16 fcs, const u8 *d, u32 n);
const char *rt_ppp_phase_name(int phase);

#endif
