/*
 * Riptide - minimal timer.device and serial.device definitions (plus SANA-II).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_AMIGA_DEVICES_H
#define RT_AMIGA_DEVICES_H

#include "exec.h"

/* ---- timer.device ---- */
#define UNIT_MICROHZ 0
#define UNIT_VBLANK  1
#define UNIT_ECLOCK  2
#define TR_ADDREQUEST (CMD_NONSTD + 0)
#define TR_GETSYSTIME (CMD_NONSTD + 1)
#define TR_SETSYSTIME (CMD_NONSTD + 2)

struct timeval {
	ULONG tv_secs;
	ULONG tv_micro;
};
struct EClockVal {
	ULONG ev_hi;
	ULONG ev_lo;
};
struct timerequest {
	struct IORequest tr_node;
	struct timeval tr_time;
};

extern struct Device *TimerBase;

/* ---- serial.device (the documented IOExtSer, 0x52 bytes) ---- */
#define SDCMD_QUERY      (CMD_NONSTD + 0)
#define SDCMD_BREAK      (CMD_NONSTD + 1)
#define SDCMD_SETPARAMS  (CMD_NONSTD + 2)
#define SERF_XDISABLED   0x80
#define SERF_EOFMODE     0x40
#define SERF_SHARED      0x20
#define SERF_RAD_BOOGIE  0x10
#define SERF_7WIRE       0x04
#define IO_STATF_OVERRUN 0x0100
#define SER_DEFAULT_CTLCHAR 0x11130000

struct IOTArray {
	ULONG TermArray0;
	ULONG TermArray1;
};
struct IOExtSer {
	struct IOStdReq IOSer;
	ULONG io_CtlChar;            /* 0x30 */
	ULONG io_RBufLen;
	ULONG io_ExtFlags;
	ULONG io_Baud;
	ULONG io_BrkTime;
	struct IOTArray io_TermArray;
	UBYTE io_ReadLen;            /* 0x4c */
	UBYTE io_WriteLen;
	UBYTE io_StopBits;
	UBYTE io_SerFlags;
	UWORD io_Status;             /* 0x50 */
};
typedef char rt_ioextser_size_check[sizeof(struct IOExtSer) == 0x52 ? 1 : -1];

/* ---- locale.library (the GMT offset only) ---- */
struct Locale {
	STRPTR loc_LocaleName;
	STRPTR loc_LanguageName;
	STRPTR loc_PrefLanguages[10];
	ULONG  loc_Flags;
	ULONG  loc_CodeSet;
	ULONG  loc_CountryCode;
	ULONG  loc_TelephoneCode;
	LONG   loc_GMTOffset;        /* minutes west of GMT */
	/* more fields follow; only ever read through OpenLocale()'s pointer */
};

#include "sana2.h"

#endif
