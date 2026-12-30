/*
 * Riptide - CLI entry point.
 *
 *   Riptide [CONFIG=file] [DEBUG=level] [QUIT] [STATUS] [RESTART] [SELFTEST] [BENCH]
 *           [CAPTURE start|stop|status|save FILE|clear ...]
 *   Riptide PROFILE START|STOP|RESET|SHOW
 *   Riptide DEBUG CATEGORIES|NONE|SHOW [N]|CLEAR|DUMP FILE|STATUS [SIZE=KB]
 *   Riptide NTP [SYNC|STATUS|...] | MDNS [ON|OFF|STATUS] | DNS [...] | TIMEZONE [+HH:MM|AUTO]
 *   Riptide BACKGROUND [CLEAR] [program=NAME,...] [port=P,...] [lport=P,...] [mode=...]
 *
 * Without QUIT/STATUS/RESTART/CAPTURE/PROFILE/DEBUG it starts the stack and stays
 * in this process (start it with "Run >NIL: Riptide"); a numeric DEBUG is
 * then the log level. The others talk to a running instance through the
 * public message port "RIPTIDE" (CAPTURE: packet capture, the rest of the
 * line is the "capture" command). BENCH times the checksum and copy
 * routines (bench.c) and exits.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "amiga_priv.h"

/* CAPTURE/F: the rest of the line as it is (ARGS/M would split "iface=x") */
#define TEMPLATE "CONFIG/K,DEBUG/K,QUIT/S,STATUS/S,RESTART/S,SELFTEST/S,BENCH/S,PROFILE/K,CAPTURE/K/F,HELP/S,ARGS/M"
enum { ARG_CONFIG, ARG_DEBUG, ARG_QUIT, ARG_STATUS, ARG_RESTART, ARG_SELFTEST, ARG_BENCH, ARG_PROFILE,
       ARG_CAPTURE, ARG_HELP, ARG_ARGS, ARG_COUNT };

const char riptide_version_tag[] = "$VER: Riptide " RIPTIDE_VERSION_STRING " (" RIPTIDE_DATE ")";

static void put(const char *s)
{
	PutStr((CONST_STRPTR)s);
}

static const char help_text[] =
	"Riptide [CONFIG=file] [DEBUG=level]       start the stack\n"
	"Riptide STATUS | QUIT                      the running stack: status, stop\n"
	"Riptide RESTART [CONFIG=file]              read riptide.conf again: interfaces,\n"
	"                                           addresses... (programs keep running)\n"
	"Riptide NTP [STATUS|ON|OFF|SYNC|SERVER...] time sync (also INTERVAL s, STEP ms,\n"
	"                                           BATTCLOCK ON|OFF)\n"
	"Riptide TIMEZONE [+HH:MM|AUTO]             time zone used for the clock\n"
	"Riptide MDNS [STATUS|ON|OFF]               the HOSTNAME.local responder\n"
	"Riptide DNS [STATUS|EDNS_SIZE n|TCP ON|OFF] resolver: EDNS0, TCP fallback\n"
	"                                           (also FLUSH, NEGTTL s, FAILTTL s)\n"
	"Riptide BACKGROUND [rules]                 background (LEDBAT) connections\n"
	"Riptide POLICY [STATUS|LOG [N|CLEAR]|ZERO|TEST...|ON|OFF|FLUSH|rule]\n"
	"                                           the security policy (host firewall)\n"
	"Riptide ZONE NAME IF[,IF...]               a zone for policy rules\n"
	"Riptide AREXX [ON|READONLY|OFF]            what ARexx scripts may do (ADDRESS RIPTIDE)\n"
	"Riptide CAPTURE start|status|stop|save|clear [...]   packet capture to pcap\n"
	"Riptide PROFILE start|show|stop|reset      where the CPU time goes\n"
	"Riptide DEBUG [category,...|SHOW|DUMP f|NONE]  debug log\n"
	"Riptide SELFTEST | BENCH [TX]              built-in tests (TX: the send path)\n"
	"Any riptide.conf line also works at run time through ip, ifconfig, route,\n"
	"sysctl, hostname or RiptidePrefs. Manual: docs/AMIGA.md (Docs drawer).\n";

/* line: the command line of RTCMD_COMMAND, else NULL */
/* the longest reply: a full session table (128 lines) fits */
#define REPLY_MAX 24576

static int send_command(ULONG cmd, const char *line)
{
	struct MsgPort *reply, *port;
	struct RiptideMsg *m;
	char *out = NULL;
	int rc = 0;

	reply = CreateMsgPort();
	m = AllocVec(sizeof(*m), MEMF_PUBLIC | MEMF_CLEAR);
	out = AllocVec(REPLY_MAX, MEMF_PUBLIC | MEMF_CLEAR);
	if (!reply || !m || !out) {
		put("Riptide: out of memory\n");
		rc = 20;
		goto out;
	}
	m->msg.mn_Node.ln_Type = NT_MESSAGE;
	m->msg.mn_ReplyPort = reply;
	m->msg.mn_Length = sizeof(*m);
	m->cmd = cmd;
	if (line)
		strncpy((char *)m->text, line, sizeof(m->text) - 1);
	m->reply = (STRPTR)out;
	m->replysize = REPLY_MAX;
	Forbid();
	port = FindPort((CONST_STRPTR)RIPTIDE_PORTNAME);
	if (port)
		PutMsg(port, &m->msg);
	Permit();
	if (!port) {
		put("Riptide is not running.\n");
		rc = 5;
		goto out;
	}
	WaitPort(reply);
	GetMsg(reply);
	out[8191] = 0;
	/* a Riptide 0.9 server answers in text */
	if (!out[0]) {
		m->text[sizeof(m->text) - 1] = 0;
		put(m->text);
	} else {
		/* PutStr() output is fine for any length */
		put(out);
	}
	/* most answers are one line without a line end: the Shell's prompt
	 * would follow on the same line */
	{
		const char *t = out[0] ? out : m->text;
		size_t n = strlen(t);
		if (n && t[n - 1] != '\n')
			put("\n");
	}
	rc = m->result ? 5 : 0;
out:
	if (out)
		FreeVec(out);
	if (m)
		FreeVec(m);
	if (reply)
		DeleteMsgPort(reply);
	return rc;
}

static int is_number(const char *s)
{
	if (!*s)
		return 0;
	for (; *s; s++)
		if (*s < '0' || *s > '9')
			return 0;
	return 1;
}

/* "Riptide PROFILE SHOW", "Riptide DEBUG DUMP RAM:x": one line of the
 * configuration language for the running instance */
static int send_verb(const char *verb, const char *first, char **more)
{
	char line[256];
	u32 o;

	o = (u32)rt_snprintf(line, sizeof(line), "%s %s", verb, first);
	/* words with spaces (file names) quoted again */
	for (; more && *more && o < sizeof(line); more++)
		o += (u32)rt_snprintf(line + o, sizeof(line) - o, strchr(*more, ' ') ? " \"%s\"" : " %s", *more);
	return send_command(RTCMD_COMMAND, line);
}

/* "Riptide NTP SYNC", "Riptide CAPTURE start iface=eth0", ...: verbs that
 * pass the rest of the line to the running stack. Recognised on the raw
 * argument line, before ReadArgs(): Kickstart 3.1.4's ReadArgs() fills the
 * CAPTURE/K/F argument without its keyword, so "Riptide ntp" became
 * "capture ntp" there (AROS keeps it for ARGS/M). Returns -1 when the line
 * holds no such verb. */
static int raw_verb(void)
{
	static const char *const verbs[] = { "ntp", "mdns", "dns", "timezone", "background", "capture", "policy",
	                                     "zone", "arexx" };
	const char *a = (const char *)GetArgStr();
	char line[256];
	u32 n, i, o;

	if (!a)
		return -1;
	while (*a == ' ' || *a == '\t')
		a++;
	for (n = 0; a[n] && a[n] != ' ' && a[n] != '\t' && a[n] != '\n' && a[n] != '='; n++)
		;
	for (i = 0; i < sizeof(verbs) / sizeof(verbs[0]); i++)
		if (n == strlen(verbs[i]) && !rt_strncasecmp(a, verbs[i], n))
			break;
	if (i == sizeof(verbs) / sizeof(verbs[0]) || a[n] == '=')
		return -1;
	o = (u32)rt_snprintf(line, sizeof(line), "%s", verbs[i]);
	a += n;
	while (*a == ' ' || *a == '\t')
		a++;
	/* the rest as typed, without the newline ("Riptide NTP" alone: status) */
	if (*a && *a != '\n' && o < sizeof(line) - 1) {
		line[o++] = ' ';
		for (; *a && *a != '\n' && o < sizeof(line) - 1; a++)
			line[o++] = *a;
		while (o > 0 && (line[o - 1] == ' ' || line[o - 1] == '\t'))
			o--;
		line[o] = 0;
	}
	return send_command(RTCMD_COMMAND, line);
}

static int riptide_main(void)
{
	LONG args[ARG_COUNT];
	struct RDArgs *rda;
	const char *config = NULL;
	char **more;
	int rc = 0;

	rc = raw_verb();
	if (rc >= 0)
		return rc;
	rc = 0;
	memset(args, 0, sizeof(args));
	rda = (struct RDArgs *)ReadArgs((CONST_STRPTR)TEMPLATE, args, NULL);
	if (!rda) {
		PrintFault(IoErr(), (CONST_STRPTR)"Riptide");
		return 10;
	}
	more = (char **)args[ARG_ARGS];
	if (args[ARG_HELP] || (more && (!rt_strcasecmp(more[0], "help") || !strcmp(more[0], "-h")))) {
		put(help_text);
		FreeArgs(rda);
		return 0;
	}
	/* Riptide NTP SYNC|STATUS|..., MDNS ON|OFF|STATUS, TIMEZONE +HH:MM
	 * (ReadArgs takes a STATUS word for the STATUS switch) */
	if (more && (!rt_strcasecmp(more[0], "ntp") || !rt_strcasecmp(more[0], "mdns") ||
	             !rt_strcasecmp(more[0], "timezone") || !rt_strcasecmp(more[0], "background") ||
	             !rt_strcasecmp(more[0], "policy") || !rt_strcasecmp(more[0], "zone") ||
	             !rt_strcasecmp(more[0], "arexx"))) {
		char verb[12];
		u32 i;
		for (i = 0; more[0][i] && i + 1 < sizeof(verb); i++)
			verb[i] = (char)(more[0][i] | 0x20);
		verb[i] = 0;
		rc = send_verb(verb, more[1] ? more[1] : args[ARG_STATUS] ? "status" : "",
		               more[1] ? more + 2 : NULL);
		FreeArgs(rda);
		return rc;
	}
	if (args[ARG_RESTART]) {
		char full[128];
		const char *cf = (const char *)args[ARG_CONFIG];
		BPTR l;
		/* the Riptide process has another current directory */
		if (cf && (l = Lock((CONST_STRPTR)cf, ACCESS_READ)) != 0) {
			if (NameFromLock(l, (STRPTR)full, sizeof(full)))
				cf = full;
			UnLock(l);
		}
		if (!more)
			put("Riptide: restarting the network...\n");
		rc = more ? 10 : send_command(RTCMD_RESTART, cf ? cf : "");
		if (more)
			put("Riptide: unexpected argument (Riptide HELP lists the commands)\n");
		FreeArgs(rda);
		return rc;
	}
	if (args[ARG_QUIT] || args[ARG_STATUS]) {
		rc = send_command(args[ARG_QUIT] ? RTCMD_QUIT : RTCMD_STATUS, NULL);
		FreeArgs(rda);
		return rc;
	}
	if (args[ARG_CAPTURE]) {
		rc = send_verb("capture", (char *)args[ARG_CAPTURE], NULL);
		FreeArgs(rda);
		return rc;
	}
	if (args[ARG_PROFILE] || (args[ARG_DEBUG] && (more || !is_number((char *)args[ARG_DEBUG])))) {
		rc = send_verb(args[ARG_PROFILE] ? "profile" : "debug",
		               (char *)(args[ARG_PROFILE] ? args[ARG_PROFILE] : args[ARG_DEBUG]), more);
		FreeArgs(rda);
		return rc;
	}
	if (more && !(args[ARG_BENCH] && !rt_strcasecmp(more[0], "tx") && (!more[1] || !more[2]))) {
		put("Riptide: unexpected argument (Riptide HELP lists the commands)\n");
		FreeArgs(rda);
		return 10;
	}
	if (args[ARG_DEBUG])
		rt_log_level = (int)rt_strtoul((char *)args[ARG_DEBUG], NULL, 10);
	if (args[ARG_CONFIG])
		config = (const char *)args[ARG_CONFIG];
	if (args[ARG_BENCH]) {
		if (amiga_os_init() < 0) {
			put("Riptide: cannot initialise (timer.device or signals)\n");
			rc = 20;
		} else {
			rc = more ? amiga_bench_tx(more[1] ? rt_strtoul(more[1], NULL, 0) : 0) : amiga_bench();
			amiga_os_fini();
		}
		FreeArgs(rda);
		return rc;
	}
	if (amiga_libs_present()) {
		char who[256];

		put("A TCP/IP stack is already running:\n");
		amiga_libs_describe(who, sizeof(who));
		put(who);
		put("Quit it first (for Riptide: Riptide QUIT). Disable any emulator\n"
		    "bsdsocket emulation, and remove other stacks' LIBS:bsdsocket.library,\n"
		    "which loads automatically when a program opens it.\n");
		FreeArgs(rda);
		return 20;
	}
	if (args[ARG_SELFTEST]) {
		amiga_virtual_clock = 1;
		if (amiga_os_init() < 0) {
			put("Riptide: cannot initialise\n");
			rc = 20;
		} else {
			rc = amiga_selftest();
			amiga_os_fini();
		}
		FreeArgs(rda);
		return rc;
	}
	if (amiga_os_init() < 0) {
		put("Riptide: cannot initialise (timer.device or signals)\n");
		FreeArgs(rda);
		return 20;
	}
	if (amiga_stack_start(config, 0) < 0) {
		amiga_log_flush();
		amiga_libs_remove();
		amiga_stack_stop();
		amiga_os_fini();
		FreeArgs(rda);
		return 20;
	}
	amiga_stack_loop();
	amiga_stack_stop();
	amiga_os_fini();
	FreeArgs(rda);
	return rc;
}

#if defined(__VBCC__)
/* vbcc's startup code opens dos.library and handles Workbench starts. */
int main(void)
{
	return riptide_main();
}
#else
struct ExecBase *SysBase;
struct DosLibrary *DOSBase;

long amiga_main(char *argstr, long arglen)
{
	struct Process *me = (struct Process *)FindTask(NULL);
	int rc;

	(void)argstr;
	(void)arglen;
	if (!me->pr_CLI) {
		/* Workbench start: reply the startup message and leave */
		struct Message *wbmsg;
		WaitPort(&me->pr_MsgPort);
		wbmsg = GetMsg(&me->pr_MsgPort);
		Forbid();
		ReplyMsg(wbmsg);
		return 20;
	}
	DOSBase = (struct DosLibrary *)OpenLibrary((CONST_STRPTR)"dos.library", 37);
	if (!DOSBase)
		return 20;
	rc = riptide_main();
	CloseLibrary((struct Library *)DOSBase);
	return rc;
}
#endif
