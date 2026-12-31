/*
 * Riptide - stackbench: the Amiga half of the stack comparison kit
 * (tools/stackbench). The kit boots the Amiga once per TCP/IP stack: a
 * block at the top of S:User-Startup runs StackBench:run, which starts
 * the next stack, measures it (netbench, udpblast, stackprobe), sends the
 * results to the PC (stackbench-peer.py) and reboots. This program does
 * the parts AmigaDOS scripts cannot:
 *
 *   stackbench INSTALL [REBOOT]   from the kit drawer: put the block into
 *                                 S:User-Startup (old one kept as
 *                                 S:User-Startup.stackbench), start at the
 *                                 first stack
 *   stackbench UNINSTALL          take the block out, forget the state
 *   stackbench NEXT               which stack this boot: writes T:sb-next
 *                                 (an Execute line) and counts on; Ctrl-C
 *                                 in its 5 s wait stops the whole run
 *   stackbench HELLO PEER STACK   tell the PC which stack runs now
 *   stackbench SEND PEER DIR STACK  send every file in DIR to the PC
 *   stackbench PING PEER          ask the PC to ping this Amiga (idle)
 *   stackbench END PEER           after the last stack (only then): the PC
 *                                 writes the report
 *   stackbench REBOOT             ColdReboot() after 2 s
 *
 * The state is a number in ENVARC:StackBench/step, counted on before a
 * stack starts, so a stack that hangs the machine is skipped after a
 * reset. The PC talks on TCP port 7900 (also the netbench port here); its replies
 * are one line, "OK ..." or "ERR ...". Only bsdsocket.library version 3
 * calls, so it works with AmiTCP 3.0 as well.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "cmd/cmdlib.h"
#include "gen/bsdsocket_calls.h"

#define SB_PORT   7900
#define SB_STATE  "ENVARC:StackBench/step"
#define SB_STATE2 "ENV:StackBench/step"
#define SB_LIST   "StackBench:stacks.list"
#define SB_US     "S:User-Startup"
#define SB_BEGIN  "; BEGIN StackBench (stackbench UNINSTALL takes this out)\n"
#define SB_END    "; END StackBench\n"
#define SB_CHUNK  8192

/* the Amiga build's tiny libc has no strstr() */
static char *sb_strstr(const char *h, const char *n)
{
	u32 l = (u32)strlen(n);

	for (; *h; h++)
		if (!strncmp(h, n, l))
			return (char *)h;
	return NULL;
}

static int sb_has(const char *s, int c)
{
	for (; *s; s++)
		if (*s == c)
			return 1;
	return 0;
}

static void usage(void)
{
	cl_puts("Usage: stackbench INSTALL [REBOOT] | UNINSTALL | NEXT | REBOOT\n"
	        "       stackbench HELLO PEER STACK | SEND PEER DIR STACK | PING PEER | END PEER\n");
}

/* ---- files ---- */

/* a whole file in a new AllocVec buffer (0-terminated); NULL if missing */
static char *read_file(const char *name, u32 *len)
{
	BPTR fh = Open((CONST_STRPTR)name, MODE_OLDFILE);
	LONG size;
	char *b;

	*len = 0;
	if (!fh)
		return NULL;
	Seek(fh, 0, OFFSET_END);
	size = Seek(fh, 0, OFFSET_BEGINNING);
	if (size < 0 || size > (1L << 20)) {
		Close(fh);
		return NULL;
	}
	b = AllocVec((u32)size + 1, MEMF_ANY);
	if (b && Read(fh, b, size) != size) {
		FreeVec(b);
		b = NULL;
	}
	Close(fh);
	if (b) {
		b[size] = 0;
		*len = (u32)size;
	}
	return b;
}

static int write_file(const char *name, const char *a, u32 alen, const char *b, u32 blen)
{
	BPTR fh = Open((CONST_STRPTR)name, MODE_NEWFILE);
	int ok;

	if (!fh)
		return -1;
	ok = (!alen || Write(fh, (APTR)a, (LONG)alen) == (LONG)alen) &&
	     (!blen || Write(fh, (APTR)b, (LONG)blen) == (LONG)blen);
	Close(fh);
	return ok ? 0 : -1;
}

static int read_step(void)
{
	u32 len, v = 0;
	char *s = read_file(SB_STATE, &len), *p;

	if (!s)
		return -1;
	for (p = s; *p >= '0' && *p <= '9' && v < 1000; p++)
		v = v * 10 + (u32)(*p - '0');
	FreeVec(s);
	return (int)v;
}

static void save_step(int n)
{
	char b[12];
	BPTR l;

	rt_snprintf(b, sizeof(b), "%d\n", n);
	if ((l = Lock((CONST_STRPTR)"ENVARC:StackBench", ACCESS_READ)) != 0)
		UnLock(l);
	else if ((l = CreateDir((CONST_STRPTR)"ENVARC:StackBench")) != 0)
		UnLock(l);
	if ((l = Lock((CONST_STRPTR)"ENV:StackBench", ACCESS_READ)) != 0)
		UnLock(l);
	else if ((l = CreateDir((CONST_STRPTR)"ENV:StackBench")) != 0)
		UnLock(l);
	write_file(SB_STATE, b, (u32)strlen(b), NULL, 0);
	write_file(SB_STATE2, b, (u32)strlen(b), NULL, 0);
}

/* the User-Startup text without our block (a new buffer) */
static char *strip_block(const char *us, u32 len, u32 *out)
{
	char *r = AllocVec(len + 1, MEMF_ANY), *b, *e;
	u32 n;

	if (!r)
		return NULL;
	memcpy(r, us, len);
	r[len] = 0;
	n = len;
	b = sb_strstr(r, "; BEGIN StackBench");
	if (b) {
		e = sb_strstr(b, SB_END);
		e = e ? e + strlen(SB_END) : r + n;
		memmove(b, e, (u32)(r + n - e) + 1);
		n -= (u32)(e - b);
	}
	*out = n;
	return r;
}

static int do_install(int reboot)
{
	char *path = AllocVec(512, MEMF_ANY), *block, *us = NULL, *rest = NULL;
	BPTR here, l;
	u32 len = 0, rlen = 0;
	int r = CL_FAIL;

	block = AllocVec(1024, MEMF_ANY);
	if (!path || !block)
		goto out;
	/* the kit's drawer: the current directory (IconX and the Shell both
	 * set it to the drawer the Install icon is in) */
	here = Lock((CONST_STRPTR)"", ACCESS_READ);
	if (!here || !NameFromLock(here, (STRPTR)path, 512)) {
		if (here)
			UnLock(here);
		cl_error("cannot tell which drawer this is");
		goto out;
	}
	UnLock(here);
	if (sb_has(path, '"')) {
		cl_error("the kit's path has a \" in it: move the drawer");
		goto out;
	}
	l = Lock((CONST_STRPTR)"stacks.list", ACCESS_READ);
	if (!l) {
		cl_error("no stacks.list here: run INSTALL from the StackBench drawer");
		goto out;
	}
	UnLock(l);
	if ((l = Lock((CONST_STRPTR)"LIBS:bsdsocket.library", ACCESS_READ)) != 0) {
		UnLock(l);
		cl_puts("stackbench: note: LIBS:bsdsocket.library is there (Roadshow installed?). AmiTCP and\n"
		        "  Miami may refuse to start while it is; the others do not mind.\n");
	}
	rt_snprintf(block, 1024, SB_BEGIN "If EXISTS " SB_STATE "\n  Assign StackBench: \"%s\"\n"
	        "  Execute StackBench:run\nEndIf\n" SB_END, path);
	us = read_file(SB_US, &len);
	if (us) {
		/* keep the user's own file once, before the first change */
		if ((l = Lock((CONST_STRPTR)SB_US ".stackbench", ACCESS_READ)) != 0)
			UnLock(l);
		else if (!sb_strstr(us, "; BEGIN StackBench") &&
		         write_file(SB_US ".stackbench", us, len, NULL, 0) < 0) {
			cl_error("cannot save a copy of " SB_US);
			goto out;
		}
		rest = strip_block(us, len, &rlen);
		if (!rest)
			goto out;
	}
	if (write_file(SB_US, block, (u32)strlen(block), rest, rlen) < 0) {
		cl_error("cannot write " SB_US);
		goto out;
	}
	save_step(0);
	cl_printf("stackbench: installed in %s (kit: %s)\n", SB_US, path);
	r = CL_OK;
	if (reboot) {
		cl_puts("stackbench: rebooting in 5 s to start the first stack (Ctrl-C: not now)\n");
		cl_flush();
		Delay(250);
		if (cl_break())
			goto out;
		ColdReboot();
	}
out:
	if (path)
		FreeVec(path);
	if (block)
		FreeVec(block);
	if (us)
		FreeVec(us);
	if (rest)
		FreeVec(rest);
	return r;
}

static int do_uninstall(void)
{
	u32 len, rlen;
	char *us = read_file(SB_US, &len), *rest;

	DeleteFile((CONST_STRPTR)SB_STATE);
	DeleteFile((CONST_STRPTR)SB_STATE2);
	if (!us)
		return CL_OK;
	rest = strip_block(us, len, &rlen);
	FreeVec(us);
	if (!rest)
		return CL_FAIL;
	if (rlen != len && write_file(SB_US, rest, rlen, NULL, 0) < 0) {
		FreeVec(rest);
		cl_error("cannot write " SB_US);
		return CL_FAIL;
	}
	FreeVec(rest);
	cl_puts("stackbench: uninstalled; the next boot is a normal one\n");
	return CL_OK;
}

/* NEXT: the step-th name of stacks.list, or the end */
/* the step-th name of stacks.list into name (empty past the end); the
 * number of stacks, or -1 without a list */
static int list_pick(int step, char *name, u32 size)
{
	u32 len;
	char *list = read_file(SB_LIST, &len), *p, *e;
	int i, count = 0;

	name[0] = 0;
	if (!list) {
		cl_error("cannot read " SB_LIST);
		return -1;
	}
	for (p = list; *p; p = *e ? e + 1 : e) {
		u32 n;
		for (e = p; *e && *e != '\n'; e++)
			;
		while (p < e && (*p == ' ' || *p == '\t'))
			p++;
		n = (u32)(e - p);
		while (n && (p[n - 1] == ' ' || p[n - 1] == '\t' || p[n - 1] == '\r'))
			n--;
		if (!n || *p == '#' || n >= size)
			continue;
		if (count++ == step) {
			memcpy(name, p, n);
			name[n] = 0;
		}
	}
	FreeVec(list);
	/* stack names become paths: letters, digits, - and _ only */
	for (i = 0; name[i]; i++)
		if (!((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= 'A' && name[i] <= 'Z') ||
		      (name[i] >= '0' && name[i] <= '9') || name[i] == '-' || name[i] == '_'))
			name[0] = 0;
	return count;
}

static int do_next(void)
{
	char line[160], name[40];
	int step = read_step(), count, s;

	if (step < 0)
		step = 0;
	count = list_pick(step, name, sizeof(name));
	if (count < 0)
		return CL_FAIL;
	if (name[0])
		cl_printf("stackbench: stack %d of %d: %s. Ctrl-C in the next 5 s stops the run.\n",
		          step + 1, count, name);
	else
		cl_printf("stackbench: all %d stacks done; this boot goes on as normal\n", count);
	cl_flush();
	for (s = 0; s < 10; s++) {
		Delay(25);
		if (cl_break()) {
			do_uninstall();
			write_file("T:sb-next", "Echo \"stackbench: stopped\"\n", 27, NULL, 0);
			return CL_WARN;
		}
	}
	if (name[0]) {
		save_step(step + 1);
		rt_snprintf(line, sizeof(line), "Execute StackBench:stacks/%s/bench\n", name);
	} else
		rt_snprintf(line, sizeof(line), "Execute StackBench:done\n");
	if (write_file("T:sb-next", line, (u32)strlen(line), NULL, 0) < 0) {
		cl_error("cannot write T:sb-next");
		return CL_FAIL;
	}
	return CL_OK;
}

/* ---- the PC ---- */

static int peer_connect(const char *peer)
{
	struct rt_sockaddr_in sa;
	u32 addr;
	int s;

	if (cl_parse_ip(peer, &addr) < 0) {
		cl_error("PEER must be an IPv4 address: %s", peer);
		return -1;
	}
	SocketBase = OpenLibrary((CONST_STRPTR)"bsdsocket.library", 3);
	if (!SocketBase) {
		cl_error("cannot open bsdsocket.library (is the stack running?)");
		return -1;
	}
	s = socket(RT_AF_INET, RT_SOCK_STREAM, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sin_len = sizeof(sa);
	sa.sin_family = RT_AF_INET;
	sa.sin_port = rt_htons(SB_PORT);
	sa.sin_addr = addr;
	if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		cl_error("cannot reach stackbench-peer on %s port %d", peer, SB_PORT);
		if (s >= 0)
			CloseSocket(s);
		return -1;
	}
	return s;
}

static void peer_close(int s)
{
	if (s >= 0)
		CloseSocket(s);
	if (SocketBase)
		CloseLibrary(SocketBase);
	SocketBase = NULL;
}

static int send_all(int s, const char *b, u32 n)
{
	while (n) {
		LONG k = send(s, (APTR)b, (LONG)(n > SB_CHUNK ? SB_CHUNK : n), 0);
		if (k <= 0)
			return -1;
		b += k;
		n -= (u32)k;
	}
	return 0;
}

/* the PC's one-line reply; 0 if it starts with OK */
static int reply(int s)
{
	char r[80];
	u32 n = 0;

	while (n < sizeof(r) - 1) {
		LONG k = recv(s, r + n, 1, 0);
		if (k <= 0)
			break;
		if (r[n] == '\n')
			break;
		n++;
	}
	r[n] = 0;
	if (strncmp(r, "OK", 2) == 0)
		return 0;
	cl_error("the PC said: %s", n ? r : "(nothing)");
	return -1;
}

/* one request line, its reply */
static int request(const char *peer, const char *line)
{
	int s = peer_connect(peer), r;

	if (s < 0)
		return CL_FAIL;
	r = send_all(s, line, (u32)strlen(line)) == 0 && reply(s) == 0 ? CL_OK : CL_FAIL;
	peer_close(s);
	return r;
}

static int name_ok(const char *n)
{
	if (!*n || strlen(n) > 60)
		return 0;
	for (; *n; n++)
		if (!((*n >= 'a' && *n <= 'z') || (*n >= 'A' && *n <= 'Z') || (*n >= '0' && *n <= '9') ||
		      *n == '-' || *n == '_' || *n == '.'))
			return 0;
	return 1;
}

static int do_send(const char *peer, const char *dir, const char *stack)
{
	struct FileInfoBlock *fib = AllocVec(sizeof(*fib), MEMF_ANY);
	char *path = AllocVec(300, MEMF_ANY), line[128];
	BPTR dl;
	int sent = 0, bad = 0;

	if (!fib || !path || !name_ok(stack))
		return CL_FAIL;
	dl = Lock((CONST_STRPTR)dir, ACCESS_READ);
	if (!dl || !Examine(dl, fib) || fib->fib_DirEntryType <= 0) {
		cl_error("cannot read the drawer %s", dir);
		if (dl)
			UnLock(dl);
		return CL_FAIL;
	}
	while (ExNext(dl, fib)) {
		u32 len;
		char *data;
		int s;
		u32 dl2 = (u32)strlen(dir);

		if (fib->fib_DirEntryType > 0 || !name_ok(fib->fib_FileName))
			continue;
		if (dl2 + strlen(fib->fib_FileName) + 2 > 300)
			continue;
		rt_snprintf(path, 300, "%s%s%s", dir, dl2 && dir[dl2 - 1] != ':' && dir[dl2 - 1] != '/' ? "/" : "",
		            fib->fib_FileName);
		data = read_file(path, &len);
		if (!data) {
			bad++;
			continue;
		}
		rt_snprintf(line, sizeof(line), "F %s/%s %lu\n", stack, fib->fib_FileName, (unsigned long)len);
		s = peer_connect(peer);
		if (s >= 0 && send_all(s, line, (u32)strlen(line)) == 0 && send_all(s, data, len) == 0 && reply(s) == 0)
			sent++;
		else
			bad++;
		peer_close(s);
		FreeVec(data);
		if (s < 0)
			break;      /* the PC is not there: the files stay here */
	}
	UnLock(dl);
	FreeVec(fib);
	FreeVec(path);
	cl_printf("stackbench: sent %d files of %s%s\n", sent, stack, bad ? " (some not)" : "");
	return bad ? CL_WARN : CL_OK;
}

static int stackbench_main(int argc, char **argv)
{
	const char *c = argc > 1 ? argv[1] : "";
	char line[96];

	if (cl_streq_nocase(c, "INSTALL") && argc <= 3)
		return do_install(argc == 3 && cl_streq_nocase(argv[2], "REBOOT"));
	if (cl_streq_nocase(c, "UNINSTALL") && argc == 2)
		return do_uninstall();
	if (cl_streq_nocase(c, "NEXT") && argc == 2)
		return do_next();
	if (cl_streq_nocase(c, "REBOOT") && argc == 2) {
		cl_puts("stackbench: rebooting\n");
		cl_flush();
		Delay(100);
		ColdReboot();
		return CL_OK;
	}
	if (cl_streq_nocase(c, "HELLO") && argc == 4 && name_ok(argv[3])) {
		rt_snprintf(line, sizeof(line), "H %s\n", argv[3]);
		return request(argv[2], line);
	}
	if (cl_streq_nocase(c, "SEND") && argc == 5)
		return do_send(argv[2], argv[3], argv[4]);
	if (cl_streq_nocase(c, "PING") && argc == 3)
		return request(argv[2], "P\n");
	if (cl_streq_nocase(c, "END") && argc == 3) {
		/* NEXT counted on before this stack: the last one sees step == count */
		char name[40];
		int count = list_pick(0, name, sizeof(name)), step = read_step();
		if (count < 0 || step < count)
			return CL_OK;
		return request(argv[2], "E\n");
	}
	usage();
	return CL_ERROR;
}

CL_MAIN(stackbench_main, "stackbench")
