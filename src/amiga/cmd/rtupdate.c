/*
 * Riptide - rtupdate: check and install a Riptide release archive.
 *
 *   rtupdate [CHECK]
 *   rtupdate INSTALL [DIR=T:Riptide-download] [TO=...] [CHECKONLY] [NOINSTALL]
 *   rtupdate FILE=RAM:riptide-0.44.lha [SUMS=...] [SIG=...] [TO=T:Riptide-update]
 *            [CHECKONLY] [NOINSTALL] [NOSIG]
 *
 * With FILE: the release's SHA256SUMS (next to the archive unless SUMS=)
 * must carry an Ed25519 signature (SHA256SUMS.sig, 64 bytes) by the
 * release key built into Riptide, and list the archive's SHA-256. Then
 * the archive is unpacked with Riptide's own LHA reader into TO and its
 * Install_Riptide runs at the Novice level, the installer's upgrade path
 * (riptide.conf kept). A build without a release key refuses unless
 * NOSIG is given, and says so loudly.
 *
 * CHECK asks GitHub for the latest release over HTTPS (AmiSSL 5.1 or
 * later, rt_https.c) and says whether it is newer: rc 0 up to date, 5 a
 * newer one is out. INSTALL downloads its riptide-X.lha, SHA256SUMS and
 * SHA256SUMS.sig into DIR and goes on as with FILE. The download is
 * trusted for nothing: the signature and checksum decide, as for a file
 * fetched by hand. URL= asks another server the same question (a mirror,
 * or tests/amiga/run_fsuae_rtupdate_https.sh). Without AmiSSL it says
 * where to download by hand.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "cmdlib.h"
#include "rt/rt_version.h"
#include "../../apps/update/update.h"
#include "rt_https.h"

#define RELEASES "https://github.com/farsonic/riptide/releases/latest"
#define API_LATEST "https://api.github.com/repos/farsonic/riptide/releases/latest"
#define MAX_JSON   (256 * 1024)
#define MAX_LHA    (16 * 1024 * 1024)

#if defined(__VBCC__)
size_t __stack = HTTPS_STACK;   /* vbcc's start-up swaps to it (OpenSSL) */
#endif

/* Buffers are static: a Shell gives commands 4 KB of stack. */
static BPTR arc_fh;

static s32 f_read(void *ctx, u32 off, void *buf, u32 len)
{
	LONG n;

	if (Seek(arc_fh, (LONG)off, OFFSET_BEGINNING) < 0)
		return -1;
	n = Read(arc_fh, buf, (LONG)len);
	return n < 0 ? -1 : (s32)n;
}

/* a whole small file into memory (SHA256SUMS, its signature) */
static char *load(const char *path, u32 max, u32 *len)
{
	BPTR f = Open((CONST_STRPTR)path, MODE_OLDFILE);
	char *b;
	LONG n;

	if (!f)
		return NULL;
	b = AllocVec(max + 1, MEMF_ANY | MEMF_CLEAR);
	if (!b) {
		Close(f);
		return NULL;
	}
	n = Read(f, b, (LONG)max);
	Close(f);
	if (n < 0) {
		FreeVec(b);
		return NULL;
	}
	*len = (u32)n;
	return b;
}

/* the directory part of path ("RAM:x/y.lha" -> "RAM:x/") into out */
static void dir_of(const char *path, char *out, u32 n)
{
	const char *e = path + strlen(path);

	while (e > path && e[-1] != '/' && e[-1] != ':')
		e--;
	if ((u32)(e - path) >= n)
		e = path + n - 1;
	memcpy(out, path, (u32)(e - path));
	out[e - path] = 0;
}

static const char *base_of(const char *path)
{
	const char *e = path + strlen(path);

	while (e > path && e[-1] != '/' && e[-1] != ':')
		e--;
	return e;
}

static int key_set(void)
{
	int i;

	for (i = 0; i < 32; i++)
		if (up_release_key[i])
			return 1;
	return 0;
}

static int hash_file(u8 h[32])
{
	struct up_sha256 s;
	u8 *buf = AllocVec(16384, MEMF_ANY);
	LONG n;

	if (!buf)
		return -1;
	up_sha256_init(&s);
	Seek(arc_fh, 0, OFFSET_BEGINNING);
	while ((n = Read(arc_fh, buf, 16384)) > 0) {
		up_sha256_update(&s, buf, (u32)n);
		if (cl_break()) {
			FreeVec(buf);
			return -1;
		}
	}
	FreeVec(buf);
	if (n < 0)
		return -1;
	up_sha256_final(&s, h);
	return 0;
}

/* every directory of path (relative to TO) */
static void make_dirs(const char *to, const char *rel)
{
	static char p[512];
	u32 i, n = (u32)strlen(to);

	if (n + strlen(rel) + 2 > sizeof(p))
		return;
	strcpy(p, to);
	if (n && p[n - 1] != ':' && p[n - 1] != '/')
		p[n++] = '/';
	for (i = 0; rel[i]; i++) {
		if (rel[i] == '/') {
			BPTR l;
			p[n] = 0;
			l = CreateDir((CONST_STRPTR)p);
			if (l)
				UnLock(l);
		}
		p[n++] = rel[i];
	}
}

static BPTR out_fh;

static int f_out(void *ctx, const u8 *p, u32 n)
{
	return Write(out_fh, (APTR)p, (LONG)n) == (LONG)n ? 0 : -1;
}

static int unpack(const char *to)
{
	struct up_io io;
	struct up_lha_entry e;
	void *work = AllocVec(UP_LHA_WORK, MEMF_ANY);
	u32 off = 0, files = 0;
	int r;

	if (!work) {
		cl_error("not enough memory (%lu bytes)", (unsigned long)UP_LHA_WORK);
		return -1;
	}
	{
		BPTR l = CreateDir((CONST_STRPTR)to);
		if (l)
			UnLock(l);
	}
	io.ctx = NULL;
	io.read = f_read;
	while ((r = up_lha_next(&io, &off, &e)) == 1) {
		static char path[512];
		const char *why;
		u32 n = (u32)strlen(to);
		if (!e.name[0])
			continue;
		if (n + strlen(e.name) + 2 > sizeof(path)) {
			r = -1;
			break;
		}
		strcpy(path, to);
		if (n && path[n - 1] != ':' && path[n - 1] != '/')
			strcat(path, "/");
		strcat(path, e.name);
		make_dirs(to, e.name);
		if (e.dir) {
			BPTR l = CreateDir((CONST_STRPTR)path);
			if (l)
				UnLock(l);
			continue;
		}
		out_fh = Open((CONST_STRPTR)path, MODE_NEWFILE);
		if (!out_fh) {
			cl_error("cannot write %s", path);
			r = -1;
			break;
		}
		r = up_lha_extract(&io, &e, work, f_out, NULL, &why);
		Close(out_fh);
		if (r < 0) {
			cl_error("%s: %s", e.name, why ? why : "broken");
			break;
		}
		files++;
		if (cl_break()) {
			r = -1;
			break;
		}
	}
	FreeVec(work);
	if (r < 0) {
		cl_error("the archive is broken; nothing installed");
		return -1;
	}
	cl_printf("Unpacked %lu files into %s\n", (unsigned long)files, to);
	return 0;
}

/* ---- asking GitHub (on the big stack) ---- */

static struct {
	const char *api, *dir;
	int install;
	char lha[300];                   /* the downloaded archive (INSTALL) */
} on;
static char *mem;
static u32 mem_n;
static BPTR dl_fh;

static int mem_out(void *ctx, const u8 *p, u32 n)
{
	(void)ctx;
	if (n > MAX_JSON - mem_n)
		return -1;
	memcpy(mem + mem_n, p, n);
	mem_n += n;
	return 0;
}

static int file_out(void *ctx, const u8 *p, u32 n)
{
	(void)ctx;
	return Write(dl_fh, (APTR)p, (LONG)n) == (LONG)n ? 0 : -1;
}

/* the asset NAME of the release JSON into DIR */
static int download(const char *name, u32 max)
{
	static char url[1024], path[300];
	int r;

	if (up_json_asset(mem, mem_n, name, url, sizeof(url)) < 0) {
		cl_error("the release has no %s", name);
		return -1;
	}
	rt_snprintf(path, sizeof(path), "%s%s%s", on.dir,
	            on.dir[0] && on.dir[strlen(on.dir) - 1] != ':' && on.dir[strlen(on.dir) - 1] != '/' ? "/" : "", name);
	dl_fh = Open((CONST_STRPTR)path, MODE_NEWFILE);
	if (!dl_fh) {
		cl_error("cannot write %s", path);
		return -1;
	}
	cl_printf("Downloading %s...\n", name);
	cl_flush();
	r = https_get(url, "application/octet-stream", max, file_out, NULL);
	Close(dl_fh);
	dl_fh = 0;
	if (r < 0) {
		DeleteFile((CONST_STRPTR)path);
		return -1;
	}
	if (!strncmp(name, "riptide-", 8))
		strcpy(on.lha, path);
	return 0;
}

static LONG online(LONG unused)
{
	static char tag[48], name[64];
	const char *ver;
	int r;
	LONG rc = 20;

	(void)unused;
	r = https_open();
	if (r == -1) {
		cl_printf("This is Riptide %s.\n", RIPTIDE_VERSION_STRING);
		cl_printf("Asking GitHub needs AmiSSL 5.1 or later (Aminet util/libs/AmiSSL-*-OS3.lha),\n"
		          "which isn't installed. Download riptide-X.lha, SHA256SUMS and SHA256SUMS.sig\n"
		          "from\n  %s\n"
		          "into one drawer and run: rtupdate FILE=<drawer>/riptide-X.lha\n", RELEASES);
		return 5;
	}
	if (r < 0)
		return 20;
	mem = AllocVec(MAX_JSON + 1, MEMF_ANY);
	if (!mem) {
		cl_error("not enough memory");
		goto out;
	}
	mem_n = 0;
	cl_printf("Asking %s (%s)...\n", !strcmp(on.api, API_LATEST) ? "GitHub" : on.api, https_which());
	cl_flush();
	if (https_get(on.api, "application/vnd.github+json", MAX_JSON, mem_out, NULL) < 0)
		goto out;
	mem[mem_n] = 0;
	if (up_json_string(mem, mem_n, "tag_name", tag, sizeof(tag)) <= 0) {
		cl_error("the answer has no release in it");
		goto out;
	}
	ver = tag[0] == 'v' || tag[0] == 'V' ? tag + 1 : tag;
	if (!up_version_newer(ver, RIPTIDE_VERSION_STRING)) {
		cl_printf("Riptide %s is up to date (the latest release is %s).\n", RIPTIDE_VERSION_STRING, ver);
		rc = 0;
		goto out;
	}
	cl_printf("Riptide %s is out; this is %s.\n", ver, RIPTIDE_VERSION_STRING);
	if (!on.install) {
		cl_printf("\"rtupdate INSTALL\" downloads, checks and installs it.\n");
		rc = 5;
		goto out;
	}
	{
		/* DIR, made if it isn't there */
		BPTR l = Lock((CONST_STRPTR)on.dir, ACCESS_READ);
		if (!l)
			l = CreateDir((CONST_STRPTR)on.dir);
		if (!l) {
			cl_error("cannot make %s", on.dir);
			goto out;
		}
		UnLock(l);
	}
	rt_snprintf(name, sizeof(name), "riptide-%s.lha", ver);
	if (download("SHA256SUMS", 16384) < 0 || download("SHA256SUMS.sig", 128) < 0 || download(name, MAX_LHA) < 0)
		goto out;
	rc = 0;
out:
	if (mem)
		FreeVec(mem);
	mem = NULL;
	https_close();
	return rc;
}

static int rtupdate_main(int argc, char **argv)
{
	const char *file = NULL, *sums_path = NULL, *sig_path = NULL, *to = "T:Riptide-update";
	int check = 0, install = 0, checkonly = 0, noinstall = 0, nosig = 0, i;
	static char dir[256], p1[300], p2[300], tag[48], line[400];
	char *sums = NULL, *sig = NULL;
	u32 sums_len = 0, sig_len = 0;
	u8 want[32], got[32];
	int rc = 20;

	for (i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (cl_match(a, "FILE") && i + 1 < argc)
			file = argv[++i];
		else if (!strncmp(a, "FILE=", 5) || !strncmp(a, "file=", 5))
			file = a + 5;
		else if (!strncmp(a, "SUMS=", 5) || !strncmp(a, "sums=", 5))
			sums_path = a + 5;
		else if (!strncmp(a, "SIG=", 4) || !strncmp(a, "sig=", 4))
			sig_path = a + 4;
		else if (!strncmp(a, "TO=", 3) || !strncmp(a, "to=", 3))
			to = a + 3;
		else if (!strncmp(a, "DIR=", 4) || !strncmp(a, "dir=", 4))
			on.dir = a + 4;
		else if (!strncmp(a, "URL=", 4) || !strncmp(a, "url=", 4))
			on.api = a + 4;
		else if (cl_match(a, "INSTALL"))
			install = 1;
		else if (cl_match(a, "CHECK"))
			check = 1;
		else if (cl_match(a, "CHECKONLY"))
			checkonly = 1;
		else if (cl_match(a, "NOINSTALL"))
			noinstall = 1;
		else if (cl_match(a, "NOSIG"))
			nosig = 1;
		else if (!file && a[0] != '-' && !strchr(a, '='))
			file = a;
		else {
			cl_puts("Usage: rtupdate [CHECK] [URL=U]\n"
			        "       rtupdate INSTALL [DIR=D] [TO=DIR] [CHECKONLY] [NOINSTALL] [URL=U]\n"
			        "       rtupdate FILE=riptide-X.lha [SUMS=F] [SIG=F] [TO=DIR] [CHECKONLY] [NOINSTALL] "
			        "[NOSIG]\n");
			return 10;
		}
	}
	if (file && (check || install)) {
		cl_error("FILE= checks a file you have; CHECK and INSTALL ask GitHub. Not both.");
		return 10;
	}
	if (!file) {
		LONG r;
		if (!on.api)
			on.api = API_LATEST;
		if (!on.dir)
			on.dir = "T:Riptide-download";
		on.install = install;
		r = https_run(online, 0);
		if (!install || r || !on.lha[0])
			return (int)r;
		file = on.lha;
		nosig = 0;                   /* a download is never taken on its checksum alone */
	}
	arc_fh = Open((CONST_STRPTR)file, MODE_OLDFILE);
	if (!arc_fh) {
		cl_error("cannot open %s", file);
		return 20;
	}
	dir_of(file, dir, sizeof(dir));
	if (!sums_path) {
		rt_snprintf(p1, sizeof(p1), "%sSHA256SUMS", dir);
		sums_path = p1;
	}
	if (!sig_path) {
		rt_snprintf(p2, sizeof(p2), "%s.sig", sums_path);
		sig_path = p2;
	}
	sums = load(sums_path, 16384, &sums_len);
	if (!sums) {
		cl_error("cannot read %s (download it with the archive)", sums_path);
		goto out;
	}
	/* 1. the signature over SHA256SUMS */
	if (!key_set()) {
		if (!nosig) {
			cl_error("this Riptide has no release key built in, so the download's\n"
			         "signature can't be checked. NOSIG installs anyway on the checksum alone.");
			goto out;
		}
		cl_printf("WARNING: no release key; checking the checksum only.\n");
	} else {
		sig = load(sig_path, 128, &sig_len);
		if (!sig || sig_len != 64) {
			cl_error("%s is missing or not 64 bytes; NOT installing", sig_path);
			goto out;
		}
		cl_printf("Checking the signature (this takes a little while on a slow CPU)...\n");
		cl_flush();
		if (up_ed25519_verify((const u8 *)sig, sums, sums_len, up_release_key) < 0) {
			cl_error("SHA256SUMS is NOT signed by the Riptide release key; NOT installing");
			goto out;
		}
		cl_printf("Signature good.\n");
	}
	/* 2. the archive's checksum */
	if (up_sums_find(sums, sums_len, base_of(file), want) < 0) {
		cl_error("%s is not listed in %s", base_of(file), sums_path);
		goto out;
	}
	if (hash_file(got) < 0 || memcmp(want, got, 32)) {
		cl_error("%s does not match its SHA-256 in SHA256SUMS (a broken download?); "
		         "NOT installing", base_of(file));
		goto out;
	}
	cl_printf("Checksum good: %s\n", base_of(file));
	{
		/* riptide-0.44.lha -> 0.44 */
		const char *b = base_of(file), *v = strchr(b, '-');
		u32 n = 0;
		if (v) {
			v++;
			while (v[n] && strncmp(v + n, ".lha", 4) && n + 1 < sizeof(tag))
				n++;
			memcpy(tag, v, n);
		}
		tag[n] = 0;
		if (tag[0] && !up_version_newer(tag, RIPTIDE_VERSION_STRING))
			cl_printf("Note: %s is not newer than the running %s.\n", tag, RIPTIDE_VERSION_STRING);
	}
	if (checkonly) {
		rc = 0;
		goto out;
	}
	/* 3. unpack, 4. install */
	if (unpack(to) < 0)
		goto out;
	Close(arc_fh);
	arc_fh = 0;
	if (noinstall) {
		cl_printf("Not installing (NOINSTALL): run %s/Riptide/Install_Riptide when you're ready.\n", to);
		rc = 0;
		goto out;
	}
	{
		struct TagItem tags[1];
		LONG r;
		rt_snprintf(line, sizeof(line), "Installer SCRIPT \"%s%sRiptide/Install_Riptide\" APPNAME Riptide "
		            "MINUSER NOVICE DEFUSER NOVICE", to,
		            to[0] && to[strlen(to) - 1] != ':' && to[strlen(to) - 1] != '/' ? "/" : "");
		cl_printf("Running the installer (it keeps your riptide.conf)...\n");
		cl_flush();
		tags[0].ti_Tag = TAG_END;
		tags[0].ti_Data = 0;
		r = SystemTagList((CONST_STRPTR)line, tags);
		if (r != 0) {
			cl_error("the installer did not finish (%ld). The files are in %s.", (long)r, to);
			goto out;
		}
	}
	cl_printf("Installed. The running Riptide keeps the old code until it stops:\n"
	          "quit the network programs and run \"Riptide QUIT\" then \"Run Riptide\",\n"
	          "or reboot.\n");
	rc = 0;
out:
	if (arc_fh)
		Close(arc_fh);
	if (sums)
		FreeVec(sums);
	if (sig)
		FreeVec(sig);
	return rc;
}

CL_MAIN(rtupdate_main, "rtupdate")
