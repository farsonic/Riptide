/*
 * Riptide - the plan for driving every field of RiptidePrefs from the
 * keyboard (tests/amiga/run_fsuae_prefs_fields.sh):
 *
 *   prefs_guiplan BASE.conf PLAN EXPECTED.conf [dhcp]
 *
 * reads BASE.conf as RiptidePrefs does, then goes through rp_fields[] in
 * page order and makes one change per field, as a key press would: a
 * check box toggled, a cycle gadget one step on, a string or number
 * replaced by a value of its own. Fields the base disables (DHCP, NTP)
 * are left out; with "dhcp" only those that need DHCP are changed. A
 * change rp_validate() refuses is taken back and reported. PLAN gets one
 * line per action:
 *   page N          N times "next page" from the Interface page
 *   key K check|cycle LABEL
 *   key K text VALUE|LABEL
 * and EXPECTED.conf the file the editor must write after Save.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/amiga/prefs/conf_edit.c"
#include "../src/amiga/prefs/prefs_fields.c"

void *rp_alloc(size_t n) { return malloc(n); }
void rp_free(void *p) { free(p); }

/* switches that disable other fields, and the ones the other GUI tests
 * already press (run_fsuae_prefs.sh: IPv4, NTP; run_fsuae_prefs_mui.sh:
 * Mode): pressed there, not here, so the rest of the page stays enabled */
static int elsewhere(const struct rp_field *f)
{
	return ((f->flags & FL_IF) && f->off == offsetof(struct rp_iface, dhcp)) ||
	       (!(f->flags & FL_IF) && (f->off == offsetof(struct rp_model, ipv4) ||
	                                f->off == offsetof(struct rp_model, ntp)));
}

static const char *str_value(const struct rp_field *f)
{
	size_t o = f->off;

	if (f->flags & FL_IF) {
		if (o == offsetof(struct rp_iface, ifname))  return "net0";
		if (o == offsetof(struct rp_iface, device))  return "a2065.device";
		if (o == offsetof(struct rp_iface, addr))    return "10.7.1.20";
		if (o == offsetof(struct rp_iface, netmask)) return "255.255.255.0";
		if (o == offsetof(struct rp_iface, gateway)) return "10.7.1.254";
		return NULL;
	}
	if (o == offsetof(struct rp_model, hostname))     return "amiga4000";
	if (o == offsetof(struct rp_model, domain))       return "example.org";
	if (o == offsetof(struct rp_model, dns))          return "10.7.1.53";
	if (o == offsetof(struct rp_model, dns) + RP_ADDR) return "2001:db8::53";
	if (o == offsetof(struct rp_model, dns) + 2 * RP_ADDR) return "9.9.9.9";
	if (o == offsetof(struct rp_model, ntp_servers))  return "time.example.org";
	if (o == offsetof(struct rp_model, timezone))     return "-05:30";
	if (o == offsetof(struct rp_model, ss) + RP_SS_BG_PROGRAMS * RP_SSLEN) return "AmiFTP";
	if (o == offsetof(struct rp_model, ss) + RP_SS_BG_PORTS * RP_SSLEN)    return "6881-6889";
	if (o == offsetof(struct rp_model, ss) + RP_SS_BG_LPORTS * RP_SSLEN)   return "8080";
	return NULL;
}

/* a number other than the field's own: the middle of its range (0 where
 * 0 is allowed), or the ones that must keep an order with another */
static long num_value(int fi, long cur)
{
	const struct rp_field *f = &rp_fields[fi];
	long v;

	if (f->off == offsetof(struct rp_model, sc) + RP_SC_PORT_LAST * sizeof(long))
		return 60000;
	if (f->off == offsetof(struct rp_model, sc) + RP_SC_PORT_FIRST * sizeof(long))
		return 50000;
	if (f->off == offsetof(struct rp_model, sc) + RP_SC_SYN_RTO_MAX * sizeof(long))
		return 4000;
	if ((f->flags & FL_IF) && f->off == offsetof(struct rp_iface, unit))
		return cur == 1 ? 2 : 1;
	if ((f->flags & FL_IF) && f->off == offsetof(struct rp_iface, mtu))
		return 1400;
	if ((f->flags & FL_IF) && f->off == offsetof(struct rp_iface, tcpwindow))
		return 8192;
	v = (f->flags & FL_ZERO) ? 0 : f->min + (f->max - f->min) / 2;
	if (v == cur)
		v = f->min + 1;
	return v;
}

int main(int argc, char **argv)
{
	static struct rp_conf c;
	FILE *in, *plan, *out;
	char *text, err[200], label[64], t[RP_LONG];
	long len, v;
	int fi, page, at = 0, dhcp = argc > 4 && !strcmp(argv[4], "dhcp"), bad = 0, n = 0;
	size_t tlen;

	if (argc < 4 || !(in = fopen(argv[1], "rb")))
		return 2;
	fseek(in, 0, SEEK_END);
	len = ftell(in);
	fseek(in, 0, SEEK_SET);
	text = malloc((size_t)len + 1);
	if (fread(text, 1, (size_t)len, in) != (size_t)len)
		return 2;
	fclose(in);
	memset(&c, 0, sizeof(c));
	if (rp_conf_load(&c, text, (size_t)len) < 0) {
		fprintf(stderr, "prefs_guiplan: %s not read\n", argv[1]);
		return 2;
	}
	free(text);
	rp_ifsel = 0;
	if (!(plan = fopen(argv[2], "w")))
		return 2;
	for (page = 0; page < P_COUNTERS; page++)
		for (fi = 0; fi < rp_nfields; fi++) {
			const struct rp_field *f = &rp_fields[fi];
			struct rp_model keep;
			if (f->page != page)
				continue;
			rp_flabel(fi, label, sizeof(label));
			if (elsewhere(f) || !rp_fkey(fi) || rp_fdisabled(&c.cur, fi) || (dhcp && !(f->flags & FL_DHCP))) {
				fprintf(stderr, "prefs_guiplan: not here: %s (%s)\n", label,
				        elsewhere(f) ? "another test" : !rp_fkey(fi) ? "no key" :
				        rp_fdisabled(&c.cur, fi) ? "disabled" : "not a DHCP field");
				continue;
			}
			keep = c.cur;
			rp_flabel(fi, label, sizeof(label));
			if (f->type == F_CHECK) {
				rp_fset(&c.cur, fi, !rp_fget(&c.cur, fi));
				rt_snprintf(t, sizeof(t), "check %s", label);
			} else if (f->type == F_CYCLE) {
				int a = rp_fcycle(&c.cur, fi) + 1;
				if (!f->cy[a])
					a = 0;
				rp_fset(&c.cur, fi, f->cyv[a]);
				rt_snprintf(t, sizeof(t), "cycle %s -> %s", label, f->cy[a]);
			} else {
				const char *s;
				char num[16];
				if (f->type == F_NUM) {
					v = num_value(fi, rp_fget(&c.cur, fi));
					rt_snprintf(num, sizeof(num), "%ld", v);
					s = num;
				} else if (!(s = str_value(f))) {
					fprintf(stderr, "prefs_guiplan: no test value for '%s'\n", label);
					bad++;
					continue;
				}
				if (rp_fparse(&c.cur, fi, s, err, sizeof(err)) < 0) {
					fprintf(stderr, "prefs_guiplan: '%s' = '%s' refused: %s\n", label, s, err);
					c.cur = keep;
					bad++;
					continue;
				}
				rt_snprintf(t, sizeof(t), "text %s|%s", s, label);
			}
			{
				int efi = -1;
				if (rp_validate(&c.cur, &efi, err, sizeof(err)) < 0) {
					fprintf(stderr, "prefs_guiplan: '%s' left out: %s\n", label, err);
					c.cur = keep;
					continue;
				}
			}
			if (page != at) {
				fprintf(plan, "page %d\n", page - at);
				at = page;
			}
			fprintf(plan, "key %c %s\n", rp_fkey(fi), t);
			n++;
		}
	fclose(plan);
	text = rp_conf_text(&c, &tlen);
	if (!text || !(out = fopen(argv[3], "wb")) || fwrite(text, 1, tlen, out) != tlen)
		return 2;
	fclose(out);
	rp_free(text);
	rp_conf_free(&c);
	fprintf(stderr, "prefs_guiplan: %d fields\n", n);
	return bad ? 1 : 0;
}
