/*
 * Riptide - a small LHA reader for rtupdate: header levels 0, 1 and 2,
 * methods -lh0- (stored), -lh5-, -lh6- and -lh7- (LZSS with static Huffman
 * blocks: 8, 32 and 64 KB windows), -lhd- (directories), CRC-16 checked.
 * Written from the format as documented (LHa header levels, the ar002
 * block layout); every length and table index is checked, so a broken
 * or hostile archive ends in an error, not a crash.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <string.h>

#include "update.h"

#define NC      510        /* 256 literals + 256 - 3 + 1 lengths + 1 */
#define NT      19
#define NPMAX   18
#define TBIT    5
#define CBIT    9

u16 up_crc16(u16 crc, const u8 *p, u32 n)
{
	while (n--) {
		int k;
		crc ^= *p++;
		for (k = 0; k < 8; k++)
			crc = (u16)(crc & 1 ? (crc >> 1) ^ 0xa001 : crc >> 1);
	}
	return crc;
}

static u16 le16(const u8 *p) { return (u16)(p[0] | p[1] << 8); }
static u32 le32(const u8 *p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

/* a name from an archive: '/' between parts, no "..", no leading '/' or
 * device ("DH0:"), printable */
static void put_name(char *dst, u32 *at, const u8 *src, u32 n)
{
	u32 i;

	for (i = 0; i < n && *at < 255; i++) {
		u8 c = src[i];
		if (c == 0xff || c == '\\')
			c = '/';
		if (c < 32 || c == ':')
			c = '_';
		if (c == '/' && (*at == 0 || dst[*at - 1] == '/'))
			continue;
		dst[(*at)++] = (char)c;
	}
	dst[*at] = 0;
}

static void clean_dots(char *s)
{
	/* "a/../b", "./x": any ".." part becomes "__" */
	char *p = s;

	while (*p) {
		char *e = strchr(p, '/');
		u32 n = e ? (u32)(e - p) : (u32)strlen(p);
		if (n == 2 && p[0] == '.' && p[1] == '.')
			p[0] = p[1] = '_';
		if (n == 1 && p[0] == '.')
			p[0] = '_';
		p += n;
		if (*p)
			p++;
	}
}

int up_lha_next(const struct up_io *io, u32 *off, struct up_lha_entry *e)
{
	/* static: a 68k Shell gives commands 4 KB of stack (not reentrant) */
	static u8 h[256 + 32], x[512];
	static char dirpart[256];
	s32 got;
	u32 hsize, at = 0, base;
	int level;
	u32 dlen = 0;

	memset(e, 0, sizeof(*e));
	got = io->read(io->ctx, *off, h, 26);     /* a level 2 base header is 26 */
	if (got < 0)
		return -1;
	if (got == 0 || (got >= 1 && h[0] == 0))
		return 0;                    /* the end mark */
	if (got < 22)
		return -1;
	level = h[20];
	if (h[2] != '-' || h[3] != 'l' || h[6] != '-')
		return -1;
	memcpy(e->method, h + 2, 5);
	e->method[5] = 0;
	e->dir = !memcmp(e->method, "-lhd-", 5);
	e->packed = le32(h + 7);
	e->size = le32(h + 11);
	dirpart[0] = 0;
	if (level == 0 || level == 1) {
		u32 nlen;
		hsize = (u32)h[0] + 2u;
		if (hsize < 24 || io->read(io->ctx, *off, h, hsize) != (s32)hsize)
			return -1;
		nlen = h[21];
		if (22u + nlen + 2u > hsize)
			return -1;
		put_name(e->name, &at, h + 22, nlen);
		e->crc = le16(h + 22 + nlen);
		base = *off + hsize;
		if (level == 1) {
			/* extended headers follow; the packed size counts them */
			u32 next = le16(h + hsize - 2), ext = 0;
			while (next) {
				if (next < 3 || next > sizeof(x) || io->read(io->ctx, base + ext, x, next) != (s32)next)
					return -1;
				if (x[0] == 0x01) {
					at = 0;
					put_name(e->name, &at, x + 1, next - 3);
				} else if (x[0] == 0x02) {
					put_name(dirpart, &dlen, x + 1, next - 3);
				}
				ext += next;
				if (ext > e->packed)
					return -1;
				next = le16(x + next - 2);
			}
			e->packed -= ext;
			base += ext;
		}
	} else if (level == 2) {
		u32 next, p;
		hsize = le16(h);
		if (got < 26 || hsize < 26)
			return -1;
		e->crc = le16(h + 21);
		next = le16(h + 24);
		p = *off + 26;
		while (next) {
			if (next < 3 || next > sizeof(x) || p + next > *off + hsize ||
			    io->read(io->ctx, p, x, next) != (s32)next)
				return -1;
			if (x[0] == 0x01) {
				at = 0;
				put_name(e->name, &at, x + 1, next - 3);
			} else if (x[0] == 0x02) {
				put_name(dirpart, &dlen, x + 1, next - 3);
			}
			p += next;
			next = le16(x + next - 2);
		}
		base = *off + hsize;
	} else {
		return -1;
	}
	if (dirpart[0]) {
		/* directory part + name */
		char full[256];
		u32 n = 0;
		put_name(full, &n, (const u8 *)dirpart, (u32)strlen(dirpart));
		if (n && full[n - 1] != '/' && e->name[0] && n < 255)
			full[n++] = '/';
		full[n] = 0;
		put_name(full, &n, (const u8 *)e->name, (u32)strlen(e->name));
		memcpy(e->name, full, n + 1);
	}
	while ((at = (u32)strlen(e->name)) && e->name[at - 1] == '/')
		e->name[at - 1] = 0;
	clean_dots(e->name);
	e->data_off = base;
	*off = base + e->packed;
	return 1;
}

/* ---- the decoder ---- */

struct dec {
	const struct up_io *io;
	u32 in_at, in_end;          /* archive offsets */
	u8  ibuf[4096];
	u32 ibuf_n, ibuf_pos;
	u32 acc;                    /* bits, the next at the top */
	int nacc;
	int err;
	u16 blocksize;
	int np, pbit;
	u8  c_len[NC], pt_len[NPMAX + 2];
	u16 c_table[4096], pt_table[256];
	u16 left[2 * NC], right[2 * NC];
	u8  dict[65536];
};

static int byte_in(struct dec *d)
{
	if (d->ibuf_pos == d->ibuf_n) {
		u32 want = d->in_end - d->in_at;
		s32 got;
		if (!want)
			return 0;               /* past the end: zero bits */
		if (want > sizeof(d->ibuf))
			want = sizeof(d->ibuf);
		got = d->io->read(d->io->ctx, d->in_at, d->ibuf, want);
		if (got <= 0) {
			d->err = 1;
			return 0;
		}
		d->in_at += (u32)got;
		d->ibuf_n = (u32)got;
		d->ibuf_pos = 0;
	}
	return d->ibuf[d->ibuf_pos++];
}

static void need(struct dec *d, int n)
{
	while (d->nacc < n) {
		d->acc |= (u32)byte_in(d) << (24 - d->nacc);
		d->nacc += 8;
	}
}

static u32 peek16(struct dec *d)
{
	need(d, 16);
	return d->acc >> 16;
}

static void skip(struct dec *d, int n)
{
	need(d, n);
	d->acc <<= n;
	d->nacc -= n;
}

static u32 getbits(struct dec *d, int n)
{
	u32 v;

	if (!n)
		return 0;
	need(d, n);
	v = d->acc >> (32 - n);
	skip(d, n);
	return v;
}

/* canonical Huffman decoding table: codes up to tbits long by direct
 * lookup, longer ones by a tree in left[]/right[] */
static int make_table(struct dec *d, int nchar, const u8 *bitlen, int tbits, u16 *table)
{
	u32 count[17], weight[17], start[18];
	u32 i, k, avail = (u32)nchar, mask, jut = 16u - (u32)tbits;
	int ch;

	memset(count, 0, sizeof(count));
	for (ch = 0; ch < nchar; ch++) {
		if (bitlen[ch] > 16)
			return -1;
		count[bitlen[ch]]++;
	}
	start[1] = 0;
	for (i = 1; i <= 16; i++)
		start[i + 1] = start[i] + (count[i] << (16 - i));
	if (start[17] != 65536u)
		return -1;
	for (i = 1; i <= (u32)tbits; i++) {
		start[i] >>= jut;
		weight[i] = 1u << (tbits - (int)i);
	}
	for (; i <= 16; i++)
		weight[i] = 1u << (16 - i);
	i = start[tbits + 1] >> jut;
	k = 1u << tbits;
	while (i < k)
		table[i++] = 0;
	mask = 1u << (15 - tbits);
	for (ch = 0; ch < nchar; ch++) {
		u32 len = bitlen[ch], next;
		if (!len)
			continue;
		next = start[len] + weight[len];
		if (len <= (u32)tbits) {
			if (next > (1u << tbits))
				return -1;
			for (i = start[len]; i < next; i++)
				table[i] = (u16)ch;
		} else {
			u16 *p;
			k = start[len];
			if ((k >> jut) >= (1u << tbits))
				return -1;
			p = &table[k >> jut];
			i = len - (u32)tbits;
			while (i--) {
				if (*p == 0) {
					if (avail >= 2 * NC)
						return -1;
					d->right[avail] = d->left[avail] = 0;
					*p = (u16)avail++;
				}
				p = (k & mask) ? &d->right[*p] : &d->left[*p];
				k <<= 1;
			}
			*p = (u16)ch;
		}
		start[len] = next;
	}
	return 0;
}

static int read_pt_len(struct dec *d, int nn, int nbit, int special)
{
	int i, c, n = (int)getbits(d, nbit);

	if (n == 0) {
		c = (int)getbits(d, nbit);
		if (c >= nn)
			return -1;
		memset(d->pt_len, 0, (u32)nn);
		for (i = 0; i < 256; i++)
			d->pt_table[i] = (u16)c;
		return 0;
	}
	if (n > nn)
		return -1;
	i = 0;
	while (i < n) {
		c = (int)(peek16(d) >> 13);
		if (c == 7) {
			u32 m = 1u << 12;
			while (m & peek16(d)) {
				m >>= 1;
				c++;
				if (c > 16)
					return -1;
			}
		}
		skip(d, c < 7 ? 3 : c - 3);
		d->pt_len[i++] = (u8)c;
		if (i == special) {
			c = (int)getbits(d, 2);
			while (c-- > 0 && i < nn)
				d->pt_len[i++] = 0;
		}
	}
	while (i < nn)
		d->pt_len[i++] = 0;
	return make_table(d, nn, d->pt_len, 8, d->pt_table);
}

static int read_c_len(struct dec *d)
{
	int i, c, n = (int)getbits(d, CBIT);

	if (n == 0) {
		c = (int)getbits(d, CBIT);
		if (c >= NC)
			return -1;
		memset(d->c_len, 0, NC);
		for (i = 0; i < 4096; i++)
			d->c_table[i] = (u16)c;
		return 0;
	}
	if (n > NC)
		return -1;
	i = 0;
	while (i < n) {
		c = d->pt_table[peek16(d) >> 8];
		if (c >= NT) {
			u32 m = 1u << 7;
			int guard = 0;
			do {
				c = (peek16(d) & m) ? d->right[c] : d->left[c];
				m >>= 1;
				if (++guard > 16)
					return -1;
			} while (c >= NT);
		}
		skip(d, d->pt_len[c]);
		if (c <= 2) {
			if (c == 0)
				c = 1;
			else if (c == 1)
				c = (int)getbits(d, 4) + 3;
			else
				c = (int)getbits(d, CBIT) + 20;
			while (c-- > 0 && i < NC)
				d->c_len[i++] = 0;
		} else {
			d->c_len[i++] = (u8)(c - 2);
		}
	}
	while (i < NC)
		d->c_len[i++] = 0;
	return make_table(d, NC, d->c_len, 12, d->c_table);
}

static int decode_c(struct dec *d)
{
	int j, guard = 0;

	if (d->blocksize == 0) {
		d->blocksize = (u16)getbits(d, 16);
		if (read_pt_len(d, NT, TBIT, 3) < 0 || read_c_len(d) < 0 ||
		    read_pt_len(d, d->np, d->pbit, -1) < 0)
			return -1;
	}
	d->blocksize--;
	j = d->c_table[peek16(d) >> 4];
	if (j >= NC) {
		u32 m = 1u << 3;
		do {
			j = (peek16(d) & m) ? d->right[j] : d->left[j];
			m >>= 1;
			if (++guard > 16)
				return -1;
		} while (j >= NC);
	}
	skip(d, d->c_len[j]);
	return j;
}

static int decode_p(struct dec *d)
{
	int j = d->pt_table[peek16(d) >> 8], guard = 0;

	if (j >= d->np) {
		u32 m = 1u << 7;
		do {
			j = (peek16(d) & m) ? d->right[j] : d->left[j];
			m >>= 1;
			if (++guard > 16)
				return -1;
		} while (j >= d->np);
	}
	skip(d, d->pt_len[j]);
	if (j)
		j = (int)((1u << (j - 1)) + getbits(d, j - 1));
	return j;
}

typedef char up_lha_work_fits[sizeof(struct dec) <= UP_LHA_WORK ? 1 : -1];

int up_lha_extract(const struct up_io *io, const struct up_lha_entry *e, void *work,
                   int (*out)(void *ctx, const u8 *p, u32 n), void *octx, const char **why)
{
	struct dec *d = (struct dec *)work;
	u16 crc = 0;
	u32 done = 0;
	int dicbit;

	*why = NULL;
	if (e->dir)
		return 0;
	if (!memcmp(e->method, "-lh0-", 5)) {
		u8 *buf = (u8 *)work;               /* not the stack: 4 KB on a 68k */
		const u32 bsz = 4096;
		if (e->packed != e->size) {
			*why = "sizes differ in a stored entry";
			return -1;
		}
		while (done < e->size) {
			u32 n = e->size - done > bsz ? bsz : e->size - done;
			if (io->read(io->ctx, e->data_off + done, buf, n) != (s32)n) {
				*why = "archive cut short";
				return -1;
			}
			crc = up_crc16(crc, buf, n);
			if (out(octx, buf, n) < 0) {
				*why = "cannot write";
				return -1;
			}
			done += n;
		}
	} else {
		u32 dsize, pos = 0, flushed = 0;
		if (!memcmp(e->method, "-lh5-", 5))
			dicbit = 13;
		else if (!memcmp(e->method, "-lh6-", 5))
			dicbit = 15;
		else if (!memcmp(e->method, "-lh7-", 5))
			dicbit = 16;
		else {
			*why = "packing method not supported";
			return -1;
		}
		memset(d, 0, sizeof(*d) - sizeof(d->dict));
		d->io = io;
		d->in_at = e->data_off;
		d->in_end = e->data_off + e->packed;
		d->np = dicbit + 1;
		d->pbit = dicbit == 13 ? 4 : 5;
		dsize = 1u << dicbit;
		while (done < e->size) {
			int c = decode_c(d);
			if (c < 0 || d->err) {
				*why = "broken data";
				return -1;
			}
			if (c < 256) {
				d->dict[pos++] = (u8)c;
				done++;
			} else {
				int len = c - 253;
				int p = decode_p(d);
				u32 from;
				if (p < 0 || (u32)p >= dsize || (u32)p >= done) {
					*why = "broken data";
					return -1;
				}
				from = (pos - (u32)p - 1u) & (dsize - 1);
				while (len-- > 0 && done < e->size) {
					d->dict[pos++] = d->dict[from];
					from = (from + 1) & (dsize - 1);
					done++;
					if (pos == dsize) {
						crc = up_crc16(crc, d->dict + flushed, pos - flushed);
						if (out(octx, d->dict + flushed, pos - flushed) < 0) {
							*why = "cannot write";
							return -1;
						}
						pos = flushed = 0;
					}
				}
				continue;
			}
			if (pos == dsize) {
				crc = up_crc16(crc, d->dict + flushed, pos - flushed);
				if (out(octx, d->dict + flushed, pos - flushed) < 0) {
					*why = "cannot write";
					return -1;
				}
				pos = flushed = 0;
			}
		}
		if (pos > flushed) {
			crc = up_crc16(crc, d->dict + flushed, pos - flushed);
			if (out(octx, d->dict + flushed, pos - flushed) < 0) {
				*why = "cannot write";
				return -1;
			}
		}
	}
	if (crc != e->crc) {
		*why = "CRC wrong";
		return -1;
	}
	return 0;
}
