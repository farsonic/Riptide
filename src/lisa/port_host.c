/*
 * Riptide - the Lisa's network card as a process (card.h has the backstory, 14 December 2026).
 *
 * A PC has no ARM for Aurora68's native call, so beside the PC's Lisa emulator (lisarun --card)
 * the card is a program of its own, and the exchange block travels in the terminal's place
 * (lisacard.h): all of its bytes arrive on standard input at a turn's start and leave on
 * standard output at its end. The process ends when its input does. Its log is standard error.
 * tests/lisa/cardterm.py plays the terminal and the host for the tests, and by hand.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>

/* the block and the file service's extension: the process always takes both (lisacard.h) */
static union { struct lisacard_block b; u8 all[LISACARD_FILES_BYTES]; } block;

static int read_all(void *buf, size_t n)
{
	u8 *p = buf;
	while (n) {
		ssize_t r = read(0, p, n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return 0;
		p += r;
		n -= (size_t)r;
	}
	return 1;
}
static int write_all(const void *buf, size_t n)
{
	const u8 *p = buf;
	while (n) {
		ssize_t r = write(1, p, n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return 0;
		p += r;
		n -= (size_t)r;
	}
	return 1;
}
struct lisacard_block *port_exchange(int *end)
{
	if (!write_all(&block, sizeof block) || !read_all(&block, sizeof block))
		*end = 1;
	return &block.b;
}
u32 port_block_bytes(void) { return LISACARD_FILES_BYTES; }
u64 port_micros(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (u64)ts.tv_sec * 1000000u + (u64)(ts.tv_nsec / 1000);
}
void port_log(const char *line)
{
	fprintf(stderr, "riptide: %s\n", line);
}
void port_entropy(void *buf, u32 len)
{
	int fd = open("/dev/urandom", O_RDONLY);
	memset(buf, 0, len);
	if (fd >= 0) {
		if (read(fd, buf, len) < 0)
			memset(buf, 0, len);
		close(fd);
	}
}
int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "-v"))
		rt_log_level = RT_LOG_INFO;
	else if (argc > 1) {
		fprintf(stderr, "usage: riptide-lisacard [-v]\n"
		        "The Lisa's network card as a process: the exchange block (src/lisa/lisacard.h) on standard\n"
		        "input and output. Started by lisarun --card or tests/lisa/cardterm.py.\n");
		return 2;
	}
	if (!read_all(&block, sizeof block))
		return 0;
	return card_main(&block.b);
}
