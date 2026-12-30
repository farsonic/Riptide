/*
 * Riptide - tbreak SECONDS C|F NAME: after SECONDS, send Ctrl-C or Ctrl-F
 * to every CLI process whose running command's name ends in NAME (as the
 * Break command would, without needing its CLI number). For the tests: the
 * AROS ROM has no Break or Status. Prints "tbreak: N" (processes signalled).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdlib.h>
#include <string.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <dos/dosextens.h>
#include <dos/dos.h>

int main(int argc, char **argv)
{
	ULONG sig, i, max, n = 0, len;
	struct Process *p;
	struct CommandLineInterface *cli;
	UBYTE *b;
	char name[256];

	if (argc < 4)
		return 20;
	sig = (argv[2][0] == 'F' || argv[2][0] == 'f') ? SIGBREAKF_CTRL_F : SIGBREAKF_CTRL_C;
	Delay(atol(argv[1]) * 50);
	len = strlen(argv[3]);
	Forbid();
	max = MaxCli();
	for (i = 1; i <= max; i++) {
		if (!(p = FindCliProc(i)) || !(cli = BADDR(p->pr_CLI)) || !cli->cli_CommandName)
			continue;
		b = BADDR(cli->cli_CommandName);
		if (!b || !b[0])
			continue;
		memcpy(name, b + 1, b[0]);
		name[b[0]] = 0;
		if (b[0] >= len && !strcmp(name + b[0] - len, argv[3]) && p != (struct Process *)FindTask(NULL)) {
			Signal(&p->pr_Task, sig);
			n++;
		}
	}
	Permit();
	Printf((STRPTR)"tbreak: %lu\n", n);
	return n ? 0 : 5;
}
