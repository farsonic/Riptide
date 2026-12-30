| Riptide - LONG rt_bigstack(LONG (*fn)(LONG), LONG arg, struct StackSwapStruct *sss):
| fn(arg) on the stack sss describes (exec StackSwap(), -732), then back.
| For a command that needs more than a Shell's stack for part of its work
| (rtupdate's TLS through AmiSSL). gcc builds only; vbcc's start-up swaps
| to __stack itself.
| SPDX-License-Identifier: GPL-2.0-only
	.text
	.globl	rt_bigstack
rt_bigstack:
	movem.l	%d2-%d7/%a2-%a6,-(%sp)
	move.l	48(%sp),%a2
	move.l	52(%sp),%d2
	move.l	56(%sp),%a3
	move.l	4.w,%a6
	move.l	%a3,%a0
	jsr	-732(%a6)
	move.l	%d2,-(%sp)
	jsr	(%a2)
	addq.l	#4,%sp
	move.l	%d0,%d3
	move.l	4.w,%a6
	move.l	%a3,%a0
	jsr	-732(%a6)
	move.l	%d3,%d0
	movem.l	(%sp)+,%d2-%d7/%a2-%a6
	rts
	.section .note.GNU-stack,"",@progbits
