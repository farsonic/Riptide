/*
 * Riptide - LisaTCP's native provider: the 68000 assembly under lisa68.c (GNU as, m68k).
 *
 * Backstory (15 December 2026): see lisa68.c. This file is the image's front: the table the
 * LisaTCP unit calls through, the image's own stack, Aurora68's frame call, the relocator the unit
 * runs once after loading, and the routines a stock Lisa's 68000 needs done by hand: the Internet
 * checksum, the bulk copy, and the multiply and divide GCC calls for (its own library is built for
 * the 68020, whose instructions a 68000 does not have).
 *
 * The image (tools/mkn68.py, docs/LISATCP.md section 11) is linked at address 0. Its first bytes:
 *
 *   +0   relocate (base, table, zero, zlen)  once, before anything else -> 0
 *   +8   start (flags, ms, id, slip)  -> 0, 1 if the frames are another's, or -1
 *   +16  exchange (exch, len, ms)     -> 0, or -1
 *   +24  idle (ms)                    -> 1 if busy
 *   +32  stop
 *   +40  serial (in, inlen, out, room) -> bytes put in out, or -1 (15 December 2026: SLIP; the file's
 *        header says the image has it, flags bit 0, so that a unit never calls past an older table)
 *
 * Every entry takes its arguments as C does (pushed right to left, longs, the caller pops them)
 * and answers in D0; D2-D7 and A2-A6 are kept, so Lisa Pascal's A5 and A6 come back as they went.
 * SPDX-License-Identifier: GPL-2.0-only
 */

	.section .text.entry,"ax"
	.globl	l68_table
l68_table:
	bra.w	l68_relocate		/* PC-relative: the absolute addresses are not right yet */
	nop
	nop
	bra.w	l68_e_start
	nop
	nop
	bra.w	l68_e_exchange
	nop
	nop
	bra.w	l68_e_idle
	nop
	nop
	bra.w	l68_e_stop
	nop
	nop
	bra.w	l68_e_serial
	nop
	nop

/* relocate (base, table, zero, zlen): adds base to each long the table names, then clears zlen
   bytes from base + zero (the bss, where the table itself was put). The table is bytes: each is the
   distance in words from the last long fixed (the first from the image's start); 0 means the next
   four bytes are that distance in words; 0 0 0 0 0 ends it. Nothing but PC-relative code here:
   the image's absolute addresses are not right until this has run. */
l68_relocate:
	move.l	%d2,-(%sp)
	move.l	8(%sp),%d1		/* base */
	move.l	12(%sp),%a1		/* the table */
	move.l	%d1,%a0			/* where the last long was: the start */
1:	moveq	#0,%d0
	move.b	(%a1)+,%d0
	bne.s	2f
	move.b	(%a1)+,%d0		/* a long distance, a byte at a time (the table is not aligned) */
	lsl.l	#8,%d0
	move.b	(%a1)+,%d0
	lsl.l	#8,%d0
	move.b	(%a1)+,%d0
	lsl.l	#8,%d0
	move.b	(%a1)+,%d0
	tst.l	%d0
	beq.s	3f
2:	add.l	%d0,%a0
	add.l	%d0,%a0			/* words */
	add.l	%d1,(%a0)
	bra.s	1b
3:	move.l	%d1,%a0
	add.l	16(%sp),%a0		/* the bss (it starts at an even address) */
	move.l	20(%sp),%d1
	add.l	%d1,%a0			/* cleared from its end down: a byte or three, then 52 bytes a MOVEM */
	moveq	#0,%d0
	bra.s	5f
4:	move.b	%d0,-(%a0)
	subq.l	#1,%d1
5:	moveq	#3,%d2
	and.l	%d1,%d2
	bne.s	4b
	movem.l	%d3-%d7/%a2-%a6,-(%sp)
	moveq	#0,%d2
	moveq	#0,%d3
	moveq	#0,%d4
	moveq	#0,%d5
	moveq	#0,%d6
	moveq	#0,%d7
	move.l	%d0,%a1
	move.l	%d0,%a2
	move.l	%d0,%a3
	move.l	%d0,%a4
	move.l	%d0,%a5
	move.l	%d0,%a6
	bra.s	7f
6:	movem.l	%d0/%d2-%d7/%a1-%a6,-(%a0)
7:	sub.l	#52,%d1
	bcc.s	6b
	add.l	#52,%d1			/* longs left: fewer than 13 */
	lsr.w	#2,%d1
	bra.s	9f
8:	move.l	%d0,-(%a0)
9:	dbra	%d1,8b
	movem.l	(%sp)+,%d3-%d7/%a2-%a6
	move.l	(%sp)+,%d2
	rts

/* the entries: the image's own stack, the arguments copied onto it */
l68_e_start:
	lea	l68_start,%a0
	moveq	#4,%d0
	bra.s	l68_enter
l68_e_exchange:
	lea	l68_exchange,%a0
	moveq	#3,%d0
	bra.s	l68_enter
l68_e_idle:
	lea	l68_idle,%a0
	moveq	#1,%d0
	bra.s	l68_enter
l68_e_serial:
	lea	l68_serial,%a0
	moveq	#4,%d0
	bra.s	l68_enter
l68_e_stop:
	lea	l68_stop,%a0
	moveq	#0,%d0
l68_enter:
	move.l	%sp,%a1
	move.l	%sp,l68_caller_sp
	lea	l68_stack_top,%sp
	move.w	%d0,%d1
	lsl.w	#2,%d1
	lea	4(%a1,%d1.w),%a1	/* past the last argument: the return address and d0 longs */
	bra.s	2f
1:	move.l	-(%a1),-(%sp)
2:	dbra	%d0,1b
	jsr	(%a0)
	move.l	l68_caller_sp,%sp
	rts

	.text

/* int l68_frame (int op, void *buf, int len, u32 token): Aurora68's frame call (information register 23),
   the token the one the frames were claimed with */
	.globl	l68_frame
l68_frame:
	movem.l	%d2-%d3,-(%sp)
	move.l	12(%sp),%d1
	move.l	16(%sp),%a0
	move.l	20(%sp),%d2
	move.l	24(%sp),%d3
	move.w	#0x8017,%d0
	.word	0x71a6
	ext.l	%d0
	movem.l	(%sp)+,%d2-%d3
	rts

/* u32 l68_csum (const void *data, u32 len, u32 sum): rt_arch.h's checksum contract. Longs added
   with the carry going round (move.l and dbra leave X alone); an odd start goes to the C version. */
	.globl	l68_csum
l68_csum:
	move.l	4(%sp),%d0
	btst	#0,%d0
	beq.s	1f
	jmp	rt_csum_partial_c
1:	movem.l	%d2-%d4,-(%sp)
	move.l	16(%sp),%a0
	move.l	20(%sp),%d1
	move.l	24(%sp),%d0
	move.l	%d1,%d2
	lsr.l	#5,%d2			/* blocks of 32 bytes */
	move.l	%d1,%d4
	lsr.w	#2,%d4
	and.w	#7,%d4			/* longs after them */
	move.w	#0,%ccr			/* X clear */
	bra.s	3f
2:	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
3:	dbra	%d2,2b
	bra.s	5f
4:	move.l	(%a0)+,%d3
	addx.l	%d3,%d0
5:	dbra	%d4,4b
	moveq	#0,%d3
	addx.l	%d3,%d0			/* the last carry */
	btst	#1,%d1
	beq.s	6f
	move.w	(%a0)+,%d3
	add.l	%d3,%d0
	moveq	#0,%d3
	addx.l	%d3,%d0
6:	btst	#0,%d1
	beq.s	7f
	move.b	(%a0),%d3
	lsl.w	#8,%d3
	add.l	%d3,%d0
	moveq	#0,%d3
	addx.l	%d3,%d0
7:	movem.l	(%sp)+,%d2-%d4
	rts

/* void l68_copy (void *dst, const void *src, u32 len): blocks of 48 bytes with MOVEM when both are
   even (or both odd, after a byte), else memcpy */
	.globl	l68_copy
l68_copy:
	move.l	4(%sp),%d0
	move.l	8(%sp),%d1
	eor.l	%d0,%d1
	btst	#0,%d1
	beq.s	1f
	jmp	memcpy			/* different parity: bytes, as memcpy does them */
1:	movem.l	%d2-%d7/%a2-%a6,-(%sp)	/* 44 bytes */
	move.l	48(%sp),%a1		/* dst */
	move.l	52(%sp),%a0		/* src */
	move.l	56(%sp),%d0		/* len */
	beq.s	9f
	move.l	%a1,%d1
	btst	#0,%d1
	beq.s	2f
	move.b	(%a0)+,(%a1)+
	subq.l	#1,%d0
2:	cmp.l	#48,%d0
	bcs.s	4f
3:	movem.l	(%a0)+,%d1-%d7/%a2-%a6
	movem.l	%d1-%d7/%a2-%a6,(%a1)
	lea	48(%a1),%a1
	sub.l	#48,%d0
	cmp.l	#48,%d0
	bcc.s	3b
4:	move.l	%d0,%d1
	lsr.w	#2,%d1
	bra.s	6f
5:	move.l	(%a0)+,(%a1)+
6:	dbra	%d1,5b
	btst	#1,%d0
	beq.s	7f
	move.w	(%a0)+,(%a1)+
7:	btst	#0,%d0
	beq.s	9f
	move.b	(%a0)+,(%a1)+
9:	movem.l	(%sp)+,%d2-%d7/%a2-%a6
	rts

/* ---- what GCC calls for: 32-bit multiply and divide with the 68000's 16-bit instructions ---- */

/* u32 __mulsi3 (u32 a, u32 b): the low 32 bits of a * b, from three 16 by 16 products */
	.globl	__mulsi3
__mulsi3:
	move.w	4(%sp),%d0		/* a's high word */
	mulu.w	10(%sp),%d0		/* times b's low */
	move.w	6(%sp),%d1		/* a's low word */
	mulu.w	8(%sp),%d1		/* times b's high */
	add.w	%d1,%d0
	swap	%d0
	clr.w	%d0
	move.w	6(%sp),%d1
	mulu.w	10(%sp),%d1		/* the two low words */
	add.l	%d1,%d0
	rts

/* udivmod: d0 / d1, unsigned: the quotient in d0, the remainder in d1. A divisor under 65536
   takes two DIVU; a larger one, shift and subtract. d1 = 0 traps, as a division by zero should. */
udivmod:
	move.l	%d2,-(%sp)
	cmp.l	#0xffff,%d1
	bhi.s	2f
	move.l	%d0,%d2			/* N */
	clr.w	%d0
	swap	%d0			/* N >> 16 */
	divu.w	%d1,%d0			/* [rh][qh] */
	move.l	%d0,%a0
	move.w	%d2,%d0			/* [rh][N low] */
	divu.w	%d1,%d0			/* [rl][ql] */
	move.l	%d0,%d2
	move.l	%a0,%d0
	swap	%d0			/* [qh][rh] */
	move.w	%d2,%d0			/* [qh][ql] */
	clr.w	%d2
	swap	%d2
	move.l	%d2,%d1			/* rl */
	move.l	(%sp)+,%d2
	rts
2:	tst.l	%d1
	bpl.s	5f
	moveq	#0,%d2			/* a divisor of 2^31 or more: the quotient is 0 or 1 */
	cmp.l	%d1,%d0
	bcs.s	6f
	sub.l	%d1,%d0
	moveq	#1,%d2
6:	move.l	%d0,%d1
	move.l	%d2,%d0
	move.l	(%sp)+,%d2
	rts
5:	move.l	%d3,-(%sp)
	moveq	#0,%d2			/* the remainder */
	moveq	#31,%d3
3:	add.l	%d0,%d0			/* the dividend's top bit to X, a free quotient bit at the bottom */
	addx.l	%d2,%d2
	cmp.l	%d1,%d2
	bcs.s	4f
	sub.l	%d1,%d2
	addq.l	#1,%d0
4:	dbra	%d3,3b
	move.l	%d2,%d1
	move.l	(%sp)+,%d3
	move.l	(%sp)+,%d2
	rts

	.globl	__udivsi3
__udivsi3:
	move.l	4(%sp),%d0
	move.l	8(%sp),%d1
	bra.s	udivmod

	.globl	__umodsi3
__umodsi3:
	move.l	4(%sp),%d0
	move.l	8(%sp),%d1
	bsr.s	udivmod
	move.l	%d1,%d0
	rts

/* signed: the quotient's sign is the signs' difference, the remainder's the dividend's */
	.globl	__divsi3
__divsi3:
	move.l	4(%sp),%d0
	move.l	8(%sp),%d1
	move.l	%d0,-(%sp)
	eor.l	%d1,(%sp)		/* the quotient's sign */
	tst.l	%d0
	bpl.s	1f
	neg.l	%d0
1:	tst.l	%d1
	bpl.s	2f
	neg.l	%d1
2:	bsr	udivmod
	tst.l	(%sp)+
	bpl.s	3f
	neg.l	%d0
3:	rts

	.globl	__modsi3
__modsi3:
	move.l	4(%sp),%d0
	move.l	8(%sp),%d1
	move.l	%d0,-(%sp)		/* the remainder's sign */
	bpl.s	1f
	neg.l	%d0
1:	tst.l	%d1
	bpl.s	2f
	neg.l	%d1
2:	bsr	udivmod
	move.l	%d1,%d0
	tst.l	(%sp)+
	bpl.s	3f
	neg.l	%d0
3:	rts

	.bss
	.balign	4
l68_caller_sp:
	.space	4
	.globl	l68_stack
l68_stack:
	.space	L68_STACK
l68_stack_top:

	.section .note.GNU-stack,"",@progbits
