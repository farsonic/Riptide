/* Riptide - LisaTCP's native provider: the image, linked at 0 and relocated by the unit (lisa68s.S).
 * SPDX-License-Identifier: GPL-2.0-only */
OUTPUT_FORMAT("elf32-m68k")
ENTRY(l68_table)
SECTIONS
{
	. = 0;
	.text : { KEEP(*(.text.entry)) *(.text .text.*) }
	.rodata : { *(.rodata .rodata.*) }
	.data : { *(.data .data.*) }
	. = ALIGN(4);
	__bss_start = .;
	.bss : { *(.bss .bss.*) *(COMMON) }
	. = ALIGN(4);
	__bss_end = .;
	/DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
