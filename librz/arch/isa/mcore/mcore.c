// SPDX-FileCopyrightText: 2018-2020 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2018-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2020 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "mcore.h"

#include <rz_analysis.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <rz_endian.h>
#include <rz_util.h>

// Instructions are aligned by 2 bytes (16 bits)
#define MCORE_INSTR_ALIGN   (2)
#define MCORE_LINK_REGISTER 15

// MCORE control registers
static const char *mcore_ctrl_registers[] = {
	"psr", // Processor Status Register
	"vbr", // Vector Base Register
	"epsr", // Shadow Exception PSR
	"fpsr", // Shadow Fast Interrupt PSR
	"epc", // Shadow Exception Program Counter
	"fpc", // Shadow Fast Interrupt PC
	"ss0", // Supervisor Scratch Register 0-4
	"ss1",
	"ss2",
	"ss3",
	"ss4",
	"gcr", // Global Control Register
	"gsr", // Global Status Register
	"cpidr",
	"dcsr",
	"cwr",
	"cr16",
	"cfr",
	"ccr",
	"capr",
	"pacr",
	"prsr",
	"cr22",
	"cr23",
	"cr24",
	"cr25",
	"cr26",
	"cr27",
	"cr28",
	"cr29",
	"cr30",
	"cr31"
};

/*
 * MCORE Register usage
 * r0  | Stack Pointer                          | Preserved
 * r1  | Scratch                                | Destroyed
 * r2  | Argument Word 1/Return Buffer Address  | Destroyed/Preserved
 * r3  | Argument Word 2                        | Destroyed
 * r4  | Argument Word 3                        | Destroyed
 * r5  | Argument Word 4                        | Destroyed
 * r6  | Argument Word 5                        | Destroyed
 * r7  | Argument Word 6                        | Destroyed
 * r8  | Local                                  | Preserved
 * r9  | Local                                  | Preserved
 * r10 | Local                                  | Preserved
 * r11 | Local                                  | Preserved
 * r12 | Local                                  | Preserved
 * r13 | Local                                  | Preserved
 * r14 | Local                                  | Preserved
 * r15 | Link/Scratch                           | (Return Address)
 */

// MCORE instruction set
// http://www.ece.ualberta.ca/~cmpe490/documents/motorola/MCORERM.pdf

typedef struct mcore_mask {
	ut16 mask;
	ut16 shift;
	ut16 type;
} mcore_mask_t;

typedef struct mcore_ops {
	const char *name;
	ut16 cpu;
	ut16 value; ///< the bits which identify the instruction
	ut16 mask; ///< which bits identify it
	ut64 type;
	ut16 n_args;
	mcore_mask_t args[ARGS_SIZE];
} mcore_ops_t;

static const ut16 load_shift[4] = { 2, 0, 1, 0 };

static const mcore_ops_t mcore_instructions[] = {
	// The registers of mfcr and lrw have values which mean other instructions
	// 0b0001000111110bbb, psrclr
	{ "psrclr", MCORE_CPU_DFLT, 0x11f0, 0xfff8, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0x7, 0, TYPE_IMM }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b0001000111111bbb, psrset
	{ "psrset", MCORE_CPU_DFLT, 0x11f8, 0xfff8, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0x7, 0, TYPE_IMM }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b01111111dddddddd, jsri
	{ "jsri", MCORE_CPU_DFLT, 0x7f00, 0xff00, RZ_ANALYSIS_OP_TYPE_ICALL, 1, { { 0xff, 0, TYPE_POOL }, { 0 }, { 0 }, { 0 }, { 0 } } },
	{ "bkpt", MCORE_CPU_DFLT, 0x0, 0xffff, RZ_ANALYSIS_OP_TYPE_ILL, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	{ "sync", MCORE_CPU_DFLT, 0x1, 0xffff, RZ_ANALYSIS_OP_TYPE_SYNC, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	{ "rte", MCORE_CPU_DFLT, 0x2, 0xffff, RZ_ANALYSIS_OP_TYPE_RET, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	{ "rfi", MCORE_CPU_DFLT, 0x3, 0xffff, RZ_ANALYSIS_OP_TYPE_RET, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	{ "stop", MCORE_CPU_DFLT, 0x4, 0xffff, RZ_ANALYSIS_OP_TYPE_NULL, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	{ "wait", MCORE_CPU_DFLT, 0x5, 0xffff, RZ_ANALYSIS_OP_TYPE_NULL, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	{ "doze", MCORE_CPU_DFLT, 0x6, 0xffff, RZ_ANALYSIS_OP_TYPE_NULL, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	{ "idly4", MCORE_CPU_DFLT, 0x7, 0xffff, RZ_ANALYSIS_OP_TYPE_NULL, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b00000000000010ii, trap #ii
	{ "trap", MCORE_CPU_DFLT, 0x8, 0xfffc, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0x3, 0, TYPE_IMM }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b0000000000001100, mvtc 510E
	{ "mvtc", MCORE_CPU_510E, 0xc, 0xffff, RZ_ANALYSIS_OP_TYPE_NULL, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b0000000000001101, cprc cp
	{ "cprc", MCORE_CPU_DFLT, 0xd, 0xffff, RZ_ANALYSIS_OP_TYPE_NULL, 0, { { 0 }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000000000111x, --
	// 0b000000000001iiii, cpseti cp
	{ "cpseti", MCORE_CPU_DFLT, 0x10, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_IMM }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000000010rrrr, mvc
	{ "mvc", MCORE_CPU_DFLT, 0x20, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000000011rrrr, mvcv
	{ "mvcv", MCORE_CPU_DFLT, 0x30, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000000100rrrr, ldq
	{ "ldq", MCORE_CPU_DFLT, 0x40, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000000101rrrr, stq
	{ "stq", MCORE_CPU_DFLT, 0x50, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000000110rrrr, ldm
	{ "ldm", MCORE_CPU_DFLT, 0x60, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000000111rrrr, stm
	{ "stm", MCORE_CPU_DFLT, 0x70, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000001000rrrr, dect
	{ "dect", MCORE_CPU_DFLT, 0x80, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000001001rrrr, decf
	{ "decf", MCORE_CPU_DFLT, 0x90, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000001010rrrr, inct
	{ "inct", MCORE_CPU_DFLT, 0xa0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000001011rrrr, incf
	{ "incf", MCORE_CPU_DFLT, 0xb0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000001100rrrr, jmp
	{ "jmp", MCORE_CPU_DFLT, 0xc0, 0xfff0, RZ_ANALYSIS_OP_TYPE_RJMP, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000001101rrrr, jsr
	{ "jsr", MCORE_CPU_DFLT, 0xd0, 0xfff0, RZ_ANALYSIS_OP_TYPE_RCALL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000001110rrrr, ff1
	{ "ff1", MCORE_CPU_DFLT, 0xe0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000001111rrrr, brev
	{ "brev", MCORE_CPU_DFLT, 0xf0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000010000rrrr, xtrb3
	{ "xtrb3", MCORE_CPU_DFLT, 0x100, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000010001rrrr, xtrb2
	{ "xtrb2", MCORE_CPU_DFLT, 0x110, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000010010rrrr, xtrb1
	{ "xtrb1", MCORE_CPU_DFLT, 0x120, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000010011rrrr, xtrb0
	{ "xtrb0", MCORE_CPU_DFLT, 0x130, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000010100rrrr, zextb
	{ "zextb", MCORE_CPU_DFLT, 0x140, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b000000010101rrrr, sextb
	{ "sextb", MCORE_CPU_DFLT, 0x150, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b000000010110rrrr, zexth
	{ "zexth", MCORE_CPU_DFLT, 0x160, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b000000010111rrrr, sexth
	{ "sexth", MCORE_CPU_DFLT, 0x170, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b000000011000rrrr, declt
	{ "declt", MCORE_CPU_DFLT, 0x180, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000011001rrrr, tstnbz
	{ "tstnbz", MCORE_CPU_DFLT, 0x190, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000011010rrrr, decgt
	{ "decgt", MCORE_CPU_DFLT, 0x1a0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000011011rrrr, decne
	{ "decne", MCORE_CPU_DFLT, 0x1b0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000011100rrrr, clrt
	{ "clrt", MCORE_CPU_DFLT, 0x1c0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000011101rrrr, clrf
	{ "clrf", MCORE_CPU_DFLT, 0x1d0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000011110rrrr, abs
	{ "abs", MCORE_CPU_DFLT, 0x1e0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b000000011111rrrr, not
	{ "not", MCORE_CPU_DFLT, 0x1f0, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b00000010ssssrrrr, movt
	{ "movt", MCORE_CPU_DFLT, 0x200, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00000011ssssrrrr, mult
	{ "mult", MCORE_CPU_DFLT, 0x300, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00000101ssssrrrr, subu
	{ "subu", MCORE_CPU_DFLT, 0x500, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00000110ssssrrrr, addc
	{ "addc", MCORE_CPU_DFLT, 0x600, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00000111ssssrrrr, subc
	{ "subc", MCORE_CPU_DFLT, 0x700, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b0000100sssssrrrr, cprgr cp
	{ "cprgr", MCORE_CPU_DFLT, 0x800, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00001010ssssrrrr, movf
	{ "movf", MCORE_CPU_DFLT, 0xa00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00001011ssssrrrr, lsr
	{ "lsr", MCORE_CPU_DFLT, 0xb00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00001100ssssrrrr, cmphs
	{ "cmphs", MCORE_CPU_DFLT, 0xc00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00001101ssssrrrr, cmplt
	{ "cmplt", MCORE_CPU_DFLT, 0xd00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00001110ssssrrrr, tst
	{ "tst", MCORE_CPU_DFLT, 0xe00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00001111ssssrrrr, cmpne
	{ "cmpne", MCORE_CPU_DFLT, 0xf00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b0001000cccccrrrr, mfcr
	{ "mfcr", MCORE_CPU_DFLT, 0x1000, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_CTRL }, { 0 }, { 0 }, { 0 } } },
	// 0b00010010ssssrrrr, mov
	{ "mov", MCORE_CPU_DFLT, 0x1200, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00010011ssssrrrr, bgenr
	{ "bgenr", MCORE_CPU_DFLT, 0x1300, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00010100ssssrrrr, rsub
	{ "rsub", MCORE_CPU_DFLT, 0x1400, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00010101ssssrrrr, ixw
	{ "ixw", MCORE_CPU_DFLT, 0x1500, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00010110ssssrrrr, and
	{ "and", MCORE_CPU_DFLT, 0x1600, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00010111ssssrrrr, xor
	{ "xor", MCORE_CPU_DFLT, 0x1700, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b0001100cccccrrrr, mtcr
	{ "mtcr", MCORE_CPU_DFLT, 0x1800, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_CTRL }, { 0 }, { 0 }, { 0 } } },
	// 0b00011010ssssrrrr, asr
	{ "asr", MCORE_CPU_DFLT, 0x1a00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00011011ssssrrrr, lsl
	{ "lsl", MCORE_CPU_DFLT, 0x1b00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00011100ssssrrrr, addu
	{ "addu", MCORE_CPU_DFLT, 0x1c00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00011101ssssrrrr, ixh
	{ "ixh", MCORE_CPU_DFLT, 0x1d00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00011110ssssrrrr, or
	{ "or", MCORE_CPU_DFLT, 0x1e00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b00011111ssssrrrr, andn
	{ "andn", MCORE_CPU_DFLT, 0x1f00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b0010000iiiiirrrr, addi
	{ "addi", MCORE_CPU_DFLT, 0x2000, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 3, { { 0xf, 0, TYPE_REG }, { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_OIMM }, { 0 }, { 0 } } },
	// 0b0010001iiiiirrrr, cmplti
	{ "cmplti", MCORE_CPU_DFLT, 0x2200, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_OIMM }, { 0 }, { 0 }, { 0 } } },
	// 0b0010010iiiiirrrr, subi
	{ "subi", MCORE_CPU_DFLT, 0x2400, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_OIMM }, { 0 }, { 0 }, { 0 } } },
	// 0b0010011sssssrrrr, cpwgr cp
	{ "cpwgr", MCORE_CPU_DFLT, 0x2600, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_CTRL }, { 0 }, { 0 }, { 0 } } },
	// 0b0010100iiiiirrrr, rsubi
	{ "rsubi", MCORE_CPU_DFLT, 0x2800, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b0010101iiiiirrrr, cmpnei
	{ "cmpnei", MCORE_CPU_DFLT, 0x2a00, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b001011000000rrrr, bmaski #32(set)
	{ "bmaski", MCORE_CPU_DFLT, 0x2c00, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0, 0, TYPE_IMM_32 }, { 0 }, { 0 }, { 0 } } },
	// 0b001011000001rrrr, divu
	{ "divu", MCORE_CPU_DFLT, 0x2c10, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001011000010rrrr, mflos 610E
	{ "mflos", MCORE_CPU_610E, 0x2c20, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001011000011rrrr, mfhis 610E
	{ "mfhis", MCORE_CPU_610E, 0x2c30, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001011000100rrrr, mtlo 620
	{ "mtlo", MCORE_CPU_620, 0x2c40, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001011000101rrrr, mthi 620
	{ "mthi", MCORE_CPU_620, 0x2c50, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001011000110rrrr, mflo 620
	{ "mflo", MCORE_CPU_620, 0x2c60, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001011000111rrrr, mfhi 620
	{ "mfhi", MCORE_CPU_620, 0x2c70, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001011001iiirrrr, bmaski
	{ "bmaski", MCORE_CPU_DFLT, 0x2c80, 0xff80, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b00101101iiiirrrr, bmaski
	{ "bmaski", MCORE_CPU_DFLT, 0x2d00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b0010111iiiiirrrr, andi
	{ "andi", MCORE_CPU_DFLT, 0x2e00, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b0011000iiiiirrrr, bclri
	{ "bclri", MCORE_CPU_DFLT, 0x3000, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b001100100000rrrr, cpwir cp
	{ "cpwir", MCORE_CPU_DFLT, 0x3200, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001100100001rrrr, divs
	{ "divs", MCORE_CPU_DFLT, 0x3210, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001100100010rrrr, cprsr cp
	{ "cprsr", MCORE_CPU_DFLT, 0x3220, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001100100011rrrr, cpwsr cp
	{ "cpwsr", MCORE_CPU_DFLT, 0x3230, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b001100100100rrrr, --
	// 0b001100100101rrrr, --
	// 0b001100100110rrrr, --
	// 0b001100100111rrrr, bgeni
	{ "bgeni", MCORE_CPU_DFLT, 0x3270, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b001100101iiirrrr, bgeni
	{ "bgeni", MCORE_CPU_DFLT, 0x3280, 0xff80, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b00110011iiiirrrr, bgeni
	{ "bgeni", MCORE_CPU_DFLT, 0x3300, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b0011010iiiiirrrr, bseti
	{ "bseti", MCORE_CPU_DFLT, 0x3400, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b0011011iiiiirrrr, btsti
	{ "btsti", MCORE_CPU_DFLT, 0x3600, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b001110000000rrrr, xsr
	{ "xsr", MCORE_CPU_DFLT, 0x3800, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b0011100iiiiirrrr, rotli
	{ "rotli", MCORE_CPU_DFLT, 0x3800, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b001110100000rrrr, asrc
	{ "asrc", MCORE_CPU_DFLT, 0x3a00, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b0011101iiiiirrrr, asri
	{ "asri", MCORE_CPU_DFLT, 0x3a00, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b001111000000rrrr, lslc
	{ "lslc", MCORE_CPU_DFLT, 0x3c00, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b0011110iiiiirrrr, lsli
	{ "lsli", MCORE_CPU_DFLT, 0x3c00, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b001111100000rrrr, lsrc
	{ "lsrc", MCORE_CPU_DFLT, 0x3e00, 0xfff0, RZ_ANALYSIS_OP_TYPE_NULL, 1, { { 0xf, 0, TYPE_REG }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b0011111iiiiirrrr, lsri
	{ "lsri", MCORE_CPU_DFLT, 0x3e00, 0xfe00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x1f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b01000000ssssrrrr, omflip0 620
	{ "omflip0", MCORE_CPU_620, 0x4000, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01000001ssssrrrr, omflip1 620
	{ "omflip1", MCORE_CPU_620, 0x4100, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01000010ssssrrrr, omflip2 620
	{ "omflip2", MCORE_CPU_620, 0x4200, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01000011ssssrrrr, omflip3 620
	{ "omflip3", MCORE_CPU_620, 0x4300, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b010001xxssssrrrr, --
	// 0b01001xxxssssrrrr, --
	// 0b01010000ssssrrrr, muls 610E
	{ "muls", MCORE_CPU_610E, 0x5000, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01010001ssssrrrr, mulsa 610E
	{ "mulsa", MCORE_CPU_610E, 0x5100, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01010010ssssrrrr, mulss 610E
	{ "mulss", MCORE_CPU_610E, 0x5200, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01010011ssssrrrr, --
	// 0b01010100ssssrrrr, mulu 610E
	{ "mulu", MCORE_CPU_610E, 0x5400, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01010101ssssrrrr, mulua 610E
	{ "mulua", MCORE_CPU_610E, 0x5500, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01010110ssssrrrr, mulus 610E
	{ "mulus", MCORE_CPU_610E, 0x5600, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01010111ssssrrrr, --
	// 0b01011000ssssrrrr, vmulsh 610E
	{ "vmulsh", MCORE_CPU_610E, 0x5800, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01011001ssssrrrr, vmulsha 610E
	{ "vmulsha", MCORE_CPU_610E, 0x5900, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01011010ssssrrrr, vmulshs 610E
	{ "vmulshs", MCORE_CPU_610E, 0x5a00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01011011ssssrrrr, --
	// 0b01011100ssssrrrr, vmulsw 610E
	{ "vmulsw", MCORE_CPU_610E, 0x5c00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01011101ssssrrrr, vmulswa 610E
	{ "vmulswa", MCORE_CPU_610E, 0x5d00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01011110ssssrrrr, vmulsws 610E
	{ "vmulsws", MCORE_CPU_610E, 0x5e00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01011111ssssrrrr, --
	// 0b01100iiiiiiirrrr, movi
	{ "movi", MCORE_CPU_DFLT, 0x6000, 0xf800, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0x7f0, 4, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b01101000ssssrrrr, mulsh
	{ "mulsh", MCORE_CPU_DFLT, 0x6800, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01101001ssssrrrr, mulsha 610E
	{ "mulsha", MCORE_CPU_610E, 0x6900, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01101010ssssrrrr, mulshs 610E
	{ "mulshs", MCORE_CPU_610E, 0x6a00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01101011sssssrrr, cprcr cp
	{ "cprcr", MCORE_CPU_DFLT, 0x6b00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0x7, 0, TYPE_REG }, { 0xf8, 3, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b01101100ssssrrrr, mulsw 610E
	{ "mulsw", MCORE_CPU_610E, 0x6c00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01101101ssssrrrr, mulswa 610E
	{ "mulswa", MCORE_CPU_610E, 0x6d00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01101110ssssrrrr, mulsws 610E
	{ "mulsws", MCORE_CPU_610E, 0x6e00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0xf, 0, TYPE_REG }, { 0xf0, 4, TYPE_REG }, { 0 }, { 0 }, { 0 } } },
	// 0b01101111sssssrrr, cpwcr cp
	{ "cpwcr", MCORE_CPU_DFLT, 0x6f00, 0xff00, RZ_ANALYSIS_OP_TYPE_NULL, 2, { { 0x7, 0, TYPE_REG }, { 0xf8, 3, TYPE_IMM }, { 0 }, { 0 }, { 0 } } },
	// 0b01110000dddddddd, jmpi
	{ "jmpi", MCORE_CPU_DFLT, 0x7000, 0xff00, RZ_ANALYSIS_OP_TYPE_IJMP, 1, { { 0xff, 0, TYPE_POOL }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b0111zzzzdddddddd, lrw
	{ "lrw", MCORE_CPU_DFLT, 0x7000, 0xf000, RZ_ANALYSIS_OP_TYPE_LOAD, 2, { { 0xf00, 8, TYPE_REG }, { 0xff, 0, TYPE_POOL }, { 0 }, { 0 }, { 0 } } },
	// 0b1000zzzziiiirrrr, ld.w
	{ "ld.w", MCORE_CPU_DFLT, 0x8000, 0xf000, RZ_ANALYSIS_OP_TYPE_LOAD, 4, { { 0xf, 0, TYPE_NONE }, { 0xf0, 4, TYPE_NONE }, { 0xf00, 8, TYPE_NONE }, { 0x6000, 13, TYPE_NONE }, { 0 } } },
	// 0b1001zzzziiiirrrr, st.w
	{ "st.w", MCORE_CPU_DFLT, 0x9000, 0xf000, RZ_ANALYSIS_OP_TYPE_STORE, 4, { { 0xf, 0, TYPE_NONE }, { 0xf0, 4, TYPE_NONE }, { 0xf00, 8, TYPE_NONE }, { 0x6000, 13, TYPE_NONE }, { 0 } } },
	// 0b1010zzzziiiirrrr, ld.b
	{ "ld.b", MCORE_CPU_DFLT, 0xa000, 0xf000, RZ_ANALYSIS_OP_TYPE_LOAD, 4, { { 0xf, 0, TYPE_NONE }, { 0xf0, 4, TYPE_NONE }, { 0xf00, 8, TYPE_NONE }, { 0x6000, 13, TYPE_NONE }, { 0 } } },
	// 0b1011zzzziiiirrrr, st.b
	{ "st.b", MCORE_CPU_DFLT, 0xb000, 0xf000, RZ_ANALYSIS_OP_TYPE_STORE, 4, { { 0xf, 0, TYPE_NONE }, { 0xf0, 4, TYPE_NONE }, { 0xf00, 8, TYPE_NONE }, { 0x6000, 13, TYPE_NONE }, { 0 } } },
	// 0b1100zzzziiiirrrr, ld.h
	{ "ld.h", MCORE_CPU_DFLT, 0xc000, 0xf000, RZ_ANALYSIS_OP_TYPE_LOAD, 4, { { 0xf, 0, TYPE_NONE }, { 0xf0, 4, TYPE_NONE }, { 0xf00, 8, TYPE_NONE }, { 0x6000, 13, TYPE_NONE }, { 0 } } },
	// 0b1101zzzziiiirrrr, st.h
	{ "st.h", MCORE_CPU_DFLT, 0xd000, 0xf000, RZ_ANALYSIS_OP_TYPE_STORE, 4, { { 0xf, 0, TYPE_NONE }, { 0xf0, 4, TYPE_NONE }, { 0xf00, 8, TYPE_NONE }, { 0x6000, 13, TYPE_NONE }, { 0 } } },
	// 0b11100ddddddddddd, bt
	{ "bt", MCORE_CPU_DFLT, 0xe000, 0xf800, RZ_ANALYSIS_OP_TYPE_CJMP, 1, { { 0x7ff, 0, TYPE_JMP }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b11101ddddddddddd, bf
	{ "bf", MCORE_CPU_DFLT, 0xe800, 0xf800, RZ_ANALYSIS_OP_TYPE_CJMP, 1, { { 0x7ff, 0, TYPE_JMP }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b11110ddddddddddd, br
	{ "br", MCORE_CPU_DFLT, 0xf000, 0xf800, RZ_ANALYSIS_OP_TYPE_JMP, 1, { { 0x7ff, 0, TYPE_JMP }, { 0 }, { 0 }, { 0 }, { 0 } } },
	// 0b11111ddddddddddd, bsr
	{ "bsr", MCORE_CPU_DFLT, 0xf800, 0xf800, RZ_ANALYSIS_OP_TYPE_CALL, 1, { { 0x7ff, 0, TYPE_JMP }, { 0 }, { 0 }, { 0 }, { 0 } } },
};

static mcore_t *find_instruction(ut16 data) {
	mcore_t *op = RZ_NEW0(mcore_t);
	if (!op) {
		return NULL;
	}
	op->bytes = data;
	op->size = MCORE_INSTR_ALIGN;
	op->name = "illegal";
	op->type = RZ_ANALYSIS_OP_TYPE_ILL;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(mcore_instructions); i++) {
		const mcore_ops_t *desc = &mcore_instructions[i];
		if ((data & desc->mask) != desc->value) {
			continue;
		}
		op->type = desc->type;
		op->name = desc->name;
		op->n_args = desc->n_args;
		for (size_t k = 0; k < desc->n_args; k++) {
			op->args[k].value = (data & desc->args[k].mask) >> desc->args[k].shift;
			op->args[k].type = desc->args[k].type;
		}
		break;
	}
	if (op->type == RZ_ANALYSIS_OP_TYPE_RJMP && op->args[0].value == MCORE_LINK_REGISTER) {
		op->type = RZ_ANALYSIS_OP_TYPE_RET;
	}
	return op;
}

int mcore_init(mcore_handle *handle, const ut8 *buffer, const ut32 size, bool big_endian) {
	if (!handle || !buffer || size < 2) {
		return 1;
	}
	handle->pos = buffer;
	handle->end = buffer + size;
	handle->big_endian = big_endian;
	return 0;
}

mcore_t *mcore_next(mcore_handle *handle) {
	mcore_t *op = NULL;
	if (!handle || handle->pos + MCORE_INSTR_ALIGN > handle->end) {
		return NULL;
	}

	op = find_instruction(rz_read_ble16(handle->pos, handle->big_endian));
	handle->pos += MCORE_INSTR_ALIGN;

	return op;
}

void mcore_free(mcore_t *instr) {
	free(instr);
}

/**
 * \brief The target of a branch at \p addr. \p field is its signed 11 bit displacement in instructions.
 */
ut64 mcore_branch_target(ut64 addr, ut32 field) {
	return addr + MCORE_INSTR_ALIGN + rz_bits_sign_ext64(field, 11) * MCORE_INSTR_ALIGN;
}

/**
 * \brief The address of the word in the literal pool which the instruction at \p addr loads.
 */
ut64 mcore_pool_address(ut64 addr, ut32 field) {
	return (addr + MCORE_INSTR_ALIGN + ((ut64)field << 2)) & ~(ut64)3;
}

static void print_loop(char *str, int size, ut64 addr, mcore_t *instr) {
	int add = snprintf(str, size, "%s", instr->name);
	for (ut32 i = 0; i < instr->n_args && add < size; i++) {
		const char *comma = i ? "," : "";
		ut32 value = instr->args[i].value;
		switch (instr->args[i].type) {
		case TYPE_REG:
			add += snprintf(str + add, size - add, "%s r%u", comma, value);
			break;
		case TYPE_IMM:
			add += snprintf(str + add, size - add, "%s 0x%x", comma, value);
			break;
		case TYPE_OIMM:
			add += snprintf(str + add, size - add, "%s 0x%x", comma, value + 1);
			break;
		case TYPE_IMM_32:
			add += snprintf(str + add, size - add, "%s 0x20", comma);
			break;
		case TYPE_POOL:
			add += snprintf(str + add, size - add, "%s [0x%" PFMT64x "]", comma, mcore_pool_address(addr, value));
			break;
		case TYPE_JMP:
			add += snprintf(str + add, size - add, "%s 0x%" PFMT64x, comma, mcore_branch_target(addr, value));
			break;
		case TYPE_CTRL:
			add += snprintf(str + add, size - add, "%s %s", comma, mcore_ctrl_registers[value]);
			break;
		default:
			break;
		}
	}
}

void mcore_snprint(char *str, int size, ut64 addr, mcore_t *instr) {
	ut32 imm;
	if (!instr || !str) {
		return;
	}
	switch (instr->n_args) {
	case 4: // ld and st
		imm = instr->args[1].value << load_shift[instr->args[3].value];
		snprintf(str, size, "%s r%u, (r%u, 0x%x)",
			instr->name, instr->args[2].value, instr->args[0].value, imm);
		break;
	default:
		print_loop(str, size, addr, instr);
		break;
	}
}
