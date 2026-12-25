// SPDX-FileCopyrightText: 2012-2020 houndthe <cgkajm@gmail.com>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-FileCopyrightText: 2024 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2025 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2025 Billow <billow.fun@gmail.com>
// SPDX-FileCopyrightText: 2025 billow <billow.fun@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The names which the register profiles use for the register numbers of DWARF. They
// contain the tables of isa/*/*_dwarf_regnum_table.h, a missing entry is nil.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	// Returns nil if the cpu is not a variant of the C6000.
	c6x_desc_from_cpu :: proc(cpu: cstring) -> rawptr ---
}

@(rodata, private = "file")
dwarf_registers_dummy := [64]cstring {
	"reg0", "reg1", "reg2", "reg3", "reg4", "reg5", "reg6", "reg7", "reg8", "reg9", "reg10", "reg11", "reg12",
	"reg13", "reg14", "reg15", "reg16", "reg17", "reg18", "reg19", "reg20", "reg21", "reg22", "reg23", "reg24",
	"reg25", "reg26", "reg27", "reg28", "reg29", "reg30", "reg31", "reg32", "reg33", "reg34", "reg35", "reg36",
	"reg37", "reg38", "reg39", "reg40", "reg41", "reg42", "reg43", "reg44", "reg45", "reg46", "reg47", "reg48",
	"reg49", "reg50", "reg51", "reg52", "reg53", "reg54", "reg55", "reg56", "reg57", "reg58", "reg59", "reg60",
	"reg61", "reg62", "reg63",
}

@(rodata, private = "file")
dwarf_registers_mips := [66]cstring {
	"zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1",
	"s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra", "fp0", "fp1", "fp2", "fp3",
	"fp4", "fp5", "fp6", "fp7", "fp8", "fp9", "fp10", "fp11", "fp12", "fp13", "fp14", "fp15", "fp16", "fp17", "fp18",
	"fp19", "fp20", "fp21", "fp22", "fp23", "fp24", "fp25", "fp26", "fp27", "fp28", "fp29", "fp30", "fp31", "hi",
	"lo",
}

@(rodata, private = "file")
dwarf_registers_sparc := [96]cstring {
	"g0", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "o0", "o1", "o2", "o3", "o4", "o5", "sp", "o7", "l0", "l1", "l2",
	"l3", "l4", "l5", "l6", "l7", "i0", "i1", "i2", "i3", "i4", "i5", "fp", "i7", "f0", "f1", "f2", "f3", "f4", "f5",
	"f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19", "f20", "f21",
	"f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31", "f32", "f33", "f34", "f35", "f36", "f37",
	"f38", "f39", "f40", "f41", "f42", "f43", "f44", "f45", "f46", "f47", "f48", "f49", "f50", "f51", "f52", "f53",
	"f54", "f55", "f56", "f57", "f58", "f59", "f60", "f61", "f62", "f63",
}

@(rodata, private = "file")
dwarf_registers_loongarch := [32]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16",
	"r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31",
}

@(rodata, private = "file")
dwarf_registers_s390 := [66]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "f0", "f2",
	"f4", "f6", "f1", "f3", "f5", "f7", "f8", "f10", "f12", "f14", "f9", "f11", "f13", "f15", "c0", "c1", "c2", "c3",
	"c4", "c5", "c6", "c7", "c8", "c9", "c10", "c11", "c12", "c13", "c14", "c15", "a0", "a1", "a2", "a3", "a4", "a5",
	"a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15", "pswm", "pswa",
}

@(rodata, private = "file")
dwarf_registers_riscv := [128]cstring {
	0 = "x0", 1 = "x1", 2 = "x2", 3 = "x3", 4 = "x4", 5 = "x5", 6 = "x6", 7 = "x7", 8 = "x8", 9 = "x9", 10 = "x10",
	11 = "x11", 12 = "x12", 13 = "x13", 14 = "x14", 15 = "x15", 16 = "x16", 17 = "x17", 18 = "x18", 19 = "x19",
	20 = "x20", 21 = "x21", 22 = "x22", 23 = "x23", 24 = "x24", 25 = "x25", 26 = "x26", 27 = "x27", 28 = "x28",
	29 = "x29", 30 = "x30", 31 = "x31", 32 = "f0", 33 = "f1", 34 = "f2", 35 = "f3", 36 = "f4", 37 = "f5", 38 = "f6",
	39 = "f7", 40 = "f8", 41 = "f9", 42 = "f10", 43 = "f11", 44 = "f12", 45 = "f13", 46 = "f14", 47 = "f15",
	48 = "f16", 49 = "f17", 50 = "f18", 51 = "f19", 52 = "f20", 53 = "f21", 54 = "f22", 55 = "f23", 56 = "f24",
	57 = "f25", 58 = "f26", 59 = "f27", 60 = "f28", 61 = "f29", 62 = "f30", 63 = "f31", 96 = "v0", 97 = "v1",
	98 = "v2", 99 = "v3", 100 = "v4", 101 = "v5", 102 = "v6", 103 = "v7", 104 = "v8", 105 = "v9", 106 = "v10",
	107 = "v11", 108 = "v12", 109 = "v13", 110 = "v14", 111 = "v15", 112 = "v16", 113 = "v17", 114 = "v18",
	115 = "v19", 116 = "v20", 117 = "v21", 118 = "v22", 119 = "v23", 120 = "v24", 121 = "v25", 122 = "v26",
	123 = "v27", 124 = "v28", 125 = "v29", 126 = "v30", 127 = "v31",
}

@(rodata, private = "file")
dwarf_registers_x86_64 := [25]cstring {
	0 = "rax", 1 = "rdx", 2 = "rcx", 3 = "rbx", 4 = "rsi", 5 = "rdi", 6 = "rbp", 7 = "rsp", 8 = "r8", 9 = "r9",
	10 = "r10", 11 = "r11", 12 = "r12", 13 = "r13", 14 = "r14", 15 = "r15", 17 = "xmm0", 18 = "xmm1", 19 = "xmm2",
	20 = "xmm3", 21 = "xmm4", 22 = "xmm5", 23 = "xmm6", 24 = "xmm7",
}

@(rodata, private = "file")
dwarf_registers_x86 := [46]cstring {
	0 = "eax", 1 = "edx", 2 = "ecx", 3 = "ebx", 4 = "esp", 5 = "ebp", 6 = "esi", 7 = "edi", 8 = "eax", 9 = "EFLAGS",
	11 = "st0", 12 = "st1", 13 = "st2", 14 = "st3", 15 = "st4", 16 = "st5", 17 = "st6", 18 = "st7", 21 = "xmm0",
	22 = "xmm1", 23 = "xmm2", 24 = "xmm3", 25 = "xmm4", 26 = "xmm5", 27 = "xmm6", 28 = "xmm7", 29 = "mm0",
	30 = "mm1", 31 = "mm2", 32 = "mm3", 33 = "mm4", 34 = "mm5", 35 = "mm6", 36 = "mm7", 40 = "es", 41 = "cs",
	42 = "ss", 43 = "ds", 44 = "fs", 45 = "gs",
}

@(rodata, private = "file")
dwarf_registers_ppc := [1156]cstring {
	0 = "r0", 1 = "r1", 2 = "r2", 3 = "r3", 4 = "r4", 5 = "r5", 6 = "r6", 7 = "r7", 8 = "r8", 9 = "r9", 10 = "r10",
	11 = "r11", 12 = "r12", 13 = "r13", 14 = "r14", 15 = "r15", 16 = "r16", 17 = "r17", 18 = "r18", 19 = "r19",
	20 = "r20", 21 = "r21", 22 = "r22", 23 = "r23", 24 = "r24", 25 = "r25", 26 = "r26", 27 = "r27", 28 = "r28",
	29 = "r29", 30 = "r30", 31 = "r31", 32 = "f0", 33 = "f1", 34 = "f2", 35 = "f3", 36 = "f4", 37 = "f5", 38 = "f6",
	39 = "f7", 40 = "f8", 41 = "f9", 42 = "f10", 43 = "f11", 44 = "f12", 45 = "f13", 46 = "f14", 47 = "f15",
	48 = "f16", 49 = "f17", 50 = "f18", 51 = "f19", 52 = "f20", 53 = "f21", 54 = "f22", 55 = "f23", 56 = "f24",
	57 = "f25", 58 = "f26", 59 = "f27", 60 = "f28", 61 = "f29", 62 = "f30", 63 = "f31", 64 = "cr", 65 = "fpscr",
	66 = "msr", 70 = "sr0", 71 = "sr1", 72 = "sr2", 73 = "sr3", 74 = "sr4", 75 = "sr5", 76 = "sr6", 77 = "sr7",
	78 = "sr8", 79 = "sr9", 80 = "sr10", 81 = "sr11", 82 = "sr12", 83 = "sr13", 84 = "sr14", 85 = "sr15", 99 = "acc",
	100 = "mq", 101 = "xer", 104 = "rtcu", 105 = "rtcl", 108 = "lr", 109 = "ctr", 118 = "dsisr", 119 = "dar",
	122 = "dec", 125 = "sdr1", 126 = "srr0", 127 = "srr1", 356 = "vrsave", 372 = "sprg0", 373 = "sprg1",
	374 = "sprg2", 375 = "sprg3", 380 = "asr", 382 = "ear", 384 = "tb", 385 = "tbu", 387 = "pvr", 612 = "spefscr",
	628 = "ibat0u", 629 = "ibat0l", 630 = "ibat1u", 631 = "ibat1l", 632 = "ibat2u", 633 = "ibat2l", 634 = "ibat3u",
	635 = "ibat3l", 636 = "dbat0u", 637 = "dbat0l", 638 = "dbat1u", 639 = "dbat1l", 640 = "dbat2u", 641 = "dbat2l",
	642 = "dbat3u", 643 = "dbat3l", 1108 = "hid0", 1109 = "hid1", 1110 = "hid2", 1113 = "hid5", 1123 = "hid15",
	1124 = "vr0", 1125 = "vr1", 1126 = "vr2", 1127 = "vr3", 1128 = "vr4", 1129 = "vr5", 1130 = "vr6", 1131 = "vr7",
	1132 = "vr8", 1133 = "vr9", 1134 = "vr10", 1135 = "vr11", 1136 = "vr12", 1137 = "vr13", 1138 = "vr14",
	1139 = "vr15", 1140 = "vr16", 1141 = "vr17", 1142 = "vr18", 1143 = "vr19", 1144 = "vr20", 1145 = "vr21",
	1146 = "vr22", 1147 = "vr23", 1148 = "vr24", 1149 = "vr25", 1150 = "vr26", 1151 = "vr27", 1152 = "vr28",
	1153 = "vr29", 1154 = "vr30", 1155 = "vr31",
}

@(rodata, private = "file")
dwarf_registers_sh := [18]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "pc", "pr",
}

@(rodata, private = "file")
dwarf_registers_tricore := [50]cstring {
	"d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15", "a0", "a1",
	"a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15", "e0", "e2", "e4", "e6",
	"e8", "e10", "e12", "e14", "psw", "pcxi", "pc", "pcx", "lcx", "isp", "icr", "pipn", "biv", "btv",
}

@(rodata, private = "file")
dwarf_registers_arm64 := [128]cstring {
	"X0", "X1", "X2", "X3", "X4", "X5", "X6", "X7", "X8", "X9", "X10", "X11", "X12", "X13", "X14", "X15", "X16",
	"X17", "X18", "X19", "X20", "X21", "X22", "X23", "X24", "X25", "X26", "X27", "X28", "X29", "X30", "SP", "PC",
	"ELR_mode", "RA_SIGN_STATE", "TPIDRRO_ELO", "TPIDR_ELO", "TPIDR_EL1", "TPIDR_EL2", "TPIDR_EL3", "Reserved",
	"Reserved", "Reserved", "Reserved", "Reserved", "Reserved", "VG", "FFR", "P0", "P1", "P2", "P3", "P4", "P5",
	"P6", "P7", "P8", "P9", "P10", "P11", "P12", "P13", "P14", "P15", "V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7",
	"V8", "V9", "V10", "V11", "V12", "V13", "V14", "V15", "V16", "V17", "V18", "V19", "V20", "V21", "V22", "V23",
	"V24", "V25", "V26", "V27", "V28", "V29", "V30", "V31", "Z0", "Z1", "Z2", "Z3", "Z4", "Z5", "Z6", "Z7", "Z8",
	"Z9", "Z10", "Z11", "Z12", "Z13", "Z14", "Z15", "Z16", "Z17", "Z18", "Z19", "Z20", "Z21", "Z22", "Z23", "Z24",
	"Z25", "Z26", "Z27", "Z28", "Z29", "Z30", "Z31",
}

@(rodata, private = "file")
dwarf_registers_arm32 := [324]cstring {
	0 = "r0", 1 = "r1", 2 = "r2", 3 = "r3", 4 = "r4", 5 = "r5", 6 = "r6", 7 = "r7", 8 = "r8", 9 = "r9", 10 = "r10",
	11 = "r11", 12 = "r12", 13 = "r13", 14 = "r14", 15 = "r15", 64 = "s0", 65 = "s1", 66 = "s2", 67 = "s3",
	68 = "s4", 69 = "s5", 70 = "s6", 71 = "s7", 72 = "s8", 73 = "s9", 74 = "s10", 75 = "s11", 76 = "s12", 77 = "s13",
	78 = "s14", 79 = "s15", 80 = "s16", 81 = "s17", 82 = "s18", 83 = "s19", 84 = "s20", 85 = "s21", 86 = "s22",
	87 = "s23", 88 = "s24", 89 = "s25", 90 = "s26", 91 = "s27", 92 = "s28", 93 = "s29", 94 = "s30", 95 = "s31",
	96 = "f0", 97 = "f1", 98 = "f2", 99 = "f3", 100 = "f4", 101 = "f5", 102 = "f6", 103 = "f7", 104 = "wCGR0",
	105 = "wCGR1", 106 = "wCGR2", 107 = "wCGR3", 108 = "wCGR4", 109 = "wCGR5", 110 = "wCGR6", 111 = "wCGR7",
	112 = "wR0", 113 = "wR1", 114 = "wR2", 115 = "wR3", 116 = "wR4", 117 = "wR5", 118 = "wR6", 119 = "wR7",
	120 = "wR8", 121 = "wR9", 122 = "wR10", 123 = "wR11", 124 = "wR12", 125 = "wR13", 126 = "wR14", 127 = "wR15",
	128 = "SPSR", 129 = "SPSR_FIQ", 130 = "SPSR_IRQ", 131 = "SPSR_ABT", 132 = "SPSR_UND", 133 = "SPSR_SVC",
	143 = "RA_AUTH_CODE", 144 = "R8_USR", 145 = "R9_USR", 146 = "R10_USR", 147 = "R11_USR", 148 = "R12_USR",
	149 = "R13_USR", 150 = "R14_USR", 151 = "R8_FIQ", 152 = "R9_FIQ", 153 = "R10_FIQ", 154 = "R11_FIQ",
	155 = "R12_FIQ", 156 = "R13_FIQ", 157 = "R14_FIQ", 158 = "R13_IRQ", 159 = "R14_IRQ", 160 = "R13_ABT",
	161 = "R14_ABT", 162 = "R13_UND", 163 = "R14_UND", 164 = "R13_SVC", 165 = "R14_SVC", 192 = "wC0", 193 = "wC1",
	194 = "wC2", 195 = "wC3", 196 = "wC4", 197 = "wC5", 198 = "wC6", 199 = "wC7", 256 = "D0", 257 = "D1", 258 = "D2",
	259 = "D3", 260 = "D4", 261 = "D5", 262 = "D6", 263 = "D7", 264 = "D8", 265 = "D9", 266 = "D10", 267 = "D11",
	268 = "D12", 269 = "D13", 270 = "D14", 271 = "D15", 272 = "D16", 273 = "D17", 274 = "D18", 275 = "D19",
	276 = "D20", 277 = "D21", 278 = "D22", 279 = "D23", 280 = "D24", 281 = "D25", 282 = "D26", 283 = "D27",
	284 = "D28", 285 = "D29", 286 = "D30", 287 = "D31", 320 = "TPIDRURO", 321 = "TPIDRURW", 322 = "TPIDPR",
	323 = "HTPIDPR",
}

@(rodata, private = "file")
dwarf_registers_hexagon := [260]cstring {
	0 = "R0", 1 = "R1", 2 = "R2", 3 = "R3", 4 = "R4", 5 = "R5", 6 = "R6", 7 = "R7", 8 = "R8", 9 = "R9", 10 = "R10",
	11 = "R11", 12 = "R12", 13 = "R13", 14 = "R14", 15 = "R15", 16 = "R16", 17 = "R17", 18 = "R18", 19 = "R19",
	20 = "R20", 21 = "R21", 22 = "R22", 23 = "R23", 24 = "R24", 25 = "R25", 26 = "R26", 27 = "R27", 28 = "R28",
	29 = "R29", 30 = "R30", 31 = "R31", 32 = "R1:0", 34 = "R3:2", 36 = "R5:4", 38 = "R7:6", 40 = "R9:8",
	42 = "R11:10", 44 = "R13:12", 46 = "R15:14", 48 = "R17:16", 50 = "R19:18", 52 = "R21:20", 54 = "R23:22",
	56 = "R25:24", 58 = "R27:26", 60 = "R29:28", 62 = "R31:30", 63 = "P0", 64 = "P1", 65 = "P2", 66 = "P3",
	67 = "C0", 68 = "C1", 69 = "C2", 70 = "C3", 71 = "C4", 72 = "C5", 73 = "C6", 74 = "C7", 75 = "C8", 76 = "C9",
	77 = "C10", 78 = "C11", 79 = "C12", 80 = "C13", 81 = "C14", 82 = "C15", 83 = "C16", 84 = "C17", 85 = "C18",
	86 = "C19", 87 = "C20", 88 = "C21", 89 = "C22", 90 = "C23", 91 = "C24", 92 = "C25", 93 = "C26", 94 = "C27",
	95 = "C28", 96 = "C29", 97 = "C30", 98 = "C31", 99 = "V0", 100 = "V1", 101 = "V2", 102 = "V3", 103 = "V4",
	104 = "V5", 105 = "V6", 106 = "V7", 107 = "V8", 108 = "V9", 109 = "V10", 110 = "V11", 111 = "V12", 112 = "V13",
	113 = "V14", 114 = "V15", 115 = "V16", 116 = "V17", 117 = "V18", 118 = "V19", 119 = "V20", 120 = "V21",
	121 = "V22", 122 = "V23", 123 = "V24", 124 = "V25", 125 = "V26", 126 = "V27", 127 = "V28", 128 = "V29",
	129 = "V30", 130 = "V31", 131 = "Q0", 132 = "Q1", 133 = "Q2", 134 = "Q3", 144 = "S0", 145 = "S1", 146 = "S2",
	147 = "S3", 148 = "S4", 149 = "S5", 150 = "S6", 151 = "S7", 152 = "S8", 153 = "S9", 154 = "S10", 155 = "S11",
	156 = "S12", 157 = "S13", 158 = "S14", 159 = "S15", 160 = "S16", 161 = "S17", 162 = "S18", 163 = "S19",
	164 = "S20", 165 = "S21", 166 = "S22", 167 = "S23", 168 = "S24", 169 = "S25", 170 = "S26", 171 = "S27",
	172 = "S28", 173 = "S29", 174 = "S30", 175 = "S31", 176 = "S32", 177 = "S33", 178 = "S34", 179 = "S35",
	180 = "S36", 181 = "S37", 182 = "S38", 183 = "S39", 184 = "S40", 185 = "S41", 186 = "S42", 187 = "S43",
	188 = "S44", 189 = "S45", 190 = "S46", 191 = "S47", 192 = "S48", 193 = "S49", 194 = "S50", 195 = "S51",
	196 = "S52", 197 = "S53", 198 = "S54", 199 = "S55", 200 = "S56", 201 = "S57", 202 = "S58", 203 = "S59",
	204 = "S60", 205 = "S61", 206 = "S62", 207 = "S63", 208 = "S64", 209 = "S65", 210 = "S66", 211 = "S67",
	212 = "S68", 213 = "S69", 214 = "S70", 215 = "S71", 216 = "S72", 217 = "S73", 218 = "S74", 219 = "S75",
	220 = "G0", 221 = "G1", 222 = "G2", 223 = "G3", 224 = "G4", 225 = "G5", 226 = "G6", 227 = "G7", 228 = "G8",
	229 = "G9", 230 = "G10", 231 = "G11", 232 = "G12", 233 = "G13", 234 = "G14", 235 = "G15", 236 = "G16",
	237 = "G17", 238 = "G18", 239 = "G19", 240 = "G20", 241 = "G21", 242 = "G22", 243 = "G23", 244 = "G24",
	245 = "G25", 246 = "G26", 247 = "G27", 248 = "G28", 249 = "G29", 250 = "G30", 251 = "G31", 252 = "V3:0",
	253 = "V7:4", 254 = "V11:8", 255 = "V15:12", 256 = "V19:16", 257 = "V23:20", 258 = "V27:24", 259 = "V31:28",
}

@(rodata, private = "file")
dwarf_registers_v850e3v5 := [406]cstring {
	0 = "r0", 1 = "r1", 2 = "r2", 3 = "r3", 4 = "r4", 5 = "r5", 6 = "r6", 7 = "r7", 8 = "r8", 9 = "r9", 10 = "r10",
	11 = "r11", 12 = "r12", 13 = "r13", 14 = "r14", 15 = "r15", 16 = "r16", 17 = "r17", 18 = "r18", 19 = "r19",
	20 = "r20", 21 = "r21", 22 = "r22", 23 = "r23", 24 = "r24", 25 = "r25", 26 = "r26", 27 = "r27", 28 = "r28",
	29 = "r29", 30 = "r30", 31 = "r31", 32 = "eipc", 33 = "eipsw", 34 = "fepc", 35 = "fepsw", 37 = "psw",
	44 = "sesr", 45 = "eiic", 46 = "feic", 48 = "ctpc", 49 = "ctpsw", 52 = "ctbp", 60 = "eiwr", 61 = "fewr",
	63 = "bsel", 64 = "pc", 128 = "fpsr", 129 = "fpepc", 130 = "fpst", 131 = "fpcc", 132 = "fpcfg", 133 = "fpec",
	150 = "mcfg0", 151 = "mcfg1", 152 = "rbase", 153 = "ebase", 154 = "intbp", 155 = "mctl", 156 = "pid",
	157 = "fpipr", 160 = "tcsel", 161 = "sccfg", 162 = "scbp", 163 = "hvccfg", 164 = "hvcbp", 165 = "vsel",
	166 = "vmprt0", 167 = "vmprt1", 168 = "vmprt2", 173 = "vmscctl", 174 = "vmsctbl0", 175 = "vmsctbl1",
	176 = "vmsctbl2", 177 = "vmsctbl3", 182 = "htcfg0", 187 = "htctl", 188 = "mea", 189 = "asid", 190 = "mei",
	191 = "ispr", 192 = "pmr", 193 = "icsr", 194 = "intcfg", 198 = "tlbsch", 205 = "htscctl", 206 = "htsctbl0",
	207 = "htsctbl1", 208 = "htsctbl2", 209 = "htsctbl3", 210 = "htsctbl4", 211 = "htsctbl5", 212 = "htsctbl6",
	213 = "htsctbl7", 246 = "tlbidx", 250 = "telo0", 251 = "telo1", 252 = "tehi0", 253 = "tehi1", 256 = "tlbcfg",
	258 = "bwerrl", 259 = "bwerrh", 260 = "brerrl", 261 = "brerrh", 262 = "ictagl", 263 = "ictagh", 264 = "icdatl",
	265 = "icdath", 266 = "dctagl", 267 = "dctagh", 268 = "dcdatl", 269 = "dcdath", 270 = "icctrl", 271 = "dcctrl",
	272 = "iccfg", 273 = "dccfg", 274 = "icerr", 275 = "dcerr", 278 = "mpm", 279 = "mprc", 282 = "mpbrgn",
	283 = "mptrgn", 286 = "mca", 287 = "mcs", 288 = "mcc", 289 = "mcr", 298 = "mpprt0", 299 = "mpprt1",
	300 = "mpprt2", 310 = "mpla0", 311 = "mpua0", 312 = "mpat0", 314 = "mpla1", 315 = "mpua1", 316 = "mpat1",
	318 = "mpla2", 319 = "mpua2", 320 = "mpat2", 322 = "mpla3", 323 = "mpua3", 324 = "mpat3", 326 = "mpla4",
	327 = "mpua4", 328 = "mpat4", 330 = "mpla5", 331 = "mpua5", 332 = "mpat5", 334 = "mpla6", 335 = "mpua6",
	336 = "mpat6", 338 = "mpla7", 339 = "mpua7", 340 = "mpat7", 342 = "mpla8", 343 = "mpua8", 344 = "mpat8",
	346 = "mpla9", 347 = "mpua9", 348 = "mpat9", 350 = "mpla10", 351 = "mpua10", 352 = "mpat10", 354 = "mpla11",
	355 = "mpua11", 356 = "mpat11", 358 = "mpla12", 359 = "mpua12", 360 = "mpat12", 362 = "mpla13", 363 = "mpua13",
	364 = "mpat13", 366 = "mpla14", 367 = "mpua14", 368 = "mpat14", 370 = "mpla15", 371 = "mpua15", 372 = "mpat15",
	374 = "vr0", 375 = "vr1", 376 = "vr2", 377 = "vr3", 378 = "vr4", 379 = "vr5", 380 = "vr6", 381 = "vr7",
	382 = "vr8", 383 = "vr9", 384 = "vr10", 385 = "vr11", 386 = "vr12", 387 = "vr13", 388 = "vr14", 389 = "vr15",
	390 = "vr16", 391 = "vr17", 392 = "vr18", 393 = "vr19", 394 = "vr20", 395 = "vr21", 396 = "vr22", 397 = "vr23",
	398 = "vr24", 399 = "vr25", 400 = "vr26", 401 = "vr27", 402 = "vr28", 403 = "vr29", 404 = "vr30", 405 = "vr31",
}

@(rodata, private = "file")
dwarf_registers_v850e2 := [150]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16",
	"r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "eipc",
	"eipsw", "fepc", "fepsw", "ecr", "psw", "pid", "cfg", "", "", "", "sccfg", "scbp", "eiic", "feic", "dbic",
	"ctpc", "ctpsw", "dbpc", "dbpsw", "ctbp", "dir", "", "", "", "", "", "", "eiwr", "fewr", "dbwr", "bsel", "pc",
	"", "vsecr", "vstid", "vsadr", "", "vmecr", "vmtid", "vmadr", "", "vpecr", "vptid", "vpadr", "", "", "", "", "",
	"", "", "", "", "", "", "", "", "mca", "mcs", "mcc", "mcr", "mpm", "mpc", "tid", "", "", "", "ipa0l", "ipa0u",
	"ipa1l", "ipa1u", "ipa2l", "ipa2u", "ipa3l", "ipa3u", "ipa4l", "ipa4u", "dpa0l", "dpa0u", "dpa1l", "dpa1u",
	"dpa2l", "dpa2u", "dpa3l", "dpa3u", "dpa4l", "dpa4u", "dpa5l", "dpa5u", "", "", "", "", "", "", "fpsr", "fpepc",
	"fpst", "fpcc", "fpcfg", "fpec", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "fpspc",
}

@(rodata, private = "file")
dwarf_registers_v850e := [66]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16",
	"r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "eipc",
	"eipsw", "fepc", "fepsw", "ecr", "psw", "sr6", "sr7", "sr8", "sr9", "sr10", "sr11", "sr12", "sr13", "sr14",
	"sr15", "ctpc", "ctpsw", "dbpc", "dbpsw", "ctbp", "sr21", "sr22", "sr23", "sr24", "sr25", "sr26", "sr27", "sr28",
	"sr29", "sr30", "sr31", "pc", "fp",
}

@(rodata, private = "file")
dwarf_registers_v850 := [66]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16",
	"r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "eipc",
	"eipsw", "fepc", "fepsw", "ecr", "psw", "sr6", "sr7", "sr8", "sr9", "sr10", "sr11", "sr12", "sr13", "sr14",
	"sr15", "sr16", "sr17", "sr18", "sr19", "sr20", "sr21", "sr22", "sr23", "sr24", "sr25", "sr26", "sr27", "sr28",
	"sr29", "sr30", "sr31", "pc", "fp",
}

@(rodata, private = "file")
dwarf_registers_rl78 := [118]cstring {
	"", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
	"", "", "", "", "psw", "es", "cs", "", "", "", "pmc", "mem", "pc", "sp", "x", "a", "c", "b", "e", "d", "l", "h",
	"ax", "bc", "de", "hl", "bank0_r0", "bank0_r1", "bank0_r2", "bank0_r3", "bank0_r4", "bank0_r5", "bank0_r6",
	"bank0_r7", "bank1_r0", "bank1_r1", "bank1_r2", "bank1_r3", "bank1_r4", "bank1_r5", "bank1_r6", "bank1_r7",
	"bank2_r0", "bank2_r1", "bank2_r2", "bank2_r3", "bank2_r4", "bank2_r5", "bank2_r6", "bank2_r7", "bank3_r0",
	"bank3_r1", "bank3_r2", "bank3_r3", "bank3_r4", "bank3_r5", "bank3_r6", "bank3_r7", "bank0_rp0", "bank0_rp1",
	"bank0_rp2", "bank0_rp3", "bank1_rp0", "bank1_rp1", "bank1_rp2", "bank1_rp3", "bank2_rp0", "bank2_rp1",
	"bank2_rp2", "bank2_rp3", "bank3_rp0", "bank3_rp1", "bank3_rp2", "bank3_rp3", "bank0_rp0_ptr_r0",
	"bank0_rp0_ptr_r1", "bank0_rp0_ptr_r2", "bank0_rp0_ptr_r3", "bank0_rp0_ptr_r4", "bank0_rp0_ptr_r5",
	"bank0_rp0_ptr_r6", "bank0_rp0_ptr_r7", "bank0_rp0_ptr_r8", "bank0_rp0_ptr_r9", "bank0_rp0_ptr_r10",
	"bank0_rp0_ptr_r11", "bank0_rp0_ptr_r12", "bank0_rp0_ptr_r13", "bank0_rp0_ptr_r14", "bank0_rp0_ptr_r15",
}

@(rodata, private = "file")
dwarf_registers_rx := [48]cstring {
	0 = "r0", 1 = "r1", 2 = "r2", 3 = "r3", 4 = "r4", 5 = "r5", 6 = "r6", 7 = "r7", 8 = "r8", 9 = "r9", 10 = "r10",
	11 = "r11", 12 = "r12", 13 = "r13", 14 = "r14", 15 = "r15", 16 = "psw", 17 = "pc", 32 = "dr0", 33 = "dr1",
	34 = "dr2", 35 = "dr3", 36 = "dr4", 37 = "dr5", 38 = "dr6", 39 = "dr7", 40 = "dr8", 41 = "dr9", 42 = "dr10",
	43 = "dr11", 44 = "dr12", 45 = "dr13", 46 = "dr14", 47 = "dr15",
}

@(rodata, private = "file")
dwarf_registers_xtensa := [36]cstring {
	"a0", "sp", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15", "fp",
	"argp", "b0", "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14",
	"f15", "acc",
}

@(rodata, private = "file")
dwarf_registers_alpha := [65]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16",
	"r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "f0",
	"f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15", "f16", "f17",
	"f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "fpcr", "pc",
}

@(rodata, private = "file")
dwarf_registers_h8300 := [14]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "sp", "", "pc", "cycles", "tick", "inst", "ccr",
}

@(rodata, private = "file")
dwarf_registers_h8300h := [14]cstring {
	"er0", "er1", "er2", "er3", "er4", "er5", "er6", "sp", "", "pc", "cycles", "tick", "inst", "ccr",
}

@(rodata, private = "file")
// Each floating-point register is followed by its right half.
dwarf_registers_hppa64 := [128]cstring {
	0 = "r0", 1 = "r1", 2 = "r2", 3 = "r3", 4 = "r4", 5 = "r5", 6 = "r6", 7 = "r7", 8 = "r8", 9 = "r9", 10 = "r10",
	11 = "r11", 12 = "r12", 13 = "r13", 14 = "r14", 15 = "r15", 16 = "r16", 17 = "r17", 18 = "r18", 19 = "r19",
	20 = "r20", 21 = "r21", 22 = "r22", 23 = "r23", 24 = "r24", 25 = "r25", 26 = "r26", 27 = "r27", 28 = "r28",
	29 = "r29", 30 = "r30", 31 = "r31", 72 = "fr4", 73 = "fr4R", 74 = "fr5", 75 = "fr5R", 76 = "fr6", 77 = "fr6R",
	78 = "fr7", 79 = "fr7R", 80 = "fr8", 81 = "fr8R", 82 = "fr9", 83 = "fr9R", 84 = "fr10", 85 = "fr10R",
	86 = "fr11", 87 = "fr11R", 88 = "fr12", 89 = "fr12R", 90 = "fr13", 91 = "fr13R", 92 = "fr14", 93 = "fr14R",
	94 = "fr15", 95 = "fr15R", 96 = "fr16", 97 = "fr16R", 98 = "fr17", 99 = "fr17R", 100 = "fr18", 101 = "fr18R",
	102 = "fr19", 103 = "fr19R", 104 = "fr20", 105 = "fr20R", 106 = "fr21", 107 = "fr21R", 108 = "fr22",
	109 = "fr22R", 110 = "fr23", 111 = "fr23R", 112 = "fr24", 113 = "fr24R", 114 = "fr25", 115 = "fr25R",
	116 = "fr26", 117 = "fr26R", 118 = "fr27", 119 = "fr27R", 120 = "fr28", 121 = "fr28R", 122 = "fr29",
	123 = "fr29R", 124 = "fr30", 125 = "fr30R", 126 = "fr31", 127 = "fr31R",
}

@(rodata, private = "file")
// The left and the right half of each floating-point register.
dwarf_registers_hppa := [128]cstring {
	0 = "r0", 1 = "r1", 2 = "r2", 3 = "r3", 4 = "r4", 5 = "r5", 6 = "r6", 7 = "r7", 8 = "r8", 9 = "r9", 10 = "r10",
	11 = "r11", 12 = "r12", 13 = "r13", 14 = "r14", 15 = "r15", 16 = "r16", 17 = "r17", 18 = "r18", 19 = "r19",
	20 = "r20", 21 = "r21", 22 = "r22", 23 = "r23", 24 = "r24", 25 = "r25", 26 = "r26", 27 = "r27", 28 = "r28",
	29 = "r29", 30 = "r30", 31 = "r31", 72 = "fr4L", 73 = "fr4R", 74 = "fr5L", 75 = "fr5R", 76 = "fr6L", 77 = "fr6R",
	78 = "fr7L", 79 = "fr7R", 80 = "fr8L", 81 = "fr8R", 82 = "fr9L", 83 = "fr9R", 84 = "fr10L", 85 = "fr10R",
	86 = "fr11L", 87 = "fr11R", 88 = "fr12L", 89 = "fr12R", 90 = "fr13L", 91 = "fr13R", 92 = "fr14L", 93 = "fr14R",
	94 = "fr15L", 95 = "fr15R", 96 = "fr16L", 97 = "fr16R", 98 = "fr17L", 99 = "fr17R", 100 = "fr18L", 101 = "fr18R",
	102 = "fr19L", 103 = "fr19R", 104 = "fr20L", 105 = "fr20R", 106 = "fr21L", 107 = "fr21R", 108 = "fr22L",
	109 = "fr22R", 110 = "fr23L", 111 = "fr23R", 112 = "fr24L", 113 = "fr24R", 114 = "fr25L", 115 = "fr25R",
	116 = "fr26L", 117 = "fr26R", 118 = "fr27L", 119 = "fr27R", 120 = "fr28L", 121 = "fr28R", 122 = "fr29L",
	123 = "fr29R", 124 = "fr30L", 125 = "fr30R", 126 = "fr31L", 127 = "fr31R",
}

@(rodata, private = "file")
dwarf_registers_tms320_c28x := [38]cstring {
	0 = "al", 1 = "ah", 2 = "pl", 3 = "ph", 4 = "ar0", 5 = "xar0", 6 = "ar1", 7 = "xar1", 8 = "ar2", 9 = "xar2",
	10 = "ar3", 11 = "xar3", 12 = "ar4", 13 = "xar4", 14 = "ar5", 15 = "xar5", 16 = "ar6", 17 = "xar6", 18 = "ar7",
	19 = "xar7", 20 = "sp", 21 = "tl", 22 = "t", 23 = "st0", 24 = "st1", 25 = "pc", 26 = "rpc", 28 = "xar2",
	29 = "dp", 30 = "sxm", 31 = "pm", 32 = "ovm", 36 = "ifr", 37 = "ier",
}

@(rodata, private = "file")
dwarf_registers_tms320_c6000 := [100]cstring {
	0 = "a0", 1 = "a1", 2 = "a2", 3 = "a3", 4 = "a4", 5 = "a5", 6 = "a6", 7 = "a7", 8 = "a8", 9 = "a9", 10 = "a10",
	11 = "a11", 12 = "a12", 13 = "a13", 14 = "a14", 15 = "a15", 16 = "b0", 17 = "b1", 18 = "b2", 19 = "b3",
	20 = "b4", 21 = "b5", 22 = "b6", 23 = "b7", 24 = "b8", 25 = "b9", 26 = "b10", 27 = "b11", 28 = "b12", 29 = "b13",
	30 = "b14", 31 = "b15", 33 = "pce1", 34 = "irp", 35 = "ifr", 36 = "nrp", 37 = "a16", 38 = "a17", 39 = "a18",
	40 = "a19", 41 = "a20", 42 = "a21", 43 = "a22", 44 = "a23", 45 = "a24", 46 = "a25", 47 = "a26", 48 = "a27",
	49 = "a28", 50 = "a29", 51 = "a30", 52 = "a31", 53 = "b16", 54 = "b17", 55 = "b18", 56 = "b19", 57 = "b20",
	58 = "b21", 59 = "b22", 60 = "b23", 61 = "b24", 62 = "b25", 63 = "b26", 64 = "b27", 65 = "b28", 66 = "b29",
	67 = "b30", 68 = "b31", 69 = "amr", 70 = "csr", 71 = "isr", 72 = "icr", 73 = "ier", 74 = "istp", 82 = "gfpgfr",
	83 = "dier", 84 = "rep", 85 = "tscl", 86 = "tsch", 88 = "ilc", 89 = "rilc", 90 = "dnum", 91 = "ssr",
	92 = "gplya", 93 = "gplyb", 94 = "tsr", 95 = "itsr", 96 = "ntsr", 97 = "efr", 98 = "ecr", 99 = "ierr",
}

@(rodata, private = "file")
dwarf_registers_tms320_c55x := [42]cstring {
	"ac0", "ac1", "ac2", "ac3", "t0", "t1", "t2", "t3", "ar0", "ar1", "ar2", "ar3", "ar4", "ar5", "ar6", "ar7", "sp",
	"ssp", "cdp", "bk03", "bk47", "bkc", "dp", "pdp", "csr", "brc0", "brc1", "trn0", "trn1", "rptc", "ier0", "ier1",
	"ifr0", "ifr1", "dbier0", "dbier1", "ivpd", "ivph", "st0_55", "st1_55", "st2_55", "st3_55",
}

// Returns nil if the table has no name for the number.
@(private = "file")
dwarf_register_find :: #force_inline proc "contextless" (names: []cstring, number: u32) -> cstring {
	return names[number] if int(number) < len(names) else nil
}

@(private = "file")
dwarf_register_known :: proc "contextless" (names: []cstring, number: u32, unknown: cstring = "unsupported_reg") -> cstring {
	name := dwarf_register_find(names, number)
	if name == nil {
		util.warn_if_reached()
		return unknown
	}
	return name
}

@(private = "file")
dwarf_register_h8300_name :: proc "contextless" (names: []cstring, number: u32) -> cstring {
	name := dwarf_register_find(names, number)
	if name == nil {
		util.rz_log(
			"h8300_register_name_common",
			#file,
			u32(#line),
			.Error,
			nil,
			"h8300_register_name invalid register number: %d\n",
			number,
		)
	}
	return name
}

@(private = "file")
dwarf_register_dummy :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_dummy[:], number)
}

@(private = "file")
dwarf_register_mips :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_mips[:], number)
}

@(private = "file")
dwarf_register_sparc :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_sparc[:], number)
}

@(private = "file")
dwarf_register_loongarch :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_loongarch[:], number)
}

@(private = "file")
dwarf_register_s390 :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_s390[:], number)
}

@(private = "file")
dwarf_register_riscv :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_riscv[:], number)
}

@(private = "file")
dwarf_register_x86_64 :: proc "c" (number: u32) -> cstring {
	name := dwarf_register_find(dwarf_registers_x86_64[:], number)
	return name if name != nil else "unsupported_reg"
}

@(private = "file")
dwarf_register_x86 :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_x86[:], number)
}

@(private = "file")
dwarf_register_ppc :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_ppc[:], number)
}

@(private = "file")
dwarf_register_sh :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_sh[:], number)
}

@(private = "file")
dwarf_register_tricore :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_tricore[:], number)
}

@(private = "file")
dwarf_register_arm64 :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_arm64[:], number)
}

@(private = "file")
dwarf_register_arm32 :: proc "c" (number: u32) -> cstring {
	if number == 8192 {
		return "Vendor co-processor"
	}
	return dwarf_register_known(dwarf_registers_arm32[:], number)
}

@(private = "file")
dwarf_register_hexagon :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_hexagon[:], number)
}

@(private = "file")
dwarf_register_v850e3v5 :: proc "c" (number: u32) -> cstring {
	name := dwarf_register_find(dwarf_registers_v850e3v5[:], number)
	return name if name != nil else ""
}

@(private = "file")
dwarf_register_v850e2 :: proc "c" (number: u32) -> cstring {
	return dwarf_register_find(dwarf_registers_v850e2[:], number)
}

@(private = "file")
dwarf_register_v850e :: proc "c" (number: u32) -> cstring {
	name := dwarf_register_find(dwarf_registers_v850e[:], number)
	return name if name != nil else ""
}

@(private = "file")
dwarf_register_v850 :: proc "c" (number: u32) -> cstring {
	name := dwarf_register_find(dwarf_registers_v850[:], number)
	return name if name != nil else ""
}

@(private = "file")
dwarf_register_rl78 :: proc "c" (number: u32) -> cstring {
	return dwarf_register_find(dwarf_registers_rl78[:], number)
}

@(private = "file")
dwarf_register_rx :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_rx[:], number, "Undefined DWARF2 register mapping for RX")
}

@(private = "file")
dwarf_register_xtensa :: proc "c" (number: u32) -> cstring {
	return dwarf_register_find(dwarf_registers_xtensa[:], number)
}

@(private = "file")
dwarf_register_alpha :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_alpha[:], number, "Undefined DWARF2 register mapping for Alpha")
}

@(private = "file")
dwarf_register_h8300 :: proc "c" (number: u32) -> cstring {
	return dwarf_register_h8300_name(dwarf_registers_h8300[:], number)
}

@(private = "file")
dwarf_register_h8300h :: proc "c" (number: u32) -> cstring {
	return dwarf_register_h8300_name(dwarf_registers_h8300h[:], number)
}

@(private = "file")
dwarf_register_hppa64 :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_hppa64[:], number)
}

@(private = "file")
dwarf_register_hppa :: proc "c" (number: u32) -> cstring {
	return dwarf_register_known(dwarf_registers_hppa[:], number)
}

@(private = "file")
dwarf_register_tms320_c28x :: proc "c" (number: u32) -> cstring {
	return dwarf_register_find(dwarf_registers_tms320_c28x[:], number)
}

@(private = "file")
dwarf_register_tms320_c6000 :: proc "c" (number: u32) -> cstring {
	return dwarf_register_find(dwarf_registers_tms320_c6000[:], number)
}

@(private = "file")
dwarf_register_tms320_c55x :: proc "c" (number: u32) -> cstring {
	return dwarf_register_find(dwarf_registers_tms320_c55x[:], number)
}

dwarf_register_mapping :: proc "contextless" (arch: cstring, bits: c.int, cpu: cstring) -> binary.Dwarf_Register_Mapping {
	switch string(arch) {
	case "x86":
		return dwarf_register_x86_64 if bits == 64 else dwarf_register_x86
	case "ppc":
		return dwarf_register_ppc
	case "mips":
		return dwarf_register_mips
	case "sh":
		return dwarf_register_sh
	case "sparc":
		return dwarf_register_sparc
	case "loongarch":
		return dwarf_register_loongarch
	case "s390":
		return dwarf_register_s390
	case "riscv":
		return dwarf_register_riscv
	case "tricore":
		return dwarf_register_tricore
	case "arm":
		if bits == 64 {
			return dwarf_register_arm64
		} else if bits <= 32 {
			return dwarf_register_arm32
		}
	case "hexagon":
		return dwarf_register_hexagon
	case "v850e3v5":
		return dwarf_register_v850e3v5
	case "v850e2":
		return dwarf_register_v850e2
	case "v850e":
		return dwarf_register_v850e
	case "v850":
		return dwarf_register_v850
	case "rl78":
		return dwarf_register_rl78
	case "rx":
		return dwarf_register_rx
	case "xtensa":
		return dwarf_register_xtensa
	case "alpha":
		return dwarf_register_alpha
	case "h8300":
		return dwarf_register_h8300
	case "h8300h":
		return dwarf_register_h8300h
	case "hppa":
		return dwarf_register_hppa64 if bits == 64 else dwarf_register_hppa
	case "tms320":
		// The plugin covers cores with different numberings. TI publishes none for
		// C2x, C5x and C54x, they use the one of the C55x.
		if util.rz_str_casecmp(cpu, "c28x") == 0 {
			return dwarf_register_tms320_c28x
		}
		return dwarf_register_tms320_c6000 if c6x_desc_from_cpu(cpu) != nil else dwarf_register_tms320_c55x
	}
	util.rz_log(
		"dwarf_register_mapping_query",
		#file,
		u32(#line),
		.Error,
		nil,
		"No DWARF register mapping function defined for %s %d bits\n",
		arch,
		bits,
	)
	return dwarf_register_dummy
}
