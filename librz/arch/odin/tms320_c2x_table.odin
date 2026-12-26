// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The instruction table of the TMS320C2x. The masks apply to the first word, which
// is the upper half. The positions of the operands count from the lowest bit of the
// last word.
package rz_arch

@(private = "file")
AUXILIARY_24 :: C55_Operand_Definition{24, 3, c2x_x_auxiliary, 0}
@(private = "file")
AUXILIARY_8 :: C55_Operand_Definition{8, 3, c2x_x_auxiliary, 0}
@(private = "file")
BRANCH_MEMORY :: C55_Operand_Definition{16, 8, c2x_x_branch_memory, 0}
@(private = "file")
CONSTANT_16 :: C55_Operand_Definition{0, 16, c2x_x_constant, 0}
@(private = "file")
CONSTANT_1 :: C55_Operand_Definition{0, 1, c2x_x_constant, 0}
@(private = "file")
CONSTANT_2 :: C55_Operand_Definition{0, 2, c2x_x_constant, 0}
@(private = "file")
CONSTANT_3 :: C55_Operand_Definition{0, 3, c2x_x_constant, 0}
@(private = "file")
CONSTANT_8 :: C55_Operand_Definition{0, 8, c2x_x_constant, 0}
@(private = "file")
CONSTANT_9 :: C55_Operand_Definition{0, 9, c2x_x_constant, 0}
@(private = "file")
MEMORY_0 :: C55_Operand_Definition{0, 8, c2x_x_memory, 0}
@(private = "file")
MEMORY_16 :: C55_Operand_Definition{16, 8, c2x_x_memory, 0}
@(private = "file")
NEXT_0 :: C55_Operand_Definition{0, 8, c2x_x_next, 0}
@(private = "file")
NEXT_16 :: C55_Operand_Definition{16, 8, c2x_x_next, 0}
@(private = "file")
PORT :: C55_Operand_Definition{8, 4, c2x_x_constant, 0}
@(private = "file")
SHIFT_24_4 :: C55_Operand_Definition{24, 4, c2x_x_shift, 0}
@(private = "file")
SHIFT_8_3 :: C55_Operand_Definition{8, 3, c2x_x_shift, 0}
@(private = "file")
SHIFT_8_4 :: C55_Operand_Definition{8, 4, c2x_x_shift, 0}
@(private = "file")
SIGNED_CONSTANT_13 :: C55_Operand_Definition{0, 13, c2x_x_constant, 1}
@(private = "file")
TARGET :: C55_Operand_Definition{0, 16, c2x_x_target, 0}

@(rodata)
C2X_INSTRUCTIONS := [?]C55_Instruction_Definition {
	// TMS320C2x core instruction rows (shared with the C5x superset)
	// top-nibble arithmetic with 4-bit shift: ADD / SUB / LAC
	{mask = 0xf0000000, match = 0x00000000, id = u16(C2x_Id.Add), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_8_4, 2 = NEXT_0}},
	{mask = 0xf0000000, match = 0x10000000, id = u16(C2x_Id.Sub), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_8_4, 2 = NEXT_0}},
	{mask = 0xf0000000, match = 0x20000000, id = u16(C2x_Id.Lac), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_8_4, 2 = NEXT_0}},
	// LAR / SAR: 5-bit opcode (00110rrr / 01110rrr) + R
	{mask = 0xf8000000, match = 0x30000000, id = u16(C2x_Id.Lar), len = 2, ops = {0 = AUXILIARY_8, 1 = MEMORY_0, 2 = NEXT_0}},
	{mask = 0xf8000000, match = 0x70000000, id = u16(C2x_Id.Sar), len = 2, ops = {0 = AUXILIARY_8, 1 = MEMORY_0, 2 = NEXT_0}},
	// single-byte-opcode memory block 0x38..0x5B: multiply / T-P / logical / move
	{mask = 0xff000000, match = 0x38000000, id = u16(C2x_Id.Mpy), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x39000000, id = u16(C2x_Id.Sqra), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x3a000000, id = u16(C2x_Id.Mpya), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x3b000000, id = u16(C2x_Id.Mpys), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x3c000000, id = u16(C2x_Id.Lt), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x3d000000, id = u16(C2x_Id.Lta), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x3e000000, id = u16(C2x_Id.Ltp), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x3f000000, id = u16(C2x_Id.Ltd), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x40000000, id = u16(C2x_Id.Zalh), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x41000000, id = u16(C2x_Id.Zals), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x42000000, id = u16(C2x_Id.Lact), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x43000000, id = u16(C2x_Id.Addc), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x44000000, id = u16(C2x_Id.Subh), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x45000000, id = u16(C2x_Id.Subs), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x46000000, id = u16(C2x_Id.Subt), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x47000000, id = u16(C2x_Id.Subc), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x48000000, id = u16(C2x_Id.Addh), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x49000000, id = u16(C2x_Id.Adds), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x4a000000, id = u16(C2x_Id.Addt), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x4b000000, id = u16(C2x_Id.Rpt), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x4c000000, id = u16(C2x_Id.Xor), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x4d000000, id = u16(C2x_Id.Or), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x4e000000, id = u16(C2x_Id.And), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x4f000000, id = u16(C2x_Id.Subb), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x50000000, id = u16(C2x_Id.Lst), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x51000000, id = u16(C2x_Id.Lst1), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x52000000, id = u16(C2x_Id.Ldp), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x53000000, id = u16(C2x_Id.Lph), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x54000000, id = u16(C2x_Id.Pshd), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x56000000, id = u16(C2x_Id.Dmov), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x57000000, id = u16(C2x_Id.Bitt), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x58000000, id = u16(C2x_Id.Tblr), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x59000000, id = u16(C2x_Id.Tblw), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x5a000000, id = u16(C2x_Id.Sqrs), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x5b000000, id = u16(C2x_Id.Lts), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	// 0x5C/0x5D: multiply-accumulate with program memory (2-word, %B = pma)
	{mask = 0xff000000, match = 0x5c000000, id = u16(C2x_Id.Macd), len = 4, ops = {0 = CONSTANT_16, 1 = MEMORY_16, 2 = NEXT_16}},
	{mask = 0xff000000, match = 0x5d000000, id = u16(C2x_Id.Mac), len = 4, ops = {0 = CONSTANT_16, 1 = MEMORY_16, 2 = NEXT_16}},
	// store accumulator low/high with 3-bit shift (%S)
	{mask = 0xf8000000, match = 0x60000000, id = u16(C2x_Id.Sacl), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_8_3, 2 = NEXT_0}},
	{mask = 0xf8000000, match = 0x68000000, id = u16(C2x_Id.Sach), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_8_3, 2 = NEXT_0}},
	// 0x78..0x7D single-byte-opcode block: store status / stack
	{mask = 0xff000000, match = 0x78000000, id = u16(C2x_Id.Sst), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x79000000, id = u16(C2x_Id.Sst1), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x7a000000, id = u16(C2x_Id.Popd), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x7b000000, id = u16(C2x_Id.Zalr), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x7c000000, id = u16(C2x_Id.Spl), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	{mask = 0xff000000, match = 0x7d000000, id = u16(C2x_Id.Sph), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	// ADRK / SBRK: add/subtract short immediate (full low byte) to/from AR(ARP)
	{mask = 0xff000000, match = 0x7e000000, id = u16(C2x_Id.Adrk), len = 2, ops = {0 = CONSTANT_8}},
	{mask = 0xff000000, match = 0x7f000000, id = u16(C2x_Id.Sbrk), len = 2, ops = {0 = CONSTANT_8}},
	// IN / OUT: 4-bit port (%P) in bits 11-8
	{mask = 0xf0000000, match = 0x80000000, id = u16(C2x_Id.In), len = 2, ops = {0 = MEMORY_0, 1 = PORT, 2 = NEXT_0}},
	{mask = 0xf0000000, match = 0xe0000000, id = u16(C2x_Id.Out), len = 2, ops = {0 = MEMORY_0, 1 = PORT, 2 = NEXT_0}},
	// BIT: 4-bit bit-code (%T) in bits 11-8
	{mask = 0xf0000000, match = 0x90000000, id = u16(C2x_Id.Bit), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_8_4, 2 = NEXT_0}},
	// immediate-operand instructions
	{mask = 0xe0000000, match = 0xa0000000, id = u16(C2x_Id.Mpyk), len = 2, ops = {0 = SIGNED_CONSTANT_13}},
	{mask = 0xf8000000, match = 0xc0000000, id = u16(C2x_Id.Lark), len = 2, ops = {0 = AUXILIARY_8, 1 = CONSTANT_8}},
	{mask = 0xfe000000, match = 0xc8000000, id = u16(C2x_Id.Ldpk), len = 2, ops = {0 = CONSTANT_9}},
	{mask = 0xffff0000, match = 0xca000000, id = u16(C2x_Id.Zac), len = 2}, // LACK #0
	{mask = 0xff000000, match = 0xca000000, id = u16(C2x_Id.Lack), len = 2, ops = {0 = CONSTANT_8}},
	{mask = 0xff000000, match = 0xcb000000, id = u16(C2x_Id.Rptk), len = 2, ops = {0 = CONSTANT_8}},
	// NORM is CEx2 with the indirect AR-modify field in bits 6:4 (always indirect).
	{mask = 0xff8f0000, match = 0xce820000, id = u16(C2x_Id.Norm), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0xcc000000, id = u16(C2x_Id.Addk), len = 2, ops = {0 = CONSTANT_8}},
	{mask = 0xff000000, match = 0xcd000000, id = u16(C2x_Id.Subk), len = 2, ops = {0 = CONSTANT_8}},
	// 0xCF is MPYU (multiply unsigned). The MAME *disassembler* table mislabels
	// it as a second "mpys", but the MAME execution table (and the TI ISA) run
	// MPYU here; we follow the architecturally-correct mnemonic.
	{mask = 0xff000000, match = 0xcf000000, id = u16(C2x_Id.Mpyu), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
	// CE block: no-operand status / mode / control
	{mask = 0xffff0000, match = 0xce000000, id = u16(C2x_Id.Eint), len = 2},
	{mask = 0xffff0000, match = 0xce010000, id = u16(C2x_Id.Dint), len = 2},
	{mask = 0xffff0000, match = 0xce020000, id = u16(C2x_Id.Rovm), len = 2},
	{mask = 0xffff0000, match = 0xce030000, id = u16(C2x_Id.Sovm), len = 2},
	{mask = 0xffff0000, match = 0xce040000, id = u16(C2x_Id.Cnfd), len = 2},
	{mask = 0xffff0000, match = 0xce050000, id = u16(C2x_Id.Cnfp), len = 2},
	{mask = 0xffff0000, match = 0xce060000, id = u16(C2x_Id.Rsxm), len = 2},
	{mask = 0xffff0000, match = 0xce070000, id = u16(C2x_Id.Ssxm), len = 2},
	{mask = 0xfffc0000, match = 0xce080000, id = u16(C2x_Id.Spm), len = 2, ops = {0 = CONSTANT_2}},
	{mask = 0xffff0000, match = 0xce0c0000, id = u16(C2x_Id.Rxf), len = 2},
	{mask = 0xffff0000, match = 0xce0d0000, id = u16(C2x_Id.Sxf), len = 2},
	{mask = 0xfffe0000, match = 0xce0e0000, id = u16(C2x_Id.Fort), len = 2, ops = {0 = CONSTANT_1}},
	{mask = 0xffff0000, match = 0xce140000, id = u16(C2x_Id.Pac), len = 2},
	{mask = 0xffff0000, match = 0xce150000, id = u16(C2x_Id.Apac), len = 2},
	{mask = 0xffff0000, match = 0xce160000, id = u16(C2x_Id.Spac), len = 2},
	{mask = 0xffff0000, match = 0xce180000, id = u16(C2x_Id.Sfl), len = 2},
	{mask = 0xffff0000, match = 0xce190000, id = u16(C2x_Id.Sfr), len = 2},
	{mask = 0xffff0000, match = 0xce1b0000, id = u16(C2x_Id.Abs), len = 2},
	{mask = 0xffff0000, match = 0xce1c0000, id = u16(C2x_Id.Push), len = 2},
	{mask = 0xffff0000, match = 0xce1d0000, id = u16(C2x_Id.Pop), len = 2},
	{mask = 0xffff0000, match = 0xce1e0000, id = u16(C2x_Id.Trap), len = 2},
	{mask = 0xffff0000, match = 0xce1f0000, id = u16(C2x_Id.Idle), len = 2},
	{mask = 0xffff0000, match = 0xce200000, id = u16(C2x_Id.Rtxm), len = 2},
	{mask = 0xffff0000, match = 0xce210000, id = u16(C2x_Id.Stxm), len = 2},
	{mask = 0xffff0000, match = 0xce230000, id = u16(C2x_Id.Neg), len = 2},
	{mask = 0xffff0000, match = 0xce240000, id = u16(C2x_Id.Cala), len = 2},
	{mask = 0xffff0000, match = 0xce250000, id = u16(C2x_Id.Bacc), len = 2},
	{mask = 0xffff0000, match = 0xce260000, id = u16(C2x_Id.Ret), len = 2},
	{mask = 0xffff0000, match = 0xce270000, id = u16(C2x_Id.Cmpl), len = 2},
	{mask = 0xffff0000, match = 0xce300000, id = u16(C2x_Id.Rc), len = 2},
	{mask = 0xffff0000, match = 0xce310000, id = u16(C2x_Id.Sc), len = 2},
	{mask = 0xffff0000, match = 0xce320000, id = u16(C2x_Id.Rtc), len = 2},
	{mask = 0xffff0000, match = 0xce330000, id = u16(C2x_Id.Stc), len = 2},
	{mask = 0xffff0000, match = 0xce340000, id = u16(C2x_Id.Rol), len = 2},
	{mask = 0xffff0000, match = 0xce350000, id = u16(C2x_Id.Ror), len = 2},
	{mask = 0xffff0000, match = 0xce360000, id = u16(C2x_Id.Rfsm), len = 2},
	{mask = 0xffff0000, match = 0xce370000, id = u16(C2x_Id.Sfsm), len = 2},
	{mask = 0xffff0000, match = 0xce380000, id = u16(C2x_Id.Rhm), len = 2},
	{mask = 0xffff0000, match = 0xce390000, id = u16(C2x_Id.Shm), len = 2},
	// CONF K (TMS320C26): two low bits select the RAM block configuration (ST1.CNF)
	{mask = 0xfffc0000, match = 0xce3c0000, id = u16(C2x_Id.Conf), len = 2, ops = {0 = CONSTANT_2}},
	{mask = 0xfffc0000, match = 0xce500000, id = u16(C2x_Id.Cmpr), len = 2, ops = {0 = CONSTANT_2}},
	// D block: long-immediate (opcode word + 16-bit data word)
	{mask = 0xf8ff0000, match = 0xd0000000, id = u16(C2x_Id.Lrlk), len = 4, ops = {0 = AUXILIARY_24, 1 = CONSTANT_16}},
	{mask = 0xf0ff0000, match = 0xd0010000, id = u16(C2x_Id.Lalk), len = 4, ops = {0 = CONSTANT_16, 1 = SHIFT_24_4}},
	{mask = 0xf0ff0000, match = 0xd0020000, id = u16(C2x_Id.Adlk), len = 4, ops = {0 = CONSTANT_16, 1 = SHIFT_24_4}},
	{mask = 0xf0ff0000, match = 0xd0030000, id = u16(C2x_Id.Sblk), len = 4, ops = {0 = CONSTANT_16, 1 = SHIFT_24_4}},
	{mask = 0xf0ff0000, match = 0xd0040000, id = u16(C2x_Id.Andk), len = 4, ops = {0 = CONSTANT_16, 1 = SHIFT_24_4}},
	{mask = 0xf0ff0000, match = 0xd0050000, id = u16(C2x_Id.Ork), len = 4, ops = {0 = CONSTANT_16, 1 = SHIFT_24_4}},
	{mask = 0xf0ff0000, match = 0xd0060000, id = u16(C2x_Id.Xork), len = 4, ops = {0 = CONSTANT_16, 1 = SHIFT_24_4}},
	// control transfer (opcode word + 16-bit target word). BC/BNC confirmed at
	// 0x5E/0x5F; the F-block follows the same opcode-byte + bit7 pattern.
	{mask = 0xff800000, match = 0x5e800000, id = u16(C2x_Id.Bc), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0x5f800000, id = u16(C2x_Id.Bnc), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf0800000, id = u16(C2x_Id.Bv), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf1800000, id = u16(C2x_Id.Bgz), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf2800000, id = u16(C2x_Id.Blez), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf3800000, id = u16(C2x_Id.Blz), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf4800000, id = u16(C2x_Id.Bgez), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf5800000, id = u16(C2x_Id.Bnz), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf6800000, id = u16(C2x_Id.Bz), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf7800000, id = u16(C2x_Id.Bnv), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf8800000, id = u16(C2x_Id.Bbz), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xf9800000, id = u16(C2x_Id.Bbnz), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xfa800000, id = u16(C2x_Id.Bioz), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xfb800000, id = u16(C2x_Id.Banz), len = 4, ops = {0 = TARGET, 1 = MEMORY_16, 2 = NEXT_16}},
	// 0xFC/0xFD: block move from program/data memory (2-word, %B = source addr)
	{mask = 0xff000000, match = 0xfc000000, id = u16(C2x_Id.Blkp), len = 4, ops = {0 = CONSTANT_16, 1 = MEMORY_16, 2 = NEXT_16}},
	{mask = 0xff000000, match = 0xfd000000, id = u16(C2x_Id.Blkd), len = 4, ops = {0 = CONSTANT_16, 1 = MEMORY_16, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xfe800000, id = u16(C2x_Id.Call), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	{mask = 0xff800000, match = 0xff800000, id = u16(C2x_Id.B), len = 4, ops = {0 = TARGET, 1 = BRANCH_MEMORY, 2 = NEXT_16}},
	// AR-pointer / nop (specific rows before the general MAR indirect row)
	{mask = 0xffff0000, match = 0x55000000, id = u16(C2x_Id.Nop), len = 2},
	{mask = 0xff800000, match = 0x55000000, id = u16(C2x_Id.Mar), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xfff80000, match = 0x55880000, id = u16(C2x_Id.Larp), len = 2, ops = {0 = CONSTANT_3}},
	{mask = 0xff800000, match = 0x55800000, id = u16(C2x_Id.Mar), len = 2, ops = {0 = MEMORY_0, 1 = NEXT_0}},
}
