// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The instruction table of the TMS320C54x. The masks apply to the first two words
// with the first one in the upper half. The positions of the operands count from
// the lowest bit of the last word.
package rz_arch

@(private = "file")
ACCUMULATOR_24 :: C55_Operand_Definition{24, 1, c54x_x_accumulator, 0}
@(private = "file")
ACCUMULATOR_25 :: C55_Operand_Definition{25, 1, c54x_x_accumulator, 0}
@(private = "file")
ACCUMULATOR_8 :: C55_Operand_Definition{8, 1, c54x_x_accumulator, 0}
@(private = "file")
ACCUMULATOR_9 :: C55_Operand_Definition{9, 1, c54x_x_accumulator, 0}
@(private = "file")
ACCUMULATOR_A :: C55_Operand_Definition{0, 0, c54x_x_accumulator, 0}
@(private = "file")
ACCUMULATOR_CONDITION :: C55_Operand_Definition{0, 4, c54x_x_accumulator_condition, 0}
@(private = "file")
ARP :: C55_Operand_Definition{0, 0, c54x_x_keyword, u8(C54x_Keyword.Arp)}
@(private = "file")
ASM :: C55_Operand_Definition{0, 0, c54x_x_keyword, u8(C54x_Keyword.Asm)}
@(private = "file")
AUXILIARY :: C55_Operand_Definition{0, 3, c54x_x_auxiliary, 0}
@(private = "file")
BIT_CODE :: C55_Operand_Definition{0, 4, c54x_x_decimal, 0}
@(private = "file")
COMPARISON :: C55_Operand_Definition{8, 2, c54x_x_decimal, 0}
@(private = "file")
CONDITION_0 :: C55_Operand_Definition{0, 8, c54x_x_condition, 0}
@(private = "file")
CONDITION_16 :: C55_Operand_Definition{16, 8, c54x_x_condition, 0}
@(private = "file")
CONSTANT_3 :: C55_Operand_Definition{0, 3, c54x_x_constant, 0}
@(private = "file")
CONSTANT_5 :: C55_Operand_Definition{0, 5, c54x_x_constant, 0}
@(private = "file")
CONSTANT_8 :: C55_Operand_Definition{0, 8, c54x_x_constant, 0}
@(private = "file")
CONSTANT_9 :: C55_Operand_Definition{0, 9, c54x_x_constant, 0}
@(private = "file")
DATA_ADDRESS :: C55_Operand_Definition{0, 16, c54x_x_data_address, 0}
@(private = "file")
DESTINATION_24 :: C55_Operand_Definition{24, 1, c54x_x_destination, 0}
@(private = "file")
DESTINATION_8 :: C55_Operand_Definition{8, 1, c54x_x_destination, 0}
@(private = "file")
DP :: C55_Operand_Definition{0, 0, c54x_x_keyword, u8(C54x_Keyword.Dp)}
@(private = "file")
DUAL_MEMORY_0 :: C55_Operand_Definition{0, 4, c54x_x_dual_memory, 0}
@(private = "file")
DUAL_MEMORY_16 :: C55_Operand_Definition{16, 4, c54x_x_dual_memory, 0}
@(private = "file")
DUAL_MEMORY_20 :: C55_Operand_Definition{20, 4, c54x_x_dual_memory, 0}
@(private = "file")
DUAL_MEMORY_4 :: C55_Operand_Definition{4, 4, c54x_x_dual_memory, 0}
@(private = "file")
FAR_TARGET :: C55_Operand_Definition{0, 23, c54x_x_target, 0}
@(private = "file")
IDLE_MODE :: C55_Operand_Definition{8, 2, c54x_x_idle_mode, 0}
@(private = "file")
LONG_CONSTANT :: C55_Operand_Definition{0, 16, c54x_x_constant, 0}
@(private = "file")
MAPPED_REGISTER_0 :: C55_Operand_Definition{0, 8, c54x_x_mapped_register, 0}
@(private = "file")
MAPPED_REGISTER_16 :: C55_Operand_Definition{16, 8, c54x_x_mapped_register, 0}
@(private = "file")
MEMORY_0 :: C55_Operand_Definition{0, 8, c54x_x_memory, 0}
@(private = "file")
MEMORY_16 :: C55_Operand_Definition{16, 8, c54x_x_memory, 0}
@(private = "file")
OPTIONAL_SHIFT :: C55_Operand_Definition{16, 4, c54x_x_optional_shift, 0}
@(private = "file")
OPTIONAL_SIGNED_SHIFT :: C55_Operand_Definition{0, 5, c54x_x_optional_shift, 0}
@(private = "file")
OTHER_DESTINATION :: C55_Operand_Definition{8, 1, c54x_x_other_destination, 9}
@(private = "file")
PARALLEL_ADD :: C55_Operand_Definition{0, 0, c54x_x_parallel, u8(C54x_Parallel.Add)}
@(private = "file")
PARALLEL_LD :: C55_Operand_Definition{0, 0, c54x_x_parallel, u8(C54x_Parallel.Ld)}
@(private = "file")
PARALLEL_MAC_10 :: C55_Operand_Definition{10, 1, c54x_x_parallel, u8(C54x_Parallel.Mac)}
@(private = "file")
PARALLEL_MAC_9 :: C55_Operand_Definition{9, 1, c54x_x_parallel, u8(C54x_Parallel.Mac)}
@(private = "file")
PARALLEL_MAS_10 :: C55_Operand_Definition{10, 1, c54x_x_parallel, u8(C54x_Parallel.Mas)}
@(private = "file")
PARALLEL_MAS_9 :: C55_Operand_Definition{9, 1, c54x_x_parallel, u8(C54x_Parallel.Mas)}
@(private = "file")
PARALLEL_MEMORY_0 :: C55_Operand_Definition{0, 4, c54x_x_parallel_memory, 0}
@(private = "file")
PARALLEL_MEMORY_4 :: C55_Operand_Definition{4, 4, c54x_x_parallel_memory, 0}
@(private = "file")
PARALLEL_MPY :: C55_Operand_Definition{0, 0, c54x_x_parallel, u8(C54x_Parallel.Mpy)}
@(private = "file")
PARALLEL_SUB :: C55_Operand_Definition{0, 0, c54x_x_parallel, u8(C54x_Parallel.Sub)}
@(private = "file")
POINTER_0 :: C55_Operand_Definition{0, 4, c54x_x_pointer, 0}
@(private = "file")
POINTER_4 :: C55_Operand_Definition{4, 4, c54x_x_pointer, 0}
@(private = "file")
SHIFT :: C55_Operand_Definition{0, 4, c54x_x_shift, 0}
@(private = "file")
SHIFT_BY_16 :: C55_Operand_Definition{0, 0, c54x_x_shift_by_16, 0}
@(private = "file")
SIGNED_CONSTANT :: C55_Operand_Definition{0, 8, c54x_x_signed_constant, 0}
@(private = "file")
SIGNED_SHIFT :: C55_Operand_Definition{0, 5, c54x_x_shift, 0}
@(private = "file")
STATUS_BIT :: C55_Operand_Definition{0, 0, c54x_x_status_bit, 0}
@(private = "file")
T :: C55_Operand_Definition{0, 0, c54x_x_register, u8(C55_Register_Class.T)}
@(private = "file")
TARGET :: C55_Operand_Definition{0, 16, c54x_x_target, 0}
@(private = "file")
TRN :: C55_Operand_Definition{0, 0, c54x_x_register, u8(C55_Register_Class.Trn)}
@(private = "file")
TS :: C55_Operand_Definition{0, 0, c54x_x_keyword, u8(C54x_Keyword.Ts)}
@(private = "file")
WORD_COUNT :: C55_Operand_Definition{9, 1, c54x_x_word_count, 0}

@(rodata)
C54X_INSTRUCTIONS := [?]C55_Instruction_Definition {
	// control
	{mask = 0xffff0000, match = 0xf4950000, id = u16(C54x_Id.Nop), len = 2},
	{mask = 0xffff0000, match = 0xf0730000, id = u16(C54x_Id.B), len = 4, ops = {0 = TARGET}},
	{mask = 0xffff0000, match = 0xf2730000, id = u16(C54x_Id.Bd), len = 4, ops = {0 = TARGET}},
	{mask = 0xffff0000, match = 0xf0740000, id = u16(C54x_Id.Call), len = 4, ops = {0 = TARGET}},
	{mask = 0xffff0000, match = 0xf2740000, id = u16(C54x_Id.Calld), len = 4, ops = {0 = TARGET}},
	{mask = 0xfeff0000, match = 0xf4e20000, id = u16(C54x_Id.Bacc), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xffff0000, match = 0xfc000000, id = u16(C54x_Id.Ret), len = 2},
	{mask = 0xffff0000, match = 0xfe000000, id = u16(C54x_Id.Retd), len = 2},
	{mask = 0xffff0000, match = 0xf4eb0000, id = u16(C54x_Id.Rete), len = 2},
	{mask = 0xffff0000, match = 0xf6eb0000, id = u16(C54x_Id.Reted), len = 2},
	{mask = 0xffff0000, match = 0xf49b0000, id = u16(C54x_Id.Retf), len = 2},
	{mask = 0xffff0000, match = 0xf69b0000, id = u16(C54x_Id.Retfd), len = 2},
	// far (C548 extended addressing)
	{mask = 0xff800000, match = 0xf8800000, id = u16(C54x_Id.Fb), len = 4, ops = {0 = FAR_TARGET}},
	{mask = 0xff800000, match = 0xfa800000, id = u16(C54x_Id.Fbd), len = 4, ops = {0 = FAR_TARGET}},
	{mask = 0xff800000, match = 0xf9800000, id = u16(C54x_Id.Fcall), len = 4, ops = {0 = FAR_TARGET}},
	{mask = 0xff800000, match = 0xfb800000, id = u16(C54x_Id.Fcalld), len = 4, ops = {0 = FAR_TARGET}},
	{mask = 0xfeff0000, match = 0xf4e60000, id = u16(C54x_Id.Fbacc), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf6e60000, id = u16(C54x_Id.Fbaccd), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xffff0000, match = 0xf4e40000, id = u16(C54x_Id.Fret), len = 2},
	{mask = 0xffff0000, match = 0xf6e40000, id = u16(C54x_Id.Fretd), len = 2},
	{mask = 0xffff0000, match = 0xf4e50000, id = u16(C54x_Id.Frete), len = 2},
	{mask = 0xffff0000, match = 0xf6e50000, id = u16(C54x_Id.Freted), len = 2},
	// system / status
	{mask = 0xffff0000, match = 0xf7e00000, id = u16(C54x_Id.Reset), len = 2},
	{mask = 0xffe00000, match = 0xf4c00000, id = u16(C54x_Id.Trap), len = 2, ops = {0 = CONSTANT_5}},
	{mask = 0xffe00000, match = 0xf7c00000, id = u16(C54x_Id.Intr), len = 2, ops = {0 = CONSTANT_5}},
	{mask = 0xfcff0000, match = 0xf4e10000, id = u16(C54x_Id.Idle), len = 2, ops = {0 = IDLE_MODE}},
	{mask = 0xfdf00000, match = 0xf5b00000, id = u16(C54x_Id.Ssbx), len = 2, ops = {0 = STATUS_BIT}},
	{mask = 0xfdf00000, match = 0xf4b00000, id = u16(C54x_Id.Rsbx), len = 2, ops = {0 = STATUS_BIT}},
	// repeat
	{mask = 0xff000000, match = 0xec000000, id = u16(C54x_Id.Rpt), len = 2, ops = {0 = CONSTANT_8}},
	{mask = 0xff000000, match = 0x47000000, id = u16(C54x_Id.Rpt), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xffff0000, match = 0xf0720000, id = u16(C54x_Id.Rptb), len = 4, ops = {0 = TARGET}},
	{mask = 0xffff0000, match = 0xf2720000, id = u16(C54x_Id.Rptbd), len = 4, ops = {0 = TARGET}},
	{mask = 0xfeff0000, match = 0xf0710000, id = u16(C54x_Id.Rptz), len = 4, ops = {0 = ACCUMULATOR_24, 1 = LONG_CONSTANT}},
	// load / arithmetic
	{mask = 0xfe000000, match = 0x10000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0xe8000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = CONSTANT_8, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x00000000, id = u16(C54x_Id.Add), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x08000000, id = u16(C54x_Id.Sub), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	// stack
	{mask = 0xff000000, match = 0x4a000000, id = u16(C54x_Id.Pshm), len = 2, ops = {0 = MAPPED_REGISTER_0}},
	{mask = 0xff000000, match = 0x8a000000, id = u16(C54x_Id.Popm), len = 2, ops = {0 = MAPPED_REGISTER_0}},
	{mask = 0xff000000, match = 0x4b000000, id = u16(C54x_Id.Pshd), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x8b000000, id = u16(C54x_Id.Popd), len = 2, ops = {0 = MEMORY_0}},
	// stores
	{mask = 0xfe000000, match = 0x80000000, id = u16(C54x_Id.Stl), len = 2, ops = {0 = ACCUMULATOR_8, 1 = MEMORY_0}},
	{mask = 0xfe000000, match = 0x82000000, id = u16(C54x_Id.Sth), len = 2, ops = {0 = ACCUMULATOR_8, 1 = MEMORY_0}},
	{mask = 0xfe000000, match = 0x88000000, id = u16(C54x_Id.Stlm), len = 2, ops = {0 = ACCUMULATOR_8, 1 = MAPPED_REGISTER_0}},
	{mask = 0xff000000, match = 0x8c000000, id = u16(C54x_Id.St), len = 2, ops = {0 = T, 1 = MEMORY_0}},
	{mask = 0xff000000, match = 0x8d000000, id = u16(C54x_Id.St), len = 2, ops = {0 = TRN, 1 = MEMORY_0}},
	{mask = 0xff000000, match = 0x76000000, id = u16(C54x_Id.St), len = 4, ops = {0 = LONG_CONSTANT, 1 = MEMORY_16}},
	{mask = 0xff000000, match = 0x77000000, id = u16(C54x_Id.Stm), len = 4, ops = {0 = LONG_CONSTANT, 1 = MAPPED_REGISTER_16}},
	// logical
	{mask = 0xfe000000, match = 0x18000000, id = u16(C54x_Id.And), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x1a000000, id = u16(C54x_Id.Or), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x1c000000, id = u16(C54x_Id.Xor), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	// moves
	{mask = 0xff000000, match = 0xe5000000, id = u16(C54x_Id.Mvdd), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0}},
	{mask = 0xff000000, match = 0x71000000, id = u16(C54x_Id.Mvdk), len = 4, ops = {0 = MEMORY_16, 1 = DATA_ADDRESS}},
	{mask = 0xff000000, match = 0x72000000, id = u16(C54x_Id.Mvdm), len = 4, ops = {0 = DATA_ADDRESS, 1 = MAPPED_REGISTER_16}},
	{mask = 0xff000000, match = 0x70000000, id = u16(C54x_Id.Mvkd), len = 4, ops = {0 = DATA_ADDRESS, 1 = MEMORY_16}},
	{mask = 0xff000000, match = 0x73000000, id = u16(C54x_Id.Mvmd), len = 4, ops = {0 = MAPPED_REGISTER_16, 1 = DATA_ADDRESS}},
	{mask = 0xff000000, match = 0xe7000000, id = u16(C54x_Id.Mvmm), len = 2, ops = {0 = POINTER_4, 1 = POINTER_0}},
	{mask = 0xff000000, match = 0x7c000000, id = u16(C54x_Id.Mvpd), len = 4, ops = {0 = DATA_ADDRESS, 1 = MEMORY_16}},
	// aux-register modify / delay
	{mask = 0xff000000, match = 0x6d000000, id = u16(C54x_Id.Mar), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x4d000000, id = u16(C54x_Id.Delay), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0xee000000, id = u16(C54x_Id.Frame), len = 2, ops = {0 = SIGNED_CONSTANT}},
	{mask = 0xff000000, match = 0x61000000, id = u16(C54x_Id.Bitf), len = 4, ops = {0 = MEMORY_16, 1 = LONG_CONSTANT}},
	{mask = 0xff000000, match = 0x60000000, id = u16(C54x_Id.Cmpm), len = 4, ops = {0 = MEMORY_16, 1 = LONG_CONSTANT}},
	// conditional branch / call
	{mask = 0xff800000, match = 0xf8000000, id = u16(C54x_Id.Bc), len = 4, ops = {0 = TARGET, 1 = CONDITION_16}},
	{mask = 0xff800000, match = 0xfa000000, id = u16(C54x_Id.Bcd), len = 4, ops = {0 = TARGET, 1 = CONDITION_16}},
	{mask = 0xff800000, match = 0xf9000000, id = u16(C54x_Id.Cc), len = 4, ops = {0 = TARGET, 1 = CONDITION_16}},
	{mask = 0xff800000, match = 0xfb000000, id = u16(C54x_Id.Ccd), len = 4, ops = {0 = TARGET, 1 = CONDITION_16}},
	{mask = 0xff000000, match = 0x6c000000, id = u16(C54x_Id.Banz), len = 4, ops = {0 = TARGET, 1 = MEMORY_16}},
	{mask = 0xff000000, match = 0x6e000000, id = u16(C54x_Id.Banzd), len = 4, ops = {0 = TARGET, 1 = MEMORY_16}},
	{mask = 0xfeff0000, match = 0xf4e30000, id = u16(C54x_Id.Cala), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf6e20000, id = u16(C54x_Id.Baccd), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf6e30000, id = u16(C54x_Id.Calad), len = 2, ops = {0 = ACCUMULATOR_8}},
	// long-immediate (#lk) arithmetic/logical/load (1111 00SD <subop> SHFT + lk)
	{mask = 0xfcf00000, match = 0xf0000000, id = u16(C54x_Id.Add), len = 4, ops = {0 = LONG_CONSTANT, 1 = OPTIONAL_SHIFT, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfcf00000, match = 0xf0100000, id = u16(C54x_Id.Sub), len = 4, ops = {0 = LONG_CONSTANT, 1 = OPTIONAL_SHIFT, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfef00000, match = 0xf0200000, id = u16(C54x_Id.Ld), len = 4, ops = {0 = LONG_CONSTANT, 1 = OPTIONAL_SHIFT, 2 = ACCUMULATOR_24}},
	{mask = 0xfcf00000, match = 0xf0300000, id = u16(C54x_Id.And), len = 4, ops = {0 = LONG_CONSTANT, 1 = OPTIONAL_SHIFT, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfcf00000, match = 0xf0400000, id = u16(C54x_Id.Or), len = 4, ops = {0 = LONG_CONSTANT, 1 = OPTIONAL_SHIFT, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfcf00000, match = 0xf0500000, id = u16(C54x_Id.Xor), len = 4, ops = {0 = LONG_CONSTANT, 1 = OPTIONAL_SHIFT, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	// shift-then-store/load via Xmem (1001 ...)
	{mask = 0xfe000000, match = 0x90000000, id = u16(C54x_Id.Add), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x92000000, id = u16(C54x_Id.Sub), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x94000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x98000000, id = u16(C54x_Id.Stl), len = 2, ops = {0 = ACCUMULATOR_8, 1 = SHIFT, 2 = DUAL_MEMORY_4}},
	{mask = 0xfe000000, match = 0x9a000000, id = u16(C54x_Id.Sth), len = 2, ops = {0 = ACCUMULATOR_8, 1 = SHIFT, 2 = DUAL_MEMORY_4}},
	// dual-operand (Xmem, Ymem, dst)
	{mask = 0xfe000000, match = 0xa0000000, id = u16(C54x_Id.Add), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0, 2 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0xa2000000, id = u16(C54x_Id.Sub), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0, 2 = ACCUMULATOR_8}},
	// shift-by-16
	{mask = 0xfe000000, match = 0x44000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_8}},
	{mask = 0xfc000000, match = 0x3c000000, id = u16(C54x_Id.Add), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_9, 3 = DESTINATION_8}},
	// multiply
	{mask = 0xfe000000, match = 0x20000000, id = u16(C54x_Id.Mpy), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x22000000, id = u16(C54x_Id.Mpyr), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	// load MMR / load-T-with-delay
	{mask = 0xfe000000, match = 0x48000000, id = u16(C54x_Id.Ldm), len = 2, ops = {0 = MAPPED_REGISTER_0, 1 = ACCUMULATOR_8}},
	{mask = 0xff000000, match = 0x4c000000, id = u16(C54x_Id.Ltd), len = 2, ops = {0 = MEMORY_0}},
	// add/sub with carry/borrow
	{mask = 0xfe000000, match = 0x06000000, id = u16(C54x_Id.Addc), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x0e000000, id = u16(C54x_Id.Subb), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	// double / long-word (Lmem)
	{mask = 0xfc000000, match = 0x50000000, id = u16(C54x_Id.Dadd), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_9, 2 = DESTINATION_8}},
	{mask = 0xfe000000, match = 0x54000000, id = u16(C54x_Id.Dsub), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x5c000000, id = u16(C54x_Id.Dsubt), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x56000000, id = u16(C54x_Id.Dld), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x4e000000, id = u16(C54x_Id.Dst), len = 2, ops = {0 = ACCUMULATOR_8, 1 = MEMORY_0}},
	// multiply-accumulate family
	{mask = 0xfe000000, match = 0x28000000, id = u16(C54x_Id.Mac), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x2a000000, id = u16(C54x_Id.Macr), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x2c000000, id = u16(C54x_Id.Mas), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x2e000000, id = u16(C54x_Id.Masr), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x7a000000, id = u16(C54x_Id.Macd), len = 4, ops = {0 = MEMORY_16, 1 = DATA_ADDRESS, 2 = ACCUMULATOR_24}},
	// unary accumulator ops
	{mask = 0xfcff0000, match = 0xf4840000, id = u16(C54x_Id.Neg), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DESTINATION_8}},
	{mask = 0xfcff0000, match = 0xf4850000, id = u16(C54x_Id.Abs), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DESTINATION_8}},
	{mask = 0xfeff0000, match = 0xf48e0000, id = u16(C54x_Id.Exp), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfcff0000, match = 0xf48f0000, id = u16(C54x_Id.Norm), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DESTINATION_8}},
	// dual-accumulator ops: op src [, SHIFT], dst (no memory operand)
	// group 1111 00SD <op:3> <signed-5bit-shift>: AND/OR/XOR/SFTL
	{mask = 0xfce00000, match = 0xf0800000, id = u16(C54x_Id.And), len = 2, ops = {0 = ACCUMULATOR_9, 1 = OPTIONAL_SIGNED_SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfce00000, match = 0xf0a00000, id = u16(C54x_Id.Or), len = 2, ops = {0 = ACCUMULATOR_9, 1 = OPTIONAL_SIGNED_SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfce00000, match = 0xf0c00000, id = u16(C54x_Id.Xor), len = 2, ops = {0 = ACCUMULATOR_9, 1 = OPTIONAL_SIGNED_SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfce00000, match = 0xf0e00000, id = u16(C54x_Id.Sftl), len = 2, ops = {0 = ACCUMULATOR_9, 1 = SIGNED_SHIFT, 2 = OTHER_DESTINATION}},
	// group 1111 01SD <op:3> <signed-5bit-shift>: ADD/SUB/LD/SFTA
	{mask = 0xfce00000, match = 0xf4000000, id = u16(C54x_Id.Add), len = 2, ops = {0 = ACCUMULATOR_9, 1 = OPTIONAL_SIGNED_SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfce00000, match = 0xf4200000, id = u16(C54x_Id.Sub), len = 2, ops = {0 = ACCUMULATOR_9, 1 = OPTIONAL_SIGNED_SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfce00000, match = 0xf4400000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = ACCUMULATOR_9, 1 = OPTIONAL_SIGNED_SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xfce00000, match = 0xf4600000, id = u16(C54x_Id.Sfta), len = 2, ops = {0 = ACCUMULATOR_9, 1 = SIGNED_SHIFT, 2 = OTHER_DESTINATION}},
	// cmpr CC, ARx
	{mask = 0xfcf80000, match = 0xf4a80000, id = u16(C54x_Id.Cmpr), len = 2, ops = {0 = COMPARISON, 1 = AUXILIARY}},
	// Xmem,Ymem dual-data ops
	{mask = 0xff000000, match = 0xe3000000, id = u16(C54x_Id.Abdst), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0}},
	{mask = 0xff000000, match = 0xe1000000, id = u16(C54x_Id.Lms), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0}},
	{mask = 0xff000000, match = 0xe2000000, id = u16(C54x_Id.Sqdst), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0}},
	{mask = 0xff000000, match = 0xe0000000, id = u16(C54x_Id.Firs), len = 4, ops = {0 = DUAL_MEMORY_20, 1 = DUAL_MEMORY_16, 2 = DATA_ADDRESS}},
	// memory-immediate (#lk, Smem)
	{mask = 0xff000000, match = 0x6b000000, id = u16(C54x_Id.Addm), len = 4, ops = {0 = LONG_CONSTANT, 1 = MEMORY_16}},
	{mask = 0xff000000, match = 0x68000000, id = u16(C54x_Id.Andm), len = 4, ops = {0 = LONG_CONSTANT, 1 = MEMORY_16}},
	{mask = 0xff000000, match = 0x69000000, id = u16(C54x_Id.Orm), len = 4, ops = {0 = LONG_CONSTANT, 1 = MEMORY_16}},
	{mask = 0xff000000, match = 0x6a000000, id = u16(C54x_Id.Xorm), len = 4, ops = {0 = LONG_CONSTANT, 1 = MEMORY_16}},
	// square / multiply variants
	{mask = 0xfe000000, match = 0x26000000, id = u16(C54x_Id.Squr), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x38000000, id = u16(C54x_Id.Squra), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x3a000000, id = u16(C54x_Id.Squrs), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x24000000, id = u16(C54x_Id.Mpyu), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	// Smem-only ops
	{mask = 0xff000000, match = 0x31000000, id = u16(C54x_Id.Mpya), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x36000000, id = u16(C54x_Id.Poly), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x33000000, id = u16(C54x_Id.Masa), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x34000000, id = u16(C54x_Id.Bitt), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x7e000000, id = u16(C54x_Id.Reada), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x7f000000, id = u16(C54x_Id.Writa), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x7d000000, id = u16(C54x_Id.Mvdp), len = 4, ops = {0 = MEMORY_16, 1 = DATA_ADDRESS}},
	// single-accumulator (bit 8) ops
	{mask = 0xfeff0000, match = 0xf4860000, id = u16(C54x_Id.Max), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf4870000, id = u16(C54x_Id.Min), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf4830000, id = u16(C54x_Id.Sat), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf4900000, id = u16(C54x_Id.Ror), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf4910000, id = u16(C54x_Id.Rol), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf4920000, id = u16(C54x_Id.Roltc), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf4940000, id = u16(C54x_Id.Sftc), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf48c0000, id = u16(C54x_Id.Mpya), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf48d0000, id = u16(C54x_Id.Squr), len = 2, ops = {0 = ACCUMULATOR_A, 1 = ACCUMULATOR_8}},
	// src, dst (bits 9/8) ops
	{mask = 0xfcff0000, match = 0xf49f0000, id = u16(C54x_Id.Rnd), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DESTINATION_8}},
	{mask = 0xfcff0000, match = 0xf4930000, id = u16(C54x_Id.Cmpl), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DESTINATION_8}},
	// far call to accumulator (delayed variant)
	{mask = 0xfeff0000, match = 0xf4e70000, id = u16(C54x_Id.Fcala), len = 2, ops = {0 = ACCUMULATOR_8}},
	{mask = 0xfeff0000, match = 0xf6e70000, id = u16(C54x_Id.Fcalad), len = 2, ops = {0 = ACCUMULATOR_8}},
	// bit test / conditional stores
	{mask = 0xff000000, match = 0x96000000, id = u16(C54x_Id.Bit), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = BIT_CODE}},
	{mask = 0xfe000000, match = 0x9e000000, id = u16(C54x_Id.Saccd), len = 2, ops = {0 = ACCUMULATOR_8, 1 = DUAL_MEMORY_4, 2 = ACCUMULATOR_CONDITION}},
	{mask = 0xff000000, match = 0x9d000000, id = u16(C54x_Id.Srccd), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = ACCUMULATOR_CONDITION}},
	{mask = 0xff000000, match = 0x9c000000, id = u16(C54x_Id.Strcd), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = ACCUMULATOR_CONDITION}},
	// I/O port access (PA in the second word)
	{mask = 0xff000000, match = 0x74000000, id = u16(C54x_Id.Portr), len = 4, ops = {0 = DATA_ADDRESS, 1 = MEMORY_16}},
	{mask = 0xff000000, match = 0x75000000, id = u16(C54x_Id.Portw), len = 4, ops = {0 = MEMORY_16, 1 = DATA_ADDRESS}},
	// multiply-subtract with TREG (register form), optional rounding
	{mask = 0xfcff0000, match = 0xf48a0000, id = u16(C54x_Id.Masa), len = 2, ops = {0 = T, 1 = ACCUMULATOR_9, 2 = DESTINATION_8}},
	{mask = 0xfcff0000, match = 0xf48b0000, id = u16(C54x_Id.Masar), len = 2, ops = {0 = T, 1 = ACCUMULATOR_9, 2 = DESTINATION_8}},
	// new 1-word Smem,acc mnemonics
	{mask = 0xfe000000, match = 0x02000000, id = u16(C54x_Id.Adds), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x0a000000, id = u16(C54x_Id.Subs), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x1e000000, id = u16(C54x_Id.Subc), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x12000000, id = u16(C54x_Id.Ldu), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x16000000, id = u16(C54x_Id.Ldr), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x5a000000, id = u16(C54x_Id.Dadst), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x58000000, id = u16(C54x_Id.Drsub), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x5e000000, id = u16(C54x_Id.Dsadt), len = 2, ops = {0 = MEMORY_0, 1 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x8e000000, id = u16(C54x_Id.Cmps), len = 2, ops = {0 = ACCUMULATOR_8, 1 = MEMORY_0}},
	// multiply-by-A / signed-unsigned / program-memory MAC variants
	{mask = 0xff000000, match = 0x35000000, id = u16(C54x_Id.Maca), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xff000000, match = 0x37000000, id = u16(C54x_Id.Macar), len = 2, ops = {0 = MEMORY_0}},
	{mask = 0xfcff0000, match = 0xf4880000, id = u16(C54x_Id.Maca), len = 2, ops = {0 = T, 1 = ACCUMULATOR_9, 2 = DESTINATION_8}},
	{mask = 0xfcff0000, match = 0xf4890000, id = u16(C54x_Id.Macar), len = 2, ops = {0 = T, 1 = ACCUMULATOR_9, 2 = DESTINATION_8}},
	{mask = 0xfe000000, match = 0x78000000, id = u16(C54x_Id.Macp), len = 4, ops = {0 = MEMORY_16, 1 = DATA_ADDRESS, 2 = ACCUMULATOR_24}},
	{mask = 0xfe000000, match = 0xa6000000, id = u16(C54x_Id.Macsu), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0, 2 = ACCUMULATOR_8}},
	// Smem,TS,acc shift-by-TREG forms
	{mask = 0xfe000000, match = 0x04000000, id = u16(C54x_Id.Add), len = 2, ops = {0 = MEMORY_0, 1 = TS, 2 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x0c000000, id = u16(C54x_Id.Sub), len = 2, ops = {0 = MEMORY_0, 1 = TS, 2 = ACCUMULATOR_8}},
	{mask = 0xfe000000, match = 0x14000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = MEMORY_0, 1 = TS, 2 = ACCUMULATOR_8}},
	// src,ASM,dst shift-by-ASM forms
	{mask = 0xfcff0000, match = 0xf4800000, id = u16(C54x_Id.Add), len = 2, ops = {0 = ACCUMULATOR_9, 1 = ASM, 2 = DESTINATION_8}},
	{mask = 0xfcff0000, match = 0xf4810000, id = u16(C54x_Id.Sub), len = 2, ops = {0 = ACCUMULATOR_9, 1 = ASM, 2 = DESTINATION_8}},
	{mask = 0xfcff0000, match = 0xf4820000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = ACCUMULATOR_9, 1 = ASM, 2 = DESTINATION_8}},
	// #lk,16 long-immediate-shifted-by-16 forms
	{mask = 0xfcff0000, match = 0xf0600000, id = u16(C54x_Id.Add), len = 4, ops = {0 = LONG_CONSTANT, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfcff0000, match = 0xf0610000, id = u16(C54x_Id.Sub), len = 4, ops = {0 = LONG_CONSTANT, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfeff0000, match = 0xf0620000, id = u16(C54x_Id.Ld), len = 4, ops = {0 = LONG_CONSTANT, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_24}},
	{mask = 0xfcff0000, match = 0xf0630000, id = u16(C54x_Id.And), len = 4, ops = {0 = LONG_CONSTANT, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfcff0000, match = 0xf0640000, id = u16(C54x_Id.Or), len = 4, ops = {0 = LONG_CONSTANT, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfcff0000, match = 0xf0650000, id = u16(C54x_Id.Xor), len = 4, ops = {0 = LONG_CONSTANT, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	{mask = 0xfeff0000, match = 0xf0660000, id = u16(C54x_Id.Mpy), len = 4, ops = {0 = LONG_CONSTANT, 1 = ACCUMULATOR_24}},
	{mask = 0xfcff0000, match = 0xf0670000, id = u16(C54x_Id.Mac), len = 4, ops = {0 = LONG_CONSTANT, 1 = ACCUMULATOR_25, 2 = DESTINATION_24}},
	// 2-word Smem,#lk multiply/MAC
	{mask = 0xfe000000, match = 0x62000000, id = u16(C54x_Id.Mpy), len = 4, ops = {0 = MEMORY_16, 1 = LONG_CONSTANT, 2 = ACCUMULATOR_24}},
	{mask = 0xfc000000, match = 0x64000000, id = u16(C54x_Id.Mac), len = 4, ops = {0 = MEMORY_16, 1 = LONG_CONSTANT, 2 = ACCUMULATOR_25, 3 = DESTINATION_24}},
	// Xmem,Ymem multiply
	{mask = 0xfe000000, match = 0xa4000000, id = u16(C54x_Id.Mpy), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0, 2 = ACCUMULATOR_8}},
	// special LD destination-register forms
	{mask = 0xff000000, match = 0x30000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = MEMORY_0, 1 = T}},
	{mask = 0xff000000, match = 0x46000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = MEMORY_0, 1 = DP}},
	{mask = 0xff000000, match = 0x32000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = MEMORY_0, 1 = ASM}},
	{mask = 0xfe000000, match = 0xea000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = CONSTANT_9, 1 = DP}},
	{mask = 0xffe00000, match = 0xed000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = CONSTANT_5, 1 = ASM}},
	{mask = 0xfff80000, match = 0xf4a00000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = CONSTANT_3, 1 = ARP}},
	// STL/STH with ASM-register shift
	{mask = 0xfe000000, match = 0x86000000, id = u16(C54x_Id.Sth), len = 2, ops = {0 = ACCUMULATOR_8, 1 = ASM, 2 = MEMORY_0}},
	{mask = 0xfe000000, match = 0x84000000, id = u16(C54x_Id.Stl), len = 2, ops = {0 = ACCUMULATOR_8, 1 = ASM, 2 = MEMORY_0}},
	// 2-word Smem,SHIFT forms: word1 = 0x6f|Smem, the operation lives in
	// word2 bits 7-5 (add=0,sub=1,ld=2,sth=3,stl=4), src=bit9, dst=bit8,
	// signed 5-bit shift in bits 4-0. Matching reaches into word2 (it is part
	// of the 4-byte match head), so each operation gets its own row.
	{mask = 0xff00fce0, match = 0x6f000c00, id = u16(C54x_Id.Add), len = 4, ops = {0 = MEMORY_16, 1 = SIGNED_SHIFT, 2 = ACCUMULATOR_9, 3 = DESTINATION_8}},
	{mask = 0xff00fce0, match = 0x6f000c20, id = u16(C54x_Id.Sub), len = 4, ops = {0 = MEMORY_16, 1 = SIGNED_SHIFT, 2 = ACCUMULATOR_9, 3 = DESTINATION_8}},
	{mask = 0xff00fce0, match = 0x6f000c40, id = u16(C54x_Id.Ld), len = 4, ops = {0 = MEMORY_16, 1 = SIGNED_SHIFT, 2 = ACCUMULATOR_8}},
	{mask = 0xff00fce0, match = 0x6f000c60, id = u16(C54x_Id.Sth), len = 4, ops = {0 = ACCUMULATOR_8, 1 = SIGNED_SHIFT, 2 = MEMORY_16}},
	{mask = 0xff00fce0, match = 0x6f000c80, id = u16(C54x_Id.Stl), len = 4, ops = {0 = ACCUMULATOR_8, 1 = SIGNED_SHIFT, 2 = MEMORY_16}},
	// remaining forms: SUB shifted-by-16, repeat with long immediate
	{mask = 0xfc000000, match = 0x40000000, id = u16(C54x_Id.Sub), len = 2, ops = {0 = MEMORY_0, 1 = SHIFT_BY_16, 2 = ACCUMULATOR_9, 3 = DESTINATION_8}},
	{mask = 0xffff0000, match = 0xf0700000, id = u16(C54x_Id.Rpt), len = 4, ops = {0 = LONG_CONSTANT}},
	// parallel (dual-operation) instructions: a single opcode encoding two
	// operations rendered "<op1> .. || <op2> ..". XXXX=Xmem (bits 7-4),
	// YYYY=Ymem (bits 3-0); the store uses Ymem and the arithmetic uses Xmem.
	// The second mnemonic is emitted as a qual_join raw operand.
	{mask = 0xfc000000, match = 0xc0000000, id = u16(C54x_Id.St), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DUAL_MEMORY_0, 2 = PARALLEL_ADD, 3 = PARALLEL_MEMORY_4, 4 = ACCUMULATOR_8}},
	{mask = 0xfc000000, match = 0xc4000000, id = u16(C54x_Id.St), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DUAL_MEMORY_0, 2 = PARALLEL_SUB, 3 = PARALLEL_MEMORY_4, 4 = ACCUMULATOR_8}},
	{mask = 0xfc000000, match = 0xc8000000, id = u16(C54x_Id.St), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DUAL_MEMORY_0, 2 = PARALLEL_LD, 3 = PARALLEL_MEMORY_4, 4 = ACCUMULATOR_8}},
	{mask = 0xfc000000, match = 0xcc000000, id = u16(C54x_Id.St), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DUAL_MEMORY_0, 2 = PARALLEL_MPY, 3 = PARALLEL_MEMORY_4, 4 = ACCUMULATOR_8}},
	{mask = 0xf8000000, match = 0xd0000000, id = u16(C54x_Id.St), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DUAL_MEMORY_0, 2 = PARALLEL_MAC_10, 3 = PARALLEL_MEMORY_4, 4 = ACCUMULATOR_8}},
	{mask = 0xf8000000, match = 0xd8000000, id = u16(C54x_Id.St), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DUAL_MEMORY_0, 2 = PARALLEL_MAS_10, 3 = PARALLEL_MEMORY_4, 4 = ACCUMULATOR_8}},
	{mask = 0xfd000000, match = 0xe4000000, id = u16(C54x_Id.St), len = 2, ops = {0 = ACCUMULATOR_9, 1 = DUAL_MEMORY_0, 2 = PARALLEL_LD, 3 = PARALLEL_MEMORY_4, 4 = T}},
	{mask = 0xfc000000, match = 0xa8000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = ACCUMULATOR_8, 2 = PARALLEL_MAC_9, 3 = PARALLEL_MEMORY_0}},
	{mask = 0xfc000000, match = 0xac000000, id = u16(C54x_Id.Ld), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = ACCUMULATOR_8, 2 = PARALLEL_MAS_9, 3 = PARALLEL_MEMORY_0}},
	// dual-operand multiply-accumulate / -subtract: src (+|-)= Xmem * Ymem,
	// optional rounding gives the macr/masr mnemonic (round bit = bit 10).
	{mask = 0xfc000000, match = 0xb0000000, id = u16(C54x_Id.Mac), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0, 2 = ACCUMULATOR_9, 3 = DESTINATION_8}},
	{mask = 0xfc000000, match = 0xb4000000, id = u16(C54x_Id.Macr), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0, 2 = ACCUMULATOR_9, 3 = DESTINATION_8}},
	{mask = 0xfc000000, match = 0xb8000000, id = u16(C54x_Id.Mas), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0, 2 = ACCUMULATOR_9, 3 = DESTINATION_8}},
	{mask = 0xfc000000, match = 0xbc000000, id = u16(C54x_Id.Masr), len = 2, ops = {0 = DUAL_MEMORY_4, 1 = DUAL_MEMORY_0, 2 = ACCUMULATOR_9, 3 = DESTINATION_8}},
	// conditional return / execute (8-bit combinable condition). The cond=UNC
	// encodings 0xfc00/0xfe00 are matched earlier as ret/retd.
	{mask = 0xff000000, match = 0xfc000000, id = u16(C54x_Id.Rc), len = 2, ops = {0 = CONDITION_0}},
	{mask = 0xff000000, match = 0xfe000000, id = u16(C54x_Id.Rcd), len = 2, ops = {0 = CONDITION_0}},
	{mask = 0xfd000000, match = 0xfd000000, id = u16(C54x_Id.Xc), len = 2, ops = {0 = WORD_COUNT, 1 = CONDITION_0}},
}
