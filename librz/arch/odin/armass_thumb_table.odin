// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

// The operands and the way to encode them.
Armass_Thumb_Form :: enum u8 {
	Exception, // 8 bit constant
	Data, // Rd, {Rn,} constant or register {, shift}
	Reverse_Subtract, // as Data, but narrow has the constant 0
	Arithmetic, // as Data, but with encodings for smaller operands and the stack pointer
	Arithmetic_Wide, // Rd, {Rn,} 12 bit constant
	Address, // Rd, offset to the program counter
	Shift, // Rd, {Rm,} amount or register; wide is the type
	Branch_Condition, // address, the condition is encoded
	Branch, // address
	Branch_Register, // Rm
	Branch_Exchange, // Rm or the address of ARM code
	Clear_Field, // Rd, lsb, width
	Bit_Field_Insert, // Rd, Rn, lsb, width
	Bit_Field_Extract, // Rd, Rn, lsb, width
	Compare_Branch, // Rn, address behind the instruction
	Coprocessor_Operation, // coprocessor, opc1, CRd, CRn, CRm {, opc2}
	Plain, // no operands
	Reverse, // Rd, Rm; Rm is encoded twice
	Compare, // Rn, constant or register {, shift}
	Processor_Mode, // mode
	Processor_State, // interrupt flags {, mode}
	Debug, // 4 bit constant
	Barrier, // nothing or sy
	Barrier_Options, // nothing or an option
	Coprocessor_Transfer, // coprocessor, CRd, address
	Load_Multiple, // Rn{!}, registers
	Store_Multiple, // Rn{!}, registers
	Load_Store, // Rt, address
	Load_Store_User, // Rt, address with an 8 bit offset
	Load_Store_Dual, // Rt, Rt2, address
	Load_Exclusive, // Rt, address
	Load_Exclusive_Part, // Rt, [Rn]
	Load_Exclusive_Dual, // Rt, Rt2, [Rn]
	Coprocessor_Register, // coprocessor, opc1, Rt, CRn, CRm {, opc2}
	Coprocessor_Registers, // coprocessor, opc1, Rt, Rt2, CRm
	Accumulate, // Rd, Rn, Rm, Ra
	Accumulate_Long, // RdLo, RdHi, Rn, Rm
	Move, // Rd, constant or register
	Move_Half, // Rd, 16 bit constant
	Move_Not, // Rd, constant or register {, shift}
	Read_Status, // Rd, status register
	Write_Status, // fields of a status register, Rn
	Multiply, // Rd, {Rn,} Rm
	Pack, // Rd, {Rn,} Rm {, shift}
	Preload, // address
	Pop, // registers
	Push, // registers
	Registers, // Rd, {Rn,} Rm
	Registers_Swapped, // Rd, {Rm,} Rn
	Return_Exception, // Rn{!}
	Rotate_Extend, // Rd, Rm
	Endianness, // le or be
	Secure_Monitor, // 4 bit constant
	Store_Return, // mode{!}
	Saturate, // Rd, bits, Rn {, shift}
	Saturate_Halves, // Rd, bits, Rn
	Store_Exclusive, // Rd, Rt, address
	Store_Exclusive_Part, // Rd, Rt, [Rn]
	Store_Exclusive_Dual, // Rd, Rt, Rt2, [Rn]
	Extend_Add, // Rd, {Rn,} Rm {, rotation}
	Extend, // Rd, Rm {, rotation}
	Table_Branch, // [Rn, Rm]
	Table_Branch_Half, // [Rn, Rm {, lsl 1}]
}

// All mnemonics without the suffix "s", the condition and the size.
Armass_Thumb_Instruction :: struct {
	name:       string,
	form:       Armass_Thumb_Form,
	sets_flags: bool, // the mnemonic can have the suffix "s"
	// The bits which do not depend on the operands, with the first halfword of the
	// 32-bit encoding above the second one. 0 if there is no such encoding, or if the
	// form derives it. The forms of data processing have their opcode in wide, which
	// is common to the encodings with a constant and with a register, and the encoding
	// with two registers in narrow.
	narrow:     u16,
	wide:       u32,
}

@(rodata)
armass_thumb_instructions := [238]Armass_Thumb_Instruction {
	{"adc", .Data, true, 0x4140, 0x01400000},
	{"add", .Arithmetic, true, 0x0000, 0x01000000},
	{"addw", .Arithmetic_Wide, false, 0x0000, 0x01000000},
	{"adr", .Address, false, 0x0000, 0x00000000},
	{"and", .Data, true, 0x4000, 0x00000000},
	{"asr", .Shift, true, 0x4100, 0x00000002},
	{"b", .Branch_Condition, false, 0x0000, 0x00000000},
	{"bfc", .Clear_Field, false, 0x0000, 0xf36f0000},
	{"bfi", .Bit_Field_Insert, false, 0x0000, 0xf3600000},
	{"bic", .Data, true, 0x4380, 0x00200000},
	{"bkpt", .Exception, false, 0xbe00, 0x00000000},
	{"bl", .Branch, false, 0x0000, 0xf000d000},
	{"blx", .Branch_Exchange, false, 0x4780, 0xf000c000},
	{"bx", .Branch_Register, false, 0x4700, 0x00000000},
	{"cbnz", .Compare_Branch, false, 0xb900, 0x00000000},
	{"cbz", .Compare_Branch, false, 0xb100, 0x00000000},
	{"cdp", .Coprocessor_Operation, false, 0x0000, 0xee000000},
	{"cdp2", .Coprocessor_Operation, false, 0x0000, 0xfe000000},
	{"clrex", .Plain, false, 0x0000, 0xf3bf8f2f},
	{"clz", .Reverse, false, 0x0000, 0xfab0f080},
	{"cmn", .Compare, false, 0x42c0, 0x01000000},
	{"cmp", .Compare, false, 0x4280, 0x01a00000},
	{"cps", .Processor_Mode, false, 0x0000, 0xf3af8100},
	{"cpsid", .Processor_State, false, 0xb670, 0xf3af8600},
	{"cpsie", .Processor_State, false, 0xb660, 0xf3af8400},
	{"dbg", .Debug, false, 0x0000, 0xf3af80f0},
	{"dmb", .Barrier, false, 0x0000, 0xf3bf8f50},
	{"dsb", .Barrier_Options, false, 0x0000, 0xf3bf8f40},
	{"eor", .Data, true, 0x4040, 0x00800000},
	{"isb", .Barrier, false, 0x0000, 0xf3bf8f60},
	{"ldc", .Coprocessor_Transfer, false, 0x0000, 0xec100000},
	{"ldc2", .Coprocessor_Transfer, false, 0x0000, 0xfc100000},
	{"ldc2l", .Coprocessor_Transfer, false, 0x0000, 0xfc500000},
	{"ldcl", .Coprocessor_Transfer, false, 0x0000, 0xec500000},
	{"ldcl2", .Coprocessor_Transfer, false, 0x0000, 0xfc500000},
	{"ldm", .Load_Multiple, false, 0x0000, 0xe8800000},
	{"ldmdb", .Load_Multiple, false, 0x0000, 0xe9000000},
	{"ldmea", .Load_Multiple, false, 0x0000, 0xe9000000},
	{"ldmfd", .Load_Multiple, false, 0x0000, 0xe8800000},
	{"ldmia", .Load_Multiple, false, 0x0000, 0xe8800000},
	{"ldr", .Load_Store, false, 0x6800, 0xf8500000},
	{"ldrb", .Load_Store, false, 0x7800, 0xf8100000},
	{"ldrbt", .Load_Store_User, false, 0x0000, 0xf8100e00},
	{"ldrd", .Load_Store_Dual, false, 0x0000, 0xe8500000},
	{"ldrex", .Load_Exclusive, false, 0x0000, 0xe8500f00},
	{"ldrexb", .Load_Exclusive_Part, false, 0x0000, 0xe8d00f4f},
	{"ldrexd", .Load_Exclusive_Dual, false, 0x0000, 0xe8d0007f},
	{"ldrexh", .Load_Exclusive_Part, false, 0x0000, 0xe8d00f5f},
	{"ldrh", .Load_Store, false, 0x8800, 0xf8300000},
	{"ldrht", .Load_Store_User, false, 0x0000, 0xf8300e00},
	{"ldrsb", .Load_Store, false, 0x0000, 0xf9100000},
	{"ldrsbt", .Load_Store_User, false, 0x0000, 0xf9100e00},
	{"ldrsh", .Load_Store, false, 0x0000, 0xf9300000},
	{"ldrsht", .Load_Store_User, false, 0x0000, 0xf9300e00},
	{"ldrt", .Load_Store_User, false, 0x0000, 0xf8500e00},
	{"lsl", .Shift, true, 0x4080, 0x00000000},
	{"lsr", .Shift, true, 0x40c0, 0x00000001},
	{"mcr", .Coprocessor_Register, false, 0x0000, 0xee000010},
	{"mcr2", .Coprocessor_Register, false, 0x0000, 0xfe000010},
	{"mcrr", .Coprocessor_Registers, false, 0x0000, 0xec400000},
	{"mcrr2", .Coprocessor_Registers, false, 0x0000, 0xfc400000},
	{"mla", .Accumulate, false, 0x0000, 0xfb000000},
	{"mls", .Accumulate, false, 0x0000, 0xfb000010},
	{"mov", .Move, true, 0x0000, 0x00000000},
	{"movt", .Move_Half, false, 0x0000, 0xf2c00000},
	{"movw", .Move_Half, false, 0x0000, 0xf2400000},
	{"mrc", .Coprocessor_Register, false, 0x0000, 0xee100010},
	{"mrc2", .Coprocessor_Register, false, 0x0000, 0xfe100010},
	{"mrrc", .Coprocessor_Registers, false, 0x0000, 0xec500000},
	{"mrrc2", .Coprocessor_Registers, false, 0x0000, 0xfc500000},
	{"mrs", .Read_Status, false, 0x0000, 0xf3ef8000},
	{"msr", .Write_Status, false, 0x0000, 0xf3808000},
	{"mul", .Multiply, false, 0x4340, 0xfb00f000},
	{"mvn", .Move_Not, true, 0x43c0, 0x00600000},
	{"nop", .Plain, false, 0xbf00, 0xf3af8000},
	{"orn", .Data, true, 0x0000, 0x00600000},
	{"orr", .Data, true, 0x4300, 0x00400000},
	{"pkhbt", .Pack, false, 0x0000, 0xeac00000},
	{"pkhtb", .Pack, false, 0x0000, 0xeac00020},
	{"pld", .Preload, false, 0x0000, 0xf810f000},
	{"pli", .Preload, false, 0x0000, 0xf910f000},
	{"pop", .Pop, false, 0xbc00, 0x00000000},
	{"push", .Push, false, 0xb400, 0x00000000},
	{"qadd", .Registers_Swapped, false, 0x0000, 0xfa80f080},
	{"qadd16", .Registers, false, 0x0000, 0xfa90f010},
	{"qadd8", .Registers, false, 0x0000, 0xfa80f010},
	{"qasx", .Registers, false, 0x0000, 0xfaa0f010},
	{"qdadd", .Registers_Swapped, false, 0x0000, 0xfa80f090},
	{"qdsub", .Registers_Swapped, false, 0x0000, 0xfa80f0b0},
	{"qsax", .Registers, false, 0x0000, 0xfae0f010},
	{"qsub", .Registers_Swapped, false, 0x0000, 0xfa80f0a0},
	{"qsub16", .Registers, false, 0x0000, 0xfad0f010},
	{"qsub8", .Registers, false, 0x0000, 0xfac0f010},
	{"rbit", .Reverse, false, 0x0000, 0xfa90f0a0},
	{"rev", .Reverse, false, 0xba00, 0xfa90f080},
	{"rev16", .Reverse, false, 0xba40, 0xfa90f090},
	{"revsh", .Reverse, false, 0xbac0, 0xfa90f0b0},
	{"rfe", .Return_Exception, false, 0x0000, 0xe990c000},
	{"rfedb", .Return_Exception, false, 0x0000, 0xe810c000},
	{"rfeea", .Return_Exception, false, 0x0000, 0xe810c000},
	{"rfefd", .Return_Exception, false, 0x0000, 0xe990c000},
	{"rfeia", .Return_Exception, false, 0x0000, 0xe990c000},
	{"ror", .Shift, true, 0x41c0, 0x00000003},
	{"rrx", .Rotate_Extend, true, 0x0000, 0xea4f0030},
	{"rsb", .Reverse_Subtract, true, 0x4240, 0x01c00000},
	{"sadd16", .Registers, false, 0x0000, 0xfa90f000},
	{"sadd8", .Registers, false, 0x0000, 0xfa80f000},
	{"sasx", .Registers, false, 0x0000, 0xfaa0f000},
	{"sbc", .Data, true, 0x4180, 0x01600000},
	{"sbfx", .Bit_Field_Extract, false, 0x0000, 0xf3400000},
	{"sdiv", .Registers, false, 0x0000, 0xfb90f0f0},
	{"sel", .Registers, false, 0x0000, 0xfaa0f080},
	{"setend", .Endianness, false, 0xb650, 0x00000000},
	{"sev", .Plain, false, 0xbf40, 0xf3af8004},
	{"shadd16", .Registers, false, 0x0000, 0xfa90f020},
	{"shadd8", .Registers, false, 0x0000, 0xfa80f020},
	{"shasx", .Registers, false, 0x0000, 0xfaa0f020},
	{"shsax", .Registers, false, 0x0000, 0xfae0f020},
	{"shsub16", .Registers, false, 0x0000, 0xfad0f020},
	{"shsub8", .Registers, false, 0x0000, 0xfac0f020},
	{"smc", .Secure_Monitor, false, 0x0000, 0xf7f08000},
	{"smlabb", .Accumulate, false, 0x0000, 0xfb100000},
	{"smlabt", .Accumulate, false, 0x0000, 0xfb100010},
	{"smlad", .Accumulate, false, 0x0000, 0xfb200000},
	{"smladx", .Accumulate, false, 0x0000, 0xfb200010},
	{"smlal", .Accumulate_Long, false, 0x0000, 0xfbc00000},
	{"smlalbb", .Accumulate_Long, false, 0x0000, 0xfbc00080},
	{"smlalbt", .Accumulate_Long, false, 0x0000, 0xfbc00090},
	{"smlald", .Accumulate_Long, false, 0x0000, 0xfbc000c0},
	{"smlaldx", .Accumulate_Long, false, 0x0000, 0xfbc000d0},
	{"smlaltb", .Accumulate_Long, false, 0x0000, 0xfbc000a0},
	{"smlaltt", .Accumulate_Long, false, 0x0000, 0xfbc000b0},
	{"smlatb", .Accumulate, false, 0x0000, 0xfb100020},
	{"smlatt", .Accumulate, false, 0x0000, 0xfb100030},
	{"smlawb", .Accumulate, false, 0x0000, 0xfb300000},
	{"smlawt", .Accumulate, false, 0x0000, 0xfb300010},
	{"smlsd", .Accumulate, false, 0x0000, 0xfb400000},
	{"smlsdx", .Accumulate, false, 0x0000, 0xfb400010},
	{"smlsld", .Accumulate_Long, false, 0x0000, 0xfbd000c0},
	{"smlsldx", .Accumulate_Long, false, 0x0000, 0xfbd000d0},
	{"smmla", .Accumulate, false, 0x0000, 0xfb500000},
	{"smmlar", .Accumulate, false, 0x0000, 0xfb500010},
	{"smmls", .Accumulate, false, 0x0000, 0xfb600000},
	{"smmlsr", .Accumulate, false, 0x0000, 0xfb600010},
	{"smmul", .Registers, false, 0x0000, 0xfb50f000},
	{"smmulr", .Registers, false, 0x0000, 0xfb50f010},
	{"smuad", .Registers, false, 0x0000, 0xfb20f000},
	{"smuadx", .Registers, false, 0x0000, 0xfb20f010},
	{"smulbb", .Registers, false, 0x0000, 0xfb10f000},
	{"smulbt", .Registers, false, 0x0000, 0xfb10f010},
	{"smull", .Accumulate_Long, false, 0x0000, 0xfb800000},
	{"smultb", .Registers, false, 0x0000, 0xfb10f020},
	{"smultt", .Registers, false, 0x0000, 0xfb10f030},
	{"smulwb", .Registers, false, 0x0000, 0xfb30f000},
	{"smulwt", .Registers, false, 0x0000, 0xfb30f010},
	{"smusd", .Registers, false, 0x0000, 0xfb40f000},
	{"smusdx", .Registers, false, 0x0000, 0xfb40f010},
	{"srs", .Store_Return, false, 0x0000, 0xe98dc000},
	{"srsdb", .Store_Return, false, 0x0000, 0xe80dc000},
	{"srsea", .Store_Return, false, 0x0000, 0xe98dc000},
	{"srsfd", .Store_Return, false, 0x0000, 0xe80dc000},
	{"srsia", .Store_Return, false, 0x0000, 0xe98dc000},
	{"ssat", .Saturate, false, 0x0000, 0xf3000000},
	{"ssat16", .Saturate_Halves, false, 0x0000, 0xf3200000},
	{"ssax", .Registers, false, 0x0000, 0xfae0f000},
	{"ssub16", .Registers, false, 0x0000, 0xfad0f000},
	{"ssub8", .Registers, false, 0x0000, 0xfac0f000},
	{"stc", .Coprocessor_Transfer, false, 0x0000, 0xec000000},
	{"stc2", .Coprocessor_Transfer, false, 0x0000, 0xfc000000},
	{"stc2l", .Coprocessor_Transfer, false, 0x0000, 0xfc400000},
	{"stcl", .Coprocessor_Transfer, false, 0x0000, 0xec400000},
	{"stcl2", .Coprocessor_Transfer, false, 0x0000, 0xfc400000},
	{"stm", .Store_Multiple, false, 0x0000, 0xe8800000},
	{"stmdb", .Store_Multiple, false, 0x0000, 0xe9000000},
	{"stmea", .Store_Multiple, false, 0x0000, 0xe8800000},
	{"stmfd", .Store_Multiple, false, 0x0000, 0xe9000000},
	{"stmia", .Store_Multiple, false, 0x0000, 0xe8800000},
	{"str", .Load_Store, false, 0x6000, 0xf8400000},
	{"strb", .Load_Store, false, 0x7000, 0xf8000000},
	{"strbt", .Load_Store_User, false, 0x0000, 0xf8000e00},
	{"strd", .Load_Store_Dual, false, 0x0000, 0xe8400000},
	{"strex", .Store_Exclusive, false, 0x0000, 0xe8400000},
	{"strexb", .Store_Exclusive_Part, false, 0x0000, 0xe8c00f40},
	{"strexd", .Store_Exclusive_Dual, false, 0x0000, 0xe8c00070},
	{"strexh", .Store_Exclusive_Part, false, 0x0000, 0xe8c00f50},
	{"strh", .Load_Store, false, 0x8000, 0xf8200000},
	{"strht", .Load_Store_User, false, 0x0000, 0xf8200e00},
	{"strt", .Load_Store_User, false, 0x0000, 0xf8400e00},
	{"sub", .Arithmetic, true, 0x0000, 0x01a00000},
	{"subw", .Arithmetic_Wide, false, 0x0000, 0x01a00000},
	{"svc", .Exception, false, 0xdf00, 0x00000000},
	{"sxtab", .Extend_Add, false, 0x0000, 0xfa40f080},
	{"sxtab16", .Extend_Add, false, 0x0000, 0xfa20f080},
	{"sxtah", .Extend_Add, false, 0x0000, 0xfa00f080},
	{"sxtb", .Extend, false, 0xb240, 0xfa4ff080},
	{"sxtb16", .Extend, false, 0x0000, 0xfa2ff080},
	{"sxth", .Extend, false, 0xb200, 0xfa0ff080},
	{"tbb", .Table_Branch, false, 0x0000, 0xe8d0f000},
	{"tbh", .Table_Branch_Half, false, 0x0000, 0xe8d0f010},
	{"teq", .Compare, false, 0x0000, 0x00800000},
	{"tst", .Compare, false, 0x4200, 0x00000000},
	{"uadd16", .Registers, false, 0x0000, 0xfa90f040},
	{"uadd8", .Registers, false, 0x0000, 0xfa80f040},
	{"uasx", .Registers, false, 0x0000, 0xfaa0f040},
	{"ubfx", .Bit_Field_Extract, false, 0x0000, 0xf3c00000},
	{"udf", .Exception, false, 0xde00, 0x00000000},
	{"udiv", .Registers, false, 0x0000, 0xfbb0f0f0},
	{"uhadd16", .Registers, false, 0x0000, 0xfa90f060},
	{"uhadd8", .Registers, false, 0x0000, 0xfa80f060},
	{"uhasx", .Registers, false, 0x0000, 0xfaa0f060},
	{"uhsax", .Registers, false, 0x0000, 0xfae0f060},
	{"uhsub16", .Registers, false, 0x0000, 0xfad0f060},
	{"uhsub8", .Registers, false, 0x0000, 0xfac0f060},
	{"umaal", .Accumulate_Long, false, 0x0000, 0xfbe00060},
	{"umlal", .Accumulate_Long, false, 0x0000, 0xfbe00000},
	{"umull", .Accumulate_Long, false, 0x0000, 0xfba00000},
	{"uqadd16", .Registers, false, 0x0000, 0xfa90f050},
	{"uqadd8", .Registers, false, 0x0000, 0xfa80f050},
	{"uqasx", .Registers, false, 0x0000, 0xfaa0f050},
	{"uqsax", .Registers, false, 0x0000, 0xfae0f050},
	{"uqsub16", .Registers, false, 0x0000, 0xfad0f050},
	{"uqsub8", .Registers, false, 0x0000, 0xfac0f050},
	{"usad8", .Registers, false, 0x0000, 0xfb70f000},
	{"usada8", .Accumulate, false, 0x0000, 0xfb700000},
	{"usat", .Saturate, false, 0x0000, 0xf3800000},
	{"usat16", .Saturate_Halves, false, 0x0000, 0xf3a00000},
	{"usax", .Registers, false, 0x0000, 0xfae0f040},
	{"usub16", .Registers, false, 0x0000, 0xfad0f040},
	{"usub8", .Registers, false, 0x0000, 0xfac0f040},
	{"uxtab", .Extend_Add, false, 0x0000, 0xfa50f080},
	{"uxtab16", .Extend_Add, false, 0x0000, 0xfa30f080},
	{"uxtah", .Extend_Add, false, 0x0000, 0xfa10f080},
	{"uxtb", .Extend, false, 0xb2c0, 0xfa5ff080},
	{"uxtb16", .Extend, false, 0x0000, 0xfa3ff080},
	{"uxth", .Extend, false, 0xb280, 0xfa1ff080},
	{"wfe", .Plain, false, 0xbf20, 0xf3af8002},
	{"wfi", .Plain, false, 0xbf30, 0xf3af8003},
	{"yield", .Plain, false, 0xbf10, 0xf3af8001},
}
