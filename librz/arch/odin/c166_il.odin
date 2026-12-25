// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the C166.
//
// The special function registers of SPECIAL_REGISTERS are variables, all others
// are memory. The flags are variables too, and are merged with the other bits of
// PSW whenever it is read.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// PSW overlaps the flags in the register profile, so it has to be written before
// them.
@(private = "file")
global_registers := [54]cstring {
	0 = "r0", 1 = "r1", 2 = "r2", 3 = "r3", 4 = "r4", 5 = "r5", 6 = "r6", 7 = "r7",
	8 = "r8", 9 = "r9", 10 = "r10", 11 = "r11", 12 = "r12", 13 = "r13", 14 = "r14", 15 = "r15",
	16 = "DPP0", 17 = "DPP1", 18 = "DPP2", 19 = "DPP3",
	20 = "SP", 21 = "CP", 22 = "STKOV", 23 = "STKUN", 24 = "MDH", 25 = "MDL", 26 = "MDC",
	27 = "CPUCON1", 28 = "CPUCON2", 29 = "CPUCON3", 30 = "CPUCON4", 31 = "CSP", 32 = "SGTDIS",
	33 = "PSW",
	34 = "e", 35 = "z", 36 = "v", 37 = "c", 38 = "n", 39 = "usr0", 40 = "usr1",
	41 = "PLLCON", 42 = "FOCON", 43 = "SYSCON", 44 = "SYSCON1", 45 = "SYSCON3",
	46 = "BUSCON0", 47 = "BUSCON1", 48 = "BUSCON2", 49 = "BUSCON3", 50 = "BUSCON4",
	51 = "XADRS5", 52 = "P8",
}

@(private = "file")
Special_Register :: struct {
	address: u16,
	bits:    u8,
	name:    cstring,
}

@(private = "file")
ADDRESS_CSP :: 0xfe08
@(private = "file")
ADDRESS_CPUCON1 :: 0xfe18
@(private = "file")
ADDRESS_PSW :: 0xff10

@(rodata, private = "file")
SPECIAL_REGISTERS := [?]Special_Register {
	{0xfe00, 10, "DPP0"},
	{0xfe02, 10, "DPP1"},
	{0xfe04, 10, "DPP2"},
	{0xfe06, 10, "DPP3"},
	{ADDRESS_CSP, 8, "CSP"},
	{0xfe0c, 16, "MDH"},
	{0xfe0e, 16, "MDL"},
	{0xfe10, 16, "CP"},
	{0xfe12, 16, "SP"},
	{0xfe14, 16, "STKOV"},
	{0xfe16, 16, "STKUN"},
	{ADDRESS_CPUCON1, 16, "CPUCON1"},
	{0xfe1a, 16, "CPUCON2"},
	{0xfe1c, 16, "CPUCON3"},
	{0xfe1e, 16, "CPUCON4"},
	{0xff0c, 16, "BUSCON0"},
	{0xff0e, 16, "MDC"},
	{ADDRESS_PSW, 16, "PSW"},
	{0xff12, 16, "SYSCON"},
	{0xff14, 16, "BUSCON1"},
	{0xff16, 16, "BUSCON2"},
	{0xff18, 16, "BUSCON3"},
	{0xff1a, 16, "BUSCON4"},
	{0xffaa, 16, "FOCON"},
	{0xffd4, 16, "P8"},
	{0xf01c, 16, "XADRS5"},
	{0xf1d0, 16, "PLLCON"},
	{0xf1d4, 16, "SYSCON3"},
	{0xf1dc, 16, "SYSCON1"},
}

@(rodata, private = "file")
DATA_PAGE_POINTERS := [4]cstring{"DPP0", "DPP1", "DPP2", "DPP3"}

@(private = "file")
Status_Flag :: struct {
	name: cstring,
	mask: u16,
}

// The other bits are only in the variable PSW.
@(rodata, private = "file")
STATUS_FLAGS := [?]Status_Flag {
	{"n", 0x01},
	{"c", 0x02},
	{"v", 0x04},
	{"z", 0x08},
	{"e", 0x10},
	{"usr0", 0x40},
	{"usr1", 0x80},
}

@(private = "file")
STATUS_FLAGS_MASK :: 0xdf
@(private = "file")
SEGMENTATION_DISABLED_MASK :: 0x0008

@(private = "file")
not_implemented :: proc "contextless" () -> ^il.Effect {
	util.rz_log(#procedure, #file, #line, .Info, nil, "IL instruction not implemented.\n")
	return nil
}

@(private = "file")
find_special_register :: proc "contextless" (address: u16) -> (register: Special_Register, ok: bool) {
	for candidate in SPECIAL_REGISTERS {
		if candidate.address == address {
			return candidate, true
		}
	}
	return
}

// Read 16 bits.
@(private = "file")
read_special :: proc "contextless" (address: u16) -> ^il.Pure {
	register, ok := find_special_register(address)
	if !ok {
		return il_loadw(16, il_u32(u64(address)))
	}
	if address == ADDRESS_PSW {
		status := il_logand(il_varg("PSW"), il_u16(~u64(STATUS_FLAGS_MASK) & 0xffff))
		for flag in STATUS_FLAGS {
			status = il_logor(status, il_ite(il_varg(flag.name), il_u16(u64(flag.mask)), il_u16(0)))
		}
		return status
	}
	value := il_varg(register.name)
	return value if register.bits == 16 else il_unsigned(16, value)
}

@(private = "file")
write_status :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	effect := il_seq(il_setl("psw", value), il_setg("PSW", il_varl("psw")))
	for flag in STATUS_FLAGS {
		bit := il_logand(il_varl("psw"), il_u16(u64(flag.mask)))
		effect = il_seq(effect, il_setg(flag.name, il_non_zero(bit)))
	}
	return effect
}

// Write 16 bits.
@(private = "file")
write_special :: proc "contextless" (address: u16, value: ^il.Pure) -> ^il.Effect {
	register, ok := find_special_register(address)
	if !ok {
		return il_storew(il_u32(u64(address)), value)
	}
	switch address {
	case ADDRESS_PSW:
		return write_status(value)
	case ADDRESS_CSP:
		// Only branches change the segment
		il.rz_il_op_pure_free(value)
		return il_empty()
	case ADDRESS_CPUCON1:
		is_disabled := il_non_zero(il_logand(il_varg("CPUCON1"), il_u16(SEGMENTATION_DISABLED_MASK)))
		return il_seq(il_setg("CPUCON1", value), il_setg("SGTDIS", is_disabled))
	}
	return il_setg(register.name, value if register.bits == 16 else il_unsigned(u32(register.bits), value))
}

// The flags of the instruction are lost if it writes PSW, which contains them.
@(private = "file")
write_special_after_flags :: proc "contextless" (address: u16, flags: ^il.Effect, value: ^il.Pure) -> ^il.Effect {
	if address == ADDRESS_PSW {
		il.rz_il_op_effect_free(flags)
		return write_status(value)
	}
	return il_seq(flags, write_special(address, value))
}

@(private = "file")
word_register :: proc "contextless" (index: u8) -> ^il.Pure {
	return il_varg(C166_WORD_REGISTERS[index])
}

@(private = "file")
set_word_register :: proc "contextless" (index: u8, value: ^il.Pure) -> ^il.Effect {
	return il_setg(C166_WORD_REGISTERS[index], value)
}

// The odd ones are the upper halves of the word registers.
@(private = "file")
byte_register :: proc "contextless" (index: u8) -> ^il.Pure {
	word := word_register(index >> 1)
	if index & 1 != 0 {
		return il_unsigned(8, il_shiftr0(word, il_u16(8)))
	}
	return il_logand(il_unsigned(8, word), il_u8(0xff))
}

// The upper byte of the value, which has 16 bits, has to be zero.
@(private = "file")
set_upper_byte :: proc "contextless" (index: u8, value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("rw", word_register(index >> 1)),
		il_setl("rl", il_logand(il_varl("rw"), il_u16(0x00ff))),
		set_word_register(index >> 1, il_logor(il_varl("rl"), il_shiftl0(value, il_u16(8)))),
	)
}

@(private = "file")
set_byte_register :: proc "contextless" (index: u8, value: ^il.Pure) -> ^il.Effect {
	word := il_unsigned(16, value)
	if index & 1 != 0 {
		return set_upper_byte(index, word)
	}
	return il_seq(
		il_setl("rw", word_register(index >> 1)),
		il_setl("rh", il_logand(il_varl("rw"), il_u16(0xff00))),
		set_word_register(index >> 1, il_logor(il_varl("rh"), word)),
	)
}

// The word of the operand `reg`.
@(private = "file")
read_reg :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Pure {
	reg := instruction.bytes[1]
	if c166_is_gpr(reg) {
		return word_register(c166_low(reg))
	}
	return read_special(c166_reg_address(instruction.extension, reg))
}

@(private = "file")
page_base :: proc "contextless" (page: ^il.Pure) -> ^il.Pure {
	return il_shiftl0(il_logand(page, il_u32(0x3ff)), il_u32(14))
}

@(private = "file")
segment_base :: proc "contextless" (segment: ^il.Pure) -> ^il.Pure {
	return il_shiftl0(il_logand(segment, il_u32(0xff)), il_u32(16))
}

@(private = "file")
is_page_mode :: proc "contextless" (extension: C166_Extension) -> bool {
	return extension.mode == .Page || extension.mode == .Page_Register
}

@(private = "file")
is_register_mode :: proc "contextless" (extension: C166_Extension) -> bool {
	return extension.mode == .Page_Register || extension.mode == .Segment_Register
}

// The page or segment of the active EXTP(R) or EXTS(R), with 32 bits.
@(private = "file")
extension_value :: proc "contextless" (extension: C166_Extension) -> ^il.Pure {
	if is_register_mode(extension) {
		return il_unsigned(32, word_register(u8(extension.value)))
	}
	return il_u32(u64(extension.value))
}

// The physical address of the operand `mem`.
@(private = "file")
memory_address :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Pure {
	address := c166_word(instruction)
	page: ^il.Pure
	switch instruction.extension.mode {
	case .Segment:
		return il_u32(u64(instruction.extension.value) << 16 | u64(address))
	case .Segment_Register:
		return il_logor(segment_base(extension_value(instruction.extension)), il_u32(u64(address)))
	case .Page, .Page_Register:
		page = extension_value(instruction.extension)
	case .None, .Atomic:
		page = il_unsigned(32, il_varg(DATA_PAGE_POINTERS[address >> 14]))
	}
	return il_add(page_base(page), il_u32(u64(address & 0x3fff)))
}

// Set the local variable "offset" to the 16 bits of an indirect address, and
// "addr" to the physical address.
@(private = "file")
set_indirect_address :: proc "contextless" (instruction: ^C166_Instruction, offset: ^il.Pure) -> ^il.Effect {
	extension := instruction.extension
	if extension.mode == .None || extension.mode == .Atomic {
		// The upper 2 bits select the DPP register
		page := il_ite(
			il_msb(il_varl("offset")),
			il_ite(il_non_zero(il_logand(il_varl("offset"), il_u16(0x4000))), il_varg("DPP3"), il_varg("DPP2")),
			il_ite(il_non_zero(il_logand(il_varl("offset"), il_u16(0x4000))), il_varg("DPP1"), il_varg("DPP0")),
		)
		page_offset := il_logand(il_varl("offset"), il_u16(0x3fff))
		return il_seq(
			il_setl("offset", offset),
			il_setl("page", page),
			il_setl("addr", il_logor(page_base(il_unsigned(32, il_varl("page"))), il_unsigned(32, page_offset))),
		)
	}
	base, low: ^il.Pure
	if is_page_mode(extension) {
		base = page_base(extension_value(extension))
		low = il_logand(il_varl("offset"), il_u16(0x3fff))
	} else {
		base = segment_base(extension_value(extension))
		low = il_varl("offset")
	}
	return il_seq(il_setl("offset", offset), il_setl("addr", il_logor(base, il_unsigned(32, low))))
}

@(private = "file")
is_pointer_operand :: proc "contextless" (operand: u8) -> bool {
	return operand & 0x8 != 0
}

// Set the local variable "op2" to the word at the operand [Rwi] or [Rwi+].
@(private = "file")
load_pointer_operand :: proc "contextless" (instruction: ^C166_Instruction, bits: u32) -> ^il.Effect {
	return il_seq(
		set_indirect_address(instruction, word_register(instruction.bytes[1] & 3)),
		il_setl("op2", il_loadw(bits, il_varl("addr"))),
	)
}

// Append the increment of the pointer for the operand [Rwi+].
@(private = "file")
increment_pointer_after :: proc "contextless" (
	effect: ^il.Effect,
	instruction: ^C166_Instruction,
	bits: u32,
) -> ^il.Effect {
	operand := instruction.bytes[1]
	if operand & 0xc != 0xc {
		return effect
	}
	return il_seq(effect, set_word_register(operand & 3, il_add(il_varl("offset"), il_u16(u64(bits / 8)))))
}

@(private = "file")
sign_bit :: proc "contextless" (bits: u32) -> u64 {
	return 1 << (bits - 1)
}

// E is set if the source operand is the lowest negative number, the end of a table.
@(private = "file")
set_end_flag :: proc "contextless" (value: ^il.Pure, bits: u32) -> ^il.Effect {
	return il_setg("e", il_ite(il_eq(value, il_un(bits, sign_bit(bits))), il_true(), il_false()))
}

@(private = "file")
set_zero_flag :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_setg("z", il_ite(il_is_zero(value), il_true(), il_false()))
}

@(private = "file")
set_negative_flag :: proc "contextless" (value: ^il.Pure, bits: u32) -> ^il.Effect {
	return il_setg("n", il_msb(il_unsigned(bits, value)))
}

@(private = "file")
clear_flag :: proc "contextless" (name: cstring) -> ^il.Effect {
	return il_setg(name, il_false())
}

// The highest bit, moved to the lowest one.
@(private = "file")
sign_of :: proc "contextless" (value: ^il.Pure, bits: u32) -> ^il.Pure {
	return il_shiftr0(il_logand(value, il_un(bits, sign_bit(bits))), il_un(bits, u64(bits - 1)))
}

// The names are the ones of the local variables of the first operand and the result.
@(private = "file")
set_addition_overflow :: proc "contextless" (a: cstring, b: ^il.Pure, result: cstring, bits: u32) -> ^il.Effect {
	is_same_sign := il_eq(sign_of(il_varl(a), bits), sign_of(il_unsigned(bits, b), bits))
	is_changed := il_ne(sign_of(il_varl(a), bits), sign_of(il_varl(result), bits))
	return il_setg("v", il_and(is_same_sign, is_changed))
}

@(private = "file")
set_subtraction_overflow :: proc "contextless" (a: cstring, b: ^il.Pure, result: cstring, bits: u32) -> ^il.Effect {
	is_other_sign := il_xor(il_is_zero(sign_of(il_varl(a), bits)), il_is_zero(sign_of(b, bits)))
	is_changed := il_xor(il_is_zero(sign_of(il_varl(a), bits)), il_is_zero(sign_of(il_varl(result), bits)))
	return il_setg("v", il_and(is_other_sign, is_changed))
}

@(private = "file")
set_addition_carry :: proc "contextless" (a, b: ^il.Pure, bits: u32) -> ^il.Effect {
	sum := il_add(il_unsigned(2 * bits, a), il_unsigned(2 * bits, b))
	return il_setg("c", il_ugt(sum, il_un(2 * bits, 1 << bits - 1)))
}

@(private = "file")
set_borrow :: proc "contextless" (a, b: ^il.Pure) -> ^il.Effect {
	return il_setg("c", il_ult(a, b))
}

// The flags of an instruction which moves the local variable.
@(private = "file")
set_move_flags :: proc "contextless" (name: cstring, bits: u32) -> ^il.Effect {
	return il_seq(
		set_end_flag(il_varl(name), bits),
		set_zero_flag(il_varl(name)),
		set_negative_flag(il_varl(name), bits),
	)
}

// The flags of a logic operation with the result "res".
@(private = "file")
set_logic_flags :: proc "contextless" (source: ^il.Pure, bits: u32 = 16) -> ^il.Effect {
	return il_seq(
		set_end_flag(source, bits),
		set_zero_flag(il_varl("res")),
		clear_flag("c"),
		clear_flag("v"),
		set_negative_flag(il_varl("res"), bits),
	)
}

// The flags of an instruction for the local variable "bit".
@(private = "file")
set_bit_flags :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		clear_flag("e"),
		il_setg("z", il_inv(il_varl("bit"))),
		clear_flag("v"),
		clear_flag("c"),
		il_setg("n", il_varl("bit")),
	)
}

// The flags of the addition of "op1" and "op2".
@(private = "file")
set_addition_flags :: proc "contextless" (bits: u32) -> ^il.Effect {
	return il_seq(
		set_end_flag(il_varl("op2"), bits),
		set_zero_flag(il_varl("res")),
		set_addition_carry(il_varl("op1"), il_varl("op2"), bits),
		set_addition_overflow("op1", il_varl("op2"), "res", bits),
		set_negative_flag(il_varl("res"), bits),
	)
}

@(private = "file")
condition_holds :: proc "contextless" (condition: C166_Condition) -> ^il.Pure {
	is_signed_less :: proc "contextless" () -> ^il.Pure {
		return il_xor(il_varg("n"), il_varg("v"))
	}
	switch condition {
	case .Always:
		return il_true()
	case .Equal:
		return il_varg("z")
	case .Not_Equal:
		return il_inv(il_varg("z"))
	case .Negative:
		return il_varg("n")
	case .Not_Negative:
		return il_inv(il_varg("n"))
	case .Carry:
		return il_varg("c")
	case .Not_Carry:
		return il_inv(il_varg("c"))
	case .Overflow:
		return il_varg("v")
	case .Not_Overflow:
		return il_inv(il_varg("v"))
	case .Not_Equal_Not_End:
		return il_inv(il_or(il_varg("z"), il_varg("e")))
	case .Signed_Greater:
		return il_inv(il_or(il_varg("z"), is_signed_less()))
	case .Signed_Not_Above:
		return il_or(il_varg("z"), is_signed_less())
	case .Signed_Less:
		return is_signed_less()
	case .Signed_Not_Below:
		return il_inv(is_signed_less())
	case .Unsigned_Greater:
		return il_inv(il_or(il_varg("z"), il_varg("c")))
	case .Unsigned_Not_Above:
		return il_or(il_varg("z"), il_varg("c"))
	case .Not_User_0:
		return il_inv(il_varg("usr0"))
	case .Not_User_1:
		return il_inv(il_varg("usr1"))
	case .User_0:
		return il_varg("usr0")
	case .User_1:
		return il_varg("usr1")
	}
	util.warn_if_reached()
	return nil
}

@(private = "file")
lift_add :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	#partial switch instruction.format {
	case .Gpr_Gpr:
		return il_seq(
			il_setl("op2", word_register(m)),
			il_setl("op1", word_register(n)),
			il_setl("res", il_add(il_varl("op1"), il_varl("op2"))),
			set_word_register(n, il_varl("res")),
			set_end_flag(il_varl("op2"), 16),
			set_zero_flag(il_varl("res")),
			set_addition_overflow("op1", il_varl("op2"), "res", 16),
			set_addition_carry(il_varl("op1"), il_varl("op2"), 16),
			set_negative_flag(il_varl("res"), 16),
		)
	case .Gpr_Short:
		if is_pointer_operand(m) {
			return il_seq(
				il_setl("op1", word_register(n)),
				load_pointer_operand(instruction, 16),
				il_setl("res", il_add(il_varl("op1"), il_varl("op2"))),
				increment_pointer_after(set_word_register(n, il_varl("res")), instruction, 16),
				set_addition_flags(16),
			)
		}
		data := u64(m)
		return il_seq(
			il_setl("op1", word_register(n)),
			il_setl("res", il_add(il_varl("op1"), il_u16(data))),
			set_word_register(n, il_varl("res")),
			il_seq(
				set_end_flag(il_u16(data), 16),
				set_zero_flag(il_varl("res")),
				set_addition_overflow("op1", il_u16(data), "res", 16),
				set_addition_carry(il_varl("op1"), il_u16(data), 16),
				set_negative_flag(il_varl("res"), 16),
			),
		)
	case .Reg_Data:
		if !c166_is_gpr(operand) {
			break
		}
		return il_seq(
			il_setl("op1", word_register(m)),
			il_setl("op2", il_u16(u64(c166_word(instruction)))),
			il_setl("res", il_add(il_varl("op1"), il_varl("op2"))),
			set_word_register(m, il_varl("res")),
			set_addition_flags(16),
		)
	case .Reg_Memory:
		if !c166_is_gpr(operand) {
			break
		}
		return il_seq(
			il_setl("addr", memory_address(instruction)),
			il_setl("op2", il_loadw(16, il_varl("addr"))),
			il_setl("op1", word_register(m)),
			il_setl("res", il_add(il_varl("op1"), il_varl("op2"))),
			set_word_register(m, il_varl("res")),
			il_seq(
				set_end_flag(il_varl("op2"), 16),
				set_zero_flag(il_varl("res")),
				set_addition_overflow("op1", il_varl("op2"), "res", 16),
				set_addition_carry(il_varl("op1"), il_varl("op2"), 16),
				set_negative_flag(il_varl("res"), 16),
			),
		)
	}
	return not_implemented()
}

@(private = "file")
lift_add_byte :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	if instruction.format != .Gpr_Short {
		return not_implemented()
	}
	n, m := c166_high(instruction.bytes[1]), c166_low(instruction.bytes[1])
	if is_pointer_operand(m) {
		return il_seq(
			il_setl("op1", byte_register(n)),
			load_pointer_operand(instruction, 8),
			il_setl("res", il_add(il_varl("op1"), il_varl("op2"))),
			increment_pointer_after(set_byte_register(n, il_varl("res")), instruction, 8),
			set_addition_flags(8),
		)
	}
	data := u64(m)
	return il_seq(
		il_setl("op1", byte_register(n)),
		il_setl("res", il_add(il_varl("op1"), il_u8(data))),
		set_byte_register(n, il_varl("res")),
		il_seq(
			set_end_flag(il_u8(data), 8),
			set_zero_flag(il_varl("res")),
			set_addition_overflow("op1", il_u8(data), "res", 8),
			set_addition_carry(il_varl("op1"), il_u16(data), 8),
			set_negative_flag(il_varl("res"), 8),
		),
	)
}

// Set "res" to the sum of "op1", "op2" and the carry, and set the flags. Z stays
// zero if it was, so that it is the one of all words of a long number.
@(private = "file")
add_with_carry :: proc "contextless" () -> ^il.Effect {
	sum := il_add(il_unsigned(32, il_varl("op1")), il_unsigned(32, il_varl("op2")))
	is_zero := il_and(il_is_zero(il_varl("res")), il_varg("z"))
	return il_seq(
		il_setl("sum", il_add(sum, il_bool_to_bv(il_varg("c"), 32))),
		il_setl("res", il_unsigned(16, il_varl("sum"))),
		set_end_flag(il_varl("op2"), 16),
		il_setg("z", il_ite(is_zero, il_true(), il_false())),
		set_addition_overflow("op1", il_varl("op2"), "res", 16),
		il_setg("c", il_ugt(il_varl("sum"), il_u32(0xffff))),
		set_negative_flag(il_varl("res"), 16),
	)
}

@(private = "file")
lift_add_with_carry :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	#partial switch instruction.format {
	case .Gpr_Short:
		if is_pointer_operand(m) {
			return il_seq(
				il_setl("op1", word_register(n)),
				load_pointer_operand(instruction, 16),
				add_with_carry(),
				increment_pointer_after(set_word_register(n, il_varl("res")), instruction, 16),
			)
		}
		return il_seq(
			il_setl("op1", word_register(n)),
			il_setl("op2", il_u16(u64(m))),
			add_with_carry(),
			set_word_register(n, il_varl("res")),
		)
	case .Reg_Data:
		result: ^il.Effect
		if c166_is_gpr(operand) {
			result = set_word_register(m, il_varl("res"))
		} else {
			result = write_special(c166_reg_address(instruction.extension, operand), il_varl("res"))
		}
		return il_seq(
			il_setl("op1", read_reg(instruction)),
			il_setl("op2", il_u16(u64(c166_word(instruction)))),
			add_with_carry(),
			result,
		)
	}
	return not_implemented()
}

@(private = "file")
lift_subtract :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	if instruction.format != .Gpr_Short {
		return not_implemented()
	}
	n, m := c166_high(instruction.bytes[1]), c166_low(instruction.bytes[1])
	if is_pointer_operand(m) {
		return il_seq(
			il_setl("op1", word_register(n)),
			load_pointer_operand(instruction, 16),
			il_setl("res", il_sub(il_varl("op1"), il_varl("op2"))),
			increment_pointer_after(set_word_register(n, il_varl("res")), instruction, 16),
			il_seq(
				set_end_flag(il_varl("op2"), 16),
				set_zero_flag(il_varl("res")),
				set_borrow(il_varl("op1"), il_varl("op2")),
				set_subtraction_overflow("op1", il_varl("op2"), "res", 16),
				set_negative_flag(il_varl("res"), 16),
			),
		)
	}
	data := u64(m)
	return il_seq(
		il_setl("op1", word_register(n)),
		il_setl("res", il_sub(il_varl("op1"), il_u16(data))),
		set_word_register(n, il_varl("res")),
		set_end_flag(il_u16(data), 16),
		set_zero_flag(il_varl("res")),
		set_subtraction_overflow("op1", il_u16(data), "res", 16),
		set_borrow(il_varl("op1"), il_u16(data)),
		set_negative_flag(il_varl("res"), 16),
	)
}

@(private = "file")
lift_and :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	#partial switch instruction.format {
	case .Gpr_Short:
		if is_pointer_operand(m) {
			return il_seq(
				il_setl("op1", word_register(n)),
				load_pointer_operand(instruction, 16),
				il_setl("res", il_logand(il_varl("op1"), il_varl("op2"))),
				increment_pointer_after(set_word_register(n, il_varl("res")), instruction, 16),
				set_logic_flags(il_varl("op2")),
			)
		}
		return il_seq(
			il_setl("op1", word_register(n)),
			il_setl("res", il_logand(il_varl("op1"), il_u16(u64(m)))),
			set_word_register(n, il_varl("res")),
			set_logic_flags(il_u16(u64(m))),
		)
	case .Reg_Data:
		if !c166_is_gpr(operand) {
			break
		}
		data := u64(c166_word(instruction))
		return il_seq(
			il_setl("res", il_logand(word_register(m), il_u16(data))),
			set_end_flag(il_u16(data), 16),
			set_zero_flag(il_varl("res")),
			clear_flag("v"),
			clear_flag("c"),
			set_negative_flag(il_varl("res"), 16),
			set_word_register(m, il_varl("res")),
		)
	}
	return not_implemented()
}

@(private = "file")
lift_or :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	#partial switch instruction.format {
	case .Gpr_Gpr:
		return il_seq(
			il_setl("op1", word_register(n)),
			il_setl("op2", word_register(m)),
			il_setl("res", il_logor(il_varl("op1"), il_varl("op2"))),
			set_word_register(n, il_varl("res")),
			il_seq(
				set_end_flag(il_varl("op2"), 16),
				set_zero_flag(il_varl("res")),
				clear_flag("v"),
				clear_flag("c"),
				set_negative_flag(il_varl("res"), 16),
			),
		)
	case .Reg_Data:
		if !c166_is_gpr(operand) {
			break
		}
		data := u64(c166_word(instruction))
		return il_seq(
			il_setl("res", il_logor(word_register(m), il_u16(data))),
			set_word_register(m, il_varl("res")),
			set_logic_flags(il_u16(data)),
		)
	}
	return not_implemented()
}

@(private = "file")
lift_xor_byte :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	if instruction.format != .Gpr_Gpr {
		return not_implemented()
	}
	n, m := c166_high(instruction.bytes[1]), c166_low(instruction.bytes[1])
	return il_seq(
		il_setl("op1", byte_register(n)),
		il_setl("op2", byte_register(m)),
		il_setl("res", il_logxor(il_varl("op1"), il_varl("op2"))),
		set_byte_register(n, il_varl("res")),
		il_seq(
			set_end_flag(il_varl("op2"), 8),
			set_zero_flag(il_varl("res")),
			clear_flag("v"),
			clear_flag("c"),
			set_negative_flag(il_varl("res"), 8),
		),
	)
}

@(private = "file")
lift_complement :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	n := c166_high(instruction.bytes[1])
	return il_seq(
		il_setl("val", word_register(n)),
		il_setl("res", il_lognot(il_varl("val"))),
		set_word_register(n, il_varl("res")),
		il_seq(
			set_end_flag(il_varl("val"), 16),
			set_zero_flag(il_varl("res")),
			clear_flag("v"),
			clear_flag("c"),
			set_negative_flag(il_varl("res"), 16),
		),
	)
}

@(private = "file")
lift_compare :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	if instruction.format != .Reg_Memory {
		return not_implemented()
	}
	return il_seq(
		il_setl("op1_val", read_reg(instruction)),
		il_setl("dpp_val", memory_address(instruction)),
		il_setl("op2_val", il_loadw(16, il_unsigned(32, il_varl("dpp_val")))),
		il_setl("res", il_sub(il_varl("op1_val"), il_varl("op2_val"))),
		set_end_flag(il_varl("op2_val"), 16),
		il_setg("z", il_eq(il_varl("op1_val"), il_varl("op2_val"))),
		set_subtraction_overflow("op1_val", il_varl("op2_val"), "res", 16),
		set_borrow(il_varl("op1_val"), il_varl("op2_val")),
		set_negative_flag(il_varl("res"), 16),
	)
}

@(private = "file")
compare_bytes :: proc "contextless" (a, b: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("op1", a),
		il_setl("op2", b),
		il_setl("res", il_sub(il_varl("op1"), il_varl("op2"))),
		set_end_flag(il_varl("op2"), 8),
		il_setg("z", il_eq(il_varl("op1"), il_varl("op2"))),
		set_borrow(il_varl("op1"), il_varl("op2")),
		set_subtraction_overflow("op1", il_varl("op2"), "res", 8),
		set_negative_flag(il_varl("res"), 8),
	)
}

@(private = "file")
lift_compare_byte :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	#partial switch instruction.format {
	case .Gpr_Gpr:
		return compare_bytes(byte_register(n), byte_register(m))
	case .Gpr_Short:
		if !is_pointer_operand(m) {
			return compare_bytes(byte_register(n), il_u8(u64(m)))
		}
	case .Reg_Data:
		value := byte_register(m) if c166_is_gpr(operand) else il_unsigned(8, read_reg(instruction))
		return compare_bytes(value, il_u8(u64(instruction.bytes[2])))
	}
	return not_implemented()
}

@(private = "file")
lift_shift_left :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	if instruction.format != .Gpr_Gpr {
		return not_implemented()
	}
	n, m := c166_high(instruction.bytes[1]), c166_low(instruction.bytes[1])
	last_bit := il_lsb(il_shiftr0(il_varl("op1"), il_sub(il_u16(16), il_varl("cnt"))))
	return il_seq(
		il_setl("op1", word_register(n)),
		il_setl("cnt", word_register(m)),
		il_setl("cnt", il_logand(il_varl("cnt"), il_u16(0xf))),
		il_setl("res", il_shiftl0(il_varl("op1"), il_varl("cnt"))),
		set_word_register(n, il_varl("res")),
		il_seq(
			clear_flag("e"),
			set_zero_flag(il_varl("res")),
			clear_flag("v"),
			il_setg("c", il_ite(il_is_zero(il_varl("cnt")), il_false(), last_bit)),
			set_negative_flag(il_varl("res"), 16),
		),
	)
}

// C is the last bit which is shifted out, V is set if one of the others was set.
@(private = "file")
lift_shift_right :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	if instruction.format != .Gpr_Data4 {
		return not_implemented()
	}
	count, n := c166_high(instruction.bytes[1]), c166_low(instruction.bytes[1])
	last_bit := il_lsb(il_shiftr0(il_varl("op1"), il_varl("cnt_m1")))
	other_bits := il_sub(il_shiftl0(il_u16(1), il_varl("cnt_m1")), il_u16(1))
	is_rounded := il_non_zero(il_logand(il_varl("op1"), other_bits))
	return il_seq(
		il_setl("op1", word_register(n)),
		il_setl("raw_cnt", il_u16(u64(count))),
		il_setl("cnt", il_logand(il_varl("raw_cnt"), il_u16(0xf))),
		il_setl("cnt_m1", il_sub(il_varl("cnt"), il_u16(1))),
		il_setl("res", il_shiftr0(il_varl("op1"), il_varl("cnt"))),
		set_word_register(n, il_varl("res")),
		il_seq(
			clear_flag("e"),
			set_zero_flag(il_varl("res")),
			il_setg("c", il_ite(il_is_zero(il_varl("cnt")), il_false(), last_bit)),
			il_setg("v", il_ite(il_ule(il_varl("cnt"), il_u16(1)), il_false(), is_rounded)),
			set_negative_flag(il_varl("res"), 16),
		),
	)
}

@(private = "file")
lift_move_data :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	reg, data := instruction.bytes[1], u64(c166_word(instruction))
	flags := il_seq(set_end_flag(il_u16(data), 16), set_zero_flag(il_u16(data)), set_negative_flag(il_u16(data), 16))
	if c166_is_gpr(reg) {
		return il_seq(set_word_register(c166_low(reg), il_u16(data)), flags)
	}
	address := c166_reg_address(instruction.extension, reg)
	if address == ADDRESS_PSW {
		return write_special_after_flags(address, flags, il_u16(data))
	}
	return il_seq(write_special(address, il_u16(data)), flags)
}

@(private = "file")
lift_move :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	#partial switch instruction.format {
	case .Gpr_Gpr:
		return il_seq(
			il_setl("src", word_register(m)),
			set_word_register(n, il_varl("src")),
			set_move_flags("src", 16),
		)
	case .Gpr_Data4:
		return il_seq(
			il_setl("val", il_u8(u64(n))),
			set_word_register(m, il_u16(u64(n))),
			il_seq(
				set_end_flag(il_varl("val"), 8),
				set_zero_flag(il_varl("val")),
				set_negative_flag(il_varl("val"), 16),
			),
		)
	case .Gpr_Postincrement:
		return il_seq(
			set_indirect_address(instruction, word_register(m)),
			il_setl("load", il_loadw(16, il_varl("addr"))),
			set_word_register(n, il_varl("load")),
			set_word_register(m, il_add(il_varl("offset"), il_u16(2))),
			set_move_flags("load", 16),
		)
	case .Gpr_Indirect:
		if !is_register_mode(instruction.extension) {
			break
		}
		return il_seq(
			set_indirect_address(instruction, word_register(m)),
			il_setl("load", il_loadw(16, il_varl("addr"))),
			set_word_register(n, il_varl("load")),
			set_move_flags("load", 16),
		)
	case .Indirect_Gpr:
		return il_seq(
			il_setl("val", word_register(n)),
			set_indirect_address(instruction, word_register(m)),
			il_storew(il_varl("addr"), il_varl("val")),
			set_move_flags("val", 16),
		)
	case .Reg_Data:
		return lift_move_data(instruction)
	case .Memory_Reg:
		if instruction.extension.mode == .Segment {
			break
		}
		return il_seq(
			il_setl("src", read_reg(instruction)),
			set_end_flag(il_varl("src"), 16),
			set_zero_flag(il_varl("src")),
			set_negative_flag(il_varl("src"), 16),
			il_storew(memory_address(instruction), il_varl("src")),
		)
	}
	return not_implemented()
}

@(private = "file")
load_byte :: proc "contextless" (index: u8, instruction: ^C166_Instruction, offset: ^il.Pure) -> ^il.Effect {
	return il_seq(
		set_indirect_address(instruction, offset),
		il_setl("load", il_loadw(8, il_varl("addr"))),
		set_byte_register(index, il_varl("load")),
		set_move_flags("load", 8),
	)
}

@(private = "file")
store_byte :: proc "contextless" (index: u8, instruction: ^C166_Instruction, offset: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("val", byte_register(index)),
		set_indirect_address(instruction, offset),
		il_store(il_varl("addr"), il_varl("val")),
		set_move_flags("val", 8),
	)
}

@(private = "file")
lift_move_byte :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	operand := instruction.bytes[1]
	n, m := c166_high(operand), c166_low(operand)
	displacement := u64(c166_word(instruction))
	#partial switch instruction.format {
	case .Gpr_Data4:
		if is_register_mode(instruction.extension) {
			break
		}
		result: ^il.Effect
		if m & 1 != 0 {
			result = set_upper_byte(m, il_varl("val"))
		} else {
			result = il_seq(
				il_setl("r", word_register(m >> 1)),
				il_setl("rh", il_logand(il_varl("r"), il_u16(0xff00))),
				il_setl("val", il_logand(il_varl("val"), il_u16(0xff))),
				set_word_register(m >> 1, il_logor(il_varl("rh"), il_varl("val"))),
			)
		}
		return il_seq(il_setl("val", il_u16(u64(n))), result, set_move_flags("val", 16))
	case .Gpr_Indirect:
		if is_register_mode(instruction.extension) {
			return load_byte(n, instruction, word_register(m))
		}
	case .Gpr_Displacement:
		return load_byte(n, instruction, il_add(word_register(m), il_u16(displacement)))
	case .Indirect_Gpr:
		return store_byte(n, instruction, word_register(m))
	case .Displacement_Gpr:
		return store_byte(n, instruction, il_add(word_register(m), il_u16(displacement)))
	case .Reg_Memory:
		if !c166_is_gpr(operand) {
			break
		}
		return il_seq(
			il_setl("dpp_val", memory_address(instruction)),
			il_setl("val", il_loadw(8, il_unsigned(32, il_varl("dpp_val")))),
			set_byte_register(m, il_varl("val")),
			set_move_flags("val", 8),
		)
	}
	return not_implemented()
}

@(private = "file")
lift_move_zero_extended :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	if instruction.format != .Gpr_Byte_Gpr {
		return not_implemented()
	}
	source, destination := c166_high(instruction.bytes[1]), c166_low(instruction.bytes[1])
	offset: u64 = 8 if source & 1 != 0 else 0
	return il_seq(
		il_setl("val", il_shiftr0(word_register(source >> 1), il_u16(offset))),
		il_setl("val", il_logand(il_varl("val"), il_u16(0xff))),
		set_word_register(destination, il_varl("val")),
		il_seq(clear_flag("e"), set_zero_flag(il_varl("val")), clear_flag("n")),
	)
}

@(private = "file")
is_bit_set :: proc "contextless" (word: ^il.Pure, bit: u8) -> ^il.Pure {
	return il_shiftr0(il_logand(word, il_u16(1 << u64(bit))), il_u16(u64(bit)))
}

@(private = "file")
with_bit :: proc "contextless" (name: cstring, bit: u8, value: bool) -> ^il.Pure {
	mask := il_u16(1 << u64(bit))
	return il_logor(il_varl(name), mask) if value else il_logand(il_varl(name), il_lognot(mask))
}

@(private = "file")
lift_change_bit :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	bit, operand := c166_high(instruction.bytes[0]), instruction.bytes[1]
	value := instruction.operation == .Bset
	if c166_is_gpr(operand) {
		n := c166_low(operand)
		return il_seq(
			il_setl("reg", word_register(n)),
			il_setl("bit", il_non_zero(is_bit_set(il_varl("reg"), bit))),
			set_word_register(n, with_bit("reg", bit, value)),
			set_bit_flags(),
		)
	}
	address := c166_bit_address(instruction.extension, operand)
	load := il_setl("src", read_special(address))
	old := il_setl("bit", il_non_zero(is_bit_set(il_varl("src"), bit)))
	result := with_bit("src", bit, value)
	if address == ADDRESS_PSW {
		return il_seq(load, old, write_special_after_flags(address, set_bit_flags(), result))
	}
	return il_seq(load, old, write_special(address, result), set_bit_flags())
}

// The data is not masked, so its bits outside of the mask are set too.
@(private = "file")
lift_bit_field :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	operand := instruction.bytes[1]
	mask8, data8 := c166_bit_field_operands(instruction)
	shift: u64 = 8 if instruction.operation == .Bfldh else 0
	mask, data := u64(mask8) << shift, u64(data8) << shift

	address: u16
	if !c166_is_gpr(operand) {
		address = c166_bit_address(instruction.extension, operand)
		if _, ok := find_special_register(address); !ok && !c166_is_ram(operand) {
			return not_implemented()
		}
	}
	flags := il_seq(
		clear_flag("e"),
		set_zero_flag(il_varl("res")),
		clear_flag("v"),
		clear_flag("c"),
		set_negative_flag(il_varl("res"), 16),
	)
	masked_old := il_setl("masked_old", il_logand(il_varl("old"), il_lognot(il_u16(mask))))
	result := il_setl("res", il_logor(il_varl("masked_old"), il_u16(data)))
	switch {
	case c166_is_gpr(operand):
		n := c166_low(operand)
		return il_seq(
			il_setl("old", word_register(n)),
			masked_old,
			result,
			set_word_register(n, il_varl("res")),
			flags,
		)
	case c166_is_ram(operand):
		return il_seq(
			il_setl("addr", il_unsigned(32, il_u16(u64(address)))),
			il_setl("old", il_loadw(16, il_varl("addr"))),
			masked_old,
			result,
			il_storew(il_varl("addr"), il_varl("res")),
			flags,
		)
	}
	change := il_seq(il_setl("old", read_special(address)), masked_old, result)
	if address == ADDRESS_PSW {
		return il_seq(change, write_special_after_flags(address, flags, il_varl("res")))
	}
	return il_seq(change, write_special(address, il_varl("res")), flags)
}

@(private = "file")
lift_jump_if_bit :: proc "contextless" (instruction: ^C166_Instruction, pc: u64) -> ^il.Effect {
	operand, bit := instruction.bytes[1], c166_high(instruction.bytes[3])
	target := c166_relative_target(instruction, pc)
	is_gpr := c166_is_gpr(operand)
	#partial switch instruction.operation {
	case .Jnb:
		word: ^il.Pure
		if is_gpr {
			word = word_register(c166_low(operand))
		} else {
			word = read_special(c166_bit_address(instruction.extension, operand))
		}
		return il_branch(il_is_zero(is_bit_set(word, bit)), il_jmp(il_u32(target)), il_nop())
	case .Jb:
		if !is_gpr {
			break
		}
		condition := il_non_zero(is_bit_set(word_register(c166_low(operand)), bit))
		return il_branch(condition, il_jmp(il_u32(target)), il_nop())
	case .Jbc:
		if !is_gpr {
			break
		}
		n := c166_low(operand)
		return il_seq(
			il_setl("mask", il_u16(1 << u64(bit))),
			il_setl("reg", word_register(n)),
			il_setl("_iar", il_logand(il_varl("reg"), il_varl("mask"))),
			il_setl("_iar", il_shiftr0(il_varl("_iar"), il_u16(u64(bit)))),
			il_setl("cond", il_non_zero(il_varl("_iar"))),
			clear_flag("e"),
			il_setg("z", il_inv(il_varl("cond"))),
			clear_flag("v"),
			clear_flag("c"),
			il_setg("n", il_varl("cond")),
			il_branch(
				il_varl("cond"),
				il_seq(set_word_register(n, with_bit("reg", bit, false)), il_jmp(il_u32(target))),
				il_nop(),
			),
		)
	}
	return not_implemented()
}

// The stack operations use the local variable "SP", a copy of the register.

@(private = "file")
copy_stack_pointer :: proc "contextless" () -> ^il.Effect {
	return il_setl("SP", il_varg("SP"))
}

@(private = "file")
decremented_stack_pointer :: proc "contextless" () -> ^il.Pure {
	return il_sub(il_varl("SP"), il_u16(2))
}

@(private = "file")
incremented_stack_pointer :: proc "contextless" () -> ^il.Pure {
	return il_add(il_varl("SP"), il_u16(2))
}

@(private = "file")
load_stack :: proc "contextless" (bits: u32 = 16) -> ^il.Pure {
	return il_loadw(bits, il_unsigned(32, il_varl("SP")))
}

@(private = "file")
store_stack :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_storew(il_unsigned(32, il_varl("SP")), value)
}

@(private = "file")
segmented_address :: proc "contextless" (segment, offset: ^il.Pure) -> ^il.Pure {
	return il_logor(il_shiftl0(il_unsigned(32, segment), il_u8(16)), il_unsigned(32, offset))
}

// The address of the local variable "ip" in the current segment.
@(private = "file")
near_address :: proc "contextless" (pc: u64) -> ^il.Pure {
	return il_logor(il_u32(pc & 0xff0000), il_unsigned(32, il_varl("ip")))
}

@(private = "file")
lift_push :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	reg := instruction.bytes[1]
	if !c166_is_gpr(reg) {
		if _, ok := find_special_register(c166_reg_address(instruction.extension, reg)); !ok {
			return not_implemented()
		}
	}
	return il_seq(
		il_setl("reg_val", read_reg(instruction)),
		copy_stack_pointer(),
		il_setl("SP", decremented_stack_pointer()),
		il_setg("SP", il_varl("SP")),
		il_setl("addr", il_unsigned(32, il_varl("SP"))),
		il_storew(il_varl("addr"), il_varl("reg_val")),
		set_move_flags("reg_val", 16),
	)
}

@(private = "file")
lift_pop :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Effect {
	reg := instruction.bytes[1]
	write: ^il.Effect
	if c166_is_gpr(reg) {
		write = il_seq(set_word_register(c166_low(reg), il_varl("tmp")), set_move_flags("tmp", 16))
	} else {
		address := c166_reg_address(instruction.extension, reg)
		if _, ok := find_special_register(address); !ok {
			return not_implemented()
		}
		write = write_special_after_flags(address, set_move_flags("tmp", 16), il_varl("tmp"))
	}
	return il_seq(
		copy_stack_pointer(),
		il_setl("tmp", load_stack()),
		il_setg("SP", incremented_stack_pointer()),
		write,
	)
}

@(private = "file")
lift_return :: proc "contextless" (instruction: ^C166_Instruction, pc: u64) -> ^il.Effect {
	#partial switch instruction.operation {
	case .Ret:
		return il_seq(
			copy_stack_pointer(),
			il_setl("ip", load_stack()),
			il_setg("SP", incremented_stack_pointer()),
			il_jmp(near_address(pc)),
		)
	case .Rets:
		return il_seq(
			copy_stack_pointer(),
			il_setl("addr", load_stack()),
			il_setl("SP", incremented_stack_pointer()),
			il_branch(il_inv(il_varg("SGTDIS")), il_setg("CSP", load_stack(8)), il_nop()),
			il_setg("SP", incremented_stack_pointer()),
			il_jmp(segmented_address(il_varg("CSP"), il_varl("addr"))),
		)
	case .Retp:
		reg := instruction.bytes[1]
		if c166_is_gpr(reg) {
			break
		}
		address := c166_reg_address(instruction.extension, reg)
		return il_seq(
			copy_stack_pointer(),
			il_setl("ip", load_stack()),
			il_setl("SP", incremented_stack_pointer()),
			il_setl("tmp", load_stack()),
			il_setg("SP", incremented_stack_pointer()),
			write_special_after_flags(address, set_move_flags("tmp", 16), il_varl("tmp")),
			il_jmp(near_address(pc)),
		)
	case .Reti:
		pop_segment := il_seq(il_setg("CSP", load_stack(8)), il_setl("SP", incremented_stack_pointer()))
		return il_seq(
			copy_stack_pointer(),
			il_setl("addr", load_stack()),
			il_setl("SP", incremented_stack_pointer()),
			il_branch(il_inv(il_varg("SGTDIS")), pop_segment, il_nop()),
			write_status(load_stack()),
			il_setl("SP", incremented_stack_pointer()),
			il_setg("SP", il_varl("SP")),
			il_jmp(segmented_address(il_varg("CSP"), il_varl("addr"))),
		)
	}
	return not_implemented()
}

// The target of JMPS and CALLS. The segment is the one in CSP, which stays the same
// if the segmentation is disabled.
@(private = "file")
far_address :: proc "contextless" (instruction: ^C166_Instruction) -> ^il.Pure {
	return segmented_address(il_varg("CSP"), il_u16(u64(c166_word(instruction))))
}

// Push the address of the next instruction and jump to the local variable "addr".
@(private = "file")
call_address :: proc "contextless" (next: u64) -> ^il.Effect {
	return il_seq(
		copy_stack_pointer(),
		il_setl("SP", decremented_stack_pointer()),
		il_setg("SP", il_varl("SP")),
		store_stack(il_u16(next)),
		il_jmp(il_varl("addr")),
	)
}

@(private = "file")
lift_branch :: proc "contextless" (instruction: ^C166_Instruction, pc: u64) -> ^il.Effect {
	operand := instruction.bytes[1]
	next := pc + u64(instruction.size)
	#partial switch instruction.operation {
	case .Jmpr:
		target := il_u32(c166_relative_target(instruction, pc))
		return il_branch(condition_holds(instruction.condition), il_jmp(target), il_nop())
	case .Jmpa, .Calla:
		target := pc & 0xff0000 | u64(c166_word(instruction))
		branch := call_address(next) if instruction.operation == .Calla else il_jmp(il_varl("addr"))
		return il_seq(
			il_setl("addr", il_u32(target)),
			il_branch(condition_holds(instruction.condition), branch, il_nop()),
		)
	case .Calli:
		return il_seq(
			il_setl("addr", il_unsigned(32, word_register(c166_low(operand)))),
			il_setl("addr", il_logor(il_u32(pc & 0xff0000), il_varl("addr"))),
			il_branch(condition_holds(instruction.condition), call_address(next), il_nop()),
		)
	case .Jmps:
		segment := il_ite(il_inv(il_varg("SGTDIS")), il_u8(u64(operand)), il_varg("CSP"))
		return il_seq(il_setg("CSP", segment), il_jmp(far_address(instruction)))
	case .Calls:
		segment := il_ite(il_inv(il_varg("SGTDIS")), il_u8(u64(operand)), il_varl("CSP"))
		return il_seq(
			copy_stack_pointer(),
			il_setl("SP", decremented_stack_pointer()),
			il_setl("CSP", il_varg("CSP")),
			store_stack(il_unsigned(16, il_varl("CSP"))),
			il_setl("SP", decremented_stack_pointer()),
			store_stack(il_u16(next)),
			il_setg("SP", il_varl("SP")),
			il_setg("CSP", segment),
			il_jmp(far_address(instruction)),
		)
	}
	return not_implemented()
}

// nil if the lifting of the instruction is not supported.
c166_lift :: proc "contextless" (instruction: ^C166_Instruction, pc: u64) -> ^il.Effect {
	#partial switch instruction.operation {
	case .Add:
		return lift_add(instruction)
	case .Addb:
		return lift_add_byte(instruction)
	case .Addc:
		return lift_add_with_carry(instruction)
	case .Sub:
		return lift_subtract(instruction)
	case .And:
		return lift_and(instruction)
	case .Or:
		return lift_or(instruction)
	case .Xorb:
		return lift_xor_byte(instruction)
	case .Cpl:
		return lift_complement(instruction)
	case .Cmp:
		return lift_compare(instruction)
	case .Cmpb:
		return lift_compare_byte(instruction)
	case .Shl:
		return lift_shift_left(instruction)
	case .Shr:
		return lift_shift_right(instruction)
	case .Mov:
		return lift_move(instruction)
	case .Movb:
		return lift_move_byte(instruction)
	case .Movbz:
		return lift_move_zero_extended(instruction)
	case .Bclr, .Bset:
		return lift_change_bit(instruction)
	case .Bfldl, .Bfldh:
		return lift_bit_field(instruction)
	case .Jb, .Jbc, .Jnb:
		return lift_jump_if_bit(instruction, pc)
	case .Jmpr, .Jmpa, .Jmps, .Calla, .Calli, .Calls:
		return lift_branch(instruction, pc)
	case .Ret, .Rets, .Retp, .Reti:
		return lift_return(instruction, pc)
	case .Push:
		return lift_push(instruction)
	case .Pop:
		return lift_pop(instruction)
	case .Nop:
		return il_nop()
	case .Atomic, .Extend, .Srst, .Idle, .Pwrdn, .Srvwdt, .Diswdt, .Enwdt, .Einit, .Stallam, .Stallew, .Mac_Store:
		// Their effect is not a part of the state
		return il_empty()
	case .Mac:
		if instruction.bytes[0] != C166_OPCODE_MAC_INDIRECT {
			return il_empty()
		}
	}
	return not_implemented()
}

@(private = "file")
Initial_Value :: struct {
	name:  cstring,
	bits:  u32,
	value: u64,
}

// The registers after a reset.
@(rodata, private = "file")
INITIAL_VALUES := [?]Initial_Value {
	{"CP", 16, 0xfc00},
	{"SP", 16, 0xfc00},
	{"STKOV", 16, 0xfa00},
	{"STKUN", 16, 0xfc00},
	{"DPP0", 10, 0},
	{"DPP1", 10, 1},
	{"DPP2", 10, 2},
	{"DPP3", 10, 3},
	{"BUSCON0", 16, 0x0680},
}

c166_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	config := rz_analysis_il_config_new(32, analysis.big_endian != 0, 32)
	if config == nil {
		util.rz_log(#procedure, #file, #line, .Fatal, nil, "RzAnalysisILConfig was NULL.")
		return nil
	}
	config.reg_bindings = ([^]cstring)(&global_registers)
	config.init_state = rz_analysis_il_init_state_new()
	if config.init_state == nil {
		rz_analysis_il_config_free(config)
		return nil
	}
	for initial in INITIAL_VALUES {
		value := il.rz_il_value_new_bitv(util.rz_bv_new_from_ut64(initial.bits, initial.value))
		rz_analysis_il_init_state_set_var(config.init_state, initial.name, value)
	}
	return config
}
