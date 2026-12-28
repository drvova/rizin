// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the MOS 6502. The decimal mode is the one of the NMOS version, also
// for bytes which are not valid decimal numbers.
//
// The second part of a combined instruction uses the local variable with the
// result of the first one: the store can have changed the pointer in the zero
// page, so the operand must not be read again.
package rz_arch

import il "rz:il/odin"

// Of the pointer in the zero page, whose bytes can be at its end and start
@(private = "file")
pointer :: proc "contextless" (operand: ^il.Pure) -> ^il.Pure {
	high := il_load(il_unsigned(16, il_add(il_dup(operand), il_u8(1))))
	return il_append(high, il_load(il_unsigned(16, operand)))
}

@(private = "file")
operand_address :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Pure {
	operand := instruction.operand
	switch instruction.mode {
	case .Zero_Page, .Absolute:
		return il_u16(operand)
	case .Zero_Page_X:
		return il_unsigned(16, il_add(il_u8(operand), il_varg("x")))
	case .Zero_Page_Y:
		return il_unsigned(16, il_add(il_u8(operand), il_varg("y")))
	case .Absolute_X:
		return il_add(il_u16(operand), il_unsigned(16, il_varg("x")))
	case .Absolute_Y:
		return il_add(il_u16(operand), il_unsigned(16, il_varg("y")))
	case .Indirect_X:
		return pointer(il_add(il_u8(operand), il_varg("x")))
	case .Indirect_Y:
		return il_add(pointer(il_u8(operand)), il_unsigned(16, il_varg("y")))
	case .Implied, .Accumulator, .Immediate, .Indirect, .Relative:
	}
	return nil
}

@(private = "file")
load :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Pure {
	#partial switch instruction.mode {
	case .Immediate:
		return il_u8(instruction.operand)
	case .Accumulator:
		return il_varg("a")
	}
	return il_load(operand_address(instruction))
}

@(private = "file")
store :: proc "contextless" (instruction: ^Mos6502_Instruction, value: ^il.Pure) -> ^il.Effect {
	if instruction.mode == .Accumulator {
		return il_setg("a", value)
	}
	return il_store(operand_address(instruction), value)
}

@(private = "file")
set_nz :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setg("Z", il_is_zero(value)), il_setg("N", il_msb(il_dup(value))))
}

@(private = "file")
carry :: proc "contextless" (set: u64) -> ^il.Pure {
	return il_ite(il_varg("C"), il_u8(set), il_u8(0))
}

@(private = "file")
push :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_store(il_append(il_u8(1), il_varg("sp")), value),
		il_setg("sp", il_sub(il_varg("sp"), il_u8(1))),
	)
}

@(private = "file")
pop :: proc "contextless" (local: cstring) -> ^il.Effect {
	return il_seq(
		il_setg("sp", il_add(il_varg("sp"), il_u8(1))),
		il_setl(local, il_load(il_append(il_u8(1), il_varg("sp")))),
	)
}

@(private = "file")
push_word :: proc "contextless" (value: u64) -> (high, low: ^il.Effect) {
	return push(il_u8(value >> 8 & 0xff)), push(il_u8(value & 0xff))
}

@(private = "file")
Status_Flag :: struct {
	name: cstring,
	mask: u64,
}

// From the bit 6 to the bit 1. N and C are the ones at the ends.
@(rodata, private = "file")
MIDDLE_FLAGS := [?]Status_Flag{{"V", 0x40}, {"D", 0x08}, {"I", 0x04}, {"Z", 0x02}}

// The bits 4 and 5 are set, which are not in the register.
@(private = "file")
pushed_status :: proc "contextless" () -> ^il.Pure {
	result := carry(0x01)
	#reverse for flag in MIDDLE_FLAGS {
		result = il_logor(il_ite(il_varg(flag.name), il_u8(flag.mask), il_u8(0)), result)
	}
	result = il_logor(il_ite(il_varg("N"), il_u8(0xb0), il_u8(0x30)), result)
	return il_logor(result, il_u8(0x20))
}

@(private = "file")
is_bit_set :: proc "contextless" (value: ^il.Pure, mask: u64) -> ^il.Pure {
	return il_inv(il_is_zero(il_logand(value, il_u8(mask))))
}

@(private = "file")
set_status :: proc "contextless" (local: cstring) -> ^il.Effect {
	effects: [2 + len(MIDDLE_FLAGS)]^il.Effect
	effects[0] = il_setg("N", il_msb(il_varl(local)))
	for flag, i in MIDDLE_FLAGS {
		effects[i + 1] = il_setg(flag.name, is_bit_set(il_varl(local), flag.mask))
	}
	effects[len(effects) - 1] = il_setg("C", il_lsb(il_varl(local)))
	return il_seq(..effects[:])
}

@(private = "file")
set_register :: proc "contextless" (register: cstring, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setg(register, value), set_nz(il_varg(register)))
}

@(private = "file")
and :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return set_register("a", il_logand(il_varg("a"), value))
}

// The lowest (0x0f) or highest (0xf0) decimal digit
@(private = "file")
digit :: proc "contextless" (value: ^il.Pure, mask: u64) -> ^il.Pure {
	return il_logand(value, il_u8(mask))
}

// In decimal mode Z is the one of the binary sum, N and V are set before the
// highest digit is corrected.
@(private = "file")
adc :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	corrected := il_logor(digit(il_add(il_varl("low"), il_u8(6)), 0x0f), il_u8(0x10))
	high := il_add(il_unsigned(9, digit(il_varg("a"), 0xf0)), il_unsigned(9, digit(il_varl("src"), 0xf0)))
	decimal := il_seq(
		il_setl("low", il_add(carry(1), il_add(digit(il_varg("a"), 0x0f), digit(il_varl("src"), 0x0f)))),
		il_setl("low", il_ite(il_ugt(il_varl("low"), il_u8(9)), corrected, il_varl("low"))),
		il_setl("sum", il_add(high, il_unsigned(9, il_varl("low")))),
		il_setl("res", il_unsigned(8, il_varl("sum"))),
		il_setg("C", il_uge(il_varl("sum"), il_un(9, 0xa0))),
	)
	return il_seq(
		il_setl("src", value),
		il_setl("res", il_add(carry(1), il_add(il_varg("a"), il_varl("src")))),
		il_setg("Z", il_is_zero(il_varl("res"))),
		il_branch(
			il_varg("D"),
			decimal,
			il_setg(
				"C",
				il_ite(il_varg("C"), il_ule(il_varl("res"), il_varg("a")), il_ult(il_varl("res"), il_varg("a"))),
			),
		),
		il_setg("N", il_msb(il_varl("res"))),
		il_setg(
			"V",
			il_and(
				il_inv(il_xor(il_msb(il_varg("a")), il_msb(il_varl("src")))),
				il_xor(il_msb(il_varg("a")), il_msb(il_varl("res"))),
			),
		),
		il_setg(
			"a",
			il_ite(il_and(il_varg("D"), il_varg("C")), il_add(il_varl("res"), il_u8(0x60)), il_varl("res")),
		),
	)
}

// The decimal mode only changes the result. All flags are the ones of the binary
// difference.
@(private = "file")
sbc :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	difference := il_sub(il_unsigned(9, il_varg("a")), il_unsigned(9, il_varl("src")))
	low := il_sub(digit(il_varg("a"), 0x0f), digit(il_varl("src"), 0x0f))
	corrected := il_sub(digit(il_sub(il_varl("low"), il_u8(6)), 0x0f), il_u8(0x10))
	high := il_sub(digit(il_varg("a"), 0xf0), digit(il_varl("src"), 0xf0))
	decimal := il_sub(il_add(high, il_varl("low")), il_ite(il_varg("C"), il_u8(0), il_u8(0x60)))
	return il_seq(
		il_setl("src", value),
		il_setl("low", il_sub(low, il_ite(il_varg("C"), il_u8(0), il_u8(1)))),
		il_setl("low", il_ite(il_msb(il_varl("low")), corrected, il_varl("low"))),
		il_setl("res", il_sub(difference, il_ite(il_varg("C"), il_un(9, 0), il_un(9, 1)))),
		il_setg("C", il_inv(il_msb(il_varl("res")))),
		il_setl("res8", il_unsigned(8, il_varl("res"))),
		set_nz(il_varl("res8")),
		il_setg(
			"V",
			il_and(
				il_xor(il_msb(il_varg("a")), il_msb(il_varl("res8"))),
				il_xor(il_msb(il_varg("a")), il_msb(il_varl("src"))),
			),
		),
		il_setg("a", il_ite(il_varg("D"), decimal, il_varl("res8"))),
	)
}

@(private = "file")
compare :: proc "contextless" (register: cstring, value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("cmptmp", il_sub(il_unsigned(9, il_varg(register)), il_unsigned(9, value))),
		il_setg("C", il_inv(il_msb(il_varl("cmptmp")))),
		set_nz(il_unsigned(8, il_varl("cmptmp"))),
	)
}

// Leaves the result in the local variable tmp.
@(private = "file")
asl :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Effect {
	return il_seq(
		il_setl("tmp", load(instruction)),
		il_setg("C", il_msb(il_varl("tmp"))),
		il_setl("tmp", il_shiftl0(il_varl("tmp"), il_un(3, 1))),
		store(instruction, il_varl("tmp")),
		set_nz(il_varl("tmp")),
	)
}

// Leaves the result in the local variable tmp.
@(private = "file")
lsr :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Effect {
	return il_seq(
		il_setl("tmp", load(instruction)),
		il_setg("C", il_lsb(il_varl("tmp"))),
		il_setl("tmp", il_shiftr0(il_varl("tmp"), il_un(3, 1))),
		store(instruction, il_varl("tmp")),
		il_setg("Z", il_is_zero(il_varl("tmp"))),
		il_setg("N", il_false()),
	)
}

// Leaves the result in the local variable res.
@(private = "file")
rol :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Effect {
	return il_seq(
		il_setl("tmp", load(instruction)),
		il_setl("res", il_logor(il_shiftl0(il_varl("tmp"), il_un(3, 1)), carry(0x01))),
		il_setg("C", il_msb(il_varl("tmp"))),
		store(instruction, il_varl("res")),
		set_nz(il_varl("res")),
	)
}

// Leaves the result in the local variable res.
@(private = "file")
ror :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Effect {
	return il_seq(
		il_setl("tmp", load(instruction)),
		il_setl("res", il_logor(il_shiftr0(il_varl("tmp"), il_un(3, 1)), carry(0x80))),
		il_setg("C", il_lsb(il_varl("tmp"))),
		store(instruction, il_varl("res")),
		set_nz(il_varl("res")),
	)
}

// C and V come from the bits 6 and 5 of the result.
@(private = "file")
arr_binary :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setg("C", is_bit_set(il_varg("a"), 0x40)),
		il_setg("V", il_xor(il_varg("C"), is_bit_set(il_varg("a"), 0x20))),
	)
}

// Expects the value before the rotation in tmp and the one after it in res. Each
// digit of the result which was at least 5 before the rotation is corrected. C is
// set if the highest one was, and V if the rotation changed bit 6.
@(private = "file")
arr_decimal :: proc "contextless" () -> ^il.Effect {
	low := il_ite(
		il_uge(digit(il_varl("tmp"), 0x0f), il_u8(5)),
		il_add(il_varl("res"), il_u8(6)),
		il_varl("res"),
	)
	return il_seq(
		il_setg("V", is_bit_set(il_logxor(il_varl("tmp"), il_varl("res")), 0x40)),
		il_setg("C", il_uge(il_varl("tmp"), il_u8(0x50))),
		il_setg("a", il_logor(digit(il_varl("res"), 0xf0), digit(low, 0x0f))),
		il_setg("a", il_add(il_varg("a"), il_ite(il_varg("C"), il_u8(0x60), il_u8(0)))),
	)
}

// Leaves the result in the local variable tmp.
@(private = "file")
inc :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Effect {
	return il_seq(
		il_setl("tmp", il_add(load(instruction), il_u8(1))),
		store(instruction, il_varl("tmp")),
		set_nz(il_varl("tmp")),
	)
}

// Leaves the result in the local variable tmp.
@(private = "file")
dec :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Effect {
	return il_seq(
		il_setl("tmp", il_sub(load(instruction), il_u8(1))),
		store(instruction, il_varl("tmp")),
		set_nz(il_varl("tmp")),
	)
}

// For inx and the like, whose flags are set from a value with an explicit width.
@(private = "file")
step :: proc "contextless" (register: cstring, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setg(register, value), set_nz(il_unsigned(8, il_varg(register))))
}

// Store value & (high byte of the address + 1).
@(private = "file")
store_and_high :: proc "contextless" (instruction: ^Mos6502_Instruction, value: ^il.Pure) -> ^il.Effect {
	high := il_unsigned(8, il_shiftr0(operand_address(instruction), il_u8(8)))
	return il_seq(
		il_setl("tmp", il_logand(value, il_add(high, il_u8(1)))),
		store(instruction, il_varl("tmp")),
	)
}

@(private = "file")
a_and_x :: proc "contextless" () -> ^il.Pure {
	return il_logand(il_varg("a"), il_varg("x"))
}

@(private = "file")
branch :: proc "contextless" (instruction: ^Mos6502_Instruction, condition: ^il.Pure) -> ^il.Effect {
	return il_branch(condition, il_jmp(il_u16(instruction.operand & 0xffff)), il_nop())
}

@(private = "file")
jump :: proc "contextless" (instruction: ^Mos6502_Instruction) -> ^il.Effect {
	operand := instruction.operand
	if instruction.mode != .Indirect {
		return il_jmp(il_u16(operand))
	}
	if operand & 0xff == 0xff {
		// Both bytes are read from the same page
		return il_jmp(il_append(il_load(il_u16(operand & 0xff00)), il_load(il_u16(operand))))
	}
	return il_jmp(il_loadw(16, il_u16(operand)))
}

// The magic is the value which some undocumented instructions combine with A.
mos6502_lift :: proc "contextless" (instruction: ^Mos6502_Instruction, address: u64, magic: u8) -> ^il.Effect {
	switch instruction.operation {
	case .Adc:
		return adc(load(instruction))
	case .Sbc, .Usbc:
		return sbc(load(instruction))
	case .And:
		return and(load(instruction))
	case .Ora:
		return set_register("a", il_logor(il_varg("a"), load(instruction)))
	case .Eor:
		return set_register("a", il_logxor(il_varg("a"), load(instruction)))
	case .Cmp:
		return compare("a", load(instruction))
	case .Cpx:
		return compare("x", load(instruction))
	case .Cpy:
		return compare("y", load(instruction))
	case .Bit:
		return il_seq(
			il_setl("tmp", load(instruction)),
			il_setg("N", il_msb(il_varl("tmp"))),
			il_setg("V", il_msb(il_unsigned(7, il_varl("tmp")))),
			il_setg("Z", il_is_zero(il_logand(il_varl("tmp"), il_varg("a")))),
		)

	case .Asl:
		return asl(instruction)
	case .Lsr:
		return lsr(instruction)
	case .Rol:
		return rol(instruction)
	case .Ror:
		return ror(instruction)
	case .Inc:
		return inc(instruction)
	case .Dec:
		return dec(instruction)
	case .Inx:
		return step("x", il_add(il_varg("x"), il_u8(1)))
	case .Iny:
		return step("y", il_add(il_varg("y"), il_u8(1)))
	case .Dex:
		return step("x", il_sub(il_varg("x"), il_u8(1)))
	case .Dey:
		return step("y", il_sub(il_varg("y"), il_u8(1)))

	case .Lda:
		return set_register("a", load(instruction))
	case .Ldx:
		return set_register("x", load(instruction))
	case .Ldy:
		return set_register("y", load(instruction))
	case .Sta:
		return store(instruction, il_varg("a"))
	case .Stx:
		return store(instruction, il_varg("x"))
	case .Sty:
		return store(instruction, il_varg("y"))
	case .Tax:
		return set_register("x", il_varg("a"))
	case .Tay:
		return set_register("y", il_varg("a"))
	case .Tsx:
		return set_register("x", il_varg("sp"))
	case .Txa:
		return set_register("a", il_varg("x"))
	case .Tya:
		return set_register("a", il_varg("y"))
	case .Txs:
		return il_setg("sp", il_varg("x"))

	case .Bcc:
		return branch(instruction, il_inv(il_varg("C")))
	case .Bcs:
		return branch(instruction, il_varg("C"))
	case .Beq:
		return branch(instruction, il_varg("Z"))
	case .Bmi:
		return branch(instruction, il_varg("N"))
	case .Bne:
		return branch(instruction, il_inv(il_varg("Z")))
	case .Bpl:
		return branch(instruction, il_inv(il_varg("N")))
	case .Bvc:
		return branch(instruction, il_inv(il_varg("V")))
	case .Bvs:
		return branch(instruction, il_varg("V"))
	case .Jmp:
		return jump(instruction)
	case .Jsr:
		// The address of the last byte of the jsr
		high, low := push_word(address + 2)
		return il_seq(high, low, jump(instruction))
	case .Rts:
		target := il_add(il_append(il_varl("pch"), il_varl("pcl")), il_u16(1))
		return il_seq(pop("pcl"), pop("pch"), il_jmp(target))
	case .Rti:
		target := il_append(il_varl("pch"), il_varl("pcl"))
		return il_seq(pop("sr"), set_status("sr"), pop("pcl"), pop("pch"), il_jmp(target))
	case .Brk:
		high, low := push_word(address + 2)
		return il_seq(
			high,
			low,
			push(pushed_status()),
			il_setg("D", il_false()),
			il_setg("I", il_true()),
			il_jmp(il_loadw(16, il_u16(0xfffe))),
		)

	case .Pha:
		return push(il_varg("a"))
	case .Php:
		return push(pushed_status())
	case .Pla:
		return il_seq(pop("tmp"), il_setg("a", il_varl("tmp")), set_nz(il_varl("tmp")))
	case .Plp:
		return il_seq(pop("tmp"), set_status("tmp"))

	case .Clc:
		return il_setg("C", il_false())
	case .Cld:
		return il_setg("D", il_false())
	case .Cli:
		return il_setg("I", il_false())
	case .Clv:
		return il_setg("V", il_false())
	case .Sec:
		return il_setg("C", il_true())
	case .Sed:
		return il_setg("D", il_true())
	case .Sei:
		return il_setg("I", il_true())
	case .Nop:
		return il_nop()

	case .Slo:
		return il_seq(asl(instruction), set_register("a", il_logor(il_varg("a"), il_varl("tmp"))))
	case .Rla:
		return il_seq(rol(instruction), and(il_varl("res")))
	case .Sre:
		return il_seq(lsr(instruction), set_register("a", il_logxor(il_varg("a"), il_varl("tmp"))))
	case .Rra:
		return il_seq(ror(instruction), adc(il_varl("res")))
	case .Dcp:
		return il_seq(dec(instruction), compare("a", il_varl("tmp")))
	case .Isb:
		return il_seq(inc(instruction), sbc(il_varl("tmp")))
	case .Lax:
		return il_seq(set_register("a", load(instruction)), il_setg("x", il_varg("a")))
	case .Sax:
		return store(instruction, a_and_x())

	case .Anc:
		return il_seq(and(load(instruction)), il_setg("C", il_msb(il_varg("a"))))
	case .Asr:
		accumulator := Mos6502_Instruction{opcode = {mode = .Accumulator}}
		return il_seq(and(load(instruction)), lsr(&accumulator))
	case .Arr:
		accumulator := Mos6502_Instruction{opcode = {mode = .Accumulator}}
		return il_seq(
			and(load(instruction)),
			ror(&accumulator),
			il_branch(il_varg("D"), arr_decimal(), arr_binary()),
		)
	case .Sbx:
		return il_seq(
			il_setl("tmp", load(instruction)),
			il_setl("ax", a_and_x()),
			il_setg("C", il_uge(il_varl("ax"), il_varl("tmp"))),
			il_setl("ax", il_sub(il_varl("ax"), il_varl("tmp"))),
			il_setg("x", il_varl("ax")),
			set_nz(il_varg("x")),
		)
	case .Lae:
		return il_seq(
			il_setg("sp", il_logand(il_varg("sp"), load(instruction))),
			set_nz(il_varg("sp")),
			il_setg("x", il_varg("sp")),
			il_setg("a", il_varg("sp")),
		)
	case .Lxa:
		return il_seq(
			il_setg("a", il_logand(il_logor(il_varg("a"), il_u8(u64(magic))), il_unsigned(8, load(instruction)))),
			il_setg("x", il_varg("a")),
			set_nz(il_varg("a")),
		)
	case .Ane:
		value := il_logand(il_varg("x"), il_unsigned(8, load(instruction)))
		return set_register("a", il_logand(il_logor(il_varg("a"), il_u8(u64(magic))), value))
	case .Sha:
		return store_and_high(instruction, a_and_x())
	case .Shx:
		return store_and_high(instruction, il_varg("x"))
	case .Shy:
		return store_and_high(instruction, il_varg("y"))
	case .Shs:
		return il_seq(il_setg("sp", a_and_x()), store_and_high(instruction, a_and_x()))
	case .Hlt:
		return il_empty()
	}
	return nil
}
