// SPDX-FileCopyrightText: 2022 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the PowerPC: the dispatcher, arithmetic, comparisons, logic and
// moves. The bit 0 of a value is always the most significant one, as in the
// manual.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
CR_FIELDS :: 8

@(private = "file")
CR_FIELD_BITS :: 4

@(rodata, private = "file")
cr_names := [CR_FIELDS]cstring{"cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7"}

// Logs that the instruction is not supported. Returns nil, the result of lifting it.
ppc_not_lifted :: proc "contextless" () -> ^il.Effect {
	util.rz_log(#procedure, #file, #line, .Info, nil, "IL instruction not implemented.\n")
	return nil
}

// Returns a number as wide as the registers.
ppc_il_word :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction, value: u64) -> ^il.Pure {
	return il_un(instruction.bits, value)
}

ppc_il_sign_extend :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction, value: ^il.Pure) -> ^il.Pure {
	return il_signed(instruction.bits, value)
}

ppc_il_zero_extend :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction, value: ^il.Pure) -> ^il.Pure {
	return il_unsigned(instruction.bits, value)
}

// Extends a value with its sign bit. The text of the RzIL shows both cases.
ppc_il_extend :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Pure {
	extended := il_ite(
		il_msb(il_varlp("v")),
		il_signed(bits, il_varlp("v")),
		il_unsigned(bits, il_varlp("v")),
	)
	return il_let("v", value, extended)
}

// Returns a value with only the bit at position set.
ppc_il_bit :: proc "contextless" (bits: u32, position: ^il.Pure) -> ^il.Pure {
	return il_shiftr0(il_shiftr(il_true(), il_un(bits, 0), il_u8(1)), position)
}

@(private = "file")
is_bit_set :: proc "contextless" (value: ^il.Pure, bits: u32, position: ^il.Pure) -> ^il.Pure {
	return il_non_zero(il_logand(value, ppc_il_bit(bits, position)))
}

// Returns a value with the bits from first to last set.
@(private = "file")
bit_range :: proc "contextless" (bits: u32, first, last: ^il.Pure) -> ^il.Pure {
	before := il_shiftr(il_true(), il_un(bits, 0), first)
	after := il_shiftl(il_true(), il_un(bits, 0), il_sub(il_u8(u64(bits - 1)), last))
	return il_lognot(il_logor(before, after))
}

// Sets ca to the carry of a + b or of a + (b + c). c can be nil.
@(private = "file")
set_carry :: proc "contextless" (instruction: ^Ppc_Instruction, a, b, c: ^il.Pure) -> ^il.Effect {
	width := instruction.bits + 1
	if c == nil {
		return il_setg("ca", il_msb(il_add(il_unsigned(width, a), il_unsigned(width, b))))
	}
	sum := il_add(il_unsigned(width, a), il_varlp("r1"))
	carry := il_or(il_msb(il_varlp("r1")), il_msb(sum))
	return il_setg("ca", il_let("r1", il_add(il_unsigned(width, b), il_unsigned(width, c)), carry))
}

// Sets a field of CR to the result of a comparison and to the summary overflow.
@(private = "file")
set_comparison :: proc "contextless" (left, right: ^il.Pure, is_signed: bool, field: cstring) -> ^il.Effect {
	LESS :: 0b100
	GREATER :: 0b010
	EQUAL :: 0b001
	set_field :: proc "contextless" (field: cstring, relation: u64) -> ^il.Effect {
		return il_setg(field, il_append(il_un(3, relation), il_varl("so_flag")))
	}
	greater, less := il_ugt, il_ult
	if is_signed {
		greater, less = il_sgt, il_slt
	}
	is_greater := greater(il_varl("l"), il_varl("r"))
	is_less := less(il_varl("l"), il_varl("r"))
	return il_seq(
		il_setl("l", left),
		il_setl("r", right),
		il_setl("so_flag", il_bool_to_bv(il_varg("so"), 1)),
		il_branch(
			is_less,
			set_field(field, LESS),
			il_branch(is_greater, set_field(field, GREATER), set_field(field, EQUAL)),
		),
	)
}

// Compares the result of an instruction to zero, if it has a dot. The result is
// freed otherwise.
ppc_il_record :: proc "contextless" (instruction: ^Ppc_Instruction, result: ^il.Pure) -> ^il.Effect {
	if !instruction.raw.detail.ppc.update_cr0 {
		il.rz_il_op_pure_free(result)
		return il_empty()
	}
	return set_comparison(result, ppc_il_word(instruction, 0), true, "cr0")
}

@(private = "file")
lift_addition :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	id := instruction.id
	target, a_name := ppc_register(instruction, 0), ppc_register(instruction, 1)
	immediate := ppc_immediate(instruction, 2)
	shifted_immediate :: proc "contextless" (instruction: ^Ppc_Instruction, immediate: i64) -> ^il.Pure {
		return ppc_il_extend(instruction.bits, il_append(il_sn(16, immediate), il_u16(0)))
	}
	switch instruction.alias {
	case cs.PPC_INS_ALIAS_LI:
		return il_setg(target, ppc_il_extend(instruction.bits, il_sn(16, immediate)))
	case cs.PPC_INS_ALIAS_LIS:
		return il_setg(target, shifted_immediate(instruction, immediate))
	}

	// The result is a + b or a + (b + c)
	a, b, c: ^il.Pure
	sets_carry := true
	switch id {
	case cs.PPC_INS_SUBFC:
		// The carry is the one of ~RA + RB + 1, so the 1 must not be added to ~RA before
		a = il_lognot(il_varg(a_name))
		b = il_varg(ppc_register(instruction, 2))
		c = ppc_il_word(instruction, 1)
	case cs.PPC_INS_ADD, cs.PPC_INS_ADDC:
		sets_carry = id == cs.PPC_INS_ADDC
		a = il_varg(a_name)
		b = il_varg(ppc_register(instruction, 2))
	case cs.PPC_INS_SUBF:
		sets_carry = false
		a = il_add(il_lognot(il_varg(a_name)), ppc_il_word(instruction, 1))
		b = il_varg(ppc_register(instruction, 2))
	case cs.PPC_INS_NEG:
		sets_carry = false
		a = il_lognot(il_varg(a_name))
		b = ppc_il_word(instruction, 1)
	case cs.PPC_INS_ADDI, cs.PPC_INS_ADDIC:
		sets_carry = id == cs.PPC_INS_ADDIC
		a = il_varg(a_name)
		b = ppc_il_extend(instruction.bits, il_sn(16, immediate))
	case cs.PPC_INS_ADDIS:
		sets_carry = false
		a = il_varg(a_name)
		b = shifted_immediate(instruction, immediate)
	case cs.PPC_INS_SUBFIC:
		a = il_lognot(il_varg(a_name))
		b = ppc_il_extend(instruction.bits, il_sn(16, immediate))
		c = ppc_il_word(instruction, 1)
	case cs.PPC_INS_ADDE, cs.PPC_INS_SUBFE:
		a = il_varg(a_name)
		if id == cs.PPC_INS_SUBFE {
			a = il_lognot(a)
		}
		b = il_varg(ppc_register(instruction, 2))
		c = il_bool_to_bv(il_varg("ca"), instruction.bits)
	case cs.PPC_INS_ADDME, cs.PPC_INS_ADDZE, cs.PPC_INS_SUBFME, cs.PPC_INS_SUBFZE:
		a = il_varg(a_name)
		if id == cs.PPC_INS_SUBFME || id == cs.PPC_INS_SUBFZE {
			a = il_lognot(a)
		}
		b = il_bool_to_bv(il_varg("ca"), instruction.bits)
		if id == cs.PPC_INS_ADDME || id == cs.PPC_INS_SUBFME {
			c = ppc_il_word(instruction, max(u64))
		}
	}

	has_c := c != nil
	addend := il_varl("b")
	if has_c {
		addend = il_add(addend, il_varl("c"))
	}
	result := il_add(il_varl("a"), addend)
	carry: ^il.Effect
	if sets_carry {
		carry = set_carry(instruction, il_varl("a"), il_varl("b"), il_varl("c") if has_c else nil)
	} else {
		carry = il_empty()
	}
	record := ppc_il_record(instruction, il_dup(result))
	return il_seq(
		il_seq(il_setl("a", a), il_setl("b", b), il_setl("c", c) if has_c else il_empty()),
		il_setg(target, result),
		carry,
		// Capstone does not support the instructions which set OV
		il_empty(),
		record,
	)
}

@(private = "file")
lift_comparison :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	field, left_name := ppc_register(instruction, 0), ppc_register(instruction, 1)
	low_word :: proc "contextless" (instruction: ^Ppc_Instruction, name: cstring) -> ^il.Pure {
		return ppc_il_sign_extend(instruction, il_cast(32, il_false(), il_varg(name)))
	}
	left, right: ^il.Pure
	immediate := ppc_immediate(instruction, 2)
	is_signed := false
	switch instruction.id {
	case cs.PPC_INS_CMPW, cs.PPC_INS_CMPLW:
		is_signed = instruction.id == cs.PPC_INS_CMPW
		left = low_word(instruction, left_name)
		right = low_word(instruction, ppc_register(instruction, 2))
	case cs.PPC_INS_CMPD, cs.PPC_INS_CMPLD:
		is_signed = instruction.id == cs.PPC_INS_CMPD
		left = il_varg(left_name)
		right = il_varg(ppc_register(instruction, 2))
	case cs.PPC_INS_CMPWI:
		is_signed = true
		left = low_word(instruction, left_name)
		right = ppc_il_sign_extend(instruction, il_s16(immediate))
	case cs.PPC_INS_CMPLWI:
		left = low_word(instruction, left_name)
		right = ppc_il_zero_extend(instruction, il_u16(u64(immediate)))
	case cs.PPC_INS_CMPDI:
		is_signed = true
		left = il_varg(left_name)
		right = ppc_il_extend(instruction.bits, il_s16(immediate))
	case cs.PPC_INS_CMPLDI:
		left = il_varg(left_name)
		right = il_append(il_u48(0) if instruction.is_64 else il_u16(0), il_u16(u64(immediate)))
	}
	return set_comparison(left, right, is_signed, field)
}

// Sets each byte of the target to 0xff if the bytes of the two registers are equal.
@(private = "file")
lift_byte_comparison :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	byte_mask :: proc "contextless" (bits: u32) -> ^il.Pure {
		first := il_mul(il_u8(8), il_varl("n"))
		last := il_add(il_mul(il_u8(8), il_varl("n")), il_u8(7))
		return bit_range(bits, first, last)
	}
	bits := instruction.bits
	is_equal := il_eq(
		il_logand(il_varl("bitmask_n_n7"), il_varg(ppc_register(instruction, 1))),
		il_logand(il_varl("bitmask_n_n7"), il_varg(ppc_register(instruction, 2))),
	)
	set_byte := il_setl(
		"res",
		il_logor(il_varl("res"), il_logand(ppc_il_word(instruction, max(u64)), il_varl("bitmask_n_n7"))),
	)
	body := il_seq(
		il_branch(is_equal, set_byte, il_empty()),
		il_setl("n", il_add(il_varl("n"), il_u8(1))),
		il_setl("bitmask_n_n7", byte_mask(bits)),
	)
	return il_seq(
		il_setl("res", ppc_il_word(instruction, 0)),
		il_setl("n", il_u8(0)),
		il_setl("bitmask_n_n7", byte_mask(bits)),
		il_repeat(il_ult(il_varl("n"), il_u8(u64(bits / 8))), body),
		il_setg(ppc_register(instruction, 0), il_varl("res")),
	)
}

@(private = "file")
lift_leading_zeros :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	bits := instruction.bits
	target := ppc_register(instruction, 0)
	// The number of the first bit which is counted
	first: u64 = 32 if instruction.id == cs.PPC_INS_CNTLZW && instruction.is_64 else 0
	is_zero := il_inv(is_bit_set(il_varg(ppc_register(instruction, 1)), bits, il_varl("n")))
	is_counted := il_and(il_ult(il_varl("n"), ppc_il_word(instruction, u64(bits))), is_zero)
	set_first := il_setl("m", ppc_il_word(instruction, first))
	set_position := il_setl("n", ppc_il_word(instruction, first))
	count := il_repeat(is_counted, il_setl("n", il_add(il_varl("n"), ppc_il_word(instruction, 1))))
	set_target := il_setg(target, il_sub(il_varl("n"), il_varl("m")))
	if !instruction.raw.detail.ppc.update_cr0 {
		return il_seq(set_first, set_position, count, set_target)
	}
	return il_seq(set_first, set_position, count, set_target, ppc_il_record(instruction, il_varg(target)))
}

@(private = "file")
lift_logic :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	id := instruction.id
	result: ^il.Pure
	source := ppc_register(instruction, 1)
	register :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Pure {
		return il_varg(ppc_register(instruction, 2))
	}
	immediate :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Pure {
		return ppc_il_zero_extend(instruction, il_u16(u64(ppc_immediate(instruction, 2))))
	}
	shifted_immediate :: #force_inline proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Pure {
		value := il_append(il_u16(u64(ppc_immediate(instruction, 2))), il_u16(0))
		return ppc_il_zero_extend(instruction, value)
	}
	switch id {
	case cs.PPC_INS_AND:
		result = il_logand(il_varg(source), register(instruction))
	case cs.PPC_INS_ANDC:
		result = il_logand(il_varg(source), il_lognot(register(instruction)))
	case cs.PPC_INS_ANDI:
		result = il_logand(il_varg(source), immediate(instruction))
	case cs.PPC_INS_ANDIS:
		result = il_logand(il_varg(source), shifted_immediate(instruction))
	case cs.PPC_INS_NAND:
		result = il_lognot(il_logand(il_varg(source), register(instruction)))
	case cs.PPC_INS_OR:
		result = il_logor(il_varg(source), register(instruction))
	case cs.PPC_INS_ORC:
		result = il_logor(il_varg(source), il_lognot(register(instruction)))
	case cs.PPC_INS_ORI:
		result = il_logor(il_varg(source), immediate(instruction))
	case cs.PPC_INS_ORIS:
		result = il_logor(il_varg(source), shifted_immediate(instruction))
	case cs.PPC_INS_NOR:
		result = il_lognot(il_logor(il_varg(source), register(instruction)))
	case cs.PPC_INS_XOR:
		result = il_logxor(il_varg(source), register(instruction))
	case cs.PPC_INS_XORI:
		result = il_logxor(il_varg(source), immediate(instruction))
	case cs.PPC_INS_XORIS:
		result = il_logxor(il_varg(source), shifted_immediate(instruction))
	case cs.PPC_INS_EQV:
		result = il_logxor(il_varg(source), il_lognot(register(instruction)))
	case cs.PPC_INS_EXTSB:
		result = ppc_il_sign_extend(instruction, il_unsigned(8, il_varg(source)))
	case cs.PPC_INS_EXTSH:
		result = ppc_il_sign_extend(instruction, il_unsigned(16, il_varg(source)))
	case cs.PPC_INS_EXTSW:
		result = ppc_il_sign_extend(instruction, il_unsigned(32, il_varg(source)))
	}
	return il_seq(
		il_setl("res", result),
		il_setg(ppc_register(instruction, 0), il_varl("res")),
		ppc_il_record(instruction, il_varl("res")),
	)
}

@(private = "file")
lift_multiplication :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	id := instruction.id
	target := ppc_register(instruction, 0)
	left := il_varg(ppc_register(instruction, 1))
	right: ^il.Pure
	if id == cs.PPC_INS_MULLI {
		right = il_s16(ppc_immediate(instruction, 2))
	} else {
		right = il_varg(ppc_register(instruction, 2))
	}

	// The operands are computed with twice their width
	is_unsigned, is_double := false, false
	switch id {
	case cs.PPC_INS_MULHW, cs.PPC_INS_MULLW, cs.PPC_INS_DIVW:
		left, right = il_unsigned(32, left), il_unsigned(32, right)
	case cs.PPC_INS_MULHWU, cs.PPC_INS_DIVWU:
		is_unsigned = true
		left, right = il_signed(32, left), il_signed(32, right)
	case cs.PPC_INS_MULHDU, cs.PPC_INS_DIVDU:
		is_unsigned, is_double = true, true
	case cs.PPC_INS_MULHD, cs.PPC_INS_MULLD, cs.PPC_INS_DIVD:
		is_double = true
	case cs.PPC_INS_MULLI:
		is_double = instruction.is_64
	}
	width: u32 = 128 if is_double else 64
	extend := il_unsigned if is_unsigned else il_signed
	left, right = extend(width, left), extend(width, right)

	result: ^il.Pure
	switch id {
	case cs.PPC_INS_DIVWU, cs.PPC_INS_DIVDU:
		result = il_div(left, right)
	case cs.PPC_INS_DIVW, cs.PPC_INS_DIVD:
		result = il_sdiv(left, right)
	case cs.PPC_INS_MULHW, cs.PPC_INS_MULHWU, cs.PPC_INS_MULHD, cs.PPC_INS_MULHDU:
		result = il_shiftr0(il_mul(left, right), il_u8(u64(width / 2)))
	case:
		result = il_mul(left, right)
	}
	return il_seq(
		il_setg(target, il_cast(instruction.bits, il_false(), result)),
		ppc_il_record(instruction, il_varg(target)),
	)
}

// Returns the bits of CR which the operand FXM selects.
@(private = "file")
selected_fields :: proc "contextless" (selection: u8) -> (mask: u32) {
	for field in 0 ..< u32(CR_FIELDS) {
		if selection & (1 << field) != 0 {
			mask |= 0xf << (field * CR_FIELD_BITS)
		}
	}
	return
}

// Sets the local variable cr. CR and its fields are separate registers, so it is
// built from the fields before it is read.
@(private = "file")
collect_cr :: proc "contextless" () -> ^il.Effect {
	value: ^il.Pure
	for name, i in cr_names {
		field := il_unsigned(32, il_varg(name))
		shift := u64((CR_FIELDS - 1 - i) * CR_FIELD_BITS)
		if shift != 0 {
			field = il_shiftl0(field, il_u8(shift))
		}
		value = field if value == nil else il_logor(field, value)
	}
	return il_setl("cr", value)
}

// Sets the fields which mask selects from the local variable cr.
@(private = "file")
set_cr_fields :: proc "contextless" (mask: u32) -> ^il.Effect {
	effects: [CR_FIELDS + 2]^il.Effect
	effects[0] = il_setl("cr_mask", il_u32(u64(mask)))
	effects[1] = il_setl("crm", il_logand(il_varl("cr"), il_u32(u64(mask))))
	#reverse for name, i in cr_names {
		position := u32(CR_FIELDS - 1 - i)
		shift := position * CR_FIELD_BITS
		value := il_varl("crm")
		if shift != 0 {
			value = il_shiftr0(value, il_u8(u64(shift)))
		}
		is_kept := il_is_zero(il_logand(il_varl("cr_mask"), il_u32(0xf << shift)))
		effects[position + 2] = il_branch(is_kept, il_empty(), il_setg(name, il_unsigned(4, value)))
	}
	return il_seq(..effects[:])
}

// The positions of the flags in XER.
@(private = "file")
Xer_Flag :: struct {
	name: cstring,
	bit:  u32,
}

@(rodata, private = "file")
xer_flags := [3]Xer_Flag{{"so", 31}, {"ov", 30}, {"ca", 29}}

// XER is built from its flags.
@(private = "file")
xer_value :: proc "contextless" (instruction: ^Ppc_Instruction) -> (value: ^il.Pure) {
	for flag in xer_flags {
		bit := il_shiftl0(ppc_il_zero_extend(instruction, il_bool_to_bv(il_varg(flag.name), 1)), il_u8(u64(flag.bit)))
		value = bit if value == nil else il_logor(value, bit)
	}
	return
}

@(private = "file")
set_xer :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	effects: [2 + len(xer_flags)]^il.Effect
	effects[0] = il_setl("v", il_logand(bit_range(64, il_u8(32), il_u8(34)), il_unsigned(64, value)))
	effects[1] = il_setg("xer", il_varl("v"))
	for flag, i in xer_flags {
		effects[i + 2] = il_setg(flag.name, is_bit_set(il_varl("v"), 64, il_u8(u64(63 - flag.bit))))
	}
	return il_seq(..effects[:])
}

@(private = "file")
lift_special_move :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	switch instruction.alias {
	case cs.PPC_INS_ALIAS_MTXER:
		return set_xer(il_varg(ppc_register(instruction, 1)))
	case cs.PPC_INS_ALIAS_MFXER:
		target := ppc_register(instruction, 0)
		set_value := il_setl("val", xer_value(instruction))
		return il_seq(set_value, il_setg(target, ppc_il_zero_extend(instruction, il_varl("val"))))
	}
	switch ppc_immediate(instruction, 1) {
	case 808 ..= 811:
		// Reserved, they do nothing
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Reserved SPR instruction encountered at 0x%llx\n",
			instruction.raw.address,
		)
		return il_empty()
	}
	return ppc_not_lifted()
}

// Lifts the moves between a field of CR and its position in a register. The
// other bits of the register are cleared.
@(private = "file")
lift_field_move :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	is_to_field := instruction.id == cs.PPC_INS_MTOCRF
	field := ppc_operand(instruction, 0 if is_to_field else 1).reg - cs.PPC_REG_CR0
	if field >= CR_FIELDS {
		return ppc_not_lifted()
	}
	shift := il_u8(u64((CR_FIELDS - 1 - field) * CR_FIELD_BITS))
	target := ppc_register(instruction, 0)
	source := il_varg(ppc_register(instruction, 1))
	if is_to_field {
		return il_seq(
			il_setl("val", il_shiftr0(source, shift)),
			il_setg(target, il_unsigned(CR_FIELD_BITS, il_varl("val"))),
		)
	}
	return il_seq(
		il_setl("val", il_shiftl0(ppc_il_zero_extend(instruction, source), shift)),
		il_setg(target, ppc_il_zero_extend(instruction, il_varl("val"))),
	)
}

@(private = "file")
lift_move :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	register := ppc_register(instruction, 0)
	switch instruction.id {
	case cs.PPC_INS_MFLR:
		return il_setg(register, ppc_il_zero_extend(instruction, il_varg("lr")))
	case cs.PPC_INS_MFCTR:
		return il_setg(register, ppc_il_zero_extend(instruction, il_varg("ctr")))
	case cs.PPC_INS_MFMSR:
		return il_setg(register, ppc_il_zero_extend(instruction, il_varg("msr")))
	case cs.PPC_INS_MTLR:
		return il_setg("lr", ppc_il_zero_extend(instruction, il_varg(register)))
	case cs.PPC_INS_MTCTR:
		return il_setg("ctr", ppc_il_zero_extend(instruction, il_varg(register)))
	case cs.PPC_INS_MFCR:
		return il_seq(collect_cr(), il_setg(register, ppc_il_zero_extend(instruction, il_varl("cr"))))
	case cs.PPC_INS_MTCRF:
		mask := selected_fields(u8(ppc_immediate(instruction, 0)))
		source := il_unsigned(32, il_varg(ppc_register(instruction, 1)))
		return il_seq(il_setl("cr", il_logand(source, il_u32(u64(mask)))), set_cr_fields(mask))
	case cs.PPC_INS_MTOCRF, cs.PPC_INS_MFOCRF:
		return lift_field_move(instruction)
	case cs.PPC_INS_MFSPR, cs.PPC_INS_MTSPR:
		return lift_special_move(instruction)
	}
	return ppc_not_lifted()
}

// Returns the bit of CR which a branch tests.
ppc_il_condition_bit :: proc "contextless" (bit: u32) -> ^il.Pure {
	mask := u64(0b1000 >> (bit % CR_FIELD_BITS))
	return il_non_zero(il_logand(il_varg(cr_names[bit / CR_FIELD_BITS % CR_FIELDS]), il_un(CR_FIELD_BITS, mask)))
}

// Returns the effects of an instruction, or nil if it is not supported.
ppc_lift :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	switch instruction.id {
	case cs.PPC_INS_NOP,
	     cs.PPC_INS_DCBT,
	     cs.PPC_INS_DCBTST,
	     // Everything is executed one after the other
	     cs.PPC_INS_ISYNC,
	     cs.PPC_INS_SYNC,
	     cs.PPC_INS_TLBSYNC,
	     // The exceptions are not modelled
	     cs.PPC_INS_SC,
	     cs.PPC_INS_TRAP,
	     cs.PPC_INS_TW,
	     cs.PPC_INS_TD,
	     cs.PPC_INS_TWI,
	     cs.PPC_INS_TDI:
		return il_nop()
	case cs.PPC_INS_ADD,
	     cs.PPC_INS_ADDC,
	     cs.PPC_INS_ADDE,
	     cs.PPC_INS_ADDI,
	     cs.PPC_INS_ADDIC,
	     cs.PPC_INS_ADDIS,
	     cs.PPC_INS_ADDME,
	     cs.PPC_INS_ADDZE,
	     cs.PPC_INS_NEG,
	     cs.PPC_INS_SUBF,
	     cs.PPC_INS_SUBFC,
	     cs.PPC_INS_SUBFE,
	     cs.PPC_INS_SUBFIC,
	     cs.PPC_INS_SUBFME,
	     cs.PPC_INS_SUBFZE:
		return lift_addition(instruction)
	case cs.PPC_INS_DIVD,
	     cs.PPC_INS_DIVDU,
	     cs.PPC_INS_DIVW,
	     cs.PPC_INS_DIVWU,
	     cs.PPC_INS_MULHD,
	     cs.PPC_INS_MULHDU,
	     cs.PPC_INS_MULHW,
	     cs.PPC_INS_MULHWU,
	     cs.PPC_INS_MULLD,
	     cs.PPC_INS_MULLI,
	     cs.PPC_INS_MULLW:
		return lift_multiplication(instruction)
	case cs.PPC_INS_LI, cs.PPC_INS_LIS:
		value := il_sn(16, ppc_immediate(instruction, 1))
		if instruction.id == cs.PPC_INS_LIS {
			value = il_append(value, il_u16(0))
		}
		return il_setg(ppc_register(instruction, 0), ppc_il_extend(instruction.bits, value))
	case cs.PPC_INS_XORI:
		if instruction.raw.is_alias && instruction.alias == cs.PPC_INS_ALIAS_XNOP {
			return il_nop()
		}
		return lift_logic(instruction)
	case cs.PPC_INS_AND,
	     cs.PPC_INS_ANDC,
	     cs.PPC_INS_ANDIS,
	     cs.PPC_INS_ANDI,
	     cs.PPC_INS_OR,
	     cs.PPC_INS_ORC,
	     cs.PPC_INS_ORI,
	     cs.PPC_INS_ORIS,
	     cs.PPC_INS_NAND,
	     cs.PPC_INS_NOR,
	     cs.PPC_INS_XOR,
	     cs.PPC_INS_XORIS,
	     cs.PPC_INS_EQV,
	     cs.PPC_INS_EXTSB,
	     cs.PPC_INS_EXTSH,
	     cs.PPC_INS_EXTSW:
		return lift_logic(instruction)
	case cs.PPC_INS_CNTLZD, cs.PPC_INS_CNTLZW:
		return lift_leading_zeros(instruction)
	case cs.PPC_INS_CMPB:
		return lift_byte_comparison(instruction)
	case cs.PPC_INS_CMPD,
	     cs.PPC_INS_CMPDI,
	     cs.PPC_INS_CMPLD,
	     cs.PPC_INS_CMPLDI,
	     cs.PPC_INS_CMPLW,
	     cs.PPC_INS_CMPLWI,
	     cs.PPC_INS_CMPW,
	     cs.PPC_INS_CMPWI:
		return lift_comparison(instruction)
	case cs.PPC_INS_B,
	     cs.PPC_INS_BA,
	     cs.PPC_INS_BC,
	     cs.PPC_INS_BCCTR,
	     cs.PPC_INS_BCCTRL,
	     cs.PPC_INS_BCL,
	     cs.PPC_INS_BCLR,
	     cs.PPC_INS_BCLRL,
	     cs.PPC_INS_BCTR,
	     cs.PPC_INS_BCTRL,
	     cs.PPC_INS_BL,
	     cs.PPC_INS_BLA,
	     cs.PPC_INS_BLR,
	     cs.PPC_INS_BLRL,
	     cs.PPC_INS_BCA,
	     cs.PPC_INS_BCLA:
		return ppc_lift_branch(instruction)
	case cs.PPC_INS_MFCR,
	     cs.PPC_INS_MFCTR,
	     cs.PPC_INS_MFLR,
	     cs.PPC_INS_MFMSR,
	     cs.PPC_INS_MFOCRF,
	     cs.PPC_INS_MFSPR,
	     cs.PPC_INS_MTCRF,
	     cs.PPC_INS_MTCTR,
	     cs.PPC_INS_MTLR,
	     cs.PPC_INS_MTOCRF,
	     cs.PPC_INS_MTSPR:
		return lift_move(instruction)
	case cs.PPC_INS_MCRF:
		return il_setg(ppc_register(instruction, 0), il_varg(ppc_register(instruction, 1)))
	case cs.PPC_INS_RLDCL,
	     cs.PPC_INS_RLDCR,
	     cs.PPC_INS_RLDIC,
	     cs.PPC_INS_RLDICL,
	     cs.PPC_INS_RLDICR,
	     cs.PPC_INS_RLDIMI,
	     cs.PPC_INS_RLWIMI,
	     cs.PPC_INS_RLWINM,
	     cs.PPC_INS_RLWNM,
	     cs.PPC_INS_SLD,
	     cs.PPC_INS_SLW,
	     cs.PPC_INS_SRAD,
	     cs.PPC_INS_SRADI,
	     cs.PPC_INS_SRAW,
	     cs.PPC_INS_SRAWI,
	     cs.PPC_INS_SRD,
	     cs.PPC_INS_SRW,
	     cs.PPC_INS_SLWI,
	     cs.PPC_INS_SLDI,
	     cs.PPC_INS_SRWI:
		return ppc_lift_shift(instruction)
	}
	return ppc_lift_memory_access(instruction)
}
