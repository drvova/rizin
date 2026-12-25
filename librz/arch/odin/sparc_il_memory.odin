// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the loads and stores of SPARC. The address space identifiers are ignored,
// because the memory can't be selected at run time.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
access_width :: proc "contextless" (id: cs.sparc_insn) -> u32 {
	switch id {
	case cs.SPARC_INS_STB,
	     cs.SPARC_INS_STBA,
	     cs.SPARC_INS_LDSB,
	     cs.SPARC_INS_LDUB,
	     cs.SPARC_INS_LDSBA,
	     cs.SPARC_INS_LDUBA,
	     cs.SPARC_INS_LDSTUB,
	     cs.SPARC_INS_LDSTUBA:
		return 8
	case cs.SPARC_INS_STH,
	     cs.SPARC_INS_STHA,
	     cs.SPARC_INS_LDSH,
	     cs.SPARC_INS_LDSHA,
	     cs.SPARC_INS_LDUHA,
	     cs.SPARC_INS_LDUH:
		return 16
	case cs.SPARC_INS_ST,
	     cs.SPARC_INS_STA,
	     cs.SPARC_INS_LD,
	     cs.SPARC_INS_LDA,
	     cs.SPARC_INS_LDSW,
	     cs.SPARC_INS_LDSWA:
		return 32
	case cs.SPARC_INS_STQ, cs.SPARC_INS_STQA, cs.SPARC_INS_LDQ, cs.SPARC_INS_LDQA:
		return 128
	}
	return 64
}

@(private = "file")
is_signed_load :: proc "contextless" (id: cs.sparc_insn) -> bool {
	switch id {
	case cs.SPARC_INS_LDSB,
	     cs.SPARC_INS_LDSBA,
	     cs.SPARC_INS_LDSH,
	     cs.SPARC_INS_LDSHA,
	     cs.SPARC_INS_LDSW,
	     cs.SPARC_INS_LDSWA:
		return true
	}
	return false
}

sparc_lift_load :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	// The second operand can be the address space identifier.
	register := l.operands[2 if l.op_count == 3 else 1].reg
	if sparc_is_coprocessor_register(register) {
		return sparc_not_implemented()
	}
	destination := sparc_grouped_register_name(l, register, 0)
	location := sparc_operand(l, 0)
	if destination == nil || location == nil {
		il.rz_il_op_pure_free(location)
		return nil
	}
	width := access_width(l.id)
	is_float := sparc_is_float(register)
	// The width of a single destination register
	register_width: u32 = 64 if sparc_is_upper_float(register) else (32 if is_float else l.bits)
	switch l.id {
	case cs.SPARC_INS_LDSTUB, cs.SPARC_INS_LDSTUBA:
		// The destination can be part of the address.
		return il_seq(
			il_setl("load", il_loadw(width, il_dup(location))),
			il_storew(location, il_u8(0xff)),
			sparc_set(destination, sparc_unsigned(l, il_varl("load"))),
		)
	case cs.SPARC_INS_LDD, cs.SPARC_INS_LDDA, cs.SPARC_INS_LDQ, cs.SPARC_INS_LDQA:
		return load_group(l, register, il_loadw(width, location), width)
	}
	extend := il_signed if is_signed_load(l.id) && !is_float else il_unsigned
	return sparc_set(destination, extend(register_width, il_loadw(width, location)))
}

// Splits a loaded value into two or four registers, or writes it to a float register
// of 64 bits.
@(private = "file")
load_group :: proc "contextless" (
	l: ^Sparc_Lifter,
	register: cs.sparc_reg,
	value: ^il.Pure,
	width: u32,
) -> ^il.Effect {
	is_upper := sparc_is_upper_float(register)
	if is_upper && width == 64 {
		return sparc_set(sparc_grouped_register_name(l, register, 0), value)
	}
	register_width: u32 = 64 if is_upper else 32
	count := width / register_width
	writes: [5]^il.Effect
	writes[0] = il_setl("load", value)
	for i in 0 ..< count {
		// The last register has the least significant bits.
		name := sparc_grouped_register_name(l, register, (count - 1 - i) * (register_width / 32))
		part := il_varl("load")
		if i != 0 {
			part = il_shiftr0(part, il_u8(u64(i * register_width)))
		}
		if sparc_is_float(register) {
			part = il_unsigned(register_width, part)
		} else {
			if i == 0 {
				part = il_logand(part, il_u64(0xffffffff))
			}
			part = sparc_unsigned(l, part)
		}
		writes[1 + i] = sparc_set(name, part)
	}
	return il_seq(..writes[:1 + count])
}

sparc_lift_store :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	register := l.operands[0].reg
	if sparc_is_coprocessor_register(register) {
		return sparc_not_implemented()
	}
	location := sparc_operand(l, 1)
	if location == nil {
		return nil
	}
	width := access_width(l.id)
	switch l.id {
	case cs.SPARC_INS_STD, cs.SPARC_INS_STDA, cs.SPARC_INS_STQ, cs.SPARC_INS_STQA:
	case:
		return il_storew(location, il_unsigned(width, sparc_operand(l, 0)))
	}
	value: ^il.Pure
	words: u32 = 2 if sparc_is_upper_float(register) else 1
	for i := i32(width / 32 - words); i >= 0; i -= i32(words) {
		part := il_varg(sparc_grouped_register_name(l, register, u32(i)))
		if width == 64 && words == 1 {
			// Integer registers can have 64 bits.
			part = il_unsigned(32, part)
		}
		value = part if value == nil else il_append(part, value)
	}
	return il_storew(location, value)
}

sparc_lift_swap :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	location := sparc_operand(l, 0)
	register := cs.cs_reg_name(l.handle, l.operands[2 if l.op_count == 3 else 1].reg)
	if location == nil || register == nil {
		il.rz_il_op_pure_free(location)
		return nil
	}
	return il_seq(
		il_setl("mem_val", il_loadw(32, il_dup(location))),
		il_storew(location, il_unsigned(32, il_varg(register))),
		sparc_set(register, sparc_unsigned(l, il_varl("mem_val"))),
	)
}

// CASA and CASXA.
sparc_lift_compare_and_swap :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	location := sparc_operand(l, 0)
	// The second operand is the address space identifier, but only if it is an
	// immediate.
	register := sparc_register_name(l, l.op_count - 1)
	if location == nil || register == nil {
		il.rz_il_op_pure_free(location)
		return nil
	}
	compared := sparc_operand(l, l.op_count - 2)
	width: u32 = 32 if l.id == cs.SPARC_INS_CASA else 64
	// CASXA of a V9 CPU which executes 32 bit code also uses 64 bits.
	resize :: proc "contextless" (width: u32, value: ^il.Pure, value_width: u32) -> ^il.Pure {
		return value if width == 64 && value_width == 64 else il_unsigned(width, value)
	}
	write :: proc "contextless" (l: ^Sparc_Lifter, width: u32, register: cstring) -> ^il.Effect {
		value := il_varl("mem_val")
		return sparc_set(register, sparc_unsigned(l, value) if width == 32 else sparc_from_64(l, value))
	}
	is_equal := il_eq(il_varl("mem_val"), resize(width, compared, l.bits))
	store := il_storew(il_dup(location), resize(width, il_varg(register), l.bits))
	return il_seq(
		il_setl("mem_val", il_loadw(width, location)),
		il_branch(is_equal, il_seq(store, write(l, width, register)), write(l, width, register)),
	)
}
