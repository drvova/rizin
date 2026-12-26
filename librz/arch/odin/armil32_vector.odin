// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the VFP and Advanced SIMD of the 32 bit ARM: elements of vectors,
// moves and logic. An instruction on vectors makes its whole result from the
// elements of its operands before it writes the target, which can be an operand
// as well.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

Armil32_Element :: struct {
	// 0 if the instruction has no type, or has two
	bits: u32,
	kind: enum u8 {
		// Integers for which the sign does not matter
		Integer,
		Signed,
		Unsigned,
		// The type of the elements which give the product of the double size
		Polynomial,
		Float,
	},
}

@(rodata, private = "file")
ELEMENTS := [cs.ARM_VECTORDATA_F64 + 1]Armil32_Element {
	cs.ARM_VECTORDATA_I8  = {8, .Integer},
	cs.ARM_VECTORDATA_I16 = {16, .Integer},
	cs.ARM_VECTORDATA_I32 = {32, .Integer},
	cs.ARM_VECTORDATA_I64 = {64, .Integer},
	cs.ARM_VECTORDATA_S8  = {8, .Signed},
	cs.ARM_VECTORDATA_S16 = {16, .Signed},
	cs.ARM_VECTORDATA_S32 = {32, .Signed},
	cs.ARM_VECTORDATA_S64 = {64, .Signed},
	cs.ARM_VECTORDATA_U8  = {8, .Unsigned},
	cs.ARM_VECTORDATA_U16 = {16, .Unsigned},
	cs.ARM_VECTORDATA_U32 = {32, .Unsigned},
	cs.ARM_VECTORDATA_U64 = {64, .Unsigned},
	cs.ARM_VECTORDATA_P8  = {16, .Polynomial},
	cs.ARM_VECTORDATA_P16 = {32, .Polynomial},
	cs.ARM_VECTORDATA_F16 = {16, .Float},
	cs.ARM_VECTORDATA_F32 = {32, .Float},
	cs.ARM_VECTORDATA_F64 = {64, .Float},
}

// Returns the type of the elements of an instruction, which has no bits if there is none or are two.
armil32_element :: proc "contextless" (i: ^Armil32_Instruction) -> Armil32_Element {
	return ELEMENTS[i.vector_data] if int(i.vector_data) < len(ELEMENTS) else {}
}

// Returns a number with all of the lowest bits set.
armil32_ones :: proc "contextless" (bits: u32) -> u64 {
	return max(u64) if bits >= 64 else 1 << bits - 1
}

// Returns whether the operand n is an S, D or Q register.
armil32_is_vector :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> bool {
	return armil32_is_register(i, n) && !armil32_is_core(armil32_register(i, n))
}

// Returns whether the first operands are S, D or Q registers.
armil32_are_vectors :: proc "contextless" (i: ^Armil32_Instruction, count: int) -> bool {
	if int(i.op_count) < count {
		return false
	}
	for n in 0 ..< count {
		if !armil32_is_vector(i, n) {
			return false
		}
	}
	return true
}

// Returns the bits of the register operand n.
armil32_width :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> u32 {
	return armil32_register_bits(armil32_register(i, n))
}

// Returns the element that an operand like d0[1] selects.
armil32_selected_lane :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> (lane: u32, ok: bool) {
	operand := &i.operands[n]
	selected := i32(operand.neon_lane) if operand.neon_lane != -1 else operand.vector_index
	return u32(selected), selected != -1
}

// Returns how many elements an instruction handles in a register, which is one in an S register.
armil32_lane_count :: proc "contextless" (reg: cs.arm_reg, bits: u32) -> u32 {
	return 1 if armil32_is_single(reg) else armil32_register_bits(reg) / bits
}

// Returns the D register that an element of a Q register is in, and its index there.
@(private = "file")
split_quad :: proc "contextless" (reg: cs.arm_reg, lane, bits: u32) -> (cs.arm_reg, u32) {
	if !armil32_is_quad(reg) {
		return reg, lane
	}
	lanes := 64 / bits
	return cs.ARM_REG_D0 + (reg - cs.ARM_REG_Q0) * 2 + lane / lanes, lane % lanes
}

// Returns the element of a register, or nil if the IL does not have the register.
armil32_read_lane :: proc "contextless" (vector: cs.arm_reg, index, bits: u32) -> ^il.Pure {
	reg, lane := split_quad(vector, index, bits)
	value := armil32_read_register(reg)
	if value == nil || bits == armil32_register_bits(reg) {
		return value
	}
	return il_unsigned(bits, il_shiftr0(value, il_un(6, u64(lane * bits))) if lane != 0 else value)
}

// Writes an element of a D or Q register. Returns nil if there is no such
// element. Owns the value.
armil32_write_lane :: proc "contextless" (vector: cs.arm_reg, index, bits: u32, value: ^il.Pure) -> ^il.Effect {
	reg, lane := split_quad(vector, index, bits)
	if !armil32_is_double(reg) || (lane + 1) * bits > 64 {
		il.rz_il_op_pure_free(value)
		return nil
	}
	if bits == 64 {
		return armil32_write_register(reg, value)
	}
	offset := lane * bits
	element := il_unsigned(64, value)
	if offset != 0 {
		element = il_shiftl0(element, il_un(6, u64(offset)))
	}
	others := il_logand(armil32_read_register(reg), il_u64(~(armil32_ones(bits) << offset)))
	return armil32_write_register(reg, il_logor(others, element))
}

// Puts an element above the ones in a vector, which is nil for the first one.
armil32_append :: proc "contextless" (vector: ^^il.Pure, element: ^il.Pure) {
	vector^ = il_append(element, vector^) if vector^ != nil else element
}

// Returns a vector with count times the same local value of LET.
armil32_repeat :: proc "contextless" (name: cstring, count: u32) -> (vector: ^il.Pure) {
	for _ in 0 ..< count {
		armil32_append(&vector, il_varlp(name))
	}
	return
}

// Returns the immediate operand n, repeated to fill a register, or nil if the
// instruction has no type for it.
@(private = "file")
immediate_vector :: proc "contextless" (i: ^Armil32_Instruction, n: int, reg: cs.arm_reg) -> ^il.Pure {
	type := armil32_element(i)
	register_bits := armil32_register_bits(reg)
	if type.bits == 0 || type.bits > register_bits {
		return nil
	}
	element: u64
	if i.operands[n].type == cs.ARM_OP_FP {
		if type.kind != .Float {
			return nil
		}
		element = armil32_float_bits(i.operands[n].fp, type.bits)
	} else {
		element = u64(i.operands[n].imm) & armil32_ones(type.bits)
	}
	if register_bits == 32 {
		return il_u32(element)
	}
	for bits := type.bits; bits < 64; bits *= 2 {
		element |= element << bits
	}
	return il_append(il_u64(element), il_u64(element)) if register_bits == 128 else il_u64(element)
}

// Moves

// vmov, vmvn
armil32_lift_vmov :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_register(i, 0) {
		return nil
	}
	switch i.op_count {
	case 2:
		if armil32_is_immediate(i, 1) {
			return move_immediate(i)
		}
		return move_register(i) if armil32_is_register(i, 1) else nil
	case 3:
		return move_double(i) if armil32_is_register(i, 1) else nil
	case 4:
		// vmov s0, s1, r0, r1 and vmov r0, r1, s0, s1
		for n in 0 ..< 4 {
			if !armil32_is_target(i, n) || armil32_width(i, n) != 32 {
				return nil
			}
		}
		return il_seq(
			armil32_write(i, 0, armil32_read_register(armil32_register(i, 2))),
			armil32_write(i, 1, armil32_read_register(armil32_register(i, 3))),
		)
	}
	return nil
}

@(private = "file")
move_immediate :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	value := immediate_vector(i, 1, armil32_register(i, 0)) if armil32_is_vector(i, 0) else nil
	if value == nil {
		return nil
	}
	return armil32_write(i, 0, il_lognot(value) if i.raw.id == cs.ARM_INS_VMVN else value)
}

// vmov d0, r0, r1 and vmov r0, r1, d0
@(private = "file")
move_double :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if armil32_width(i, 0) == 64 {
		values, ok := armil32_operands(i, 1, 2)
		return armil32_write(i, 0, il_append(values[1], values[0])) if ok else nil
	}
	source := armil32_register(i, 2)
	if armil32_register_bits(source) != 64 || !armil32_is_target(i, 0) || !armil32_is_target(i, 1) {
		return nil
	}
	high := il_shiftr0(armil32_read_register(source), il_un(8, 32))
	return il_seq(
		armil32_write(i, 0, il_unsigned(32, armil32_read_register(source))),
		armil32_write(i, 1, il_unsigned(32, high)),
	)
}

@(private = "file")
move_register :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	target, source := armil32_register(i, 0), armil32_register(i, 1)
	bits := u32(i.vector_size)
	type := armil32_element(i)
	if lane, is_lane := armil32_selected_lane(i, 0); is_lane {
		// vmov.8 d0[1], r0
		value := armil32_read_any(i, source) if armil32_is_core(source) && bits != 0 else nil
		return armil32_write_lane(target, lane, bits, il_unsigned(bits, value)) if value != nil else nil
	}
	if !armil32_is_writable(target) {
		return nil
	}
	if lane, is_lane := armil32_selected_lane(i, 1); is_lane {
		// vmov.s8 r0, d0[1]
		if i.vector_data != cs.ARM_VECTORDATA_INVALID {
			bits = type.bits
		}
		value := armil32_read_lane(source, lane, bits) if bits != 0 && bits <= 32 else nil
		if value == nil {
			return nil
		}
		is_signed := type.kind == .Signed && bits < 32
		return armil32_write(i, 0, il_signed(32, value) if is_signed else il_unsigned(32, value))
	}
	if armil32_register_bits(target) != armil32_register_bits(source) {
		return nil
	}
	value := armil32_read_any(i, source)
	if value == nil {
		return nil
	}
	if type == {16, .Float} {
		// vmov.f16 s0, r0 and vmov.f16 r0, s0
		value = il_unsigned(32, il_unsigned(16, value))
	}
	return armil32_write(i, 0, il_lognot(value) if i.raw.id == cs.ARM_INS_VMVN else value)
}

armil32_lift_vmovx :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_are_vectors(i, 2) || !armil32_is_single(armil32_register(i, 1)) {
		return nil
	}
	return armil32_write(i, 0, il_shiftr0(armil32_read_register(armil32_register(i, 1)), il_un(5, 16)))
}

// vmovl, which doubles the size of the elements, and vmovn, which halves it
armil32_lift_vmovl :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	type := armil32_element(i)
	lengthens := i.raw.id == cs.ARM_INS_VMOVL
	target_width: u32 = 128 if lengthens else 64
	if !armil32_are_vectors(i, 2) || type.bits == 0 {
		return nil
	}
	if armil32_width(i, 0) != target_width || armil32_width(i, 1) != 192 - target_width {
		return nil
	}
	bits := type.bits * 2 if lengthens else type.bits / 2
	cast_to := il_signed if lengthens && type.kind != .Unsigned else il_unsigned
	vector: ^il.Pure
	for lane in 0 ..< target_width / bits {
		armil32_append(&vector, cast_to(bits, armil32_read_lane(armil32_register(i, 1), lane, type.bits)))
	}
	return armil32_write(i, 0, vector)
}

// vdup, from a core register or an element
armil32_lift_vdup :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	bits := u32(i.vector_size)
	if !armil32_are_vectors(i, 1) || i.op_count < 2 || bits == 0 {
		return nil
	}
	source := armil32_register(i, 1)
	element: ^il.Pure
	if lane, is_lane := armil32_selected_lane(i, 1); is_lane {
		element = armil32_read_lane(source, lane, bits)
	} else if value := armil32_read_any(i, source); value != nil {
		element = il_unsigned(bits, value)
	}
	if element == nil {
		return nil
	}
	return armil32_write(i, 0, il_let("x", element, armil32_repeat("x", armil32_width(i, 0) / bits)))
}

armil32_lift_vext :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_are_vectors(i, 3) || i.op_count < 4 {
		return nil
	}
	// The immediate counts elements: vext.16 and vext.32 are pseudo-instructions of vext.8
	width := armil32_width(i, 0)
	distance := armil32_immediate(i, 3) * u32(i.vector_size)
	if distance >= width {
		return nil
	}
	pair := il_append(armil32_read_register(armil32_register(i, 2)), armil32_read_register(armil32_register(i, 1)))
	return armil32_write(i, 0, il_unsigned(width, il_shiftr0(pair, il_un(8, u64(distance)))))
}

// vzip, vuzp, vswp
armil32_lift_vpermute :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_are_vectors(i, 2) || armil32_register(i, 0) == armil32_register(i, 1) {
		// With the same register twice the result is unknown
		return nil
	}
	registers := [2]cs.arm_reg{armil32_register(i, 0), armil32_register(i, 1)}
	// The new values of both registers
	results: [2]^il.Pure
	bits := u32(i.vector_size)
	lanes := armil32_register_bits(registers[0]) / bits if bits != 0 else 0
	if i.raw.id != cs.ARM_INS_VSWP && lanes == 0 {
		return nil
	}
	switch i.raw.id {
	case cs.ARM_INS_VSWP:
		results = {armil32_read_register(registers[1]), armil32_read_register(registers[0])}
	case cs.ARM_INS_VZIP:
		// First B1 A1 B0 A0, second B3 A3 B2 A2
		for lane in 0 ..< lanes / 2 {
			for reg in registers {
				armil32_append(&results[0], armil32_read_lane(reg, lane, bits))
				armil32_append(&results[1], armil32_read_lane(reg, lane + lanes / 2, bits))
			}
		}
	case: // vuzp
		// First B2 B0 A2 A0, second B3 B1 A3 A1
		for reg in registers {
			for lane := u32(0); lane < lanes; lane += 2 {
				armil32_append(&results[0], armil32_read_lane(reg, lane, bits))
				armil32_append(&results[1], armil32_read_lane(reg, lane + 1, bits))
			}
		}
	}
	return il_seq(il_setl("d", results[0]), armil32_write(i, 1, results[1]), armil32_write(i, 0, il_varl("d")))
}

// Logic

// vand, vorr, vorn, veor, vbic, of three registers, or of one and an immediate
armil32_lift_vbitwise :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_are_vectors(i, 1) || i.op_count < 2 {
		return nil
	}
	last := int(i.op_count) - 1
	b: ^il.Pure
	if armil32_is_immediate(i, last) {
		b = immediate_vector(i, last, armil32_register(i, 0))
	} else {
		b = armil32_read_any(i, armil32_register(i, last))
	}
	a := armil32_read_any(i, armil32_register(i, last - 1))
	if a == nil || b == nil {
		il.rz_il_op_pure_free(a)
		il.rz_il_op_pure_free(b)
		return nil
	}
	result: ^il.Pure
	switch i.raw.id {
	case cs.ARM_INS_VAND:
		result = il_logand(a, b)
	case cs.ARM_INS_VORR:
		result = il_logor(a, b)
	case cs.ARM_INS_VORN:
		result = il_logor(a, il_lognot(b))
	case cs.ARM_INS_VEOR:
		result = il_logxor(a, b)
	case: // vbic
		result = il_logand(a, il_lognot(b))
	}
	return armil32_write(i, 0, result)
}

// vbit, vbif, vbsl: takes each bit from one of two registers by a third one
armil32_lift_vselect :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_are_vectors(i, 3) {
		return nil
	}
	d := armil32_read_register(armil32_register(i, 0))
	n := armil32_read_register(armil32_register(i, 1))
	m := armil32_read_register(armil32_register(i, 2))
	select :: proc "contextless" (mask, set, clear: ^il.Pure) -> ^il.Pure {
		return il_logor(il_logand(set, mask), il_logand(clear, il_lognot(il_dup(mask))))
	}
	result: ^il.Pure
	switch i.raw.id {
	case cs.ARM_INS_VBIF:
		result = select(m, d, n)
	case cs.ARM_INS_VBIT:
		result = select(m, n, d)
	case: // vbsl
		result = select(d, n, m)
	}
	return armil32_write(i, 0, result)
}

armil32_lift_vtst :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	bits := u32(i.vector_size)
	if !armil32_are_vectors(i, 3) || bits == 0 {
		return nil
	}
	vector: ^il.Pure
	for lane in 0 ..< armil32_lane_count(armil32_register(i, 0), bits) {
		common := il_logand(
			armil32_read_lane(armil32_register(i, 1), lane, bits),
			armil32_read_lane(armil32_register(i, 2), lane, bits),
		)
		armil32_append(&vector, il_ite(il_is_zero(common), il_un(bits, 0), il_un(bits, armil32_ones(bits))))
	}
	return armil32_write(i, 0, vector)
}
