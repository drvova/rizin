// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The extractors which the instruction tables of the C55x and the C55x+ share.
package rz_arch

// The numbers of the status bits in a condition. The upper half negates them.
C55_FLAG_TC1 :: 4
C55_FLAG_TC2 :: 5
C55_FLAG_CARRY :: 6
C55_FLAG_NOT_TC1 :: 20

// The field that a slot describes. A width of zero is a fixed operand.
c55_field :: proc "contextless" (bits: u64, definition: ^C55_Operand_Definition) -> u8 {
	return u8(bits >> definition.lo & (1 << definition.width - 1))
}

c55_bit :: proc "contextless" (bits: u64, #any_int position: u64) -> bool {
	return bits >> position & 1 != 0
}

// A register that the family does not know counts as one of 16 bits.
c55_set_register :: proc "contextless" (family: ^C55_Family, out: ^C55_Operand, register: C55_Register) {
	info := c55_register_info(family, register)
	out.kind = .Reg
	out.reg = register
	out.width = info.width if info != nil else 16
}

c55_set_flag_operand :: proc "contextless" (out: ^C55_Operand, flag: u8) {
	out.kind = .Cond
	out.cond_is_flag = true
	out.cond_flag = flag
}

// The status bit with the number `param`.
c55_x_flag :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_flag_operand(out, definition.param)
}

// TC1 or TC2. If `param` is not zero, the bit at this position negates them.
c55_x_test_flag :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	negated := definition.param != 0 && c55_bit(bits, definition.param)
	c55_set_flag_operand(out, (C55_FLAG_NOT_TC1 if negated else C55_FLAG_TC1) + u8(c55_bit(bits, definition.lo)))
}

// The status bit that a rotation reads or writes.
c55_x_rotate_flag :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_set_flag_operand(out, C55_FLAG_TC2 if c55_bit(bits, definition.lo) else C55_FLAG_CARRY)
}

// A constant with 16 bits, of which the instruction has only some. `param` has
// the others.
c55_x_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.imm = u64(c55_field(bits, definition) | definition.param)
	out.width = 16
}

// The instruction has the magnitude of a negative constant.
c55_x_negative :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	out.kind = .Imm
	out.imm = -u64(c55_field(bits, definition))
	out.imm_signed = true
	out.neg_imm = true
	out.width = definition.width
}

// A constant for the bits 31 to 16.
c55_x_high_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_x_imm(family, bits, definition, out)
	out.sh_left = true
	out.shamt = 16
}

// The count of a shift of the operand before.
c55_x_shift_count :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c55_x_imm(family, bits, definition, out)
	out.shl_join = true
}
