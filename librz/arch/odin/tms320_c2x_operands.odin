// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The operands of the TMS320C2x: the extractors which the instruction table names,
// and the setters which the decoder of the C5x uses as well.
//
// The low byte of the first word describes a memory operand. If bit 7 is clear, the
// others are the offset in the page DP. If it is set, ARP selects an auxiliary
// register, bits 6 to 4 say how to modify it, and bits 2 to 0 are the next value of
// ARP if bit 3 is set.
package rz_arch

@(rodata, private = "file")
MODES := [8]C55_Address_Mode{.Indirect, .Postdec, .Postinc, .Indirect, .Bitrev_Sub, .Postsub, .Postadd, .Bitrev}

@(rodata, private = "file")
MODE_NAMES := [8]cstring{"*", "*-", "*+", "*?", "*br0-", "*0-", "*0+", "*br0+"}

@(rodata)
C2X_AUXILIARY_REGISTERS := [8]cstring{"ar0", "ar1", "ar2", "ar3", "ar4", "ar5", "ar6", "ar7"}

c2x_set_memory :: proc "contextless" (out: ^C55_Operand, code: u8) {
	out.kind = .Mem
	out.access = 16
	if code & 0x80 == 0 {
		out.amode = .Direct
		out.disp = i32(code)
		return
	}
	// The register is only known at run time.
	mode := code >> 4 & 7
	out.amode = MODES[mode]
	out.reg.cls = .Ar
	out.raw = MODE_NAMES[mode]
}

c2x_set_auxiliary :: proc "contextless" (out: ^C55_Operand, number: u8) {
	out.kind = .Reg
	out.reg.cls = .Ar
	out.reg.num = number
	out.width = 16
	out.raw = C2X_AUXILIARY_REGISTERS[number]
}

// The next value of ARP, if the instruction loads it.
c2x_set_next :: proc "contextless" (out: ^C55_Operand, code: u8) {
	if code & 0x88 == 0x88 {
		c2x_set_auxiliary(out, code & 7)
	}
}

c2x_set_constant :: proc "contextless" (out: ^C55_Operand, value: u64, width: u8, is_signed := false) {
	out.kind = .Imm
	out.imm = value
	out.width = width
	out.imm_signed = is_signed
}

// The word address of a branch, a call or the end of a loop.
c2x_set_target :: proc "contextless" (out: ^C55_Operand, address: u16) {
	c2x_set_constant(out, u64(address), 16)
	out.addr = true
	out.abs_target = true
}

@(private = "file")
field :: proc "contextless" (bits: u64, definition: ^C55_Operand_Definition) -> u64 {
	return bits >> definition.lo & (1 << definition.width - 1)
}

c2x_x_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c2x_set_memory(out, u8(field(bits, definition)))
}

// The modification by a branch, which is no operand if it changes nothing.
c2x_x_branch_memory :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	if code := u8(field(bits, definition)); code & 0x78 != 0 {
		c2x_set_memory(out, code)
	}
}

c2x_x_next :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c2x_set_next(out, u8(field(bits, definition)))
}

c2x_x_auxiliary :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c2x_set_auxiliary(out, u8(field(bits, definition)))
}

c2x_x_shift :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c2x_set_constant(out, field(bits, definition), 16)
}

// A constant, which is signed if `param` is one.
c2x_x_constant :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c2x_set_constant(out, field(bits, definition), definition.width, definition.param == 1)
}

c2x_x_target :: proc "c" (family: ^C55_Family, bits: u64, definition: ^C55_Operand_Definition, out: ^C55_Operand) {
	c2x_set_target(out, u16(field(bits, definition)))
}
