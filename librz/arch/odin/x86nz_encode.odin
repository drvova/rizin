// SPDX-FileCopyrightText: 2008-2020 pancake
// SPDX-FileCopyrightText: 2008-2020 unlogic
// SPDX-FileCopyrightText: 2008-2020 emvivre
// SPDX-License-Identifier: LGPL-3.0-only

// The output of the x86 assembler: prefixes, opcode, ModRM, SIB, displacement
// and immediates.
package rz_arch

X86nz_Encoder :: struct {
	bits:   int,
	pc:     u64,
	// The longest instruction has 15 bytes, prefixes like bnd and rep come on top.
	data:   [24]u8,
	length: int,
}

@(rodata, private = "file")
SEGMENT_PREFIXES := [6]u8{0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65}

// The base and the index of the addresses with 16-bit registers, by the field rm
@(rodata, private = "file")
ADDRESS_FORMS_16 := [8][2]int {
	{X86NZ_BX, X86NZ_SI},
	{X86NZ_BX, X86NZ_DI},
	{X86NZ_BP, X86NZ_SI},
	{X86NZ_BP, X86NZ_DI},
	{X86NZ_SI, X86NZ_NO_REGISTER},
	{X86NZ_DI, X86NZ_NO_REGISTER},
	{X86NZ_BP, X86NZ_NO_REGISTER},
	{X86NZ_BX, X86NZ_NO_REGISTER},
}

// The fields of the prefix REX
@(private = "file")
REX_W :: 0x48
@(private = "file")
REX_R :: 0x44
@(private = "file")
REX_X :: 0x42
@(private = "file")
REX_B :: 0x41

x86nz_put :: proc "contextless" (e: ^X86nz_Encoder, value: u64, size: int) {
	rest := value
	for _ in 0 ..< min(size, len(e.data) - e.length) {
		e.data[e.length] = u8(rest)
		e.length += 1
		rest >>= 8
	}
}

x86nz_put_opcode :: proc "contextless" (e: ^X86nz_Encoder, opcode: u32) {
	for shift := uint(24); shift > 0; shift -= 8 {
		if opcode >> shift != 0 {
			x86nz_put(e, u64(opcode >> shift), 1)
		}
	}
	x86nz_put(e, u64(opcode), 1)
}

// Whether the register is ah, ch, dh or bh, whose numbers mean spl, bpl, sil
// and dil after REX.
@(private = "file")
is_high_byte :: proc "contextless" (register: X86nz_Register) -> bool {
	return register.class == .General && register.size == 1 && register.number >= 4 && register.number < 8
}

// The prefix REX, or 0 if the instruction needs none
@(private = "file")
rex_prefix :: proc "contextless" (
	operand_size: int,
	reg: X86nz_Register,
	rm: X86nz_Operand,
) -> (
	rex: u8,
	has_high_byte: bool,
) {
	if operand_size == 8 {
		rex |= REX_W
	}
	if reg.number >= 8 {
		rex |= REX_R
	}
	has_high_byte = is_high_byte(reg)
	#partial switch operand in rm {
	case X86nz_Memory:
		if operand.index >= 8 {
			rex |= REX_X
		}
		if operand.base >= 8 && operand.base != X86NZ_IP {
			rex |= REX_B
		}
	case X86nz_Register:
		has_high_byte ||= is_high_byte(operand)
		if operand.number >= 8 {
			rex |= REX_B
		}
	}
	return
}

// Writes the prefixes and the opcode. A prefix selects the operand size if it
// is 2, 4 or 8, the opcode implies every other one. reg is the register in the
// field reg if there is one, rm the operand in the field rm or a register in the opcode.
x86nz_put_head :: proc "contextless" (
	e: ^X86nz_Encoder,
	opcode: u32,
	operand_size: int = 0,
	reg := X86nz_Register{},
	rm: X86nz_Operand = nil,
	flags: bit_set[X86nz_Flag;u8] = {},
) -> bool {
	if .Wait in flags {
		x86nz_put(e, 0x9b, 1)
	}
	if m, ok := rm.(X86nz_Memory); ok {
		if m.segment != X86NZ_NO_REGISTER {
			x86nz_put(e, u64(SEGMENT_PREFIXES[m.segment]), 1)
		}
		if m.address_size != 0 && m.address_size * 8 != e.bits {
			if m.address_size == 8 || (m.address_size == 2 && e.bits == 64) {
				return false
			}
			x86nz_put(e, 0x67, 1)
		}
	}
	is_other_size := operand_size == 4 if e.bits == 16 else operand_size == 2
	if is_other_size || .Prefix_66 in flags {
		x86nz_put(e, 0x66, 1)
	}
	if .Prefix_F3 in flags {
		x86nz_put(e, 0xf3, 1)
	}
	if rex, has_high_byte := rex_prefix(operand_size, reg, rm); rex != 0 {
		if has_high_byte || e.bits != 64 {
			return false
		}
		x86nz_put(e, u64(rex), 1)
	}
	x86nz_put_opcode(e, opcode)
	return true
}

@(private = "file")
put_modrm :: proc "contextless" (e: ^X86nz_Encoder, mod, field, rm: int) {
	x86nz_put(e, u64(mod << 6 | (field & 7) << 3 | (rm & 7)), 1)
}

@(private = "file")
put_sib :: proc "contextless" (e: ^X86nz_Encoder, scale, index, base: int) {
	bits: int
	switch scale {
	case 2:
		bits = 1
	case 4:
		bits = 2
	case 8:
		bits = 3
	}
	x86nz_put(e, u64(bits << 6 | (index & 7) << 3 | (base & 7)), 1)
}

// The field mod for an address with a base register
@(private = "file")
displacement_mode :: proc "contextless" (displacement: i64, is_optional: bool) -> int {
	switch {
	case displacement == 0 && is_optional:
		return 0
	case displacement >= i64(min(i8)) && displacement <= i64(max(i8)):
		return 1
	}
	return 2
}

@(private = "file")
fits_u16 :: proc "contextless" (displacement: i64) -> bool {
	return displacement >= i64(min(i16)) && displacement <= i64(max(u16))
}

// The field rm for an address with 16-bit registers
@(private = "file")
address_form_16 :: proc "contextless" (m: X86nz_Memory) -> (rm: int, ok: bool) {
	if m.scale > 1 {
		return
	}
	base, index := m.base, m.index
	if index == X86NZ_BX || index == X86NZ_BP {
		base, index = index, base
	}
	for form, i in ADDRESS_FORMS_16 {
		if form == {base, index} {
			return i, true
		}
	}
	return
}

@(private = "file")
put_address_16 :: proc "contextless" (e: ^X86nz_Encoder, field: int, m: X86nz_Memory) -> (ok: bool) {
	rm := address_form_16(m) or_return
	if !fits_u16(m.displacement) {
		return false
	}
	displacement := i64(i16(m.displacement))
	// [bp] without a displacement encodes something else
	mod := displacement_mode(displacement, is_optional = rm != 6)
	put_modrm(e, mod, field, rm)
	x86nz_put(e, u64(displacement), mod)
	return true
}

// Whether 4 bytes are enough. 64-bit addresses extend their sign, the other ones
// wrap around.
@(private = "file")
displacement_fits :: proc "contextless" (displacement: i64, address_size: int) -> bool {
	if address_size == 8 {
		return displacement >= i64(min(i32)) && displacement <= i64(max(i32))
	}
	return displacement >= -i64(max(u32)) && displacement <= i64(max(u32))
}

@(private = "file")
put_absolute_address :: proc "contextless" (e: ^X86nz_Encoder, field: int, displacement: i64) -> bool {
	if e.bits == 16 {
		if !fits_u16(displacement) {
			return false
		}
		put_modrm(e, 0, field, 6)
		x86nz_put(e, u64(displacement), 2)
		return true
	}
	if !displacement_fits(displacement, e.bits / 8) {
		return false
	}
	if e.bits == 64 {
		// Without SIB it would be relative to rip
		put_modrm(e, 0, field, X86NZ_SP)
		put_sib(e, 1, X86NZ_SP, X86NZ_BP)
	} else {
		put_modrm(e, 0, field, X86NZ_BP)
	}
	x86nz_put(e, u64(displacement), 4)
	return true
}

// Writes ModRM, SIB and the displacement of an address. If it is wide, the
// displacement has 4 bytes even if one is enough.
x86nz_put_address :: proc "contextless" (e: ^X86nz_Encoder, field: int, m: X86nz_Memory, is_wide := false) -> bool {
	switch m.address_size {
	case 0:
		return put_absolute_address(e, field, m.displacement)
	case 2:
		return put_address_16(e, field, m)
	}
	if !displacement_fits(m.displacement, m.address_size) {
		return false
	}
	displacement := i64(i32(m.displacement))
	if m.base == X86NZ_IP {
		if m.index != X86NZ_NO_REGISTER || e.bits == 16 {
			return false
		}
		put_modrm(e, 0, field, X86NZ_BP)
		x86nz_put(e, u64(displacement), 4)
		return true
	}
	if m.index == X86NZ_SP {
		return false
	}
	if m.base == X86NZ_NO_REGISTER {
		put_modrm(e, 0, field, X86NZ_SP)
		put_sib(e, m.scale, m.index, X86NZ_BP)
		x86nz_put(e, u64(displacement), 4)
		return true
	}
	// ebp and r13 without a displacement encode something else
	mod := 2 if is_wide else displacement_mode(displacement, is_optional = m.base & 7 != X86NZ_BP)
	if m.index != X86NZ_NO_REGISTER {
		put_modrm(e, mod, field, X86NZ_SP)
		put_sib(e, m.scale, m.index, m.base)
	} else if m.base & 7 == X86NZ_SP {
		put_modrm(e, mod, field, X86NZ_SP)
		put_sib(e, 1, X86NZ_SP, m.base)
	} else {
		put_modrm(e, mod, field, m.base)
	}
	x86nz_put(e, u64(displacement), 4 if mod == 2 else mod)
	return true
}

@(private = "file")
put_rm :: proc "contextless" (e: ^X86nz_Encoder, field: int, rm: X86nz_Operand) -> bool {
	#partial switch operand in rm {
	case X86nz_Memory:
		return x86nz_put_address(e, field, operand)
	case X86nz_Register:
		put_modrm(e, 3, field, operand.number)
		return true
	}
	return false
}

// Writes an instruction with two operands, up to the displacement.
x86nz_put_reg_rm :: proc "contextless" (
	e: ^X86nz_Encoder,
	opcode: u32,
	operand_size: int,
	reg: X86nz_Register,
	rm: X86nz_Operand,
) -> bool {
	return x86nz_put_head(e, opcode, operand_size, reg, rm) && put_rm(e, reg.number, rm)
}

// Writes an instruction with one operand, whose field reg extends the opcode.
x86nz_put_extended :: proc "contextless" (
	e: ^X86nz_Encoder,
	opcode: u32,
	operand_size: int,
	extension: u8,
	rm: X86nz_Operand,
	flags: bit_set[X86nz_Flag;u8] = {},
) -> bool {
	return x86nz_put_head(e, opcode, operand_size, {}, rm, flags) && put_rm(e, int(extension), rm)
}

// Writes an instruction whose opcode contains the register.
x86nz_put_in_opcode :: proc "contextless" (
	e: ^X86nz_Encoder,
	opcode: u32,
	operand_size: int,
	register: X86nz_Register,
) -> bool {
	return x86nz_put_head(e, opcode + u32(register.number & 7), operand_size, {}, register)
}

x86nz_immediate_bits :: proc "contextless" (immediate: X86nz_Immediate) -> u64 {
	return -immediate.magnitude if immediate.negative else immediate.magnitude
}

// Whether the bytes hold an immediate, as a signed or unsigned number. A
// negative number can be as small as the largest unsigned one: "add cl, -255" is
// "add cl, 1".
x86nz_immediate_fits :: proc "contextless" (immediate: X86nz_Immediate, size: int) -> bool {
	if size >= 8 {
		return true
	}
	limit := u64(1) << uint(8 * size)
	return immediate.magnitude < limit || (!immediate.negative && immediate.magnitude >= -(limit / 2))
}

// Whether the number is one of a byte: -128 to 255.
x86nz_is_byte :: proc "contextless" (immediate: X86nz_Immediate) -> bool {
	return x86nz_immediate_fits(immediate, 1) && !(immediate.negative && immediate.magnitude > 128)
}

// Whether the processor gets the same number if it extends the sign of the
// lower bytes.
x86nz_immediate_extends :: proc "contextless" (immediate: X86nz_Immediate, from, to: int) -> bool {
	mask := max(u64) >> uint(64 - 8 * to)
	bits := x86nz_immediate_bits(immediate)
	unused := uint(64 - 8 * from)
	extended := u64(i64(bits << unused) >> unused)
	return x86nz_immediate_fits(immediate, to) && extended & mask == bits & mask
}

// Writes the immediate of an operation, which extends 4 bytes if its size is 8.
x86nz_put_immediate :: proc "contextless" (
	e: ^X86nz_Encoder,
	immediate: X86nz_Immediate,
	operand_size: int,
) -> bool {
	if operand_size == 8 {
		if !x86nz_immediate_extends(immediate, 4, 8) {
			return false
		}
	} else if !x86nz_immediate_fits(immediate, operand_size) {
		return false
	}
	x86nz_put(e, x86nz_immediate_bits(immediate), min(operand_size, 4))
	return true
}
