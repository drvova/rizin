// SPDX-FileCopyrightText: 2017-2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The variable length encoding (VLE) of the PowerPC, which Capstone does not
// know. It is always big endian.
package rz_arch

import "core:encoding/endian"
import types "rz:type/odin"

Ppc_Vle_Instruction :: struct {
	name:     cstring,
	operands: Ppc_Operands,
	// In bytes, 2 or 4
	size:     int,
	type:     u32,
	cond:     types.Condition,
}

@(private = "file")
field :: #force_inline proc "contextless" (data: u32, position, width: u32) -> u32 {
	return data >> position & (1 << width - 1)
}

@(private = "file")
signed_field :: #force_inline proc "contextless" (data: u32, position, width: u32) -> u32 {
	return u32(i32(data << (32 - position - width)) >> (32 - width))
}

@(private = "file")
register :: #force_inline proc "contextless" (value: u32) -> Ppc_Operand {
	return {kind = .Register, value = value}
}

// The 16 registers of the short instructions are r0 to r7 and r24 to r31.
@(private = "file")
short_register :: #force_inline proc "contextless" (data: u32, position: u32) -> Ppc_Operand {
	value := field(data, position, 4)
	return register(value if value < 8 else value + 16)
}

@(private = "file")
alternate_register :: #force_inline proc "contextless" (data: u32, position: u32) -> Ppc_Operand {
	return register(field(data, position, 4) + 8)
}

@(private = "file")
immediate :: #force_inline proc "contextless" (value: u32) -> Ppc_Operand {
	return {kind = .Immediate, value = value}
}

@(private = "file")
condition :: #force_inline proc "contextless" (value: u32) -> Ppc_Operand {
	return {kind = .Condition, value = value}
}

@(private = "file")
distance :: #force_inline proc "contextless" (value: u32) -> Ppc_Operand {
	return {kind = .Distance, value = value}
}

@(private = "file")
memory :: #force_inline proc "contextless" (displacement, base: u32) -> Ppc_Operand {
	return {kind = .Memory, value = displacement, base = base}
}

// A byte at one of four positions. The other bits are copies of the bit F.
@(private = "file")
scaled_immediate :: proc "contextless" (data: u32) -> Ppc_Operand {
	position := field(data, 8, 2) * 8
	others: u32 = max(u32) if field(data, 10, 1) != 0 else 0
	return immediate(field(data, 0, 8) << position | others &~ (0xff << position))
}

@(private = "file")
decode_operands :: proc "contextless" (form: Ppc_Vle_Form, data: u32) -> (operands: Ppc_Operands) {
	// The registers of the instructions of 32 bits
	first, second, third := field(data, 21, 5), field(data, 16, 5), field(data, 11, 5)
	low := field(data, 0, 11)
	switch form {
	case .None:
	case .Register_Register_16:
		ppc_set_operands(&operands, register(first), register(second), immediate(signed_field(data, 0, 16)))
	case .Memory_16:
		ppc_set_operands(&operands, register(first), memory(signed_field(data, 0, 16), second))
	case .Memory_8:
		ppc_set_operands(&operands, register(first), memory(signed_field(data, 0, 8), second))
	case .Special_Memory_8:
		ppc_set_operands(&operands, memory(signed_field(data, 0, 8), second))
	case .Register_Split_16:
		ppc_set_operands(&operands, register(second), immediate(signed_field(first << 11 | low, 0, 16)))
	case .Register_Unsigned_Split_16:
		ppc_set_operands(&operands, register(second), immediate(first << 11 | low))
	case .Register_Upper_Split_16:
		ppc_set_operands(&operands, register(first), immediate(second << 11 | low))
	case .Register_20:
		value := field(data, 11, 4) << 16 | second << 11 | low
		ppc_set_operands(&operands, register(first), immediate(signed_field(value, 0, 20)))
	case .Scaled:
		ppc_set_operands(&operands, register(first), register(second), scaled_immediate(data))
	case .Scaled_Swapped:
		ppc_set_operands(&operands, register(second), register(first), scaled_immediate(data))
	case .Scaled_Compare:
		ppc_set_operands(&operands, condition(field(data, 21, 2)), register(second), scaled_immediate(data))
	case .Registers:
		ppc_set_operands(&operands, register(second), register(first), register(third))
	case .Registers_5:
		ppc_set_operands(&operands, register(second), register(first), immediate(third))
	case .Rotate:
		ppc_set_operands(
			&operands,
			register(second),
			register(first),
			immediate(third),
			immediate(field(data, 6, 5)),
			immediate(field(data, 1, 5)),
		)
	case .Condition_Bits:
		ppc_set_operands(&operands, condition(first), condition(second), condition(third))
	case .Condition_Fields:
		ppc_set_operands(&operands, condition(field(data, 23, 3)), condition(field(data, 18, 3)))
	case .Field_Registers:
		ppc_set_operands(&operands, condition(field(data, 23, 3)), register(second), register(third))
	case .Conditional_Branch:
		ppc_set_operands(&operands, condition(field(data, 18, 2)), distance(signed_field(data, 1, 15) << 1))
	case .Counter_Branch:
		ppc_set_operands(&operands, distance(signed_field(data, 1, 15) << 1))
	case .Branch:
		ppc_set_operands(&operands, distance(signed_field(data, 1, 24) << 1))
	case .Short_Register:
		ppc_set_operands(&operands, short_register(data, 0))
	case .Short_Registers:
		ppc_set_operands(&operands, short_register(data, 0), short_register(data, 4))
	case .Short_To_Alternate:
		ppc_set_operands(&operands, alternate_register(data, 0), short_register(data, 4))
	case .Short_From_Alternate:
		ppc_set_operands(&operands, short_register(data, 0), alternate_register(data, 4))
	case .Short_5:
		ppc_set_operands(&operands, short_register(data, 0), immediate(field(data, 4, 5)))
	case .Short_Offset_5:
		ppc_set_operands(&operands, short_register(data, 0), immediate(field(data, 4, 5) + 1))
	case .Short_7:
		ppc_set_operands(&operands, short_register(data, 0), immediate(field(data, 4, 7)))
	case .Short_Byte, .Short_Half, .Short_Word:
		displacement := field(data, 8, 4) << (u32(form) - u32(Ppc_Vle_Form.Short_Byte))
		ppc_set_operands(&operands, short_register(data, 4), memory(displacement, short_register(data, 0).value))
	case .Short_Branch:
		ppc_set_operands(&operands, distance(signed_field(data, 0, 8) << 1))
	}
	return
}

@(private = "file")
decode :: proc "contextless" (
	encodings: []Ppc_Vle_Encoding,
	data: u32,
	size: int,
) -> (
	instruction: Ppc_Vle_Instruction,
	ok: bool,
) {
	for &encoding in encodings {
		if encoding.opcode &~ data == 0 && data &~ encoding.mask == 0 {
			return {
					name = encoding.name,
					operands = decode_operands(encoding.form, data),
					size = size,
					type = encoding.type,
					cond = encoding.cond,
				},
				true
		}
	}
	return
}

// Decodes the instruction at the start of code. The instructions of 32 bits
// have priority.
ppc_vle_decode :: proc "contextless" (code: []u8) -> (instruction: Ppc_Vle_Instruction, ok: bool) {
	if data, is_long := endian.get_u32(code, .Big); is_long {
		instruction, ok = decode(ppc_vle_long_encodings[:], data, 4)
		if ok {
			return
		}
	}
	data := endian.get_u16(code, .Big) or_return
	return decode(ppc_vle_short_encodings[:], u32(data), 2)
}
