// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The decoder and the text of the instructions of the SuperH.
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

SH_INSTRUCTION_SIZE :: 2

Sh_Operand :: struct {
	mode:     Sh_Mode,
	register: Sh_Register,
	// The immediate, or the displacement in units of the size of the
	// instruction, for branches in units of two bytes. It is extended as the
	// mode requires.
	value:    i32,
}

Sh_Instruction :: struct {
	definition: ^Sh_Definition,
	opcode:     u16,
	operands:   [2]Sh_Operand,
}

// The SuperH-4 is the default.
sh_cpu_by_name :: proc "contextless" (name: cstring) -> Sh_Cpu {
	return .Sh3 if name != nil && string(name) == "sh3" else .Sh4
}

sh_read_opcode :: proc "contextless" (data: [^]u8, is_big_endian: bool) -> u16 {
	if is_big_endian {
		return u16(intrinsics.unaligned_load((^u16be)(data)))
	}
	return u16(intrinsics.unaligned_load((^u16le)(data)))
}

@(private = "file")
decode_operand :: proc "contextless" (format: Sh_Format, opcode: u16) -> Sh_Operand {
	operand := Sh_Operand {
		mode     = format.mode,
		register = format.register,
	}
	switch format.field {
	case .None:
	case .M:
		operand.register = Sh_Register(opcode >> 4 & 0xf)
	case .N:
		operand.register = Sh_Register(opcode >> 8 & 0xf)
	case .Bank:
		operand.register = Sh_Register(u8(Sh_Register.R0b) + u8(opcode >> 4 & 7))
	}
	#partial switch format.mode {
	case .Displacement:
		operand.value = i32(opcode & 0xf)
	case .Gbr_Displacement, .Pc_Displacement, .Unsigned_Immediate:
		operand.value = i32(opcode & 0xff)
	case .Branch_8, .Signed_Immediate:
		operand.value = i32(i8(opcode & 0xff))
	case .Branch_12:
		operand.value = i32(i16(opcode << 4) >> 4)
	}
	return operand
}

// Fails for the instructions which cpu does not have.
sh_decode :: proc "contextless" (opcode: u16, cpu: Sh_Cpu) -> (instruction: Sh_Instruction, ok: bool) {
	for &definition in sh_definitions {
		if opcode & ~definition.mask != definition.opcode || cpu not_in definition.cpus {
			continue
		}
		instruction.definition = &definition
		instruction.opcode = opcode
		for format, i in definition.operands {
			instruction.operands[i] = decode_operand(format, opcode)
		}
		return instruction, true
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Debug,
		nil,
		"SuperH: Invalid opcode encountered by disassembler: 0x%06x\n",
		c.uint(opcode),
	)
	return
}

@(private = "file")
print_operand :: proc "contextless" (output: ^util.String_Buffer, operand: Sh_Operand, size: Sh_Size, pc: u64) {
	name := sh_register_names[operand.register]
	displacement := operand.value * i32(sh_bytes[size])
	switch operand.mode {
	case .None:
	case .Register, .Branch_Register:
		util.rz_strbuf_append(output, name)
	case .Indirect:
		util.rz_strbuf_appendf(output, "@%s", name)
	case .Post_Increment:
		util.rz_strbuf_appendf(output, "@%s+", name)
	case .Pre_Decrement:
		util.rz_strbuf_appendf(output, "@-%s", name)
	case .Displacement:
		util.rz_strbuf_appendf(output, "@(0x%02x,%s)", displacement, name)
	case .Indexed, .Gbr_Indexed:
		util.rz_strbuf_appendf(output, "@(r0,%s)", name)
	case .Gbr_Displacement, .Pc_Displacement:
		util.rz_strbuf_appendf(output, "@(0x%03x,%s)", displacement, name)
	case .Branch_8, .Branch_12:
		util.rz_strbuf_appendf(output, "0x%08x", u32(pc) + 4 + u32(operand.value * 2))
	case .Unsigned_Immediate, .Signed_Immediate:
		util.rz_strbuf_appendf(output, "0x%02x", c.uint(u8(operand.value)))
	}
}

sh_print :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Sh_Instruction, pc: u64) {
	util.rz_strbuf_set(output, instruction.definition.name)
	separator: cstring = " "
	for operand in instruction.operands {
		if operand.mode == .None {
			break
		}
		util.rz_strbuf_append(output, separator)
		print_operand(output, operand, instruction.definition.size, pc)
		separator = ", "
	}
}
