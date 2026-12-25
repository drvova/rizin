// SPDX-FileCopyrightText: 2010-2013 eloi <limited-entropy.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import regs "rz:reg/odin"

// The address which a branch goes to or an operand relative to PC refers to, or
// 0 if there is none. It is not cut to 32 bits.
@(private = "file")
target_of :: proc "contextless" (instruction: ^Sh_Instruction, address: u64) -> u64 {
	operand := instruction.operands[0]
	#partial switch operand.mode {
	case .Branch_8, .Branch_12:
		return address + 4 + u64(i64(operand.value) * 2)
	case .Pc_Displacement:
		base, delta := literal_position(operand, instruction.definition.size, address)
		return base + u64(delta)
	}
	return 0
}

// The base of a long word is aligned.
@(private = "file")
literal_position :: proc "contextless" (operand: Sh_Operand, size: Sh_Size, address: u64) -> (base: u64, delta: i64) {
	base = address + 4
	if size == .Long {
		base &= ~u64(3)
	}
	return base, i64(operand.value) * i64(sh_bytes[size])
}

@(private = "file")
register_item :: proc "contextless" (analysis: ^Analysis, register: Sh_Register) -> ^regs.Item {
	return regs.rz_reg_get(analysis.reg, sh_register_names[register], c.int(regs.Register_Type.Gpr))
}

@(private = "file")
new_value :: proc "contextless" (
	analysis: ^Analysis,
	operand: Sh_Operand,
	size: Sh_Size,
	address: u64,
) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	bytes := c.int(sh_bytes[size])
	#partial switch operand.mode {
	case .Register:
		value.type = .Reg
		value.reg = register_item(analysis, operand.register)
	case .Branch_Register:
		value.type = .Reg
		value.reg = register_item(analysis, operand.register)
		value.base = address + 4
	case .Unsigned_Immediate, .Signed_Immediate:
		value.type = .Imm
		value.imm = i64(operand.value)
	case .Indirect, .Displacement:
		value.type = .Mem
		value.reg = register_item(analysis, operand.register)
		value.memref = bytes
		value.delta = i64(operand.value) * i64(bytes)
	case .Indexed:
		value.type = .Mem
		value.reg = register_item(analysis, .R0)
		value.regdelta = register_item(analysis, operand.register)
		value.memref = bytes
	case .Pc_Displacement:
		value.type = .Mem
		value.memref = bytes
		value.base, value.delta = literal_position(operand, size, address)
	}
	return value
}

@(private = "file")
fill_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^Sh_Instruction) {
	definition := instruction.definition
	first, second := instruction.operands[0], instruction.operands[1]
	source_count := 0
	destination: Sh_Operand
	switch definition.values {
	case .None:
	case .Move:
		source_count = 1
		destination = second
	case .Combine:
		source_count = 2
		destination = second
	case .Source:
		source_count = 1
	case .First_Result:
		destination = first
	case .Result:
		destination = second
	case .Target:
		destination = first
		if first.mode == .Indirect {
			// The register has the address, nothing is loaded.
			destination.mode = .Register
		}
	case .Operands:
		source_count = 2
	case .Compare:
		source_count = 2
		first, second = second, first
	}
	sources := [2]Sh_Operand{first, second}
	for source, i in sources[:source_count] {
		op.src[i] = new_value(analysis, source, definition.size, op.addr)
	}
	if destination.mode != .None {
		op.dst = new_value(analysis, destination, definition.size, op.addr)
	}
}

sh_analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	if data == nil || length < SH_INSTRUCTION_SIZE {
		return 0
	}
	op.addr = address
	op.type = OP_TYPE_UNK
	op.size = SH_INSTRUCTION_SIZE
	opcode := sh_read_opcode(data, analysis.big_endian != 0)
	if opcode >> 12 == 0xf {
		op.family = .Fpu
	}
	cpu := sh_cpu_by_name(analysis.cpu)
	instruction, ok := sh_decode(opcode, cpu)
	if !ok {
		if cpu != .Sh4 {
			// It is illegal if only a more capable CPU has it.
			if _, is_known := sh_decode(opcode, .Sh4); is_known {
				op.type = OP_TYPE_ILL
			}
		}
		return op.size
	}
	definition := instruction.definition
	target := target_of(&instruction, address)
	op.type = definition.type
	#partial switch definition.operation {
	case .Bf, .Bf_S, .Bt, .Bt_S:
		op.jump = target
		op.fail = address + SH_INSTRUCTION_SIZE
		op.eob = true
		op.delay = 1 if definition.operation == .Bf_S || definition.operation == .Bt_S else 0
	case .Bra:
		op.jump = target
		op.eob = true
		op.delay = 1
	case .Bsr:
		op.jump = target
		op.delay = 1
	case .Bsrf, .Jsr:
		op.delay = 1
	case .Braf, .Jmp, .Rts, .Rte:
		op.eob = true
		op.delay = 1
	case .Trapa:
		op.val = u64(instruction.operands[0].value)
	}
	fill_values(analysis, op, &instruction)
	sh_append_esil(&op.esil, &instruction, target, cpu)
	op.il_op = sh_lift(&instruction, address)
	return op.size
}
