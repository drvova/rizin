// SPDX-FileCopyrightText: 2014-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch_gnu

import "core:c"
import "core:encoding/endian"
import arch "rz:arch/odin"

@(private = "file")
CONDITION_ALWAYS :: 14

// A jump or a call. The target is in the instruction, in a register or in the
// memory.
@(private = "file")
analyze_jump :: proc "contextless" (op: ^arch.Analysis_Op, address: u32, instruction: ^Cris_Instruction) {
	is_call := instruction.opcode.kind == .Call
	op.type = instruction.opcode.type
	if is_call {
		op.fail = u64(address + u32(instruction.size))
	}
	if instruction.prefix != nil || instruction.size != 6 {
		return
	}
	target := endian.unchecked_get_u32le(instruction.bytes[2:])
	if instruction.opcode.operands[0] == 'n' {
		target += address
	}
	op.type = arch.OP_TYPE_CALL if is_call else arch.OP_TYPE_JMP
	op.jump = u64(target)
}

cris_analyze :: proc "c" (
	analysis: ^arch.Analysis,
	op: ^arch.Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	family := cris_family(analysis.cpu)
	instruction, ok := cris_decode((^Cris_Cache)(analysis.plugin_data), family, data[:max(length, 0)])
	if !ok {
		return -1
	}
	op.size = c.int(instruction.size)
	if instruction.opcode == nil {
		op.type = arch.OP_TYPE_ILL
		return op.size
	}
	if instruction.word == 0 {
		// A branch to the next instruction. It is more likely that there is no code.
		op.type = arch.OP_TYPE_TRAP
		return op.size
	}
	// All addresses have 32 bits.
	address := u32(address)
	switch instruction.opcode.kind {
	case .Other:
		op.type = instruction.opcode.type
	case .Branch, .Long_Branch:
		op.jump = u64(address + u32(cris_branch_distance(&instruction, family)))
		if cris_high_register(instruction.word) == CONDITION_ALWAYS {
			op.type = arch.OP_TYPE_JMP
		} else {
			op.type = arch.OP_TYPE_CJMP
			op.fail = u64(address + u32(instruction.size))
		}
	case .Jump, .Call:
		analyze_jump(op, address, &instruction)
	case .Load_Address:
		op.type = instruction.opcode.type
		distance := u32(cris_low_register(instruction.word)) * 2
		if instruction.size == 6 {
			distance = endian.unchecked_get_u32le(instruction.bytes[2:])
		}
		op.ptr = i64(address + distance)
	}
	return op.size
}
