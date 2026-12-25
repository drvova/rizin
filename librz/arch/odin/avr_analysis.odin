// SPDX-FileCopyrightText: 2021-2022 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

avr_is_skip :: proc "contextless" (opcode: Avr_Opcode) -> bool {
	#partial switch opcode {
	case .Cpse, .Sbic, .Sbis, .Sbrc, .Sbrs:
		return true
	}
	return false
}

// Sets the jump behind the instruction which follows the one at op.addr. Fails if
// that is unknown, where result is the value which the plugin returns.
@(private = "file")
analyze_skip :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	data: []u8,
	mask: c.uint,
) -> (
	result: c.int,
	ok: bool,
) {
	next := data[op.size:]
	word: [2]u8
	if op.fail != op.addr + u64(op.size) {
		// The next instruction is at the start of this flash bank.
		io := &analysis.iob
		if io.nread_at == nil || io.nread_at(io.io, op.fail, raw_data(&word), len(word)) != len(word) {
			return op.size, false
		}
		next = word[:]
	} else if len(next) < 2 {
		return -(op.size + 2) if mask & OP_MASK_INPUT_SIZE != 0 else op.size, false
	}
	// The first word identifies the width even when the skipped operand is outside the buffer.
	size := avr_instruction_size(avr_read_word(raw_data(next), analysis.big_endian != 0))
	if size == 0 {
		return op.size, false
	}
	op.jump = avr_relative_target(op.fail, i64(size), rz_analysis_get_cpu(analysis))
	return op.size, true
}

@(private = "file")
set_port_access :: proc "contextless" (op: ^Analysis_Op, instruction: ^Avr_Instruction, is_write: bool) {
	op.type = OP_TYPE_IO
	op.family = .Io
	op.type2 = u32(is_write)
	op.val = u64(instruction.port)
}

@(private = "file")
add_mmio :: proc "contextless" (op: ^Analysis_Op, port: u8) {
	op.mmios[op.mmios_count] = u64(port)
	op.mmios_count += 1
}

// next_pc is the address of the following instruction.
@(private = "file")
set_properties :: proc "contextless" (op: ^Analysis_Op, instruction: ^Avr_Instruction, next_pc: u64) {
	if instruction.format == .Branch {
		op.type = OP_TYPE_CJMP
		op.jump = instruction.target
		op.fail = next_pc
		return
	}
	#partial switch instruction.opcode {
	case .Adiw, .Sbiw, .Andi, .Ori, .Ldi, .Sbci, .Subi:
		op.val = u64(instruction.immediate)
	case .Break:
		op.type = OP_TYPE_TRAP
	case .Call, .Rcall:
		op.type = OP_TYPE_CALL
		op.jump = instruction.target
		op.fail = next_pc
	case .Icall, .Eicall:
		op.type = OP_TYPE_ICALL
		op.fail = next_pc
	case .Jmp, .Rjmp:
		op.type = OP_TYPE_JMP
		op.jump = instruction.target
	case .Ijmp:
		op.type = OP_TYPE_IJMP
	case .Eijmp:
		op.type = OP_TYPE_IRJMP
	case .Ret, .Reti:
		op.type = OP_TYPE_RET
		op.eob = true
		if instruction.opcode == .Reti {
			op.family = .Priv
		}
	case .Des:
		op.type = OP_TYPE_CRYPTO
		op.family = .Crypto
	case .Cbi, .Sbi:
		set_port_access(op, instruction, true)
	case .In, .Out:
		set_port_access(op, instruction, instruction.opcode == .Out)
		add_mmio(op, instruction.port)
	case .Sbic, .Sbis:
		op.type = OP_TYPE_CJMP
		op.family = .Io
		op.val = u64(instruction.port)
		op.fail = next_pc
	case .Cpse, .Sbrc, .Sbrs:
		op.type = OP_TYPE_CJMP
		op.fail = next_pc
	case .Lds:
		op.type = OP_TYPE_LOAD
		op.ptr = i64(instruction.address)
	case .Sts:
		op.type = OP_TYPE_STORE
		op.ptr = i64(instruction.address)
	case .Mov, .Movw:
		op.type = OP_TYPE_MOV
	}
}

avr_analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	bytes := data[:max(length, 0)]
	cpu := rz_analysis_get_cpu(analysis)

	op.addr = address
	op.nopcode = 1
	instruction, needed, ok := avr_decode(bytes, address, cpu, analysis.big_endian != 0)
	if !ok {
		op.family = .Unknown
		op.type = OP_TYPE_ILL
		op.cycles = 1
		op.size = 2
		op.eob = true
		if mask & OP_MASK_ESIL != 0 {
			// Prevents the execution
			util.rz_strbuf_set(&op.esil, "1,$")
		}
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		if mask & OP_MASK_INPUT_SIZE != 0 && needed > len(bytes) {
			return -c.int(needed)
		}
		return -1
	}

	op.family = .Cpu
	op.type = OP_TYPE_NULL
	op.size = c.int(instruction.size)
	op.cycles = c.int(instruction.cycles)
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		avr_print(&text, &instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	next_pc := avr_relative_target(address, i64(instruction.size), cpu)
	set_properties(op, &instruction, next_pc)
	if avr_is_skip(instruction.opcode) {
		if result, is_known := analyze_skip(analysis, op, bytes, mask); !is_known {
			// The jump is needed for the ESIL.
			if mask & OP_MASK_ESIL != 0 {
				util.rz_strbuf_set(&op.esil, "")
			}
			return result
		}
	}

	if mask & OP_MASK_IL != 0 {
		op.il_op = avr_lift(analysis, op, &instruction, next_pc)
	}
	if mask & OP_MASK_ESIL != 0 {
		avr_append_esil(analysis, op, &instruction, next_pc)
	}
	return op.size
}

@(private = "file")
has_masked_word :: proc "contextless" (instruction: ^Avr_Instruction) -> bool {
	#partial switch instruction.opcode {
	case .Call, .Rcall, .Jmp, .Rjmp, .Ijmp, .Eijmp, .Cpse, .Sbic, .Sbrc, .Lds, .Sts:
		return true
	}
	return instruction.format == .Branch
}

// The mask of a signature: the operands of jumps and the addresses are 0. Returns
// nil if there is no instruction, and the caller releases the result.
avr_mask_operands :: proc "c" (analysis: ^Analysis, size: c.int, data: [^]u8, address: u64) -> [^]u8 {
	mask := ([^]u8)(util.malloc(c.size_t(size)))
	if mask == nil {
		return nil
	}
	libc.memset(mask, 0xff, c.size_t(size))
	cpu := rz_analysis_get_cpu(analysis)
	big_endian := analysis.big_endian != 0
	index := 0
	for index < int(size) {
		instruction, _, ok := avr_decode(data[index:size], address + u64(index), cpu, big_endian)
		if !ok {
			break
		}
		if has_masked_word(&instruction) {
			avr_write_word(mask[index:size], instruction.mask, big_endian)
		}
		if instruction.size == 4 {
			avr_write_word(mask[index + 2:size], 0, big_endian)
		}
		index += int(instruction.size)
	}
	if index == 0 {
		util.free(mask)
		return nil
	}
	return mask
}
