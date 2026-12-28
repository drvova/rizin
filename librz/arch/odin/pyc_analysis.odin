// SPDX-FileCopyrightText: 2016-2020 FXTi <zjxiang1998@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Analyzes the instructions of Python.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The meanings of the argument of BINARY_OP.
@(rodata, private = "file")
binary_operations := [?]Pyc_Operation {
	.Binary_Add,
	.Binary_And,
	.Binary_Floor_Divide,
	.Binary_Lshift,
	.Binary_Matrix_Multiply,
	.Binary_Multiply,
	.Binary_Modulo,
	.Binary_Or,
	.Binary_Power,
	.Binary_Rshift,
	.Binary_Subtract,
	.Binary_True_Divide,
	.Binary_Xor,
	.Inplace_Add,
	.Inplace_And,
	.Inplace_Floor_Divide,
	.Inplace_Lshift,
	.Inplace_Matrix_Multiply,
	.Inplace_Multiply,
	.Inplace_Modulo,
	.Inplace_Or,
	.Inplace_Power,
	.Inplace_Rshift,
	.Inplace_Subtract,
	.Inplace_True_Divide,
	.Inplace_Xor,
}

pyc_analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	code := pyc_find_code(analysis.binb.bin, address)
	if code == nil || length < 1 {
		return -1
	}
	op.addr = address
	op.sign = true
	op.type = OP_TYPE_ILL
	op.id = c.int(data[0])
	state := (^Pyc_State)(analysis.plugin_data)
	if !pyc_select_version(state, analysis.cpu) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"analysis: pyc: unsupported pyc opcode cpu/version (analysis.cpu=%s).\n",
			analysis.cpu,
		)
		return -1
	}
	has_argument := pyc_has_argument(state, data[0])
	op.size = 2
	if analysis.bits != 8 {
		op.size = 3 if has_argument else 1
	}
	if length < op.size {
		return -1
	}
	argument: u32
	if has_argument {
		argument = u32(data[1])
		if op.size == 3 {
			argument |= u32(data[2]) << 8
		}
		argument |= pyc_extended_argument(state, analysis.binb.bin, code, address, analysis.bits)
	}
	instruction := &state.instructions[data[0]]
	if instruction.operation == .Unknown {
		return op.size
	}
	if instruction.jump != .None {
		op.type = OP_TYPE_CJMP if instruction.conditional else OP_TYPE_JMP
		set_targets(op, state, instruction, argument, u64(code.start_offset))
		return op.size
	}
	operation := instruction.operation
	if operation == .Binary_Op && argument < len(binary_operations) {
		operation = binary_operations[argument]
	}
	info := &pyc_operations[operation]
	op.type = info.type if info.type != OP_TYPE_NULL else OP_TYPE_UNK
	op.eob = info.type == OP_TYPE_RET
	set_stack(op, info, i64(argument))
	return op.size
}

@(private = "file")
set_targets :: proc "contextless" (op: ^Analysis_Op, state: ^Pyc_State, instruction: ^Pyc_Instruction, argument: u32, start: u64) {
	next := op.addr + u64(op.size)
	// The argument counts instructions since 3.10, and bytes before.
	distance := u64(argument) * (2 if state.release >= .V3_10 else 1)
	target := next + 2 * u64(instruction.caches) + distance
	switch instruction.jump {
	case .None:
	case .Absolute:
		op.jump = start + distance
		if instruction.conditional {
			op.fail = next
		}
	case .Forward:
		op.jump, op.fail = target, next
	case .Loop:
		op.jump, op.fail = next, target
	case .Backward:
		// Only versions with instructions of 2 bytes have these jumps.
		op.jump = op.addr + 2 + 2 * u64(instruction.caches) - distance
		op.fail = next
	}
}

@(private = "file")
set_stack :: proc "contextless" (op: ^Analysis_Op, info: ^Pyc_Operation_Info, argument: i64) {
	change := i64(info.count)
	switch info.stack {
	case .None:
		return
	case .Fixed:
	case .Plus_Argument:
		change += argument
	case .Minus_Argument:
		change -= argument
	case .Minus_Twice_Argument:
		change -= 2 * argument
	case .Format:
		// The format is on the stack too.
		if argument & 4 == 0 {
			return
		}
		change = -1
	case .Unpack:
		change = argument & 0xff + argument >> 8
	}
	op.stackop = .Inc
	op.stackptr = change
}

pyc_archinfo :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	if rz_analysis_is_cpu(analysis, "x86") {
		return -1
	}
	is_16_bits := analysis.bits == 16
	#partial switch query {
	case .Min_Op_Size:
		return 1 if is_16_bits else 2
	case .Max_Op_Size:
		return 3 if is_16_bits else 2
	case .Can_Use_Pointers:
		return 0
	}
	return -1
}

pyc_reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REG_PROFILE)
}

@(private = "file")
REG_PROFILE :: `=PC    pc
=BP    bp
=SP    sp
=A0    sp
gpr    sp  .32 0   0
gpr    pc  .32 4   0
gpr    bp  .32 8   0
`
