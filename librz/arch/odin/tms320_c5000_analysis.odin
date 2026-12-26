// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The fields of the analysed operation for the C5000 families.
package rz_arch

import "core:c"

// The target of a direct branch or call. Without a target operand this is the
// address of the next instruction.
c55_branch_target :: proc "contextless" (instruction: ^C55_Instruction, pc: u64) -> u64 {
	next := pc + u64(instruction.size)
	for &operand in instruction.ops[:instruction.n_ops] {
		if operand.kind != .Imm || !operand.addr && !operand.reltarget {
			continue
		}
		if operand.abs_target {
			target := operand.imm & 0xffffff
			return target * 2 if c55_is_word_oriented(instruction.arch) else target
		}
		width := u32(operand.width) if operand.width != 0 else 16
		if operand.reltarget_unsigned || width >= 64 || operand.imm >> (width - 1) & 1 == 0 {
			return next + operand.imm
		}
		return next + operand.imm - 1 << width
	}
	return next
}

// The type of the operation. The names of the branches and calls are the same
// for a target in a register and a direct one.
c55_effective_type :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> u32 {
	type := family.op_type(instruction.id) if family.op_type != nil else OP_TYPE_NULL
	if instruction.n_ops == 0 {
		return type
	}
	#partial switch instruction.ops[0].kind {
	case .Imm:
		switch type {
		case OP_TYPE_UJMP:
			return OP_TYPE_JMP
		case OP_TYPE_UCALL:
			return OP_TYPE_CALL
		}
	case .Reg:
		switch type {
		case OP_TYPE_JMP:
			return OP_TYPE_UJMP
		case OP_TYPE_CALL:
			return OP_TYPE_UCALL
		}
	}
	return type
}

// The number of words that a push or pop moves. A register needs two words on
// the C55x+, on the C55x only with dbl().
@(private = "file")
stack_words :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> i64 {
	if instruction.both && instruction.n_ops >= 2 {
		// A pair of registers counts as one word.
		return 1
	}
	for &operand in instruction.ops[:instruction.n_ops] {
		#partial switch operand.kind {
		case .Mem:
			return 2 if operand.dbl else 1
		case .Reg:
			return 1 if family.arch == .C55x && !operand.dbl else 2
		}
	}
	return 2
}

@(private = "file")
name_of_whole :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand) -> (name: cstring, ok: bool) {
	info := c55_whole_info(family, operand.reg)
	return info.name if info != nil else nil, info != nil
}

@(private = "file")
set_stack :: proc "contextless" (op: ^Analysis_Op, words: i64) {
	op.stackop = .Inc
	op.stackptr = words
}

@(private = "file")
fill_arithmetic :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, op: ^Analysis_Op) {
	source, destination := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops != 2 || destination.kind != .Reg {
		return
	}
	if source.kind == .Imm && destination.reg.cls == .Sp {
		// aadd #K8, sp: the stack grows to lower addresses.
		value := i64(i8(source.imm))
		op.val = u64(value)
		op.disp = u64(value)
		op.reg = "sp"
		set_stack(op, -value if op.type == OP_TYPE_ADD else value)
	} else if source.kind == .Reg && (instruction.lop == .Areg_Add || instruction.lop == .Areg_Sub) {
		if name, ok := name_of_whole(family, destination); ok {
			op.reg = name
		}
		if name, ok := name_of_whole(family, source); ok {
			op.ireg = name
		}
	}
}

@(private = "file")
fill_move :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, op: ^Analysis_Op) {
	first, second := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops == 1 && first.kind == .Mem {
		// delay Smem copies to the next word.
		op.refptr = c.int(c55_access_width(first) / 8)
		op.ptrsize = op.refptr
		op.direction = OP_DIR_WRITE
		return
	}
	if instruction.n_ops < 2 || family.reg_info == nil {
		return
	}
	memory, register: ^C55_Operand
	switch {
	case first.kind == .Mem && second.kind == .Reg:
		memory, register = first, second
		op.direction = OP_DIR_READ
		op.refptr = c.int(c55_access_width(memory) / 8)
	case first.kind == .Reg && second.kind == .Mem:
		memory, register = second, first
		op.direction = OP_DIR_WRITE
	case:
		return
	}
	if name, ok := name_of_whole(family, register); ok {
		op.reg = name
	}
	if name, ok := name_of_whole(family, memory); ok {
		op.ireg = name
	}
	if memory.amode == .Indexed || family.arch == .C54x && memory.amode == .Direct {
		op.disp = u64(i64(memory.disp))
	}
}

// Fill the fields that depend on the instruction. The caller has set the address
// and the default values.
@(export)
c55_fill_analysis :: proc "c" (family: ^C55_Family, instruction: ^C55_Instruction, op: ^Analysis_Op) {
	if family == nil || instruction == nil || op == nil {
		return
	}
	op.id = c.int(instruction.id)
	op.size = c.int(instruction.size)
	if instruction.parallel_pair {
		// The first half stands for the pair.
		first: C55_Instruction
		code := instruction.par_bytes[instruction.par_off1:instruction.size]
		if c55_decode(family, raw_data(code), c.int(len(code)), &first) {
			op.type = c55_effective_type(family, &first)
		}
		return
	}
	next := op.addr + u64(instruction.size)
	op.type = c55_effective_type(family, instruction)
	switch op.type {
	case OP_TYPE_CALL, OP_TYPE_CCALL, OP_TYPE_CJMP, OP_TYPE_JMP:
		op.jump = c55_branch_target(instruction, op.addr)
		op.direction = OP_DIR_EXEC
		if op.type == OP_TYPE_JMP {
			op.eob = true
		} else {
			op.fail = next
		}
		if op.type == OP_TYPE_CALL || op.type == OP_TYPE_CCALL {
			set_stack(op, 2)
		}
	case OP_TYPE_UJMP, OP_TYPE_UCALL:
		op.direction = OP_DIR_EXEC
		op.fail = next
		if instruction.n_ops >= 1 && instruction.ops[0].kind == .Reg {
			if info := c55_register_info(family, instruction.ops[0].reg); info != nil {
				op.ireg = info.name
			}
		}
		if op.type == OP_TYPE_UCALL {
			set_stack(op, 2)
		}
	case OP_TYPE_SWI, OP_TYPE_TRAP:
		if instruction.n_ops >= 1 && instruction.ops[0].kind == .Imm {
			op.val = instruction.ops[0].imm
		}
	case OP_TYPE_RET, OP_TYPE_CRET:
		if op.type == OP_TYPE_RET {
			op.eob = true
		} else {
			op.fail = next
		}
		set_stack(op, -2)
		if family.arch != .C55x {
			op.reg = "sp"
		}
	case OP_TYPE_PUSH, OP_TYPE_UPUSH:
		set_stack(op, stack_words(family, instruction))
		op.reg = "sp"
		op.direction = OP_DIR_WRITE
	case OP_TYPE_POP:
		set_stack(op, -stack_words(family, instruction))
		op.reg = "sp"
		op.direction = OP_DIR_READ
	case OP_TYPE_ADD, OP_TYPE_SUB:
		fill_arithmetic(family, instruction, op)
	case OP_TYPE_LOAD, OP_TYPE_STORE, OP_TYPE_MOV:
		fill_move(family, instruction, op)
	}
	if op.val != max(u64) {
		return
	}
	// The first constant which is not a target.
	for &operand in instruction.ops[:instruction.n_ops] {
		if operand.kind == .Imm && !operand.addr && !operand.reltarget {
			op.val = operand.imm
			break
		}
	}
}
