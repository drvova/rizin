// SPDX-FileCopyrightText: 2012-2015 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2015 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2012-2015 Bhootravi <ravi2809@gmail.com>
// SPDX-FileCopyrightText: 2025 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
Properties :: struct {
	type:      u32,
	// The size of the data in memory in bytes, 1 if it is 0. Bit operations and
	// peripheral transfers access bytes.
	width:     u8,
	// Of the last operand, 0 if it is read and written. The others are only read.
	target:    c.uint,
	// Without an operand which is CCR. Instructions which modify some flags
	// also preserve the other bits.
	ccr:       c.uint,
	condition: types.Condition,
	is_signed: bool,
}

@(rodata, private = "file")
PROPERTIES := #partial [H8300_Id]Properties {
	.Mov_B    = {type = OP_TYPE_MOV, target = ACC_W, ccr = ACC_R | ACC_W},
	.Mov_W    = {type = OP_TYPE_MOV, width = 2, target = ACC_W, ccr = ACC_R | ACC_W},
	.Mov_L    = {type = OP_TYPE_MOV, width = 4, target = ACC_W, ccr = ACC_R | ACC_W},
	.Movfpe   = {type = OP_TYPE_MOV, target = ACC_W, ccr = ACC_R | ACC_W},
	.Movtpe   = {type = OP_TYPE_MOV, target = ACC_W, ccr = ACC_R | ACC_W},
	.Addx     = {type = OP_TYPE_ADD, ccr = ACC_R | ACC_W},
	.Add_B    = {type = OP_TYPE_ADD, ccr = ACC_R | ACC_W},
	.Add_W    = {type = OP_TYPE_ADD, width = 2, ccr = ACC_R | ACC_W},
	.Add_L    = {type = OP_TYPE_ADD, width = 4, ccr = ACC_R | ACC_W},
	.Cmp_B    = {type = OP_TYPE_CMP, target = ACC_R, ccr = ACC_R | ACC_W},
	.Cmp_W    = {type = OP_TYPE_CMP, width = 2, target = ACC_R, ccr = ACC_R | ACC_W},
	.Cmp_L    = {type = OP_TYPE_CMP, width = 4, target = ACC_R, ccr = ACC_R | ACC_W},
	.Subx     = {type = OP_TYPE_SUB, ccr = ACC_R | ACC_W},
	.Xor_B    = {type = OP_TYPE_XOR, ccr = ACC_R | ACC_W},
	.Xor_W    = {type = OP_TYPE_XOR, width = 2, ccr = ACC_R | ACC_W},
	.Xor_L    = {type = OP_TYPE_XOR, width = 4, ccr = ACC_R | ACC_W},
	.And_B    = {type = OP_TYPE_AND, ccr = ACC_R | ACC_W},
	.And_W    = {type = OP_TYPE_AND, width = 2, ccr = ACC_R | ACC_W},
	.And_L    = {type = OP_TYPE_AND, width = 4, ccr = ACC_R | ACC_W},
	.Nop      = {type = OP_TYPE_NOP},
	.Sleep    = {type = OP_TYPE_UNK},
	.Stc_B    = {type = OP_TYPE_MOV, target = ACC_W},
	.Stc_W    = {type = OP_TYPE_MOV, width = 2, target = ACC_W},
	.Ldc_B    = {type = OP_TYPE_MOV, target = ACC_W},
	.Ldc_W    = {type = OP_TYPE_MOV, width = 2, target = ACC_W},
	.Orc      = {type = OP_TYPE_OR, ccr = ACC_R | ACC_W},
	.Xorc     = {type = OP_TYPE_XOR, ccr = ACC_R | ACC_W},
	.Andc     = {type = OP_TYPE_AND, ccr = ACC_R | ACC_W},
	.Inc_B    = {type = OP_TYPE_ADD, ccr = ACC_R | ACC_W},
	.Inc_W    = {type = OP_TYPE_ADD, width = 2, ccr = ACC_R | ACC_W},
	.Inc_L    = {type = OP_TYPE_ADD, width = 4, ccr = ACC_R | ACC_W},
	.Adds     = {type = OP_TYPE_ADD},
	.Daa      = {type = OP_TYPE_ADD, ccr = ACC_R | ACC_W},
	.Shal_B   = {type = OP_TYPE_SAL, ccr = ACC_R | ACC_W},
	.Shar_B   = {type = OP_TYPE_SAR, ccr = ACC_R | ACC_W, is_signed = true},
	.Shll_B   = {type = OP_TYPE_SHL, ccr = ACC_R | ACC_W},
	.Shlr_B   = {type = OP_TYPE_SHR, ccr = ACC_R | ACC_W},
	.Rotl_B   = {type = OP_TYPE_ROL, ccr = ACC_R | ACC_W},
	.Rotr_B   = {type = OP_TYPE_ROR, ccr = ACC_R | ACC_W},
	.Rotxl_B  = {type = OP_TYPE_ROL, ccr = ACC_R | ACC_W},
	.Rotxr_B  = {type = OP_TYPE_ROR, ccr = ACC_R | ACC_W},
	.Rotl_W   = {type = OP_TYPE_ROL, width = 2, ccr = ACC_R | ACC_W},
	.Rotr_W   = {type = OP_TYPE_ROR, width = 2, ccr = ACC_R | ACC_W},
	.Rotxl_W  = {type = OP_TYPE_ROL, width = 2, ccr = ACC_R | ACC_W},
	.Rotxr_W  = {type = OP_TYPE_ROR, width = 2, ccr = ACC_R | ACC_W},
	.Shal_W   = {type = OP_TYPE_SAL, width = 2, ccr = ACC_R | ACC_W},
	.Shar_W   = {type = OP_TYPE_SAR, width = 2, ccr = ACC_R | ACC_W, is_signed = true},
	.Shll_W   = {type = OP_TYPE_SHL, width = 2, ccr = ACC_R | ACC_W},
	.Shlr_W   = {type = OP_TYPE_SHR, width = 2, ccr = ACC_R | ACC_W},
	.Rotl_L   = {type = OP_TYPE_ROL, width = 4, ccr = ACC_R | ACC_W},
	.Rotr_L   = {type = OP_TYPE_ROR, width = 4, ccr = ACC_R | ACC_W},
	.Rotxl_L  = {type = OP_TYPE_ROL, width = 4, ccr = ACC_R | ACC_W},
	.Rotxr_L  = {type = OP_TYPE_ROR, width = 4, ccr = ACC_R | ACC_W},
	.Shal_L   = {type = OP_TYPE_SAL, width = 4, ccr = ACC_R | ACC_W},
	.Shar_L   = {type = OP_TYPE_SAR, width = 4, ccr = ACC_R | ACC_W, is_signed = true},
	.Shll_L   = {type = OP_TYPE_SHL, width = 4, ccr = ACC_R | ACC_W},
	.Shlr_L   = {type = OP_TYPE_SHR, width = 4, ccr = ACC_R | ACC_W},
	.Neg_B    = {type = OP_TYPE_SUB, ccr = ACC_R | ACC_W},
	.Not_B    = {type = OP_TYPE_NOT, ccr = ACC_R | ACC_W},
	.Or_B     = {type = OP_TYPE_OR, ccr = ACC_R | ACC_W},
	.Neg_W    = {type = OP_TYPE_SUB, width = 2, ccr = ACC_R | ACC_W},
	.Not_W    = {type = OP_TYPE_NOT, width = 2, ccr = ACC_R | ACC_W},
	.Or_W     = {type = OP_TYPE_OR, width = 2, ccr = ACC_R | ACC_W},
	.Neg_L    = {type = OP_TYPE_SUB, width = 4, ccr = ACC_R | ACC_W},
	.Not_L    = {type = OP_TYPE_NOT, width = 4, ccr = ACC_R | ACC_W},
	.Or_L     = {type = OP_TYPE_OR, width = 4, ccr = ACC_R | ACC_W},
	.Sub_B    = {type = OP_TYPE_SUB, ccr = ACC_R | ACC_W},
	.Sub_W    = {type = OP_TYPE_SUB, width = 2, ccr = ACC_R | ACC_W},
	.Sub_L    = {type = OP_TYPE_SUB, width = 4, ccr = ACC_R | ACC_W},
	.Dec_B    = {type = OP_TYPE_SUB, ccr = ACC_R | ACC_W},
	.Dec_W    = {type = OP_TYPE_SUB, width = 2, ccr = ACC_R | ACC_W},
	.Dec_L    = {type = OP_TYPE_SUB, width = 4, ccr = ACC_R | ACC_W},
	.Subs     = {type = OP_TYPE_SUB},
	.Das      = {type = OP_TYPE_SUB, ccr = ACC_R | ACC_W},
	.Bra      = {type = OP_TYPE_JMP},
	.Brn      = {type = OP_TYPE_NOP, condition = .Nv},
	.Bhi      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Hi},
	.Bls      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Ls},
	.Bcc      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Hs},
	.Bcs      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Lo},
	.Bne      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Ne},
	.Beq      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Eq},
	.Bvc      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Vc},
	.Bvs      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Vs},
	.Bpl      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Pl},
	.Bmi      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Mi},
	.Bge      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Ge},
	.Blt      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Lt},
	.Bgt      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Gt},
	.Ble      = {type = OP_TYPE_CJMP, ccr = ACC_R, condition = .Le},
	.Mulxu_B  = {type = OP_TYPE_MUL},
	.Mulxu_W  = {type = OP_TYPE_MUL, width = 2},
	.Mulxs_B  = {type = OP_TYPE_MUL, ccr = ACC_R | ACC_W, is_signed = true},
	.Mulxs_W  = {type = OP_TYPE_MUL, width = 2, ccr = ACC_R | ACC_W, is_signed = true},
	.Divxu_B  = {type = OP_TYPE_DIV, ccr = ACC_R | ACC_W},
	.Divxu_W  = {type = OP_TYPE_DIV, width = 2, ccr = ACC_R | ACC_W},
	.Divxs_B  = {type = OP_TYPE_DIV, ccr = ACC_R | ACC_W, is_signed = true},
	.Divxs_W  = {type = OP_TYPE_DIV, width = 2, ccr = ACC_R | ACC_W, is_signed = true},
	.Rts      = {type = OP_TYPE_RET},
	.Bsr      = {type = OP_TYPE_CALL},
	.Rte      = {type = OP_TYPE_RET, ccr = ACC_W},
	.Jmp      = {type = OP_TYPE_JMP},
	.Jsr      = {type = OP_TYPE_CALL},
	.Bset     = {type = OP_TYPE_OR},
	.Bnot     = {type = OP_TYPE_XOR},
	.Bclr     = {type = OP_TYPE_AND},
	.Btst     = {type = OP_TYPE_CMP, target = ACC_R, ccr = ACC_R | ACC_W},
	.Bst      = {type = OP_TYPE_MOV, ccr = ACC_R},
	.Bxor     = {type = OP_TYPE_XOR, target = ACC_R, ccr = ACC_R | ACC_W},
	.Band     = {type = OP_TYPE_AND, target = ACC_R, ccr = ACC_R | ACC_W},
	.Bild     = {type = OP_TYPE_MOV, target = ACC_R, ccr = ACC_R | ACC_W},
	.Eepmov_B = {type = OP_TYPE_MOV},
	.Eepmov_W = {type = OP_TYPE_MOV},
	.Exts_W   = {type = OP_TYPE_CAST, width = 2, ccr = ACC_R | ACC_W, is_signed = true},
	.Exts_L   = {type = OP_TYPE_CAST, width = 4, ccr = ACC_R | ACC_W, is_signed = true},
	.Extu_W   = {type = OP_TYPE_CAST, width = 2, ccr = ACC_R | ACC_W},
	.Extu_L   = {type = OP_TYPE_CAST, width = 4, ccr = ACC_R | ACC_W},
	.Biand    = {type = OP_TYPE_AND, target = ACC_R, ccr = ACC_R | ACC_W},
	.Bist     = {type = OP_TYPE_MOV, ccr = ACC_R},
	.Bor      = {type = OP_TYPE_OR, target = ACC_R, ccr = ACC_R | ACC_W},
	.Bior     = {type = OP_TYPE_OR, target = ACC_R, ccr = ACC_R | ACC_W},
	.Bixor    = {type = OP_TYPE_XOR, target = ACC_R, ccr = ACC_R | ACC_W},
	.Bld      = {type = OP_TYPE_MOV, target = ACC_R, ccr = ACC_R | ACC_W},
	.Pop_W    = {type = OP_TYPE_POP, width = 2, target = ACC_W, ccr = ACC_R | ACC_W},
	.Push_W   = {type = OP_TYPE_PUSH, width = 2, target = ACC_R, ccr = ACC_R | ACC_W},
	.Pop_L    = {type = OP_TYPE_POP, width = 4, target = ACC_W, ccr = ACC_R | ACC_W},
	.Push_L   = {type = OP_TYPE_PUSH, width = 4, target = ACC_R, ccr = ACC_R | ACC_W},
	.Trapa    = {type = OP_TYPE_TRAP, target = ACC_R, ccr = ACC_R | ACC_W},
}

@(private = "file")
data_size :: proc "contextless" (id: H8300_Id) -> c.int {
	return c.int(max(PROPERTIES[id].width, 1))
}

@(private = "file")
return_size :: proc "contextless" (i: ^H8300_Instruction) -> c.int {
	return 4 if i.cpu == .H8300h else 2
}

@(private = "file")
stack_pointer :: proc "contextless" (i: ^H8300_Instruction) -> H8300_Register {
	return .Er7 if i.cpu == .H8300h else .R7
}

// Whether the operand is the target of a jump.
@(private = "file")
is_control :: proc "contextless" (id: H8300_Id) -> bool {
	return id >= .Bra && id <= .Ble || id == .Bsr || id == .Jsr || id == .Jmp
}

@(private = "file")
is_memory :: proc "contextless" (i: ^H8300_Instruction, operand: ^H8300_Operand) -> bool {
	#partial switch operand.kind {
	case .Absolute, .Indirect:
		return !is_control(i.id)
	case .Memory_Indirect, .Displacement, .Post_Increment, .Pre_Decrement:
		return true
	}
	return false
}

@(private = "file")
is_register :: proc "contextless" (operand: ^H8300_Operand) -> bool {
	#partial switch operand.kind {
	case .Register_8, .Register_16, .Register_32:
		return true
	}
	return false
}

@(private = "file")
memory_size :: proc "contextless" (i: ^H8300_Instruction, operand: ^H8300_Operand) -> c.int {
	return return_size(i) if operand.kind == .Memory_Indirect else data_size(i.id)
}

@(private = "file")
operand_access :: proc "contextless" (i: ^H8300_Instruction, index: int) -> c.uint {
	if is_control(i.id) || index + 1 < int(i.operand_count) {
		return ACC_R
	}
	access := PROPERTIES[i.id].target
	return access if access != 0 else ACC_R | ACC_W
}

@(private = "file")
find_register :: proc "contextless" (analysis: ^Analysis, name: cstring) -> ^regs.Item {
	return regs.rz_reg_get(analysis.reg, name, c.int(regs.Register_Type.Any))
}

@(private = "file")
value_of :: proc "contextless" (analysis: ^Analysis, i: ^H8300_Instruction, index: int) -> (value: Analysis_Value) {
	operand := &i.operands[index]
	value.access = operand_access(i, index)
	if operand.register != .Invalid {
		value.reg = find_register(analysis, h8300_register_names[operand.register])
	}
	if is_memory(i, operand) {
		value.type = .Mem
		value.memref = memory_size(i, operand)
		#partial switch operand.kind {
		case .Absolute, .Memory_Indirect:
			value.absolute = 1
			value.base = h8300_address(i, u64(operand.value))
		case .Displacement:
			value.delta = i64(operand.displacement)
		case .Pre_Decrement:
			value.delta = i64(-value.memref)
		}
		return
	}
	#partial switch operand.kind {
	case .Register_8, .Register_16, .Register_32, .Indirect:
		// JMP and JSR @Rn use Rn as the target, without a load
		value.type = .Reg
	case .Ccr:
		value.type = .Reg
		value.reg = find_register(analysis, "ccr")
	case .Immediate:
		value.type = .Imm
		value.imm = i64(operand.value)
	case .Absolute:
		value.type = .Imm
		value.imm = i64(h8300_address(i, u64(operand.value)))
	case .Relative:
		value.type = .Imm
		value.imm = i64(h8300_relative_target(i, operand))
	}
	return
}

// Each register is once in the list, with all of its accesses.
@(private = "file")
add_access :: proc "contextless" (op: ^Analysis_Op, value: ^Analysis_Value) {
	if value.type == .Reg {
		if value.reg == nil {
			return
		}
		for node := op.access.head; node != nil; node = node.next {
			existing := (^Analysis_Value)(node.val)
			if existing.type == .Reg && existing.reg == value.reg {
				existing.access |= value.access
				return
			}
		}
	}
	copy := rz_analysis_value_copy(value)
	if copy != nil && util.rz_list_append(op.access, copy) == nil {
		util.free(copy)
	}
}

@(private = "file")
add_register_access :: proc "contextless" (op: ^Analysis_Op, register: ^regs.Item, access: c.uint) {
	add_access(op, &{type = .Reg, reg = register, access = access})
}

// What the stack is used for without an operand.
@(private = "file")
add_stack_access :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, i: ^H8300_Instruction) {
	is_read := false
	size: c.int
	#partial switch i.id {
	case .Pop_W, .Pop_L:
		is_read = true
		size = data_size(i.id)
	case .Push_W, .Push_L:
		size = data_size(i.id)
	case .Rts:
		is_read = true
		size = return_size(i)
	case .Jsr, .Bsr:
		size = return_size(i)
	case .Rte:
		is_read = true
		size = 4
	case .Trapa:
		size = 4
	case:
		return
	}
	register := find_register(analysis, h8300_register_names[stack_pointer(i)])
	add_register_access(op, register, ACC_R | ACC_W)
	add_access(
		op,
		&{type = .Mem, access = ACC_R if is_read else ACC_W, reg = register, memref = size, delta = 0 if is_read else i64(-size)},
	)
}

// The count is dynamic. Describe the byte transfers and register updates rather
// than pretending that the instruction transfers a block with a fixed size.
@(private = "file")
add_block_move_access :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, i: ^H8300_Instruction) {
	is_extended := i.cpu == .H8300h
	source := find_register(analysis, "er5" if is_extended else "r5")
	target := find_register(analysis, "er6" if is_extended else "r6")
	add_register_access(op, find_register(analysis, "r4l" if i.id == .Eepmov_B else "r4"), ACC_R | ACC_W)
	add_register_access(op, source, ACC_R | ACC_W)
	add_register_access(op, target, ACC_R | ACC_W)
	add_access(op, &{type = .Mem, memref = 1, access = ACC_R, reg = source})
	add_access(op, &{type = .Mem, memref = 1, access = ACC_W, reg = target})
}

@(private = "file")
set_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, i: ^H8300_Instruction) {
	op.access = util.rz_list_newf(util.free)
	if op.access == nil {
		return
	}
	sources := 0
	for index in 0 ..< int(i.operand_count) {
		value := value_of(analysis, i, index)
		if value.access & ACC_W != 0 {
			op.dst = rz_analysis_value_copy(&value)
		} else {
			op.src[sources] = rz_analysis_value_copy(&value)
			sources += 1
		}
		add_access(op, &value)
		if value.type == .Mem && value.reg != nil {
			kind := i.operands[index].kind
			is_updated := kind == .Pre_Decrement || kind == .Post_Increment
			add_register_access(op, value.reg, ACC_R | ACC_W if is_updated else ACC_R)
		}
	}
	if access := PROPERTIES[i.id].ccr; access != 0 {
		add_register_access(op, find_register(analysis, "ccr"), access)
	}
	add_register_access(op, find_register(analysis, "pc"), ACC_R | ACC_W if is_control(i.id) else ACC_W)
	add_stack_access(analysis, op, i)
	if i.id == .Eepmov_B || i.id == .Eepmov_W {
		add_block_move_access(analysis, op, i)
	}
}

@(private = "file")
is_part_of_stack_pointer :: proc "contextless" (register: H8300_Register) -> bool {
	#partial switch register {
	case .Er7, .R7, .E7, .R7h, .R7l:
		return true
	}
	return false
}

// How much an instruction which is no PUSH, POP, call or return adds to the
// stack pointer. 0 if that is not known.
@(private = "file")
stack_pointer_change :: proc "contextless" (i: ^H8300_Instruction) -> (change: i64) {
	for &operand, index in i.operands[:i.operand_count] {
		if operand_access(i, index) & ACC_W != 0 && !is_memory(i, &operand) && is_part_of_stack_pointer(operand.register) {
			// Only arithmetic of the whole register with a constant has a known result
			first := &i.operands[0]
			if operand.register != stack_pointer(i) || i.operand_count != 2 || first.kind != .Immediate {
				return 0
			}
			amount := i64(i32(first.value)) if i.cpu == .H8300h else i64(i16(first.value))
			#partial switch i.id {
			case .Add_W, .Add_L, .Adds, .Inc_W, .Inc_L:
				change = amount
			case .Sub_W, .Sub_L, .Subs, .Dec_W, .Dec_L:
				change = -amount
			case:
				return 0
			}
		}
		if operand.register == stack_pointer(i) {
			#partial switch operand.kind {
			case .Pre_Decrement:
				change -= i64(data_size(i.id))
			case .Post_Increment:
				change += i64(data_size(i.id))
			}
		}
	}
	return
}

@(private = "file")
set_stack_effect :: proc "contextless" (op: ^Analysis_Op, i: ^H8300_Instruction) {
	change: i64
	#partial switch i.id {
	case .Jsr, .Bsr:
		// The callee balances the push of the return address. This is the effect
		// for the caller after the call, access and IL describe the push.
		op.stackop = .Nop
		return
	case .Rts:
		change = i64(return_size(i))
	case .Rte:
		change = 4
	case .Push_W, .Push_L:
		change = -i64(data_size(i.id))
	case .Pop_W, .Pop_L:
		if !is_part_of_stack_pointer(i.operands[0].register) {
			change = i64(data_size(i.id))
		}
	case:
		change = stack_pointer_change(i)
	}
	if change != 0 {
		op.stackop = .Inc
		op.stackptr = -change
	}
}

@(private = "file")
set_operand_fields :: proc "contextless" (op: ^Analysis_Op, i: ^H8300_Instruction) {
	for &operand, index in i.operands[:i.operand_count] {
		access := operand_access(i, index)
		if operand.kind == .Immediate && op.val == max(u64) {
			op.val = u64(operand.value)
		}
		if is_memory(i, &operand) {
			op.direction |= OP_DIR_READ if access & ACC_R != 0 else 0
			op.direction |= OP_DIR_WRITE if access & ACC_W != 0 else 0
			op.ptrsize = memory_size(i, &operand)
			op.refptr = op.ptrsize
			if operand.kind == .Absolute || operand.kind == .Memory_Indirect {
				op.ptr = i64(h8300_address(i, u64(operand.value)))
				continue
			}
			op.ireg = h8300_register_names[operand.register]
			op.disp = 0
			#partial switch operand.kind {
			case .Displacement:
				op.disp = u64(i64(operand.displacement))
			case .Pre_Decrement:
				op.disp = u64(i64(-op.refptr))
			}
		} else if is_register(&operand) && (access & ACC_W != 0 || op.type == OP_TYPE_CMP) {
			op.reg = h8300_register_names[operand.register]
		}
	}
}

@(private = "file")
set_control_flow :: proc "contextless" (op: ^Analysis_Op, i: ^H8300_Instruction) {
	target := &i.operands[0]
	next := h8300_address(i, i.pc + u64(i.size))
	#partial switch i.id {
	case .Bra:
		op.jump = h8300_relative_target(i, target)
		op.eob = true
	case .Bhi ..= .Ble:
		op.jump = h8300_relative_target(i, target)
		op.fail = next
		op.eob = true
	case .Bsr:
		op.jump = h8300_relative_target(i, target)
		op.fail = next
	case .Jsr, .Jmp:
		is_call := i.id == .Jsr
		#partial switch target.kind {
		case .Indirect:
			op.type = OP_TYPE_IRCALL if is_call else OP_TYPE_IRJMP
			op.ireg = h8300_register_names[target.register]
		case .Absolute:
			op.jump = h8300_address(i, u64(target.value))
		case .Memory_Indirect:
			op.type = OP_TYPE_ICALL if is_call else OP_TYPE_MJMP
			op.ptr = i64(target.value)
		}
		if is_call {
			op.fail = next
		} else {
			op.eob = true
		}
	}
}

@(private = "file")
set_metadata :: proc "contextless" (op: ^Analysis_Op, i: ^H8300_Instruction) {
	set_operand_fields(op, i)
	if op.type == OP_TYPE_MOV {
		switch op.direction {
		case OP_DIR_READ:
			op.type = OP_TYPE_LOAD
		case OP_DIR_WRITE:
			op.type = OP_TYPE_STORE
		}
	}
	if is_control(i.id) && i.id != .Brn {
		op.direction |= OP_DIR_EXEC
	}
	#partial switch i.id {
	case .Rts, .Rte:
		op.direction = OP_DIR_EXEC
		op.eob = true
	case .Push_W, .Push_L, .Pop_W, .Pop_L:
		op.direction = OP_DIR_WRITE if op.type == OP_TYPE_PUSH else OP_DIR_READ
		op.ptrsize = data_size(i.id)
		op.refptr = op.ptrsize
	case .Movfpe, .Movtpe:
		op.mmios[0] = u64(op.ptr)
		op.mmios_count = 1
	case .Eepmov_B, .Eepmov_W:
		op.direction = OP_DIR_READ | OP_DIR_WRITE
	}
	op.sign = PROPERTIES[i.id].is_signed
	set_stack_effect(op, i)
}

@(private = "file")
address_mode :: proc "contextless" (kind: H8300_Operand_Kind) -> cstring {
	#partial switch kind {
	case .Absolute:
		return "absolute"
	case .Memory_Indirect:
		return "memory_indirect"
	case .Displacement:
		return "displacement"
	case .Pre_Decrement:
		return "predecrement"
	case .Post_Increment:
		return "postincrement"
	}
	return "indirect"
}

// False if a register is not in the profile.
@(private = "file")
describe_operand :: proc "contextless" (data: ^util.Structured_Data, value: ^Analysis_Value, operand: ^H8300_Operand) -> bool {
	add_text :: util.rz_structured_data_map_add_string
	add_unsigned :: util.rz_structured_data_map_add_unsigned
	add_signed :: util.rz_structured_data_map_add_signed

	ACCESS_NAMES := [4]cstring{"", "r", "w", "rw"}
	add_text(data, "access", ACCESS_NAMES[value.access & 3])
	#partial switch value.type {
	case .Reg:
		if value.reg == nil {
			return false
		}
		add_text(data, "type", "reg")
		add_text(data, "value", value.reg.name)
	case .Imm:
		add_text(data, "type", "imm")
		add_unsigned(data, "value", u64(value.imm), true)
		if operand.kind == .Relative {
			add_signed(data, "disp", i64(operand.displacement))
		}
	case .Mem:
		add_text(data, "type", "mem")
		add_unsigned(data, "size", u64(value.memref), false)
		if value.absolute != 0 {
			add_unsigned(data, "address", value.base, true)
		} else if value.reg != nil {
			add_text(data, "base", value.reg.name)
			add_signed(data, "disp", value.delta)
		} else {
			return false
		}
		add_text(data, "address_mode", address_mode(operand.kind))
	}
	return true
}

@(private = "file")
describe :: proc "contextless" (analysis: ^Analysis, i: ^H8300_Instruction) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands") if opex != nil else nil
	is_complete := operands != nil
	for index in 0 ..< int(i.operand_count) {
		if !is_complete {
			break
		}
		value := value_of(analysis, i, index)
		data := util.rz_structured_data_array_add_map(operands)
		is_complete = data != nil && describe_operand(data, &value, &i.operands[index])
	}
	if !is_complete {
		util.rz_structured_data_free(root)
		return nil
	}
	return root
}

h8300_analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if op == nil {
		return 2
	}
	op.addr = address
	instruction, ok := h8300_decode(data[:max(length, 0)], address, analysis.cpu)
	op.size = c.int(instruction.size)
	if !ok {
		op.type = OP_TYPE_ILL
		return op.size
	}
	properties := &PROPERTIES[instruction.id]
	op.type = properties.type
	op.id = c.int(instruction.id)
	op.cond = properties.condition
	op.family = .Cpu
	set_control_flow(op, &instruction)
	set_metadata(op, &instruction)
	if mask & OP_MASK_OPEX != 0 {
		op.opex = describe(analysis, &instruction)
	}
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		h8300_print(&text, &instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	if mask & OP_MASK_VAL != 0 {
		set_values(analysis, op, &instruction)
	}
	if mask & OP_MASK_ESIL != 0 {
		h8300_append_esil(&op.esil, &instruction)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = h8300_lift(&instruction)
	}
	return op.size
}
