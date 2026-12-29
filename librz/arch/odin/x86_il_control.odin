// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The branches, calls and interrupts, and the instructions which use the stack,
// in the RzIL of x86.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

// The condition of a conditional jump or move.
x86_il_condition :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Pure {
	is_less :: proc "contextless" () -> ^il.Pure {
		return il_xor(il_varg("sf"), il_varg("of"))
	}
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_JO, zydis.ZYDIS_MNEMONIC_CMOVO:
		return il_varg("of")
	case zydis.ZYDIS_MNEMONIC_JNO, zydis.ZYDIS_MNEMONIC_CMOVNO:
		return il_inv(il_varg("of"))
	case zydis.ZYDIS_MNEMONIC_JB, zydis.ZYDIS_MNEMONIC_CMOVB:
		return il_varg("cf")
	case zydis.ZYDIS_MNEMONIC_JNB, zydis.ZYDIS_MNEMONIC_CMOVNB:
		return il_inv(il_varg("cf"))
	case zydis.ZYDIS_MNEMONIC_JZ, zydis.ZYDIS_MNEMONIC_CMOVZ:
		return il_varg("zf")
	case zydis.ZYDIS_MNEMONIC_JNZ, zydis.ZYDIS_MNEMONIC_CMOVNZ:
		return il_inv(il_varg("zf"))
	case zydis.ZYDIS_MNEMONIC_JBE, zydis.ZYDIS_MNEMONIC_CMOVBE:
		return il_or(il_varg("cf"), il_varg("zf"))
	case zydis.ZYDIS_MNEMONIC_JNBE, zydis.ZYDIS_MNEMONIC_CMOVNBE:
		return il_and(il_inv(il_varg("cf")), il_inv(il_varg("zf")))
	case zydis.ZYDIS_MNEMONIC_JS, zydis.ZYDIS_MNEMONIC_CMOVS:
		return il_varg("sf")
	case zydis.ZYDIS_MNEMONIC_JNS, zydis.ZYDIS_MNEMONIC_CMOVNS:
		return il_inv(il_varg("sf"))
	case zydis.ZYDIS_MNEMONIC_JP, zydis.ZYDIS_MNEMONIC_CMOVP:
		return il_varg("pf")
	case zydis.ZYDIS_MNEMONIC_JNP, zydis.ZYDIS_MNEMONIC_CMOVNP:
		return il_inv(il_varg("pf"))
	case zydis.ZYDIS_MNEMONIC_JL, zydis.ZYDIS_MNEMONIC_CMOVL:
		return is_less()
	case zydis.ZYDIS_MNEMONIC_JNL, zydis.ZYDIS_MNEMONIC_CMOVNL:
		return il_inv(is_less())
	case zydis.ZYDIS_MNEMONIC_JLE, zydis.ZYDIS_MNEMONIC_CMOVLE:
		return il_or(il_varg("zf"), is_less())
	case zydis.ZYDIS_MNEMONIC_JNLE, zydis.ZYDIS_MNEMONIC_CMOVNLE:
		return il_and(il_inv(il_varg("zf")), il_inv(is_less()))
	case zydis.ZYDIS_MNEMONIC_JCXZ:
		return il_is_zero(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_CX))
	case zydis.ZYDIS_MNEMONIC_JECXZ:
		return il_is_zero(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_ECX))
	case zydis.ZYDIS_MNEMONIC_JRCXZ:
		return il_is_zero(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_RCX))
	}
	util.warn_if_reached()
	return nil
}

@(private = "file")
operand_size :: proc "contextless" (lift: ^X86_Il_Lift) -> u32 {
	return u32(lift.structure.operand_width) / BITS_PER_BYTE
}

@(private = "file")
is_far :: proc "contextless" (lift: ^X86_Il_Lift) -> bool {
	return lift.structure.meta.branch_type == zydis.ZYDIS_BRANCH_TYPE_FAR
}

@(private = "file")
is_immediate :: proc "contextless" (lift: ^X86_Il_Lift) -> bool {
	return lift.operands[0].type == zydis.ZYDIS_OPERAND_TYPE_IMMEDIATE
}

// Zero extend a value of `size` bytes to the bitness.
@(private = "file")
extend_to_address :: proc "contextless" (lift: ^X86_Il_Lift, value: ^il.Pure, size: u32) -> ^il.Pure {
	return value if size * BITS_PER_BYTE == lift.bits else il_unsigned(lift.bits, value)
}

// Jump to the relative operand.
@(private = "file")
jump_to_operand :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	target := x86_il_get_immediate(lift, 0)
	if lift.bits != 64 && lift.structure.operand_width == 16 {
		target &= 0xffff
	}
	return il_jmp(il_un(lift.bits, target))
}

// The value of the stack pointer. The variable of the bitness is used for the
// names of the registers with 64 bits.
@(private = "file")
stack_pointer :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Pure {
	return x86_il_get_register(lift, zydis.ZYDIS_REGISTER_RSP)
}

@(private = "file")
set_stack_pointer :: proc "contextless" (lift: ^X86_Il_Lift, value: ^il.Pure) -> ^il.Effect {
	return x86_il_set_register(lift, zydis.ZYDIS_REGISTER_RSP, value)
}

// The frame pointer in the operand size.
@(private = "file")
frame_register :: proc "contextless" (lift: ^X86_Il_Lift) -> zydis.ZydisRegister {
	switch lift.structure.operand_width {
	case 16:
		return zydis.ZYDIS_REGISTER_BP
	case 32:
		return zydis.ZYDIS_REGISTER_EBP
	}
	return zydis.ZYDIS_REGISTER_RBP
}

// Push a value of `size` bytes.
@(private = "file")
push :: proc "contextless" (lift: ^X86_Il_Lift, value: ^il.Pure, size: u32) -> ^il.Effect {
	address := x86_il_add_segment_base(lift, il_varl("final"), zydis.ZYDIS_REGISTER_SS)
	return il_seq(
		il_setl("final", il_sub(stack_pointer(lift), il_un(lift.bits, u64(size)))),
		il_storew(address, il_unsigned(size * BITS_PER_BYTE, value)),
		set_stack_pointer(lift, il_varl("final")),
	)
}

// The value of `size` bytes at the top of the stack, and the effect which
// removes it.
@(private = "file")
pop :: proc "contextless" (lift: ^X86_Il_Lift, size: u32) -> (value: ^il.Pure, remove: ^il.Effect) {
	top := zydis.ZydisDecodedOperandMem {
		segment = zydis.ZYDIS_REGISTER_SS,
		base    = zydis.ZYDIS_REGISTER_RSP,
	}
	value = il_loadw(size * BITS_PER_BYTE, x86_il_get_address(lift, &top))
	remove = set_stack_pointer(lift, il_add(stack_pointer(lift), il_un(lift.bits, u64(size))))
	return
}

// Continue at the address in the local variables _selector and _offset. The
// program counter is a linear address, so in real mode it includes the base of
// the segment.
@(private = "file")
far_jump :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	target := il_varl("_offset")
	if lift.bits == 16 {
		target = il_add(target, il_shiftl0(il_varl("_selector"), il_u8(4)))
	}
	return il_seq(x86_il_set_register(lift, zydis.ZYDIS_REGISTER_CS, il_varl("_selector")), il_jmp(target))
}

// Jump or call to a different code segment, whose address is an operand or in
// the memory. Task switches, gates, exceptions and the shadow stack are not
// implemented.
@(private = "file")
far_branch :: proc "contextless" (lift: ^X86_Il_Lift, is_call: bool) -> ^il.Effect {
	operand := &lift.operands[0]
	width := u32(lift.structure.operand_width)
	size := operand_size(lift)
	offset, selector: ^il.Pure
	if operand.type == zydis.ZYDIS_OPERAND_TYPE_POINTER {
		offset = il_un(width, u64(operand.ptr.offset))
		selector = il_un(16, u64(operand.ptr.segment))
	} else {
		offset = il_loadw(width, x86_il_get_address(lift, &operand.mem))
		selector = il_loadw(16, il_add(x86_il_get_address(lift, &operand.mem), il_un(lift.bits, u64(size))))
	}
	effect := il_seq(il_setl("_offset", il_unsigned(lift.bits, offset)), il_setl("_selector", selector))
	if is_call {
		effect = il_seq(
			effect,
			push(lift, x86_il_get_register(lift, zydis.ZYDIS_REGISTER_CS), size),
			push(lift, il_un(lift.bits, lift.pc), size),
		)
	}
	return il_seq(effect, far_jump(lift))
}

// Branches

// Jcc, JCXZ, JECXZ, JRCXZ
x86_il_jump_conditional :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_branch(x86_il_condition(lift), jump_to_operand(lift), il_nop())
}

x86_il_jump :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	if is_far(lift) {
		return far_branch(lift, is_call = false)
	}
	if is_immediate(lift) {
		return jump_to_operand(lift)
	}
	return il_jmp(extend_to_address(lift, x86_il_get_operand(lift, 0), u32(lift.operands[0].size)))
}

x86_il_call :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	if is_far(lift) {
		return far_branch(lift, is_call = true)
	}
	push_return_address := push(lift, il_un(lift.bits, lift.pc), operand_size(lift))
	if is_immediate(lift) {
		return il_seq(push_return_address, jump_to_operand(lift))
	}
	// The target can depend on the stack pointer.
	target := extend_to_address(lift, x86_il_get_operand(lift, 0), u32(lift.operands[0].size))
	return il_seq(il_setl("_target", target), push_return_address, il_jmp(il_varl("_target")))
}

// RET, also the far one. The operand is the size of the arguments, which are
// removed from the stack.
x86_il_return :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	size := operand_size(lift)
	target: cstring = "_offset" if is_far(lift) else "tgt"
	value, remove := pop(lift, size)
	effect := il_seq(il_setl(target, extend_to_address(lift, value, size)), remove)
	if is_far(lift) {
		selector, remove_selector := pop(lift, size)
		effect = il_seq(effect, il_setl("_selector", il_unsigned(16, selector)), remove_selector)
	}
	if lift.structure.operand_count_visible == 1 {
		arguments := il_un(lift.bits, x86_il_get_immediate(lift, 0))
		effect = il_seq(effect, set_stack_pointer(lift, il_add(stack_pointer(lift), arguments)))
	}
	return il_seq(effect, far_jump(lift) if is_far(lift) else il_jmp(il_varl(target)))
}

// IRET, IRETD, IRETQ. The stack pointer and its segment are on the stack too in 64 bit mode,
// and in protected mode if the privilege level changes. The nested tasks (NT) and the virtual
// 8086 mode (VM) are not implemented.
x86_il_return_from_interrupt :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	size := operand_size(lift)
	offset, remove_offset := pop(lift, size)
	selector, remove_selector := pop(lift, size)
	flags, remove_flags := pop(lift, size)
	effect := il_seq(
		il_setl("_offset", extend_to_address(lift, offset, size)),
		remove_offset,
		il_setl("_selector", il_unsigned(16, selector)),
		remove_selector,
		il_setl("_new_flags", flags),
		remove_flags,
	)
	if lift.bits != 16 {
		pointer, remove_pointer := pop(lift, size)
		segment, remove_segment := pop(lift, size)
		il.rz_il_op_effect_free(remove_segment)
		set_stack := il_seq(
			il_setl("_sp", extend_to_address(lift, pointer, size)),
			remove_pointer,
			il_setl("_ss", il_unsigned(16, segment)),
			set_stack_pointer(lift, il_varl("_sp")),
			x86_il_set_register(lift, zydis.ZYDIS_REGISTER_SS, il_varl("_ss")),
		)
		if lift.bits == 32 {
			// The privilege level is in the lowest two bits of the selector. CS is never 0 in
			// this mode, so the current level is not known then and assumed to stay the same.
			new_level := il_logand(il_varl("_selector"), il_un(16, 3))
			level := il_logand(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_CS), il_un(16, 3))
			is_known := il_non_zero(x86_il_get_register(lift, zydis.ZYDIS_REGISTER_CS))
			set_stack = il_branch(il_and(is_known, il_ugt(new_level, level)), set_stack, il_nop())
		}
		effect = il_seq(effect, set_stack)
	}
	return il_seq(effect, x86_il_set_flags(il_varl("_new_flags"), size * BITS_PER_BYTE), far_jump(lift))
}

// LOOP, LOOPE, LOOPNE: decrement the counter of the address size, and jump if it
// is not zero.
x86_il_loop :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	count := x86_il_count_register(lift)
	decremented := il_sub(x86_il_get_register(lift, count), il_un(u32(lift.structure.address_width), 1))
	again := il_non_zero(x86_il_get_register(lift, count))
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_LOOPE:
		again = il_and(again, il_varg("zf"))
	case zydis.ZYDIS_MNEMONIC_LOOPNE:
		again = il_and(again, il_inv(il_varg("zf")))
	}
	return il_seq(
		x86_il_set_register(lift, count, decremented),
		il_branch(again, jump_to_operand(lift), il_nop()),
	)
}

// Interrupts and ports, which are left to the labels of the configuration

x86_il_halt :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_goto("halt")
}

x86_il_interrupt :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_goto("int")
}

// INTO
x86_il_interrupt_on_overflow :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_branch(il_varg("of"), il_goto("int"), il_nop())
}

// IN, OUT
x86_il_access_port :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return il_goto("port")
}

// BOUND: interrupt if an index is out of bounds.
x86_il_check_bounds :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := x86_il_get_width(lift, 0)
	memory := &lift.operands[1].mem
	upper := il_add(x86_il_get_address(lift, memory), il_un(lift.bits, u64(lift.operands[0].size)))
	is_outside := il_or(il_slt(il_varl("_index"), il_varl("_lower")), il_sgt(il_varl("_index"), il_varl("_upper")))
	return il_seq(
		il_setl("_index", x86_il_get_operand(lift, 0)),
		il_setl("_lower", il_loadw(width, x86_il_get_address(lift, memory))),
		il_setl("_upper", il_loadw(width, upper)),
		il_branch(is_outside, il_goto("int"), il_nop()),
	)
}

// Stack

x86_il_push :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width := u32(lift.structure.operand_width)
	value: ^il.Pure
	if is_immediate(lift) {
		value = il_sn(width, i64(x86_il_get_immediate(lift, 0)))
	} else {
		value = x86_il_get_operand(lift, 0)
	}
	return push(lift, value, operand_size(lift))
}

x86_il_pop :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	size := operand_size(lift)
	top, remove := pop(lift, size)
	value := il_varl("_val")
	if u32(lift.operands[0].size) < size {
		// A selector in a larger slot
		value = il_unsigned(x86_il_get_width(lift, 0), value)
	}
	// The stack pointer is incremented before it is used as the destination or for
	// its address.
	return il_seq(il_setl("_val", top), remove, x86_il_set_operand(lift, 0, value))
}

// Size of the flags register of PUSHF, PUSHFD, PUSHFQ, POPF, POPFD and POPFQ in
// bytes.
@(private = "file")
flags_size :: proc "contextless" (lift: ^X86_Il_Lift) -> u32 {
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_PUSHF, zydis.ZYDIS_MNEMONIC_POPF:
		return 2
	case zydis.ZYDIS_MNEMONIC_PUSHFD, zydis.ZYDIS_MNEMONIC_POPFD:
		return 4
	}
	return 8
}

x86_il_push_flags :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	size := flags_size(lift)
	return push(lift, x86_il_get_flags(size * BITS_PER_BYTE), size)
}

x86_il_pop_flags :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	size := flags_size(lift)
	value, remove := pop(lift, size)
	return il_seq(x86_il_set_flags(value, size * BITS_PER_BYTE), remove)
}

// PUSHA, PUSHAD: the general registers in the order of their numbers, with the
// stack pointer before the instruction.
x86_il_push_all :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	STACK_POINTER_NUMBER :: 4
	size := operand_size(lift)
	class: zydis.ZydisRegisterClass = zydis.ZYDIS_REGCLASS_GPR32 if size == 4 else zydis.ZYDIS_REGCLASS_GPR16
	register :: proc "contextless" (lift: ^X86_Il_Lift, class: zydis.ZydisRegisterClass, number: u8) -> ^il.Pure {
		return x86_il_get_register(lift, zydis.ZydisRegisterEncode(class, number))
	}
	effect := il_setl("_sp", register(lift, class, STACK_POINTER_NUMBER))
	for number in u8(0) ..< 8 {
		value := il_varl("_sp") if number == STACK_POINTER_NUMBER else register(lift, class, number)
		effect = il_seq(effect, push(lift, value, size))
	}
	return effect
}

// POPA, POPAD: the general registers in the opposite order. The value of the stack pointer on
// the stack is ignored.
x86_il_pop_all :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	STACK_POINTER_NUMBER :: 4
	size := operand_size(lift)
	class: zydis.ZydisRegisterClass = zydis.ZYDIS_REGCLASS_GPR32 if size == 4 else zydis.ZYDIS_REGCLASS_GPR16
	effect: ^il.Effect
	#reverse for number in ([8]u8{0, 1, 2, 3, 4, 5, 6, 7}) {
		value, set := pop(lift, size)
		if number == STACK_POINTER_NUMBER {
			il.rz_il_op_pure_free(value)
		} else {
			set = il_seq(x86_il_set_register(lift, zydis.ZydisRegisterEncode(class, number), value), set)
		}
		effect = il_seq(effect, set) if effect != nil else set
	}
	return effect
}

x86_il_enter :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	size := operand_size(lift)
	frame := frame_register(lift)
	allocated := lift.operands[0].imm.value.u & 0xffff
	nesting_level := lift.operands[1].imm.value.u % 32

	outer_frame := x86_il_get_register(lift, zydis.ZYDIS_REGISTER_RBP)
	pointer := x86_il_add_segment_base(lift, x86_il_get_register(lift, zydis.ZYDIS_REGISTER_RBP), zydis.ZYDIS_REGISTER_SS)
	copy_pointer := il_seq(
		x86_il_set_register(lift, zydis.ZYDIS_REGISTER_RBP, il_sub(outer_frame, il_un(lift.bits, u64(size)))),
		push(lift, il_loadw(size * BITS_PER_BYTE, pointer), size),
		il_setl("_itr", il_add(il_varl("_itr"), il_u8(1))),
	)
	copy_pointers := il_seq(
		il_setl("_itr", il_u8(1)),
		il_repeat(il_ult(il_varl("_itr"), il_varl("_nest_lvl")), copy_pointer),
	)
	return il_seq(
		il_setl("_alloc_sz", il_un(lift.bits, allocated)),
		il_setl("_nest_lvl", il_u8(nesting_level)),
		push(lift, x86_il_get_register(lift, frame), size),
		il_setl("_frame_tmp", stack_pointer(lift)),
		il_branch(
			il_is_zero(il_varl("_nest_lvl")),
			il_nop(),
			il_seq(copy_pointers, push(lift, il_varl("_frame_tmp"), size)),
		),
		x86_il_set_register(lift, frame, il_unsigned(size * BITS_PER_BYTE, il_varl("_frame_tmp"))),
		set_stack_pointer(lift, il_sub(stack_pointer(lift), il_varl("_alloc_sz"))),
	)
}

x86_il_leave :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	value, remove := pop(lift, operand_size(lift))
	return il_seq(
		set_stack_pointer(lift, x86_il_get_register(lift, zydis.ZYDIS_REGISTER_RBP)),
		il_setl("_bp", value),
		remove,
		x86_il_set_register(lift, frame_register(lift), il_varl("_bp")),
	)
}
