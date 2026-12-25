// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the branches and the changes of the register window of SPARC.
//
// The instruction after most branches is executed before the jump. Such a branch is
// kept in the state of the plugin until the instruction in its delay slot is lifted,
// which also gets the effects of the branch.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

// Most CPUs in QEMU have 8.
@(private = "file")
WINDOW_COUNT :: 8

@(rodata, private = "file")
LOCAL_REGISTERS := [8]cstring{"l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7"}

@(rodata, private = "file")
IN_REGISTERS := [8]cstring{"i0", "i1", "i2", "i3", "i4", "i5", "fp", "i7"}

@(rodata, private = "file")
OUT_REGISTERS := [8]cstring{"o0", "o1", "o2", "o3", "o4", "o5", "sp", "o7"}

@(private = "file")
Delayed_Branch :: struct {
	// Writes the target to the local variable EA
	set_target:  ^il.Effect,
	jump:        ^il.Effect,
	// nil if the branch is unconditional
	condition:   ^il.Pure,
	// The delay slot is not executed if the branch is not taken
	is_annulled: bool,
}

sparc_free_delayed_branch :: proc "c" (value: rawptr) {
	branch := cast(^Delayed_Branch)value
	if branch == nil {
		return
	}
	il.rz_il_op_pure_free(branch.condition)
	il.rz_il_op_effect_free(branch.jump)
	il.rz_il_op_effect_free(branch.set_target)
	util.free(branch)
}

@(private = "file")
delay_branch :: proc "contextless" (l: ^Sparc_Lifter, branch: Delayed_Branch) {
	stored := cast(^Delayed_Branch)util.malloc(size_of(Delayed_Branch))
	if stored == nil {
		il.rz_il_op_pure_free(branch.condition)
		il.rz_il_op_effect_free(branch.jump)
		il.rz_il_op_effect_free(branch.set_target)
		return
	}
	stored^ = branch
	// There is one already if the instruction in the delay slot was not lifted
	// after the last time.
	if !util.ht_up_update(l.delayed_branches, l.address + SPARC_INSTRUCTION_SIZE, stored) {
		sparc_free_delayed_branch(stored)
	}
}

// Delays a jump to a target which is known now.
@(private = "file")
delay_jump :: proc "contextless" (
	l: ^Sparc_Lifter,
	target: ^il.Pure,
	condition: ^il.Pure = nil,
	is_annulled := false,
) {
	set_target := il_setl("EA", sparc_unsigned(l, target))
	delay_branch(l, {set_target, il_jmp(il_varl("EA")), condition, is_annulled})
}

// Delays a jump to the value of tnpc, which the branch writes. Local variables don't
// exist any more in the delay slot.
@(private = "file")
delay_stored_jump :: proc "contextless" (l: ^Sparc_Lifter, target: ^il.Pure) -> ^il.Effect {
	delay_branch(l, {il_empty(), il_jmp(il_varg("tnpc")), nil, false})
	return il_setg("tnpc", sparc_unsigned(l, target))
}

// Adds the branch to the effect of the instruction in its delay slot. Returns the
// effect itself if it is not in a delay slot, or if it is nil.
sparc_finish_delayed_branch :: proc "contextless" (l: ^Sparc_Lifter, effect: ^il.Effect) -> ^il.Effect {
	branch := cast(^Delayed_Branch)util.ht_up_find(l.delayed_branches, l.address, nil)
	if branch == nil {
		return effect
	}
	defer util.ht_up_delete(l.delayed_branches, l.address)
	if effect == nil {
		return nil
	}
	slot := effect
	if slot.code == .Nop {
		// It would set the PC to the instruction after the delay slot until the jump
		// is executed, which can confuse the analysis. The jump is still executed on
		// the PC of the delay slot.
		il.rz_il_op_effect_free(slot)
		slot = il_empty()
	}
	set_target, jump, condition := branch.set_target, branch.jump, branch.condition
	branch.set_target, branch.jump, branch.condition = nil, nil, nil
	if condition == nil {
		return il_seq(set_target, slot, jump)
	}
	if branch.is_annulled {
		return il_branch(condition, il_seq(set_target, slot, jump), il_nop())
	}
	// The instruction in the delay slot can change the registers of the condition.
	return il_seq(
		il_seq(set_target, il_setl("cond", condition)),
		slot,
		il_branch(il_varl("cond"), jump, il_nop()),
	)
}

sparc_lift_branch :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	compares_register := l.id == cs.SPARC_INS_BR
	if l.op_count < (2 if compares_register else 1) {
		return nil
	}
	is_annulled := l.hint & cs.SPARC_HINT_A != 0
	if is_annulled {
		is_always := l.id == cs.SPARC_INS_B && sparc_condition(l.cc) == cs.SPARC_CC_ICC_A
		if is_always || l.id == cs.SPARC_INS_FB && l.cc == cs.SPARC_CC_FCC_A {
			return il_jmp(sparc_unsigned(l, sparc_operand(l, 0)))
		}
	}
	condition: ^il.Pure
	switch l.id {
	case cs.SPARC_INS_BR:
		condition = sparc_register_condition(l, 0)
	case cs.SPARC_INS_FB:
		condition = sparc_float_condition(l.cc, l.cc_field)
	case:
		condition = sparc_integer_condition(sparc_condition(l.cc), l.cc_field)
	}
	if condition == nil {
		return nil
	}
	target := sparc_unsigned(l, sparc_operand(l, 1 if compares_register else 0))
	delay_jump(l, target, condition, is_annulled)
	return il_nop()
}

sparc_lift_call :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 1 {
		return nil
	}
	delay_jump(l, sparc_operand(l, 0))
	return il_setg("o7", sparc_constant(l, l.address))
}

sparc_lift_jump_and_link :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	target := sparc_operand(l, 0)
	set_link := sparc_set_operand(l, 1, sparc_constant(l, l.address))
	link := l.operands[1].reg
	if link != cs.SPARC_REG_G0 && (link == l.operands[0].mem.base || link == l.operands[0].mem.index) {
		// The target has to be calculated before the link register is written.
		return il_seq(delay_stored_jump(l, target), set_link)
	}
	delay_jump(l, target)
	return set_link
}

// RETT is RETURN on V9. Traps are not modeled, so the underflow of the windows is not
// handled.
sparc_lift_return :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 1 {
		return nil
	}
	return il_seq(delay_stored_jump(l, sparc_operand(l, 0)), restore_window(l, il_empty(), il_empty()))
}

@(private = "file")
window_register :: #force_inline proc "contextless" (index: int) -> cstring {
	return LOCAL_REGISTERS[index] if index < 8 else IN_REGISTERS[index - 8]
}

@(private = "file")
WINDOW_REGISTERS :: 16

// Returns the address of a register in the memory of the windows.
@(private = "file")
window_address :: proc "contextless" (l: ^Sparc_Lifter, index: int) -> ^il.Pure {
	return il_add(il_varl("reg_window_base"), sparc_constant(l, u64(index) * u64(l.bits)))
}

@(private = "file")
set_window_base :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	size := sparc_constant(l, WINDOW_REGISTERS * u64(l.bits))
	return il_setl("reg_window_base", il_mul(il_varg("cwp"), size))
}

// SAVE increments the window pointer on V9 and decrements it on V8.
@(private = "file")
change_window :: proc "contextless" (l: ^Sparc_Lifter, increments: bool) -> ^il.Effect {
	calculate := il_add if increments else il_sub
	next := calculate(il_varg("cwp"), sparc_constant(l, 1))
	return il_setg("cwp", il_mod(next, sparc_constant(l, WINDOW_COUNT)))
}

@(private = "file")
append_effect :: #force_inline proc "contextless" (sequence: ^^il.Effect, effect: ^il.Effect) {
	sequence^ = effect if sequence^ == nil else il_seq(sequence^, effect)
}

@(private = "file")
restore_window :: proc "contextless" (l: ^Sparc_Lifter, before, after: ^il.Effect) -> ^il.Effect {
	copy_registers: ^il.Effect
	for out, i in OUT_REGISTERS {
		append_effect(&copy_registers, sparc_set(out, il_varg(IN_REGISTERS[i])))
	}
	load_registers := set_window_base(l)
	for i in 0 ..< WINDOW_REGISTERS {
		value := il_loadwi(SPARC_WINDOW_MEMORY, l.bits, window_address(l, i))
		append_effect(&load_registers, il_setg(window_register(i), value))
	}
	return il_seq(before, change_window(l, l.bits == 32), copy_registers, load_registers, after)
}

// SAVE and RESTORE also add their operands. The operands are of the old window and
// the destination is of the new one.
sparc_lift_window_change :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	a := sparc_unsigned(l, sparc_operand(l, 0))
	b := sparc_unsigned(l, sparc_operand(l, 1))
	add := il_setl("add_result", il_add(a, b))
	set_result := sparc_set_operand(l, 2, il_varl("add_result"))
	if l.id == cs.SPARC_INS_RESTORE {
		return restore_window(l, add, set_result)
	}
	store_registers := set_window_base(l)
	for i in 0 ..< WINDOW_REGISTERS {
		store := il_storewi(SPARC_WINDOW_MEMORY, window_address(l, i), il_varg(window_register(i)))
		append_effect(&store_registers, store)
	}
	copy_registers: ^il.Effect
	for name, i in IN_REGISTERS {
		append_effect(&copy_registers, il_setg(name, il_varg(OUT_REGISTERS[i])))
	}
	clear_registers: ^il.Effect
	for name in LOCAL_REGISTERS {
		append_effect(&clear_registers, il_setg(name, sparc_constant(l, 0)))
	}
	for name in OUT_REGISTERS {
		append_effect(&clear_registers, il_setg(name, sparc_constant(l, 0)))
	}
	return il_seq(add, store_registers, change_window(l, l.bits == 64), copy_registers, clear_registers, set_result)
}
