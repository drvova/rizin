// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the 32 bit ARM: loads, stores and branches
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

// Loads

// Returns the word that a load of one register gives. Owns the address.
@(private = "file")
load_value :: proc "contextless" (id: u32, address: ^il.Pure) -> ^il.Pure {
	switch id {
	case cs.ARM_INS_LDRB, cs.ARM_INS_LDRBT, cs.ARM_INS_LDAB, cs.ARM_INS_LDAEXB:
		return il_unsigned(32, il_load(address))
	case cs.ARM_INS_LDRH, cs.ARM_INS_LDRHT, cs.ARM_INS_LDAH, cs.ARM_INS_LDAEXH:
		return il_unsigned(32, il_loadw(16, address))
	case cs.ARM_INS_LDRSB, cs.ARM_INS_LDRSBT:
		return il_signed(32, il_load(address))
	case cs.ARM_INS_LDRSH, cs.ARM_INS_LDRSHT:
		return il_signed(32, il_loadw(16, address))
	}
	return il_loadw(32, address) // ldr, ldrt, ldrex, lda, ldaex
}

// Loads of one register, and ldrd, ldrexd of two
armil32_lift_load :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	is_double := i.raw.id == cs.ARM_INS_LDRD || i.raw.id == cs.ARM_INS_LDREXD
	to_pc := !is_double && armil32_is_pc(i, 0)
	n := 2 if is_double else 1
	if !armil32_is_memory(i, n) || !(armil32_is_target(i, 0) || to_pc) || (is_double && !armil32_is_target(i, 1)) {
		return nil
	}
	base, index := i.operands[n].mem.base, i.operands[n].mem.index
	has_writeback := i.raw.detail.writeback
	if has_writeback && !armil32_is_writable(base) {
		// 'ldrb r0, [pc, 0x104]!' (0401ffe5) for example is unpredictable
		return nil
	}
	address := armil32_load_address(i, n)
	if address == nil {
		return nil
	}
	// The writeback is before or after the load
	before, after: ^il.Effect
	if has_writeback {
		writeback := armil32_write_register(base, address)
		address = armil32_read_register(base)
		if !i.post_index {
			before = writeback
		} else if !is_double && index == armil32_register(i, 0) {
			// The load overwrites the offset, so the base must be written before it
			before = il_seq(il_setl("base", address), writeback)
			address = il_varl("base")
		} else {
			after = writeback
		}
	}

	load: ^il.Effect
	if is_double {
		low := il_loadw(32, address)
		high := il_loadw(32, il_add(il_dup(address), il_u32(4)))
		first := armil32_register(i, 0)
		if !has_writeback && (first == base || first == index) {
			// The first register is a part of the address of the second one
			load = il_seq(il_setl("low", low), armil32_write(i, 1, high), armil32_write(i, 0, il_varl("low")))
		} else {
			load = il_seq(armil32_write(i, 0, low), armil32_write(i, 1, high))
		}
	} else {
		value := load_value(i.raw.id, address)
		if to_pc && after != nil {
			// The jump must be the last one
			return il_seq(il_setl("tgt", value), after, armil32_jump(il_varl("tgt")))
		}
		load = armil32_jump(value) if to_pc else armil32_write(i, 0, value)
	}
	if before != nil {
		return il_seq(before, load)
	}
	return il_seq(load, after) if after != nil else load
}

// Stores

// Stores the register operand n, and the one after it if the instruction stores
// a doubleword. Owns the address.
@(private = "file")
store :: proc "contextless" (i: ^Armil32_Instruction, address: ^il.Pure, n: int) -> ^il.Effect {
	switch i.raw.id {
	case cs.ARM_INS_STRD, cs.ARM_INS_STREXD, cs.ARM_INS_STLEXD:
		values, ok := armil32_operands(i, n, 2)
		if !ok {
			break
		}
		return il_seq(il_storew(address, values[0]), il_storew(il_add(il_dup(address), il_u32(4)), values[1]))
	case:
		value := armil32_operand(i, n)
		if value == nil {
			break
		}
		switch i.raw.id {
		case cs.ARM_INS_STRB, cs.ARM_INS_STRBT, cs.ARM_INS_STLB, cs.ARM_INS_STREXB, cs.ARM_INS_STLEXB:
			return il_store(address, il_unsigned(8, value))
		case cs.ARM_INS_STRH, cs.ARM_INS_STRHT, cs.ARM_INS_STLH, cs.ARM_INS_STREXH, cs.ARM_INS_STLEXH:
			return il_storew(address, il_unsigned(16, value))
		}
		return il_storew(address, value)
	}
	il.rz_il_op_pure_free(address)
	return nil
}

// Stores of one register, and strd of two
armil32_lift_store :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	n := 2 if i.raw.id == cs.ARM_INS_STRD else 1
	if !armil32_is_register(i, 0) || !armil32_is_memory(i, n) {
		return nil
	}
	base := i.operands[n].mem.base
	has_writeback := i.raw.detail.writeback
	if has_writeback && !armil32_is_writable(base) {
		return nil
	}
	address := armil32_operand(i, n)
	if address == nil {
		return nil
	}
	if !has_writeback {
		return store(i, address, 0)
	}
	effect := store(i, armil32_read_register(base), 0)
	if effect == nil {
		il.rz_il_op_pure_free(address)
		return nil
	}
	writeback := armil32_write_register(base, address)
	return il_seq(effect, writeback) if i.post_index else il_seq(writeback, effect)
}

// strex, stlex, ... The IL has no exclusive access, so they always succeed.
armil32_lift_store_exclusive :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	n := 3 if i.raw.id == cs.ARM_INS_STREXD || i.raw.id == cs.ARM_INS_STLEXD else 2
	if !armil32_is_target(i, 0) || !armil32_is_memory(i, n) {
		return nil
	}
	address := armil32_operand(i, n)
	if address == nil {
		return nil
	}
	effect := store(i, address, 1)
	if effect == nil {
		return nil
	}
	return il_seq(effect, armil32_write(i, 0, il_u32(0)))
}

// Loads and stores of register lists

@(private = "file")
Register_List :: struct {
	// The registers are the operands from first on
	first, count:   int,
	base:           cs.arm_reg,
	has_writeback:  bool,
	decrements:     bool,
	// If the address changes before each access, not after it
	is_before:      bool,
	// In bytes
	register_size:  u32,
	// If it is of the User mode registers or an exception return: {r0, pc}^
	has_caret:      bool,
}

// Returns nothing if the base is not a register.
@(private = "file")
register_list :: proc "contextless" (i: ^Armil32_Instruction) -> (list: Register_List, ok: bool) {
	list.base = cs.ARM_REG_SP
	list.has_writeback = true
	list.first = 1
	is_pop := false
	switch i.raw.alias_id {
	case cs.ARM_INS_ALIAS_PUSH, cs.ARM_INS_ALIAS_VPUSH:
	case cs.ARM_INS_ALIAS_POP, cs.ARM_INS_ALIAS_VPOP:
		is_pop = true
	case:
		if i.raw.id == cs.ARM_INS_PUSH || i.raw.id == cs.ARM_INS_POP {
			// The ones of Thumb with 16 bits, which are not aliases
			list.first = 0
			break
		}
		if !armil32_is_register(i, 0) {
			return
		}
		list.base = armil32_register(i, 0)
		list.has_writeback = i.raw.detail.writeback
	}
	switch i.raw.id {
	case cs.ARM_INS_STMDB, cs.ARM_INS_VSTMDB, cs.ARM_INS_LDMDB, cs.ARM_INS_VLDMDB, cs.ARM_INS_PUSH:
		list.decrements, list.is_before = true, true
	case cs.ARM_INS_STMDA, cs.ARM_INS_LDMDA:
		list.decrements = true
	case cs.ARM_INS_STMIB, cs.ARM_INS_LDMIB:
		list.is_before = true
	}
	list.is_before &= !is_pop
	list.count = int(i.op_count) - list.first
	list.register_size = armil32_register_bits(armil32_register(i, list.first)) / 8
	list.has_caret = armil32_has_text(i, "^")
	return list, true
}

// Returns the address of register n of the list, or behind the last one with
// the count as n. Owns the base.
@(private = "file")
list_address :: proc "contextless" (list: Register_List, base: ^il.Pure, n: int) -> ^il.Pure {
	if list.decrements {
		return il_sub(base, il_u32(u64(u32(list.count - n - (0 if list.is_before else 1)) * list.register_size)))
	}
	return il_add(base, il_u32(u64(u32(n + (1 if list.is_before else 0)) * list.register_size)))
}

// Returns the base after the access, which it owns.
@(private = "file")
list_end :: proc "contextless" (list: Register_List, base: ^il.Pure) -> ^il.Pure {
	size := il_u32(u64(u32(list.count) * list.register_size))
	return il_sub(base, size) if list.decrements else il_add(base, size)
}

@(private = "file")
is_banked :: proc "contextless" (reg: cs.arm_reg) -> bool {
	return reg == cs.ARM_REG_SP || reg == cs.ARM_REG_LR
}

// Puts an effect before others, which can be nil.
@(private = "file")
prepend :: proc "contextless" (effect, rest: ^il.Effect) -> ^il.Effect {
	return il_seq(effect, rest) if rest != nil else effect
}

// stm, stmda, stmdb, stmib, push, vstmia, vstmdb, vpush
armil32_lift_store_multiple :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	list, ok := register_list(i)
	if !ok {
		return nil
	}
	if list.count == 0 {
		return il_nop()
	}
	if !armil32_is_writable(list.base) {
		return nil
	}
	for n in list.first ..< int(i.op_count) {
		// "stm r0, {sp, lr}^" stores the registers of the User mode, which the IL does not have
		is_known := armil32_is_target(i, n) || armil32_is_pc(i, n)
		if !is_known || (list.has_caret && is_banked(armil32_register(i, n))) {
			return nil
		}
	}
	effect: ^il.Effect
	if list.has_writeback {
		effect = armil32_write_register(list.base, list_end(list, armil32_read_register(list.base)))
	}
	#reverse for _, n in i.operands[list.first:i.op_count] {
		address := list_address(list, armil32_read_register(list.base), n)
		effect = prepend(il_storew(address, read_operand(i, list.first + n)), effect)
	}
	return effect
}

// Returns the value of a register operand, which has no shift.
@(private = "file")
read_operand :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> ^il.Pure {
	return armil32_read_any(i, armil32_register(i, n))
}

// ldm, ldmda, ldmdb, ldmib, pop, vldmia, vldmdb, vpop
armil32_lift_load_multiple :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	list, ok := register_list(i)
	if !ok {
		return nil
	}
	if list.count == 0 {
		return il_nop()
	}
	to_pc, to_banked: bool
	for n in list.first ..< int(i.op_count) {
		if armil32_is_pc(i, n) {
			to_pc = true
		} else if !armil32_is_target(i, n) {
			return nil
		}
		to_banked |= is_banked(armil32_register(i, n))
	}
	// "ldm sp!, {r0, pc}^" is an exception return, without the PC the registers are the ones of the User mode
	returns := list.has_caret && to_pc
	if (returns && i.mclass) || (list.has_caret && !to_pc && to_banked) || !armil32_is_writable(list.base) {
		return nil
	}
	effect: ^il.Effect
	if to_pc {
		// The jump must be the last one
		effect = armil32_jump(il_varl("tgt"))
	}
	if returns {
		effect = il_seq(armil32_set_psr(il_varg("spsr"), {.Flags, .Status}), effect)
	}
	if list.has_writeback {
		effect = prepend(armil32_write_register(list.base, list_end(list, il_varl("base"))), effect)
	}
	#reverse for _, n in i.operands[list.first:i.op_count] {
		value := il_loadw(list.register_size * 8, list_address(list, il_varl("base"), n))
		operand := list.first + n
		load := il_setl("tgt", value) if armil32_is_pc(i, operand) else armil32_write(i, operand, value)
		effect = prepend(load, effect)
	}
	return il_seq(il_setl("base", armil32_read_register(list.base)), effect)
}

// Branches

// b
armil32_lift_branch :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	target := armil32_operand(i, 0)
	return il_jmp(target) if target != nil else nil
}

// bx, bxj
armil32_lift_branch_exchange :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	target := armil32_operand(i, 0)
	return armil32_jump(target) if target != nil else nil
}

// bl, blx
armil32_lift_branch_link :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	target := armil32_operand(i, 0)
	if target == nil {
		return nil
	}
	next := (u32(i.raw.address) + u32(i.raw.size)) &~ 1
	link := il_setg("lr", il_u32(u64(next | (1 if i.thumb else 0))))
	if !armil32_is_register(i, 0) {
		return il_seq(link, il_jmp(target))
	}
	if armil32_register(i, 0) == cs.ARM_REG_LR {
		// "blx lr" branches to lr from before the link
		return il_seq(il_setl("tgt", target), link, armil32_jump(il_varl("tgt")))
	}
	return il_seq(link, armil32_jump(target))
}

// cbz, cbnz
armil32_lift_compare_branch :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	values, ok := armil32_operands(i, 0, 2)
	if !ok {
		return nil
	}
	condition := il_is_zero(values[0])
	if i.raw.id == cs.ARM_INS_CBNZ {
		condition = il_inv(condition)
	}
	return il_branch(condition, il_jmp(values[1]), nil)
}

// tbb, tbh
armil32_lift_table_branch :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	address := armil32_operand(i, 0)
	if address == nil {
		return nil
	}
	offset := il_load(address) if i.raw.id == cs.ARM_INS_TBB else il_loadw(16, address)
	return il_jmp(il_add(il_u32(u64(i.pc)), il_shiftl0(il_unsigned(32, offset), il_un(5, 1))))
}

// rfeda, rfedb, rfeia, rfeib: loads the PC and the CPSR
armil32_lift_exception_return :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_memory(i, 0) {
		return nil
	}
	SIZE :: 8
	base := i.operands[0].mem.base
	has_writeback := i.raw.detail.writeback
	address := armil32_read_any(i, base)
	if address == nil {
		return nil
	}
	if has_writeback && !armil32_is_writable(base) {
		il.rz_il_op_pure_free(address)
		return nil
	}
	increments := i.raw.id == cs.ARM_INS_RFEIA || i.raw.id == cs.ARM_INS_RFEIB
	step := il_add if increments else il_sub
	if !increments {
		address = il_sub(address, il_u32(SIZE))
	}
	if i.raw.id == cs.ARM_INS_RFEDA || i.raw.id == cs.ARM_INS_RFEIB {
		address = il_add(address, il_u32(4))
	}
	finish := il_jmp(il_varl("tgt"))
	if has_writeback {
		writeback := armil32_write_register(base, step(armil32_read_register(base), il_u32(SIZE)))
		finish = il_seq(writeback, finish)
	}
	return il_seq(
		il_setl("addr", address),
		il_setl("tgt", il_loadw(32, il_varl("addr"))),
		il_setl("spsr_value", il_loadw(32, il_add(il_varl("addr"), il_u32(4)))),
		armil32_set_psr(il_varl("spsr_value"), {.Flags, .Status}),
		finish,
	)
}
