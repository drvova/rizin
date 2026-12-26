// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the moves of the TMS320C28x.
package rz_arch

import il "rz:il/odin"

// The write with N and Z after it if it loads ACC, AH or AL. Loads of other
// registers set no flags.
@(private = "file")
then_set_nz :: proc "contextless" (write: ^il.Effect, target: ^C28x_Operand) -> ^il.Effect {
	switch {
	case write == nil:
		return nil
	case target.reg == .Acc:
		return il_seq(write, c28x_set_nz_of("acc"))
	case c28x_is_ax(target):
		return il_seq(write, c28x_set_nz16(target))
	}
	return write
}

// Stores the value to a 16-bit location. Only a store to @AL or @AH sets N and Z.
@(private = "file")
store16 :: proc "contextless" (target: ^C28x_Operand, value: ^il.Pure) -> ^il.Effect {
	stored := il_varl("mv")
	store := c28x_access(target, c28x_store(16, stored)) if c28x_is_memory(target) else c28x_write16(target, stored)
	if store == nil {
		il.rz_il_op_pure_free(value)
		return nil
	}
	return il_seq(il_setl("mv", value), store, set_nz_at_ax(target, "mv"))
}

@(private = "file")
set_nz_at_ax :: proc "contextless" (target: ^C28x_Operand, local: cstring) -> ^il.Effect {
	return c28x_set_nz(local) if target.mode == .Reg && c28x_is_ax(target) else il_nop()
}

// Stores the value to the first operand if the condition of the instruction holds.
// The pointer moves in any case, and a condition which tests V clears it (SPRU430F
// "MOV loc16,AX,COND").
@(private = "file")
store_conditionally :: proc "contextless" (instruction: ^C28x_Instruction, bits: u32, value: ^il.Pure) -> ^il.Effect {
	target := &instruction.ops[0]
	condition := c28x_condition(instruction.cond)
	if condition == nil || value == nil {
		il.rz_il_op_pure_free(condition)
		il.rz_il_op_pure_free(value)
		return nil
	}
	store, flags: ^il.Effect
	if c28x_is_memory(target) {
		store, flags = c28x_store(bits, il_varl("mv")), il_nop()
	} else {
		name := c28x_register32(target) if bits == 32 else nil
		store = il_setg(name, il_varl("mv")) if name != nil else c28x_write16(target, il_varl("mv"))
		if store == nil {
			il.rz_il_op_pure_free(condition)
			il.rz_il_op_pure_free(value)
			return nil
		}
		has_flags := target.reg == .Acc if bits == 32 else c28x_is_ax(target)
		flags = c28x_set_nz("mv") if has_flags else il_nop()
	}
	body := il_seq(
		il_setl("mv", value),
		il_setl("cc", condition),
		c28x_clear_tested_v(instruction.cond),
		il_branch(il_varl("cc"), il_seq(store, flags), il_nop()),
	)
	return c28x_access(target, body) if c28x_is_memory(target) else body
}

// MOV and MOVZ, or with 32 bits MOVL, between a register and a location, another
// register or a constant.
@(private = "file")
move :: proc "contextless" (instruction: ^C28x_Instruction, bits: u32) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	name := c28x_register32(target) if bits == 32 else nil
	source_name := c28x_register32(source) if bits == 32 else nil
	clear_high := instruction.id == .Movz
	if c28x_is_memory(source) {
		if bits == 32 {
			return c28x_access(source, then_set_nz(il_setg(name, c28x_load(32)), target)) if name != nil else nil
		}
		return c28x_access(source, then_set_nz(c28x_write16(target, c28x_load(16), clear_high), target))
	}
	value: ^il.Pure
	switch {
	case source.kind == .Imm:
		value = il_un(bits, u64(source.imm))
	case source.kind != .Reg && source.kind != .Mem:
		return nil
	case bits == 32:
		value = il_varg(source_name) if source_name != nil else nil
	case:
		value = c28x_read16(source)
	}
	switch {
	case value == nil:
		return nil
	case c28x_is_memory(target):
		return c28x_access(target, c28x_store(bits, value))
	case bits != 32:
		return then_set_nz(c28x_write16(target, value, clear_high), target)
	case name == nil:
		il.rz_il_op_pure_free(value)
		return nil
	case source.kind == .Imm:
		return il_setg(name, value)
	}
	return then_set_nz(il_setg(name, value), target)
}

// NOP *ind only moves the pointer of its location.
c28x_lift_nop :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	location := &instruction.ops[0]
	if instruction.nops != 1 || location.kind != .Mem {
		return il_nop()
	}
	#partial switch location.mode {
	case .Dp, .Sp, .Xar_None, .Arp, .Reg:
		return il_nop()
	}
	return c28x_access(location, il_nop())
}

// The forms of MOV which are more than a copy between a register and a location.
@(private = "file")
lift_special_mov :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops == 3 && instruction.ops[2].kind == .Cond {
		return store_conditionally(instruction, 16, c28x_read16(source))
	}
	if c28x_is_register(target, .Acc) && source.kind == .Imm {
		constant := il_un(16, u64(source.imm) & 0xffff)
		return il_seq(
			il_setg("acc", c28x_shift_source(instruction, c28x_extend_by_sxm(constant, il_dup(constant)))),
			c28x_set_nz_of("acc"),
		)
	}
	if c28x_is_register(target, .Acc) && source.kind == .Mem {
		value := c28x_extend_by_sxm(il_varl(C28X_VALUE), il_varl(C28X_VALUE))
		load := il_setg("acc", c28x_shift_source(instruction, value))
		return c28x_with_source(source, 16, il_seq(load, c28x_set_nz_of("acc")))
	}
	if instruction.nops == 3 && c28x_is_register(source, .Acc) && instruction.ops[2].kind == .Shift {
		shifted := il_shiftl0(il_varg("acc"), il_un(6, u64(instruction.ops[2].imm)))
		return store16(target, il_unsigned(16, shifted))
	}
	switch {
	case instruction.nops != 2:
		return nil
	case source.kind == .Imm && target.kind == .Mem && (target.mode != .Reg || c28x_is_ax(target)):
		return store16(target, il_un(16, u64(source.imm) & 0xffff))
	// The decoder has already scaled these addresses to bytes.
	case target.kind == .Dma:
		return c28x_with_source(source, 16, il_storew(il_un(32, u64(target.imm)), il_varl(C28X_VALUE)))
	case source.kind == .Dma:
		return store16(target, il_loadw(16, il_un(32, u64(source.imm))))
	// OVC is at the bits 15 to 10 of the location.
	case c28x_is_register(target, .Ovc):
		field := il_unsigned(6, il_shiftr0(il_varl(C28X_VALUE), il_un(4, 10)))
		return c28x_with_source(source, 16, il_setg("ovc", field))
	case c28x_is_register(source, .Ovc):
		return store16(target, il_shiftl0(il_unsigned(16, il_varg("ovc")), il_un(4, 10)))
	case c28x_is_register(target, .Ier):
		return c28x_with_source(source, 16, il_setg("ier", il_varl(C28X_VALUE)))
	case c28x_is_register(source, .Ier):
		return store16(target, il_varg("ier"))
	case c28x_is_register(source, .P):
		store := store16(target, il_unsigned(16, c28x_shifted_product()))
		return il_seq(il_setl("pv", il_varg("p")), store) if store != nil else nil
	case c28x_is_register(target, .Pm) && source.kind == .Reg:
		value := c28x_read16(source)
		return il_setg("pm", il_unsigned(3, value)) if value != nil else nil
	}
	return nil
}

c28x_lift_mov :: proc "contextless" (instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops == 2 && c28x_is_register(source, .Pc) {
		name := c28x_register32(target)
		return il_setg(name, il_un(32, pc / C28X_WORD_BYTES & C28X_PROGRAM_MASK)) if name != nil else nil
	}
	if instruction.id == .Mov && instruction.nops >= 2 {
		if instruction.nops == 2 && c28x_is_register(target, .Dp) && source.kind == .Imm {
			// MOV DP,#10bit keeps the upper bits, which MOVZ DP,#10bit clears.
			kept := il_logand(il_varg("dp"), il_un(16, 0xfc00))
			return il_setg("dp", il_logor(kept, il_un(16, u64(source.imm) & 0x3ff)))
		}
		if special := lift_special_mov(instruction); special != nil {
			return special
		}
	}
	return move(instruction, 16) if instruction.nops == 2 else nil
}

c28x_lift_movl :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	switch {
	case c28x_is_shifted_product_form(instruction):
		return c28x_load_shifted_product()
	case instruction.nops == 2:
		return move(instruction, 32)
	case instruction.nops == 3 && instruction.ops[2].kind == .Cond && c28x_is_register(&instruction.ops[1], .Acc):
		return store_conditionally(instruction, 32, il_varg("acc"))
	}
	return nil
}

// Sets the address of a byte access and the local "bs" which tells whether it is
// the high byte of the word.
//
// *+XARn[AR0], *+XARn[AR1] and *+XARn[3bit] count bytes here: the example of
// SPRU430F section 5.10 which swaps bytes shows that. All other modes give a word
// and mean its low byte.
@(private = "file")
begin_byte_access :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Effect {
	offset: ^il.Pure
	#partial switch operand.mode {
	case .Xar_Imm:
		offset = il_un(32, u64(operand.off & 7))
	case .Xar_Ar0, .Xar_Ar1:
		offset = c28x_index_register(operand.mode)
	case:
		begin := c28x_begin_access(operand)
		return il_seq(begin, il_setl("bs", il_false())) if begin != nil else nil
	}
	word := il_add(il_varg(C28X_XAR_NAMES[operand.arn & 7]), il_shiftr0(il_varl("bo"), il_un(6, 1)))
	return il_seq(il_setl("bo", offset), il_setl(C28X_ADDRESS, word), il_setl("bs", il_lsb(il_varl("bo"))))
}

// The byte of the word "bw" which "bs" selects goes to one half of AX, whose old
// value is in "av". A load of the low half clears the high one.
@(private = "file")
load_byte :: proc "contextless" (ax: ^C28x_Operand) -> ^il.Effect {
	high := il_unsigned(8, il_shiftr0(il_varl("bw"), il_un(4, 8)))
	value := il_unsigned(16, il_ite(il_varl("bs"), high, il_unsigned(8, il_varl("bw"))))
	if ax.byte_sel == 2 {
		value = il_logor(il_logand(il_varl("av"), il_un(16, 0x00ff)), il_shiftl0(value, il_un(4, 8)))
	}
	return il_seq(il_setl("nv", value), c28x_write16(ax, il_varl("nv")), c28x_set_nz("nv"))
}

// The other way round: only the selected byte of the word changes.
@(private = "file")
store_byte :: proc "contextless" (ax, target: ^C28x_Operand) -> ^il.Effect {
	byte := il_shiftr0(il_varl("av"), il_un(4, 8)) if ax.byte_sel == 2 else il_logand(il_varl("av"), il_un(16, 0xff))
	in_high := il_logor(il_logand(il_varl("bw"), il_un(16, 0x00ff)), il_shiftl0(byte, il_un(4, 8)))
	in_low := il_logor(il_logand(il_varl("bw"), il_un(16, 0xff00)), il_dup(byte))
	return il_seq(
		il_setl("nw", il_ite(il_varl("bs"), in_high, in_low)),
		c28x_store(16, il_varl("nw")) if c28x_is_memory(target) else c28x_write16(target, il_varl("nw")),
		set_nz_at_ax(target, "nw"),
	)
}

// MOVB between AX.LSB or AX.MSB and a location.
@(private = "file")
move_byte :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	ax, location := &instruction.ops[0], &instruction.ops[1]
	is_load := ax.kind == .Reg && ax.byte_sel != 0
	if !is_load {
		ax, location = location, ax
	}
	if instruction.nops != 2 || ax.kind != .Reg || ax.byte_sel == 0 || location.kind != .Mem || !c28x_has_register16(ax) {
		return nil
	}
	in_memory := c28x_is_memory(location)
	if !in_memory && !c28x_has_register16(location) {
		return nil
	}
	begin := begin_byte_access(location) if in_memory else il_setl("bs", il_false())
	if begin == nil {
		return nil
	}
	effect := il_seq(
		begin,
		il_setl("bw", c28x_load(16) if in_memory else c28x_read16(location)),
		il_setl("av", c28x_read16(ax)),
		load_byte(ax) if is_load else store_byte(ax, location),
	)
	end := c28x_end_access(location) if in_memory else nil
	return il_seq(effect, end) if end != nil else effect
}

c28x_lift_movb :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if byte := move_byte(instruction); byte != nil {
		return byte
	}
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops < 2 || source.kind != .Imm {
		return nil
	}
	constant := u64(source.imm) & 0xff
	if instruction.nops == 2 {
		if name := c28x_register32(target); name != nil {
			return then_set_nz(il_setg(name, il_un(32, constant)), target)
		}
		return then_set_nz(c28x_write16(target, il_un(16, constant)), target)
	}
	if instruction.nops == 3 && instruction.ops[2].kind == .Cond {
		return store_conditionally(instruction, 16, il_un(16, constant))
	}
	return nil
}

c28x_lift_movw :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	source := &instruction.ops[1]
	if instruction.nops != 2 || !c28x_is_register(&instruction.ops[0], .Dp) || source.kind != .Imm {
		return nil
	}
	return il_setg("dp", il_un(16, u64(source.imm) & 0xffff))
}

// MOVH stores the high half of P << PM or of ACC << n.
c28x_lift_movh :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops < 2 {
		return nil
	}
	source: cstring
	value: ^il.Pure
	if c28x_is_register(&instruction.ops[1], .P) {
		source, value = "p", c28x_shifted_product()
	} else if c28x_is_register(&instruction.ops[1], .Acc) && instruction.nops == 3 && instruction.ops[2].kind == .Shift {
		source, value = "acc", il_shiftl0(il_varl("pv"), il_un(6, u64(instruction.ops[2].imm)))
	} else {
		return nil
	}
	store := store16(&instruction.ops[0], c28x_high_half(value))
	return il_seq(il_setl("pv", il_varg(source)), store) if store != nil else nil
}

c28x_lift_movu :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	switch {
	case instruction.nops != 2:
		return nil
	case c28x_is_register(target, .Acc):
		load := il_setg("acc", il_unsigned(32, il_varl(C28X_VALUE)))
		return c28x_with_source(source, 16, il_seq(load, c28x_set_nz_of("acc")))
	case c28x_is_register(target, .Ovc):
		return c28x_with_source(source, 16, il_setg("ovc", il_unsigned(6, il_varl(C28X_VALUE))))
	case c28x_is_register(source, .Ovc):
		return store16(target, il_unsigned(16, il_varg("ovc")))
	}
	return nil
}

// MOVX TL,loc16 extends the sign of TL to T.
c28x_lift_movx :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 2 {
		return nil
	}
	return c28x_with_source(&instruction.ops[1], 16, il_setg("xt", il_signed(32, il_varl(C28X_VALUE))))
}

// The byte address of the location some words above the accessed one, to which the
// instructions for delay lines copy the value.
c28x_address_above :: proc "contextless" (words: u64, bits: u32) -> ^il.Pure {
	return c28x_access_address(bits, il_add(il_varl(C28X_ADDRESS), il_un(32, words)))
}

c28x_lift_movdl :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	source := &instruction.ops[1]
	if instruction.nops != 2 || !c28x_is_memory(source) {
		return nil
	}
	return c28x_access(
		source,
		il_seq(
			il_setl(C28X_VALUE, c28x_load(32)),
			il_setg("xt", il_varl(C28X_VALUE)),
			il_storew(c28x_address_above(2, 32), il_varl(C28X_VALUE)),
		),
	)
}

c28x_lift_dmov :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	location := &instruction.ops[0]
	if instruction.nops != 1 || !c28x_is_memory(location) {
		return nil
	}
	return c28x_access(location, il_storew(c28x_address_above(1, 16), c28x_load(16)))
}

// ZALR loads AH and sets AL to the half which rounds.
c28x_lift_zalr :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 2 {
		return nil
	}
	high := il_shiftl0(il_unsigned(32, il_varl(C28X_VALUE)), il_un(6, 16))
	load := il_setg("acc", il_logor(high, il_un(32, 0x8000)))
	return c28x_with_source(&instruction.ops[1], 16, il_seq(load, c28x_set_nz_of("acc")))
}

// PREAD and PWRITE access the program memory at XAR7, which is the same memory.
c28x_lift_program_move :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 2 {
		return nil
	}
	address := c28x_byte(il_logand(il_varg("xar7"), il_un(32, C28X_PROGRAM_MASK)))
	if instruction.id == .Pread {
		return store16(&instruction.ops[0], il_loadw(16, address))
	}
	return c28x_with_source(&instruction.ops[1], 16, il_storew(address, il_varl(C28X_VALUE)))
}

// XPREAD and XPWRITE do that in the page 0x3f.
c28x_lift_xprogram_move :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	switch {
	case instruction.nops != 2:
		return nil
	case instruction.id == .Xpwrite:
		return c28x_with_source(source, 16, il_storew(c28x_page_3f_at_al(), il_varl(C28X_VALUE)))
	case source.kind == .Pma_Ind:
		return store16(target, il_loadw(16, il_un(32, u64(source.imm))))
	case c28x_is_register(source, .Al):
		return store16(target, il_loadw(16, c28x_page_3f_at_al()))
	}
	return nil
}

c28x_lift_push :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	source := &instruction.ops[0]
	if instruction.nops != 1 {
		return nil
	}
	if status := c28x_push_status(source); status != nil {
		return status
	}
	if name := c28x_register32(source); name != nil {
		return c28x_push_value(32, il_varg(name))
	}
	value := c28x_read16(source)
	return c28x_push_value(16, value) if value != nil else nil
}

c28x_lift_pop :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	if instruction.nops != 1 {
		return nil
	}
	if status := c28x_pop_status(target); status != nil {
		return status
	}
	if name := c28x_register32(target); name != nil {
		load := il_setg(name, c28x_popped_value(32))
		return il_seq(c28x_move_sp(-2), then_set_nz(load, target))
	}
	load := c28x_write16(target, c28x_popped_value(16))
	return il_seq(c28x_move_sp(-1), then_set_nz(load, target)) if load != nil else nil
}
