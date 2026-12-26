// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The lift of the C6000 loads and stores with their address modes. The non-aligned
// ones are as the others, since the memory of the VM has no alignment.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// What an address mode does with the base register
@(private = "file")
Base_Update :: enum {
	None,
	Before, // the access is at the updated address
	After,
}

@(private = "file")
Addressing :: struct {
	is_register: bool, // the offset is one, not a constant
	is_negative: bool,
	update:      Base_Update,
}

@(rodata, private = "file")
ADDRESSING := [C6x_Address_Mode]Addressing {
	.None        = {},
	.Neg_Cst     = {is_negative = true},
	.Pos_Cst     = {},
	.Base_Long   = {},
	.Neg_Reg     = {is_register = true, is_negative = true},
	.Pos_Reg     = {is_register = true},
	.Predec_Cst  = {is_negative = true, update = .Before},
	.Preinc_Cst  = {update = .Before},
	.Postdec_Cst = {is_negative = true, update = .After},
	.Postinc_Cst = {update = .After},
	.Predec_Reg  = {is_register = true, is_negative = true, update = .Before},
	.Preinc_Reg  = {is_register = true, update = .Before},
	.Postdec_Reg = {is_register = true, is_negative = true, update = .After},
	.Postinc_Reg = {is_register = true, update = .After},
}

c6x_updates_base :: proc "contextless" (mode: C6x_Address_Mode) -> bool {
	return ADDRESSING[mode].update != .None
}

// The bytes which a load reads, 0 for another instruction.
c6x_loaded_bytes :: proc "contextless" (id: C6x_Instruction_Id) -> u32 {
	#partial switch id {
	case .Ldb, .Ldbu:
		return 1
	case .Ldh, .Ldhu:
		return 2
	case .Ldw, .Ldnw:
		return 4
	case .Lddw, .Ldndw:
		return 8
	}
	return 0
}

// The base register moved by the offset. The syntax with brackets scales it by the
// size of the access.
@(private = "file")
offset_address :: proc "contextless" (memory: ^C6x_Memory_Operand, bytes: u32) -> ^il.Pure {
	addressing := ADDRESSING[memory.mode]
	scale := memory.scaled ? bytes : 1
	offset: ^il.Pure
	if addressing.is_register {
		offset = il_varg(c6x_il_reg(u8(memory.base_side), memory.off_reg))
		if scale > 1 {
			offset = il_mul(offset, il_u32(u64(scale)))
		}
	} else {
		offset = il_u32(u64(memory.off_cst) * u64(scale))
	}
	base := il_varg(c6x_il_reg(u8(memory.base_side), memory.base))
	return addressing.is_negative ? il_sub(base, offset) : il_add(base, offset)
}

// Compute a memory operand: its address, and the update of the base register or nil.
// The address is that after the update if this comes before the access.
@(private = "file")
memory_address :: proc "contextless" (
	memory: ^C6x_Memory_Operand,
	bytes: u32,
) -> (
	address: ^il.Pure,
	update: ^il.Effect,
) {
	if memory.mode == .None {
		util.warn_if_reached()
		return nil, nil
	}
	address = offset_address(memory, bytes)
	if !c6x_updates_base(memory.mode) {
		return address, nil
	}
	name := c6x_il_reg(u8(memory.base_side), memory.base)
	return il_varg(name), il_setg(name, address)
}

// The update of the base register which a load does.
c6x_lift_base_update :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	address, update := memory_address(&insn.ops[0].v.mem, c6x_loaded_bytes(insn.id))
	il.rz_il_op_pure_free(address)
	return update
}

@(private = "file")
is_register_of :: proc "contextless" (operand: ^C6x_Operand, side: C6x_Side, number: u8) -> bool {
	first := operand.v.reg.num
	return operand.v.reg.side == side && (number == first || (operand.kind == .Regpair && number == first + 1))
}

// Whether a load writes a register which the update of the address after it reads.
// Then the update has to come first, as it reads what the instruction found there.
@(private = "file")
is_update_clobbered :: proc "contextless" (memory: ^C6x_Memory_Operand, destination: ^C6x_Operand) -> bool {
	addressing := ADDRESSING[memory.mode]
	if addressing.update != .After {
		return false
	}
	return(
		is_register_of(destination, memory.base_side, memory.base) ||
		(addressing.is_register && is_register_of(destination, memory.base_side, memory.off_reg)) \
	)
}

// Whether a store writes the base register before the access and stores this register:
// it stores what the instruction found there.
@(private = "file")
is_source_updated :: proc "contextless" (memory: ^C6x_Memory_Operand, source: ^C6x_Operand) -> bool {
	return ADDRESSING[memory.mode].update == .Before && is_register_of(source, memory.base_side, memory.base)
}

// Order an access and the update of its base register, if there is one.
@(private = "file")
with_update :: proc "contextless" (mode: C6x_Address_Mode, access, update: ^il.Effect) -> ^il.Effect {
	switch ADDRESSING[mode].update {
	case .Before:
		return il_seq(update, access)
	case .After:
		return il_seq(access, update)
	case .None:
	}
	return access
}

// The high word of a pair is at the higher address.
@(private = "file")
high_address :: proc "contextless" () -> ^il.Pure {
	return il_add(il_varl("ea"), il_u32(4))
}

@(private = "file")
lift_load :: proc "contextless" (insn: ^C6x_Instruction, is_signed: bool) -> ^il.Effect {
	bytes := c6x_loaded_bytes(insn.id)
	memory := &insn.ops[0].v.mem
	destination := &insn.ops[1]
	if !util.precondition(destination.kind == (bytes == 8 ? .Regpair : .Reg)) {
		return nil
	}
	address, update := memory_address(memory, bytes)
	if address == nil {
		return nil
	}
	is_update_first := is_update_clobbered(memory, destination)
	name := c6x_register_name(destination.v.reg)
	if bytes == 8 {
		low := il_setg(name, il_loadw(32, il_varl("ea")))
		high := il_setg(c6x_register_name(destination.v.reg, 1), il_loadw(32, high_address()))
		if is_update_first {
			return il_seq(il_setl("ea", address), update, low, high)
		}
		return with_update(memory.mode, il_seq(il_setl("ea", address), low, high), update)
	}
	value := il_loadw(bytes * 8, is_update_first ? il_varl("ea") : address)
	if bytes < 4 {
		value = c6x_extend(32, value, is_signed)
	}
	load := il_setg(name, value)
	if is_update_first {
		return il_seq(il_setl("ea", address), update, load)
	}
	return with_update(memory.mode, load, update)
}

@(private = "file")
lift_store :: proc "contextless" (insn: ^C6x_Instruction, bytes: u32) -> ^il.Effect {
	source := &insn.ops[0]
	memory := &insn.ops[1].v.mem
	if !util.precondition(source.kind == (bytes == 8 ? .Regpair : .Reg)) {
		return nil
	}
	address, update := memory_address(memory, bytes)
	if address == nil {
		return nil
	}
	is_read_first := is_source_updated(memory, source)
	low := il_varg(c6x_register_name(source.v.reg))
	if bytes == 8 {
		high := il_varg(c6x_register_name(source.v.reg, 1))
		if is_read_first {
			return il_seq(
				il_setl("_v", low),
				il_setl("_w", high),
				update,
				il_setl("ea", address),
				il_storew(il_varl("ea"), il_varl("_v")),
				il_storew(high_address(), il_varl("_w")),
			)
		}
		store := il_seq(
			il_setl("ea", address),
			il_storew(il_varl("ea"), low),
			il_storew(high_address(), high),
		)
		return with_update(memory.mode, store, update)
	}
	value := is_read_first ? il_varl("_v") : low
	if bytes < 4 {
		value = il_unsigned(bytes * 8, value)
	}
	store := il_storew(address, value)
	if is_read_first {
		return il_seq(il_setl("_v", low), update, store)
	}
	return with_update(memory.mode, store, update)
}

c6x_lift_memory :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	#partial switch insn.id {
	case .Ldb, .Ldh:
		return lift_load(insn, true)
	case .Ldbu, .Ldhu, .Ldw, .Ldnw, .Lddw, .Ldndw:
		return lift_load(insn, false)
	case .Stb:
		return lift_store(insn, 1)
	case .Sth:
		return lift_store(insn, 2)
	case .Stw, .Stnw:
		return lift_store(insn, 4)
	case .Stdw, .Stndw:
		return lift_store(insn, 8)
	}
	return nil
}
