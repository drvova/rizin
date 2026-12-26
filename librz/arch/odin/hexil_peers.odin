// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The functions of the disassembler which the lifter of Hexagon calls.
package rz_arch

import "core:c"

@(default_calling_convention = "c")
foreign _ {
	hex_alias_to_op :: proc(alias: Hexagon_Register_Alias, temporary: c.bool) -> Hexagon_Operand ---
	hex_explicit_to_op :: proc(number: u32, class: c.uint, temporary: c.bool) -> Hexagon_Operand ---
	hex_isa_to_reg :: proc(instruction: ^Hexagon_Instruction, isa_id: i8, new: c.bool) -> ^Hexagon_Operand ---
	hex_isa_to_imm :: proc(instruction: ^Hexagon_Instruction, isa_id: i8) -> u64 ---
	hex_nreg_to_op :: proc(bundle: ^Hexagon_Bundle, isa_id: i8) -> Hexagon_Operand ---
	hex_resolve_reg_enum_id :: proc(class: c.uint, number: u32) -> u32 ---
	hex_get_reg_in_class :: proc(class: c.uint, number: c.int, alias, new, is_enum: c.bool) -> cstring ---
	hex_get_pkt :: proc(state: ^Hexagon_State, address: u32) -> ^Hexagon_Packet ---
	hex_get_hic_at_addr :: proc(state: ^Hexagon_State, address: u32) -> ^Hexagon_Container ---
	hex_get_loop_flag :: proc(packet: ^Hexagon_Packet) -> Hexagon_Loop ---
}
