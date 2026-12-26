// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The functions of the C28x, C55x and C6000 which the plugin and the older families
// call. This file goes away as soon as these families are in the package.
package rz_arch

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

C6X_FALL_TO_END :: max(u64)
C6X_FEATURE_FP :: 1

C6x_Read :: proc "c" (user: rawptr, addr: u64, output: [^]u8, length: c.size_t) -> c.bool

C6x_Read_Packet :: proc "c" (
	user: rawptr,
	addr: u64,
	instructions: [^]C6x_Instruction,
	packet: ^C6x_Packet,
) -> c.size_t

c6x_packet_base :: #force_inline proc "contextless" (pc: u64) -> u64 {
	return pc & ~u64(C6X_FETCH_PACKET_SIZE - 1)
}

@(default_calling_convention = "c")
foreign _ {
	c55x_arch_desc: C55_Family
	c55plus_arch_desc: C55_Family

	c55_decode :: proc(family: ^C55_Family, buffer: [^]u8, length: c.int, out: ^C55_Instruction) -> c.bool ---
	c55_format :: proc(family: ^C55_Family, instruction: ^C55_Instruction) -> [^]u8 ---
	c55_fill_analysis :: proc(family: ^C55_Family, instruction: ^C55_Instruction, op: ^Analysis_Op) ---
	c55_lift :: proc(family: ^C55_Family, instruction: ^C55_Instruction, pc: u64) -> ^il.Effect ---
	c55_read :: proc(family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure ---
	c55_write :: proc(family: ^C55_Family, destination: ^C55_Operand, value: ^il.Pure) -> ^il.Effect ---
	tms320_c55x_op_byte :: proc(analysis: ^Analysis, op: ^Analysis_Op, address: u64, buffer: [^]u8, length: c.int, mask: c.uint) -> c.int ---
	tms320_c55x_plus_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, address: u64, buffer: [^]u8, length: c.int, mask: c.uint) -> c.int ---
	tms320_c55x_plus_il_config :: proc(analysis: ^Analysis) -> ^Analysis_IL_Config ---

	c28x_index_new :: proc() -> rawptr ---
	c28x_index_free :: proc(index: rawptr) ---
	c28x_decode :: proc(index: rawptr, code: [^]u8, length: c.int, address: u64, instruction: ^C28x_Instruction) -> c.bool ---
	c28x_mnemonics :: proc() -> ^util.Pointer_Vector ---
	c28x_fill_analysis :: proc(instruction: ^C28x_Instruction, address: u64, op: ^Analysis_Op) ---
	c28x_opex :: proc(instruction: ^C28x_Instruction) -> ^util.Structured_Data ---
	c28x_format :: proc(instruction: ^C28x_Instruction, address: u64) -> cstring ---
	c28x_lift :: proc(instruction: ^C28x_Instruction, pc: u64) -> ^il.Effect ---
	c28x_il_config :: proc() -> ^Analysis_IL_Config ---

	c6x_desc_from_cpu :: proc(cpu: cstring) -> ^C6x_Architecture ---
	c6x_ins_name :: proc(id: C6x_Instruction_Id) -> cstring ---
	c6x_mnemonics :: proc() -> ^util.Pointer_Vector ---
	c6x_nop_cycles :: proc(insn: ^C6x_Instruction) -> u8 ---
	c6x_decode :: proc(architecture: ^C6x_Architecture, buffer: [^]u8, length: c.int, pc: u64, big_endian: c.bool, read: C6x_Read, user: rawptr, insn: ^C6x_Instruction) -> c.bool ---
	c6x_format :: proc(architecture: ^C6x_Architecture, insn: ^C6x_Instruction, pc: u64) -> cstring ---
	c6x_fill_analysis :: proc(architecture: ^C6x_Architecture, insn: ^C6x_Instruction, addr: u64, op: ^Analysis_Op) ---
	c6x_opex :: proc(insn: ^C6x_Instruction) -> ^util.Structured_Data ---
	c6x_lift :: proc(insn: ^C6x_Instruction, pc: u64) -> ^il.Effect ---
	c6x_lift_window :: proc(packet: C6x_Read_Packet, user: rawptr, addr, fall: u64, end: ^u64) -> ^il.Effect ---
	c6x_packet_at :: proc(read: C6x_Read, user: rawptr, pc: u64, big_endian: c.bool, output: ^C6x_Packet) -> c.bool ---
	c6x_continues_packet :: proc(read: C6x_Read, user: rawptr, pc: u64, big_endian: c.bool, result: ^c.bool) -> c.bool ---
	c6x_packet_masks :: proc(architecture: ^C6x_Architecture, read: C6x_Read, user: rawptr, pc: u64, big_endian: c.bool, result: ^u8) -> c.bool ---
	c6x_unit_bit :: proc(insn: ^C6x_Instruction) -> u8 ---
	c6x_mark_parallel :: proc(insn: ^C6x_Instruction, addr: u64, previous_end: ^u64, previous_parallel: ^c.bool, masks: ^u8) ---
	tms320_c6x_il_config :: proc(analysis: ^Analysis) -> ^Analysis_IL_Config ---
}
