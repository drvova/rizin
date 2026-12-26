// SPDX-FileCopyrightText: 2021 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The types which the disassembler and the lifter of Hexagon share.
package rz_arch

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

HEXAGON_INSTRUCTION_SIZE :: 4
HEXAGON_MAX_OPERANDS :: 6
HEXAGON_STATE_PACKETS :: 64

// How an instruction is executed conditionally.
Hexagon_Predicate :: enum c.int {
	None,
	True,  // if (Pd) ...
	False, // if (!Pd) ...
	New,   // if (Pd.new) or if (!Pd.new)
}

Hexagon_Operand_Type :: enum u8 {
	Immediate,
	Register,
}

Hexagon_Operand_Attribute :: enum c.int {
	Constant_Extended,
	Register_High, // Rn.H
	Register_Low,  // Rn.L
	Register_Pair,
	Register_Quadruple,
	Register_Out,     // it is the destination
	Immediate_Scaled, // the value in the opcode is shifted
}

Hexagon_Operand_Attributes :: bit_set[Hexagon_Operand_Attribute;c.int]

Hexagon_Loop :: enum c.int {
	None    = 0,
	Loop_0  = 1,
	Loop_1  = 2,
	Loop_01 = 4,
}

Hexagon_Operand :: struct {
	type:        Hexagon_Operand_Type,
	// The class of a register, the flags of the template of an immediate value.
	class:       u8,
	// The letter in the manual, 'd' for Rdd. 0 if it is not known.
	isa_id:      u8,
	value:       struct #raw_union {
		register:  u8,
		immediate: i64,
	},
	attributes:  Hexagon_Operand_Attributes,
	// The value was shifted to the left by this number of bits.
	shift:       u8,
}

Hexagon_Il_Getter :: proc "c" (bundle: ^Hexagon_Bundle) -> ^il.Effect

Hexagon_Il_Attribute :: enum c.int {
	Valid, // it was set and is implemented
	Condition,
	Sub_Instruction,
	Branch,
	Memory_Read,
	Memory_Write,
	New, // it reads a .new value
	Writes_Predicate,
	Writes_P0,
	Writes_P1,
	Writes_P2,
	Writes_P3,
}

Hexagon_Il_Attributes :: bit_set[Hexagon_Il_Attribute;c.int]

Hexagon_Il_Operation :: struct {
	get:         Hexagon_Il_Getter,
	attributes:  Hexagon_Il_Attributes,
	instruction: ^Hexagon_Instruction,
}

Hexagon_Instruction :: struct {
	is_sub:        bool,
	operand_count: u8,
	// The second instruction of a duplex has an address which is not aligned.
	address:       u32,
	opcode:        u32,
	predicate:     Hexagon_Predicate,
	id:            Hexagon_Instruction_Id,
	text:          [128]u8,
	operands:      [HEXAGON_MAX_OPERANDS]Hexagon_Operand,
	// Compound instructions have two operations, the last entry is always empty.
	// They are not in the order of the packet, see Hexagon_Packet.
	il:            [3]Hexagon_Il_Operation,
	slot:          u8,
	rounding_mode: util.Float_Rounding_Mode,
}

Hexagon_Packet_Info :: struct {
	is_first: bool,
	is_last:  bool,
	prefix:   [16]u8,
	postfix:  [24]u8, // ":endloop"
}

// The 4 bytes at an address: one instruction or the two of a duplex.
Hexagon_Container :: struct {
	parse_bits:  u8,
	is_duplex:   bool,
	// (high << 16) | low for a duplex
	id:          u32,
	instruction: struct #raw_union {
		sub:    [2]^Hexagon_Instruction, // high, low
		single: ^Hexagon_Instruction,
	},
	address:     u32,
	bytes:       u32,
	packet_info: Hexagon_Packet_Info,
	asm_op:      Asm_Op,
	analysis_op: Analysis_Op,
	text:        [296]u8,
}

// The registers which the lifted instructions of a packet use, as bits.
Hexagon_Il_Statistics :: struct {
	slot_cancelled:     ^util.Bit_Vector,
	predicate_read:     ^util.Bit_Vector,
	predicate_tmp_read: ^util.Bit_Vector,
	// Bits 3:0 are the registers, bits 11:4 the last slot which wrote each of
	// them, because writes from different slots are combined with AND.
	predicate_written:  ^util.Bit_Vector,
	general_read:       ^util.Bit_Vector,
	general_tmp_read:   ^util.Bit_Vector,
	general_written:    ^util.Bit_Vector,
	system_read:        ^util.Bit_Vector,
	system_tmp_read:    ^util.Bit_Vector,
	system_written:     ^util.Bit_Vector,
	control_read:       ^util.Bit_Vector,
	control_tmp_read:   ^util.Bit_Vector,
	control_written:    ^util.Bit_Vector,
}

// The lowest address of a packet is in slot 3. The high instruction of a duplex
// is in slot 1 and has the lower address, the low one is in slot 0.
Hexagon_Packet :: struct {
	last_instruction_present: bool,
	is_valid:                 bool, // the first instruction is known
	is_end_of_block:          bool,
	loop:                     Hexagon_Loop,
	// max(u64) if it is not known
	loop0_address:            u64,
	loop1_address:            u64,
	address:                  u32,
	last_access:              u64, // in milliseconds
	containers:               ^util.List, // of ^Hexagon_Container
	// Of ^Hexagon_Il_Operation, empty until they were brought into order.
	il_operations:            ^util.Pointer_Vector,
	il_statistics:            Hexagon_Il_Statistics,
}

// What the functions which lift an instruction get. Every target address is
// written to a local variable before the rest of the packet is executed, which
// the abstract interpretation needs.
Hexagon_Bundle :: struct {
	instruction:      ^Hexagon_Instruction,
	packet:           ^Hexagon_Packet,
	jump_targets:     [2]cstring,
	jump_flags:       [2]cstring,
	jump_set_address: [2]^il.Effect,
	jump_count:       uint,
}

Hexagon_Print_Sign :: enum c.int {
	None = 0,
	All  = -1,
	Some = -256,
}

Hexagon_State :: struct {
	just_init:          bool,
	packets:            [HEXAGON_STATE_PACKETS]Hexagon_Packet,
	constant_extenders: ^util.List,
	token_patterns:     ^util.Pointer_Vector,
	utf8_enabled:       bool,
	// The last lifted packet was a branch, so the next one is valid.
	might_have_jumped:  bool,
	immediate_hash:     bool,
	immediate_sign:     Hexagon_Print_Sign,
	sdk_syntax:         bool,
	register_alias:     bool,
}
