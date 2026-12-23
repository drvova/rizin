// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_inquiry, exported through the C ABI declared in
// librz/include/rz_inquiry. See doc/odin.md for the porting rules.
package rz_inquiry

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

// Enables RZ_LOG_DEBUG(). Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// test_inquiry_layout in test_inquiry_absint.c checks the C side of all layouts
// in this file and in types.odin.

// Opaque in C.
Analysis :: struct {}
Analysis_Function :: struct {}
IO :: struct {}

// Mirrors the first members of RzAnalysisPlugin.
Analysis_Plugin :: struct {
	name:              cstring,
	description:       cstring,
	license:           cstring,
	arch:              cstring,
	author:            cstring,
	version:           cstring,
	bits:              c.int,
	esil:              c.int,
	file_format_type:  c.int,
	init:              rawptr,
	fini:              rawptr,
	arch_info:         rawptr,
	analysis_mask:     rawptr,
	preludes:          rawptr,
	address_bits:      rawptr,
	op:                rawptr,
	get_reg_profile:   rawptr,
	// Set if the plugin lifts to RzIL.
	il_config:         rawptr,
}

// Mirrors RzAnalysisOpMask.
Analysis_Op_Flag :: enum {
	Esil,
	Val,
	Hint,
	Opex,
	Disasm,
	Il,
	// The size is that of the instruction packet, not of a single instruction.
	Insn_Pkt,
	Input_Size,
}
Analysis_Op_Mask :: distinct bit_set[Analysis_Op_Flag;c.uint]

// Mirrors RzAnalysisValue.
Analysis_Value :: struct {
	type:            c.uint,
	access:          c.uint,
	absolute:        c.int,
	memref:          c.int,
	base:            u64,
	delta:           i64,
	immediate:       i64,
	multiplier:      u64,
	segment:         rawptr,
	register:        rawptr,
	index_register:  rawptr,
	plugin_specific: u64,
}

// Mirrors RzAnalysisHint.
Analysis_Hint :: struct {
	addr:        u64,
	ptr:         u64,
	val:         u64,
	jump:        u64,
	fail:        u64,
	ret:         u64,
	arch:        cstring,
	opcode:      cstring,
	syntax:      cstring,
	esil:        cstring,
	offset:      cstring,
	type:        u32,
	size:        u64,
	bits:        c.int,
	new_bits:    c.int,
	immbase:     c.int,
	high:        c.bool,
	nword:       c.int,
	stack_frame: u64,
	enum_name:   cstring,
}

// Mirrors RzAnalysisOp. All members are needed for the size and for il_op.
Analysis_Op :: struct {
	mnemonic:       cstring,
	addr:           u64,
	type:           u32,
	prefix:         c.uint,
	type2:          u32,
	stackop:        c.uint,
	cond:           c.uint,
	size:           c.int,
	nopcode:        c.int,
	cycles:         c.int,
	failcycles:     c.int,
	family:         c.uint,
	id:             c.int,
	eob:            c.bool,
	sign:           c.bool,
	// The number of delay slots after a jump
	delay:          c.int,
	jump:           u64,
	fail:           u64,
	direction:      c.uint,
	ptr:            i64,
	val:            u64,
	analysis_vals:  [6]Analysis_Value,
	ptrsize:        c.int,
	stackptr:       i64,
	refptr:         c.int,
	mmios_count:    u8,
	mmios:          [4]u64,
	src:            [8]rawptr,
	dst:            rawptr,
	access:         ^util.List,
	esil:           util.String_Buffer,
	opex:           rawptr,
	// Owned, nil if the instruction can't be lifted.
	il_op:          ^il.Effect,
	reg:            cstring,
	ireg:           cstring,
	scale:          u64,
	disp:           u64,
	switch_op:      rawptr,
	hint:           Analysis_Hint,
	datatype:       c.uint,
}

// Mirrors the first members of RzAnalysisBlock.
Analysis_Block :: struct {
	node:    util.RB_Node,
	max_end: u64,
	addr:    u64,
	size:    u64,
	jump:    u64,
	fail:    u64,
}

// Mirrors RzAnalysisXRefType.
Xref_Type :: enum c.uint {
	Code      = 'c',
	Call      = 'C',
	Mem_Read  = 'd',
	Mem_Write = 'w',
}

// Mirrors RzAnalysisXRef.
Xref :: struct {
	from: u64,
	to:   u64,
	type: Xref_Type,
}

// Mirrors the first members of RzAnalysisILConfig.
Analysis_IL_Config :: struct {
	pc_size:    u32,
	big_endian: c.bool,
}

// Mirrors RzAnalysisILMem.
Analysis_IL_Memory :: struct {
	type:     c.uint,
	key_size: u32,
	// Can be nil.
	buffer:   ^util.Buffer,
}

// Mirrors RzAnalysisILContext.
Analysis_IL_Context :: struct {
	config:       ^Analysis_IL_Config,
	reg_bindings: ^il.Register_Bindings,
	// Of Analysis_IL_Memory
	memory:       util.Vector,
}

// Mirrors the first members of RzIOMap.
IO_Map :: struct {
	fd:   c.int,
	perm: c.int,
}

PERM_X :: 1

when size_of(rawptr) == 8 {
	#assert(offset_of(Analysis_Plugin, arch) == 24)
	#assert(offset_of(Analysis_Plugin, bits) == 48)
	#assert(offset_of(Analysis_Plugin, il_config) == 128)
	#assert(size_of(Analysis_Value) == 80)
	#assert(size_of(Analysis_Hint) == 144)
	#assert(offset_of(Analysis_Op, size) == 36)
	#assert(offset_of(Analysis_Op, delay) == 64)
	#assert(offset_of(Analysis_Op, analysis_vals) == 112)
	#assert(offset_of(Analysis_Op, il_op) == 808)
	#assert(size_of(Analysis_Op) == 1008)
	#assert(offset_of(Analysis_Block, addr) == 32)
	#assert(offset_of(Analysis_Block, jump) == 48)
	#assert(offset_of(Analysis_Block, fail) == 56)
	#assert(size_of(Xref) == 24)
	#assert(offset_of(Analysis_IL_Config, big_endian) == 4)
	#assert(size_of(Analysis_IL_Memory) == 16)
	#assert(offset_of(Analysis_IL_Context, memory) == 16)
	#assert(size_of(Analysis_IL_Context) == 72)
	#assert(offset_of(IO_Map, perm) == 4)
}
