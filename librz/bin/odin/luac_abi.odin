// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The records of a compiled Lua file. The disassembler and the analysis of rz_arch
// read them through Bin_Object.bin_obj, so they mirror format/luac/luac_common.h.

LUAC_MAGIC :: "\x1bLua"
LUAC_CPU :: 1
LUAJIT_CPU :: 2

// Mirrors LUA_V*, the types of constants as Lua 5.4 stores them.
LUA_VNIL :: 0x00
LUA_VFALSE :: 0x01
LUA_VTRUE :: 0x11
LUA_VNUMINT :: 0x03
LUA_VNUMFLT :: 0x13
LUA_VSHRSTR :: 0x04
LUA_VLNGSTR :: 0x14
// An integer of 4 bytes in the Lua 5.1 of OpenWrt.
LUA_OPENWRT_INT32 :: 0x09

// Each function gets this many virtual addresses. The members of a function are at
// fixed offsets from its start, which is the address of its instructions.
LUAC_PROTO_SIZE :: 0x1000
LUAC_CONST_OFFSET :: 0x800
LUAC_UPVALUE_OFFSET :: 0xc00
LUAC_LOCALS_OFFSET :: 0xe00

luac_proto_address :: #force_inline proc "contextless" (index: u32) -> u64 {
	return u64(index * LUAC_PROTO_SIZE)
}

// Mirrors LuaProto. It owns the lists, their elements and its name.
Lua_Proto :: struct {
	index:                  u32,
	offset:                 u64,
	size:                   u64,
	// Bytes of the size in front of a string.
	num_size:               u8,
	proto_name:             cstring,
	name_size:              c.int,
	line_defined:           u32,
	lastline_defined:       u32,
	// Only set for Lua 5.0 and 5.1.
	nups:                   u8,
	num_params:             u8,
	is_vararg:              u8,
	max_stack_size:         u8,
	// Offset of the number of instructions, which are code_skipped bytes later.
	code_offset:            u64,
	code_size:              u64,
	code_skipped:           u64,
	// Elements are ^Lua_Const_Entry.
	const_entries:          ^util.Pointer_Vector,
	const_offset:           u64,
	const_size:             u64,
	// Elements are ^Lua_Upvalue_Entry.
	upvalue_entries:        ^util.Pointer_Vector,
	upvalue_offset:         u64,
	upvalue_size:           u64,
	size_upvalues:          u64,
	// Elements are ^Lua_Proto.
	proto_entries:          ^util.List,
	inner_proto_offset:     u64,
	inner_proto_size:       u64,
	debug_offset:           u64,
	debug_size:             u64,
	// Elements are ^Lua_Lineinfo_Entry.
	line_info_entries:      ^util.List,
	// Elements are ^Lua_Abs_Lineinfo_Entry.
	abs_line_info_entries:  ^util.List,
	local_var_offset:       u64,
	local_var_size:         u64,
	// Elements are ^Lua_Local_Var_Entry.
	local_var_info_entries: ^util.Pointer_Vector,
	// The names which have no upvalue entry, elements are ^Lua_Dbg_Upvalue_Entry.
	dbg_upvalue_entries:    ^util.Pointer_Vector,
}

// Mirrors LuaHeaderInfo.
Lua_Header_Info :: struct {
	major:              u8,
	minor:              u8,
	format:             u8,
	endianness:         u8,
	int_size:           u8,
	size_t_size:        u8,
	instruction_size:   u8,
	integer_size:       u8,
	number_size:        u8,
	is_number_integral: u8,
	is_openwrt:         c.bool,
	psize:              c.size_t,
	proto_count:        c.int,
	src_file_name:      cstring,
}

// Mirrors LuaConstEntry.
Lua_Const_Entry :: struct {
	// LUA_V*
	tag:          u8,
	data:         rawptr,
	data_len:     c.int,
	offset:       u64,
	// Offset from the first constant.
	prev_offset:  u64,
	string_start: u64,
	voffset:      u64,
}

// Mirrors LuaUpvalueEntry.
Lua_Upvalue_Entry :: struct {
	instack:      u8,
	idx:          u8,
	kind:         u8,
	offset:       u64,
	voffset:      u64,
	upvalue_name: cstring,
	name_len:     c.int,
	name_offset:  u64,
}

// Mirrors LuaLineinfoEntry.
Lua_Lineinfo_Entry :: struct {
	info_data: u32,
	offset:    u64,
}

// Mirrors LuaAbsLineinfoEntry.
Lua_Abs_Lineinfo_Entry :: struct {
	pc:     c.int,
	line:   c.int,
	offset: u64,
}

// Mirrors LuaLocalVarEntry.
Lua_Local_Var_Entry :: struct {
	varname:     cstring,
	varname_len: c.int,
	start_pc:    c.int,
	end_pc:      c.int,
	offset:      u64,
	voffset:     u64,
	var_size:    c.size_t,
}

// Mirrors LuaDbgUpvalueEntry.
Lua_Dbg_Upvalue_Entry :: struct {
	upvalue_name: cstring,
	name_len:     c.int,
	offset:       u64,
}

// Mirrors LuacBinInfo, which owns everything but the elements of protos_vec and
// all_const_vec: they belong to proto.
Luac_Bin_Info :: struct {
	cpu:           c.int,
	proto:         ^Lua_Proto,
	// Elements are ^Lua_Proto.
	protos_vec:    ^util.Pointer_Vector,
	// Elements are ^Lua_Const_Entry.
	all_const_vec: ^util.Pointer_Vector,
	// Elements are ^Bin_Section.
	section_vec:   ^util.Pointer_Vector,
	// Elements are ^Bin_Symbol.
	symbol_list:   ^util.List,
	// Elements are ^Bin_Addr.
	entry_vec:     ^util.Pointer_Vector,
	// Elements are ^Bin_Source_Line_Sample, which own the name of the file.
	line_nums_vec: ^util.Pointer_Vector,
	// Elements are ^Bin_String.
	string_list:   ^util.List,
	header:        ^Lua_Header_Info,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Lua_Proto, size) == 16)
	#assert(offset_of(Lua_Proto, proto_name) == 32)
	#assert(offset_of(Lua_Proto, line_defined) == 44)
	#assert(offset_of(Lua_Proto, nups) == 52)
	#assert(offset_of(Lua_Proto, max_stack_size) == 55)
	#assert(offset_of(Lua_Proto, code_offset) == 56)
	#assert(offset_of(Lua_Proto, const_entries) == 80)
	#assert(offset_of(Lua_Proto, upvalue_entries) == 104)
	#assert(offset_of(Lua_Proto, proto_entries) == 136)
	#assert(offset_of(Lua_Proto, debug_offset) == 160)
	#assert(offset_of(Lua_Proto, line_info_entries) == 176)
	#assert(offset_of(Lua_Proto, local_var_offset) == 192)
	#assert(offset_of(Lua_Proto, dbg_upvalue_entries) == 216)
	#assert(size_of(Lua_Proto) == 224)
	#assert(offset_of(Lua_Header_Info, is_openwrt) == 10)
	#assert(offset_of(Lua_Header_Info, psize) == 16)
	#assert(offset_of(Lua_Header_Info, proto_count) == 24)
	#assert(offset_of(Lua_Header_Info, src_file_name) == 32)
	#assert(size_of(Lua_Header_Info) == 40)
	#assert(offset_of(Lua_Const_Entry, data) == 8)
	#assert(offset_of(Lua_Const_Entry, data_len) == 16)
	#assert(offset_of(Lua_Const_Entry, offset) == 24)
	#assert(offset_of(Lua_Const_Entry, voffset) == 48)
	#assert(size_of(Lua_Const_Entry) == 56)
	#assert(offset_of(Lua_Upvalue_Entry, kind) == 2)
	#assert(offset_of(Lua_Upvalue_Entry, offset) == 8)
	#assert(offset_of(Lua_Upvalue_Entry, upvalue_name) == 24)
	#assert(offset_of(Lua_Upvalue_Entry, name_offset) == 40)
	#assert(size_of(Lua_Upvalue_Entry) == 48)
	#assert(offset_of(Lua_Lineinfo_Entry, offset) == 8)
	#assert(size_of(Lua_Lineinfo_Entry) == 16)
	#assert(offset_of(Lua_Abs_Lineinfo_Entry, offset) == 8)
	#assert(size_of(Lua_Abs_Lineinfo_Entry) == 16)
	#assert(offset_of(Lua_Local_Var_Entry, varname_len) == 8)
	#assert(offset_of(Lua_Local_Var_Entry, end_pc) == 16)
	#assert(offset_of(Lua_Local_Var_Entry, offset) == 24)
	#assert(offset_of(Lua_Local_Var_Entry, var_size) == 40)
	#assert(size_of(Lua_Local_Var_Entry) == 48)
	#assert(offset_of(Lua_Dbg_Upvalue_Entry, offset) == 16)
	#assert(size_of(Lua_Dbg_Upvalue_Entry) == 24)
	#assert(offset_of(Luac_Bin_Info, cpu) == 0)
	#assert(offset_of(Luac_Bin_Info, proto) == 8)
	#assert(offset_of(Luac_Bin_Info, protos_vec) == 16)
	#assert(offset_of(Luac_Bin_Info, section_vec) == 32)
	#assert(offset_of(Luac_Bin_Info, line_nums_vec) == 56)
	#assert(offset_of(Luac_Bin_Info, header) == 72)
	#assert(size_of(Luac_Bin_Info) == 80)
}

@(private = "file")
free_const_entry :: proc "c" (pointer: rawptr) {
	if pointer != nil {
		util.free((^Lua_Const_Entry)(pointer).data)
		util.free(pointer)
	}
}

@(private = "file")
free_upvalue_entry :: proc "c" (pointer: rawptr) {
	if pointer != nil {
		util.free(rawptr((^Lua_Upvalue_Entry)(pointer).upvalue_name))
		util.free(pointer)
	}
}

@(private = "file")
free_dbg_upvalue_entry :: proc "c" (pointer: rawptr) {
	if pointer != nil {
		util.free(rawptr((^Lua_Dbg_Upvalue_Entry)(pointer).upvalue_name))
		util.free(pointer)
	}
}

@(private = "file")
free_local_var_entry :: proc "c" (pointer: rawptr) {
	if pointer != nil {
		util.free(rawptr((^Lua_Local_Var_Entry)(pointer).varname))
		util.free(pointer)
	}
}

luac_new_proto :: proc "contextless" () -> ^Lua_Proto {
	proto := new_zeroed(Lua_Proto)
	if proto == nil {
		return nil
	}
	proto.const_entries = util.rz_pvector_new(free_const_entry)
	proto.upvalue_entries = util.rz_pvector_new(free_upvalue_entry)
	proto.proto_entries = util.rz_list_newf(luac_free_proto)
	proto.line_info_entries = util.rz_list_newf(util.free)
	proto.abs_line_info_entries = util.rz_list_newf(util.free)
	proto.local_var_info_entries = util.rz_pvector_new(free_local_var_entry)
	proto.dbg_upvalue_entries = util.rz_pvector_new(free_dbg_upvalue_entry)
	if proto.const_entries == nil ||
	   proto.upvalue_entries == nil ||
	   proto.proto_entries == nil ||
	   proto.line_info_entries == nil ||
	   proto.abs_line_info_entries == nil ||
	   proto.local_var_info_entries == nil ||
	   proto.dbg_upvalue_entries == nil {
		log_error("Cannot allocate LuaProto\n", "luac_new_proto")
		luac_free_proto(proto)
		return nil
	}
	return proto
}

luac_free_proto :: proc "c" (pointer: rawptr) {
	proto := (^Lua_Proto)(pointer)
	if proto == nil {
		return
	}
	util.rz_pvector_free(proto.const_entries)
	util.rz_pvector_free(proto.upvalue_entries)
	util.rz_list_free(proto.line_info_entries)
	util.rz_list_free(proto.abs_line_info_entries)
	util.rz_pvector_free(proto.local_var_info_entries)
	util.rz_pvector_free(proto.dbg_upvalue_entries)
	util.rz_list_free(proto.proto_entries)
	util.free(rawptr(proto.proto_name))
	util.free(proto)
}

luac_free_header :: proc "contextless" (header: ^Lua_Header_Info) {
	if header != nil {
		util.free(rawptr(header.src_file_name))
		util.free(header)
	}
}
