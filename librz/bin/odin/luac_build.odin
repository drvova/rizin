// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The largest name of a function, "fcn.0x" and 16 digits with the NUL byte.
LUAC_NAME_SIZE :: 24

// Add a section called "<proto>.<member>" unless it is empty.
luac_add_section :: proc "contextless" (sections: ^util.Pointer_Vector, proto, member: cstring, paddr, vaddr: u64, size: u32, is_code := false) {
	if size == 0 {
		return
	}
	section := cache_new(Bin_Section)
	if section == nil {
		return
	}
	section.name = util.rz_str_newf("%s.%s", proto, member)
	section.vaddr = vaddr
	section.paddr = paddr
	section.size = u64(size)
	section.vsize = u64(size)
	section.is_data = c.bool(!is_code)
	section.bits = 32
	section.arch = "luac"
	section.perm = io.PERM_RX if is_code else io.PERM_R
	if !append_pointer(sections, section) {
		rz_bin_section_free(section)
	}
}

luac_add_entry :: proc "contextless" (entries: ^util.Pointer_Vector, offset: u64) {
	entry := cache_new(Bin_Addr)
	if entry == nil {
		return
	}
	entry.vaddr = offset
	entry.paddr = offset
	entry.type = c.int(Bin_Entry_Type.Program)
	if !append_pointer(entries, entry) {
		util.free(entry)
	}
}

// Copy a vector, but not its elements, which still belong to the original.
bin_share_elements :: proc "contextless" (vector: ^util.Pointer_Vector) -> ^util.Pointer_Vector {
	return (^util.Pointer_Vector)(util.rz_vector_clone(&vector.v)) if vector != nil else nil
}

// The strings of a file can be requested more than once, so callers get copies.
bin_copy_strings :: proc "contextless" (strings: ^util.Pointer_Vector) -> ^util.Pointer_Vector {
	copies := util.rz_pvector_new(rz_bin_string_free)
	if copies == nil {
		return nil
	}
	if length := vector_length(strings); length != 0 && util.rz_vector_reserve(&copies.v, c.size_t(length)) == nil {
		util.rz_pvector_free(copies)
		return nil
	}
	for original in elements(strings, Bin_String) {
		copy := cache_new(Bin_String)
		if copy == nil {
			break
		}
		copy^ = original^
		copy.string = util.rz_str_dup(original.string)
		append_pointer(copies, copy)
	}
	return copies
}

@(private = "file")
free_line_sample :: proc "c" (pointer: rawptr) {
	if pointer != nil {
		util.free(rawptr((^Bin_Source_Line_Sample)(pointer).file))
		util.free(pointer)
	}
}

luac_free_info :: proc "contextless" (info: ^Luac_Bin_Info) {
	if info == nil {
		return
	}
	luac_free_header(info.header)
	luac_free_proto(info.proto)
	util.rz_pvector_free(info.protos_vec)
	util.rz_pvector_free(info.all_const_vec)
	util.rz_pvector_free(info.entry_vec)
	util.rz_list_free(info.symbol_list)
	util.rz_pvector_free(info.line_nums_vec)
	util.rz_pvector_free(info.section_vec)
	util.rz_list_free(info.string_list)
	util.free(info)
}

@(private = "file")
new_info :: proc "contextless" () -> ^Luac_Bin_Info {
	info := cache_new(Luac_Bin_Info)
	if info == nil {
		return nil
	}
	info.protos_vec = util.rz_pvector_new(nil)
	info.all_const_vec = util.rz_pvector_new(nil)
	info.entry_vec = util.rz_pvector_new(util.free)
	info.symbol_list = util.rz_list_newf(util.List_Free(rawptr(rz_bin_symbol_free)))
	info.section_vec = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	info.line_nums_vec = util.rz_pvector_new(free_line_sample)
	info.string_list = util.rz_list_newf(rz_bin_string_free)
	if info.protos_vec == nil ||
	   info.all_const_vec == nil ||
	   info.entry_vec == nil ||
	   info.symbol_list == nil ||
	   info.section_vec == nil ||
	   info.line_nums_vec == nil ||
	   info.string_list == nil {
		luac_free_info(info)
		return nil
	}
	return info
}

@(private = "file")
add_function_symbol :: proc "contextless" (info: ^Luac_Bin_Info, name: cstring, proto: ^Lua_Proto, vaddr: u64) -> ^Bin_Symbol {
	symbol := rz_bin_symbol_new(name, proto.code_offset + proto.code_skipped, vaddr)
	if symbol == nil {
		return nil
	}
	symbol.bind = BIN_BIND_GLOBAL_STR
	symbol.type = BIN_TYPE_FUNC_STR
	symbol.size = u32(proto.code_size)
	if util.rz_list_append(info.symbol_list, symbol) == nil {
		rz_bin_symbol_free(symbol)
		return nil
	}
	return symbol
}

@(private = "file")
add_lines :: proc "contextless" (info: ^Luac_Bin_Info, proto: ^Lua_Proto) {
	for node := proto.line_info_entries.head; node != nil; node = node.next {
		line := (^Lua_Lineinfo_Entry)(node.val)
		sample := cache_new(Bin_Source_Line_Sample)
		if sample == nil {
			return
		}
		sample.address = line.offset
		sample.line = line.info_data
		sample.file = util.rz_str_dup(proto.proto_name)
		if !append_pointer(info.line_nums_vec, sample) {
			free_line_sample(sample)
			return
		}
	}
}

@(private = "file")
add_proto :: proc "contextless" (info: ^Luac_Bin_Info, proto: ^Lua_Proto) {
	vaddr := luac_proto_address(proto.index)
	storage: [LUAC_NAME_SIZE]u8 = ---
	util.snprintf(&storage[0], len(storage), "fcn.%08llx", vaddr)
	name := cstring(&storage[0])

	sections := info.section_vec
	luac_add_section(sections, name, "code", proto.code_offset + proto.code_skipped, vaddr, u32(proto.code_size), is_code = true)
	luac_add_section(sections, name, "const", proto.const_offset, vaddr + LUAC_CONST_OFFSET, u32(proto.const_size))
	luac_add_section(sections, name, "upvalues", proto.upvalue_offset, vaddr + LUAC_UPVALUE_OFFSET, u32(proto.upvalue_size))
	luac_add_section(sections, name, "lvars", proto.local_var_offset, vaddr + LUAC_LOCALS_OFFSET, u32(proto.local_var_size))

	if proto.line_defined == 0 {
		name = "entry0"
	} else {
		util.snprintf(&storage[0], len(storage), "proto%d", c.int(proto.index))
	}
	if symbol := add_function_symbol(info, name, proto, vaddr); symbol != nil {
		symbol.bits = 32
	}
	add_lines(info, proto)

	for constant in elements(proto.const_entries, Lua_Const_Entry) {
		append_pointer(info.all_const_vec, constant)
	}
	append_pointer(info.protos_vec, proto)
	for node := proto.proto_entries.head; node != nil; node = node.next {
		add_proto(info, (^Lua_Proto)(node.val))
	}
}

// Collect the sections, symbols and lines of all functions. The result owns proto
// and header, also if it is nil.
luac_build_info :: proc "contextless" (proto: ^Lua_Proto, header: ^Lua_Header_Info) -> ^Luac_Bin_Info {
	info := new_info()
	if info == nil {
		luac_free_proto(proto)
		luac_free_header(header)
		return nil
	}
	info.cpu = LUAC_CPU
	info.proto = proto
	info.header = header
	add_proto(info, proto)
	// The main function is at the address 0.
	luac_add_entry(info.entry_vec, 0)
	if add_function_symbol(info, "entry0", proto, 0) == nil {
		luac_free_info(info)
		return nil
	}
	return info
}
