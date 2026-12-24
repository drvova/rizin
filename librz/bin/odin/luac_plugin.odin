// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-FileCopyrightText: 2026 Arya-1-HR
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Files of the reference compiler and of LuaJIT, which have nothing in common but
// the first two bytes. Both contexts start with the kind of the file.

@(private = "file")
LUAJIT_MAGIC :: "\x1bLJ"
@(private = "file")
GLOBALS_ADDRESS :: 0x10000
@(private = "file")
METATABLES_ADDRESS :: 0x15000
@(private = "file")
STACK_ADDRESS :: 0x20000

// Return the kind of the file, or 0 if it is none.
@(private = "file")
detect :: proc "contextless" (buffer: ^util.Buffer) -> c.int {
	magic: [len(LUAC_MAGIC)]u8
	if util.rz_buf_size(buffer) < size_of(magic) {
		return 0
	}
	util.rz_buf_read_at(buffer, 0, &magic[0], size_of(magic))
	if string(magic[:]) == LUAC_MAGIC {
		return LUAC_CPU
	}
	return LUAJIT_CPU if string(magic[:len(LUAJIT_MAGIC)]) == LUAJIT_MAGIC else 0
}

@(private = "file")
luac_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Luac_Bin_Info {
	return (^Luac_Bin_Info)(file.o.bin_obj)
}

@(private = "file")
luajit_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Luajit_Info {
	return (^Luajit_Info)(file.o.bin_obj)
}

@(private = "file")
is_loaded :: #force_inline proc "contextless" (file: ^Bin_File) -> bool {
	return file != nil && file.o != nil && file.o.bin_obj != nil
}

@(private = "file")
is_luajit :: #force_inline proc "contextless" (file: ^Bin_File) -> bool {
	return (^c.int)(file.o.bin_obj)^ == LUAJIT_CPU
}

@(private = "file")
compare_sections :: proc "c" (a, b, user: rawptr) -> c.int {
	a := (^Bin_Section)(a).paddr
	b := (^Bin_Section)(b).paddr
	return c.int(a > b) - c.int(a < b)
}

@(private = "file")
load_luac :: proc "contextless" (file: ^Bin_File, buffer: ^util.Buffer) -> ^Luac_Bin_Info {
	header := new_zeroed(Lua_Header_Info)
	if header == nil {
		return nil
	}
	offset, ok := luac_read_header(file, header)
	if !ok {
		log_error("Invalid or truncated luac header\n", "load_luac")
		luac_free_header(header)
		return nil
	}
	proto := luac_read_body(buffer, header, offset, u64(file.size))
	if proto == nil {
		log_error("Invalid luac proto\n", "load_luac")
		luac_free_header(header)
		return nil
	}
	info := luac_build_info(proto, header)
	if info != nil {
		util.rz_pvector_sort(info.section_vec, compare_sections, nil)
	}
	return info
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	switch detect(buffer) {
	case LUAC_CPU:
		object.bin_obj = load_luac(file, buffer)
	case LUAJIT_CPU:
		object.bin_obj = luajit_load(file, buffer, object.opts.baseaddr)
	case:
		return false
	}
	return object.bin_obj != nil
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return detect(buffer) != 0
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	if !util.precondition(is_loaded(file)) {
		return
	}
	if is_luajit(file) {
		luajit_free_info(luajit_of(file))
	} else {
		luac_free_info(luac_of(file))
	}
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if !util.precondition(is_loaded(file)) {
		return nil
	}
	return luajit_of(file).bin_info if is_luajit(file) else luac_make_info(file, luac_of(file).header)
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(is_loaded(file)) {
		return nil
	}
	entries := luajit_of(file).entries if is_luajit(file) else luac_of(file).entry_vec
	return bin_share_elements(entries)
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(is_loaded(file)) {
		return nil
	}
	sections := luajit_of(file).sections if is_luajit(file) else luac_of(file).section_vec
	return bin_share_elements(sections)
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(is_loaded(file)) {
		return nil
	}
	if is_luajit(file) {
		return bin_share_elements(luajit_of(file).symbols)
	}
	symbols := util.rz_pvector_new(nil)
	for node := luac_of(file).symbol_list.head; symbols != nil && node != nil; node = node.next {
		append_pointer(symbols, node.val)
	}
	return symbols
}

@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(is_loaded(file)) {
		return nil
	}
	if is_luajit(file) {
		return bin_copy_strings(luajit_of(file).strings)
	}
	options: Bin_String_Search_Options
	rz_bin_string_search_opt_init(&options)
	options.mode = .Read_Only_Sections
	options.string_encoding = .Utf8
	return rz_bin_file_strings(file, &options)
}

@(private = "file")
add_map :: proc "contextless" (maps: ^util.Pointer_Vector, value: Bin_Map) -> bool {
	mapping := new_zeroed(Bin_Map)
	if mapping == nil {
		return false
	}
	mapping^ = value
	mapping.name = util.rz_str_dup(value.name)
	if !append_pointer(maps, mapping) {
		rz_bin_map_free(mapping)
		return false
	}
	return true
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(is_loaded(file)) || is_luajit(file) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	for section in elements(luac_of(file).section_vec, Bin_Section) {
		value := Bin_Map {
			paddr = section.paddr,
			vaddr = section.vaddr,
			psize = section.size,
			vsize = section.size,
			perm  = section.perm,
			name  = section.name,
		}
		if !add_map(result, value) {
			util.rz_pvector_free(result)
			return nil
		}
	}
	add_map(result, {name = "lua.globals", vaddr = GLOBALS_ADDRESS, vsize = 0x1000, perm = io.PERM_RW})
	add_map(result, {name = "lua.metatables", vaddr = METATABLES_ADDRESS, vsize = 0x1000, perm = io.PERM_R})
	add_map(result, {name = "lua.stack", vaddr = STACK_ADDRESS, vsize = 0x10000, perm = io.PERM_RW})
	return result
}

@(private = "file")
describe_constants :: proc "contextless" (parent: ^util.Structured_Data, proto: ^Lua_Proto) {
	constants := elements(proto.const_entries, Lua_Const_Entry)
	if len(constants) == 0 {
		return
	}
	output := util.rz_structured_data_map_add_array(parent, "constants")
	if output == nil {
		return
	}
	for constant in constants {
		switch constant.tag {
		case LUA_VSHRSTR, LUA_VLNGSTR:
			util.rz_structured_data_array_add_string(output, cstring(constant.data) if constant.data != nil else "NULL")
		case LUA_VNUMINT:
			util.rz_structured_data_array_add_signed(output, (^i64)(constant.data)^)
		case LUA_VNUMFLT:
			util.rz_structured_data_array_add_double(output, (^f64)(constant.data)^)
		case LUA_VFALSE, LUA_VTRUE:
			util.rz_structured_data_array_add_boolean(output, (^c.bool)(constant.data)^)
		case LUA_VNIL:
			util.rz_structured_data_array_add_string(output, "NIL")
		case LUA_OPENWRT_INT32:
			util.rz_structured_data_array_add_signed(output, i64((^i32)(constant.data)^))
		}
	}
}

@(private = "file")
describe_proto :: proc "contextless" (parent: ^util.Structured_Data, proto: ^Lua_Proto, minor: u8) {
	add :: util.rz_structured_data_map_add_unsigned
	name: [LUAC_NAME_SIZE]u8
	util.snprintf(&name[0], len(name), "fcn.%08llx", proto.offset)
	output := util.rz_structured_data_map_add_map(parent, cstring(&name[0]))
	if output == nil {
		return
	}
	if proto.line_defined == 0 {
		util.snprintf(&name[0], len(name), "main.%08llx", proto.offset)
	}
	util.rz_structured_data_map_add_string(output, "proto_name", cstring(&name[0]))
	add(output, "start_line", u64(proto.line_defined), false)
	add(output, "last_line", u64(proto.lastline_defined), false)
	add(output, "instructions", proto.code_size / (8 if minor == 0 else 4), false)
	add(output, "num_params", u64(proto.num_params), false)
	add(output, "slots", u64(proto.max_stack_size), false)
	add(output, "functions", u64(proto.proto_entries.length), false)
	add(output, "locals", u64(vector_length(proto.local_var_info_entries)), false)
	add(output, "upvalues", u64(vector_length(proto.upvalue_entries)), false)
	describe_constants(output, proto)
}

@(private = "file")
describe_file :: proc "contextless" (root: ^util.Structured_Data, luac: ^Luac_Bin_Info, info: ^Bin_Info) -> bool {
	output := util.rz_structured_data_map_add_map(root, "luac-info")
	if output == nil {
		return false
	}
	version := util.rz_structured_data_map_add_map(output, "version")
	if version == nil {
		return false
	}
	util.rz_structured_data_map_add_signed(version, "major", i64(luac.header.major))
	util.rz_structured_data_map_add_signed(version, "minor", i64(luac.header.minor))
	util.rz_structured_data_map_add_string(output, "compiler", info.compiler)
	if info.guid != nil {
		util.rz_structured_data_map_add_string(output, "source_file_name", info.guid)
	}
	header_size := luac.proto.offset - 1
	util.rz_structured_data_map_add_unsigned(output, "header_size", header_size, false)
	util.rz_structured_data_map_add_unsigned(output, "body_size", luac.proto.size, false)
	util.rz_structured_data_map_add_unsigned(output, "file_size", header_size + luac.proto.size, false)

	protos := util.rz_structured_data_map_add_map(output, "protos")
	if protos == nil {
		return false
	}
	describe_proto(protos, luac.proto, luac.header.minor)
	for node := luac.proto.proto_entries.head; node != nil; node = node.next {
		describe_proto(protos, (^Lua_Proto)(node.val), luac.header.minor)
	}
	return true
}

// Describe the file with its main function and the functions directly in it.
@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(is_loaded(file)) || is_luajit(file) {
		return nil
	}
	luac := luac_of(file)
	info := luac_make_info(file, luac.header)
	defer rz_bin_info_free(info)
	root := util.rz_structured_data_new_map()
	if info == nil || root == nil || !describe_file(root, luac, info) {
		util.rz_structured_data_free(root)
		return nil
	}
	return root
}

@(export)
rz_bin_plugin_luac: Bin_Plugin = {
	name          = "luac",
	desc          = "Lua compiled binary",
	license       = "LGPL3",
	author        = "Heersin",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	entries       = entries,
	sections      = sections,
	symbols       = symbols,
	info          = info,
	bin_structure = structure,
	strings       = strings,
	maps          = maps,
}
