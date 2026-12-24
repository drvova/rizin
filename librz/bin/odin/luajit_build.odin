// SPDX-FileCopyrightText: 2026 Arya-1-HR
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// Takes the ownership of the name.
@(private = "file")
add_symbol :: proc "contextless" (info: ^Luajit_Info, name: cstring, offset: u64, size: u32, type: cstring) {
	symbol := new_zeroed(Bin_Symbol)
	if symbol == nil {
		util.free(rawptr(name))
		return
	}
	symbol.name = name
	symbol.vaddr = info.baddr + offset
	symbol.paddr = offset
	symbol.size = size
	symbol.type = type
	symbol.bits = 32
	if !append_pointer(info.symbols, symbol) {
		rz_bin_symbol_free(symbol)
	}
}

// The text can have less characters than length, because it ends at a NUL byte.
@(private = "file")
add_string :: proc "contextless" (info: ^Luajit_Info, text: []u8, offset: u64, length, size: u32) {
	string := new_zeroed(Bin_String)
	if string == nil {
		return
	}
	string.string = util.rz_str_ndup(raw_data(text), len(text))
	string.vaddr = info.baddr + offset
	string.paddr = offset
	string.size = size
	string.length = length
	string.type = .Utf8
	if !append_pointer(info.strings, string) {
		rz_bin_string_free(string)
	}
}

@(private = "file")
add_section :: proc "contextless" (info: ^Luajit_Info, proto, member: cstring, range: Luajit_Range, is_code := false) {
	luac_add_section(info.sections, proto, member, range.offset, info.baddr + range.offset, range.size, is_code)
}

@(private = "file")
describe_objects :: proc "contextless" (info: ^Luajit_Info, proto: ^Luajit_Proto, name: cstring) {
	objects := vector_elements(&proto.objects, Luajit_Object)
	if len(objects) == 0 {
		return
	}
	section := Luajit_Range {
		offset = objects[0].offset,
	}
	for object in objects {
		section.size += object.size
	}
	add_section(info, name, "kgcobj", section)
	for &object in objects {
		symbol: cstring
		type: cstring = "KGC_NUM"
		switch object.type {
		case .Child, .Table:
			continue
		case .Int:
			symbol = util.rz_str_newf("%s_kgcconst_%lld", name, object.bits[0])
		case .Uint:
			symbol = util.rz_str_newf("%s_kgcconst_%llu", name, object.bits[0])
		case .Complex:
			parts := transmute([2]f64)object.bits
			symbol = util.rz_str_newf("%s_kgcconst_%f%+fi", name, parts[0], parts[1])
			type = "KGC_CMPLX"
		case .String:
			length := u32(len(object.text))
			add_string(info, object.text, object.offset, length, length)
			continue
		}
		add_symbol(info, symbol, object.offset, object.size, type)
	}
}

@(private = "file")
describe_constants :: proc "contextless" (info: ^Luajit_Info, proto: ^Luajit_Proto, name: cstring) {
	constants := vector_elements(&proto.constants, Luajit_Value)
	if len(constants) == 0 {
		return
	}
	section := Luajit_Range {
		offset = constants[0].offset,
	}
	for &constant in constants {
		section.size += constant.size
	}
	add_section(info, name, "const", section)
	for &constant in constants {
		symbol: cstring
		if constant.type == .Float {
			symbol = util.rz_str_newf("%s_const_%f", name, transmute(f64)constant.bits)
		} else {
			symbol = util.rz_str_newf("%s_const_%d", name, i32(constant.bits))
		}
		add_symbol(info, symbol, constant.offset, constant.size, "CONST_NUM")
	}
}

@(private = "file")
describe_table_value :: proc "contextless" (info: ^Luajit_Info, value: ^Luajit_Value, name: cstring) {
	symbol: cstring
	type: cstring = "VAL_BOOL"
	switch value.type {
	case .Nil:
		symbol = util.rz_str_newf("%s_val_nil", name)
		type = "VAL_NIL"
	case .False:
		symbol = util.rz_str_newf("%s_val_false", name)
	case .True:
		symbol = util.rz_str_newf("%s_val_true", name)
	case .Int:
		symbol = util.rz_str_newf("%s_val_%d", name, i32(value.bits))
		type = "VAL_NUM"
	case .Float:
		symbol = util.rz_str_newf("%s_val_%f", name, transmute(f64)value.bits)
		type = "VAL_NUM"
	case .String:
		if len(value.text) != 0 {
			add_string(info, value.text, value.offset, value.size, value.size)
		}
		return
	}
	add_symbol(info, symbol, value.offset, value.size, type)
}

@(private = "file")
describe_tables :: proc "contextless" (info: ^Luajit_Info, proto: ^Luajit_Proto, name: cstring) {
	tables := vector_elements(&proto.tables, Luajit_Table)
	if len(tables) == 0 {
		return
	}
	section := Luajit_Range {
		offset = tables[0].offset,
	}
	for &table in tables {
		section.size += table.size
	}
	add_section(info, name, "table", section)
	values := vector_elements(&proto.table_values, Luajit_Value)
	for &table in tables {
		array := values[table.first_value:][:table.array_count]
		hash := values[table.first_value + table.array_count:][:2 * table.hash_count]
		for &value in array {
			describe_table_value(info, &value, name)
		}
		// All keys come before the values.
		for first in 0 ..< 2 {
			for i := first; i < len(hash); i += 2 {
				describe_table_value(info, &hash[i], name)
			}
		}
	}
}

@(private = "file")
describe_variables :: proc "contextless" (info: ^Luajit_Info, proto: ^Luajit_Proto, name: cstring) {
	variables := vector_elements(&proto.variables, Luajit_Variable)
	if len(variables) == 0 {
		return
	}
	// Variables without a name can be between them.
	first := variables[0]
	last := variables[len(variables) - 1]
	add_section(info, name, "localvar", {first.offset, u32(last.offset - first.offset) + last.size})
	for &variable in variables {
		// Only these strings have a terminator in the file.
		length := u32(len(variable.name))
		add_string(info, variable.name, variable.offset, length, length + 1)
	}
}

@(private = "file")
describe_proto :: proc "contextless" (info: ^Luajit_Info, proto: ^Luajit_Proto) {
	storage: [LUAC_NAME_SIZE]u8 = ---
	util.snprintf(&storage[0], len(storage), "fcn.0x%llx", proto.offset)
	name := cstring(&storage[0])

	add_section(info, name, "header", {proto.offset, proto.header_size})
	add_section(info, name, "hdr_debug", proto.header_debug)
	if proto.code.size != 0 {
		add_section(info, name, "code", proto.code, is_code = true)
		luac_add_entry(info.entries, proto.code.offset)
	}
	add_section(info, name, "upvalueinstr", proto.upvalues)
	describe_objects(info, proto, name)
	describe_constants(info, proto, name)
	describe_tables(info, proto, name)
	describe_variables(info, proto, name)
	add_section(info, name, "upvalnames", proto.upvalue_names)
	add_section(info, name, "debug", proto.debug)

	for child in elements(&proto.children, Luajit_Proto) {
		describe_proto(info, child)
	}
}

// Collect the sections, symbols, entries and strings of a function and of all
// functions in it.
luajit_describe :: proc "contextless" (info: ^Luajit_Info, proto: ^Luajit_Proto) {
	if info.file_name != nil {
		length := util.strlen(info.file_name)
		name := ([^]u8)(info.file_name)[:length]
		add_string(info, name, info.name_offset, u32(length), u32(length))
	}
	describe_proto(info, proto)
}
