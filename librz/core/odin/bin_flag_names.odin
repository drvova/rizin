// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Names of the flags for classes, methods and fields.
package rz_core

import binary "rz:bin/odin"
import util "rz:util/odin"

// Number of columns of the short form of method flags
@(private = "file")
FLAGS_WIDTH :: 4

// Appends the visibility with dots between its words, for example
// ".public.static".
@(private = "file")
append_visibility :: proc "contextless" (buffer: ^util.String_Buffer, visibility: cstring) {
	words := ([^]u8)(util.rz_str_dup(visibility))
	defer util.free(words)
	util.rz_str_replace_ch(words, ' ', '.', true)
	util.rz_strbuf_appendf(buffer, ".%s", cstring(words))
}

@(private = "file")
append_method_flags :: proc "contextless" (buffer: ^util.String_Buffer, flags: u64) {
	for index in uint(0) ..< 64 {
		flag := flags & (1 << index)
		if flag == 0 {
			continue
		}
		if name := binary.rz_bin_get_meth_flag_string(flag, false); name != nil {
			util.rz_strbuf_appendf(buffer, ".%s", name)
		}
	}
}

// Releases the buffer and returns its filtered text.
@(private = "file")
filtered_name :: proc "contextless" (buffer: ^util.String_Buffer) -> cstring {
	name := util.rz_strbuf_drain(buffer)
	util.rz_name_filter(name, -1, true)
	return cstring(name)
}

@(private = "file")
class_name_buffer :: proc "contextless" (kind: cstring, class: ^binary.Bin_Class) -> ^util.String_Buffer {
	buffer := util.rz_strbuf_new(kind)
	append_visibility(buffer, class.visibility_str if class.visibility_str != nil else "public")
	util.rz_strbuf_appendf(buffer, ".%s", class.name)
	return buffer
}

@(export)
rz_core_bin_class_build_flag_name :: proc "c" (class: ^binary.Bin_Class) -> cstring {
	if !util.precondition(class != nil) {
		return nil
	}
	return filtered_name(class_name_buffer("class", class)) if class.name != nil else nil
}

@(export)
rz_core_bin_super_build_flag_name :: proc "c" (class: ^binary.Bin_Class) -> cstring {
	if !util.precondition(class != nil) {
		return nil
	}
	if class.name == nil || class.super == nil {
		return nil
	}
	buffer := class_name_buffer("super", class)
	util.rz_strbuf_appendf(buffer, ".%s", class.super)
	return filtered_name(buffer)
}

@(private = "file")
member_flag_name :: proc "contextless" (
	kind: cstring,
	class_name, name, visibility: cstring,
	flags: u64,
) -> cstring {
	buffer := util.rz_strbuf_new(kind)
	if visibility != nil {
		append_visibility(buffer, visibility)
	} else {
		append_method_flags(buffer, flags)
	}
	util.rz_strbuf_appendf(buffer, ".%s.%s", class_name, name)
	return filtered_name(buffer)
}

@(export)
rz_core_bin_method_build_flag_name :: proc "c" (
	class: ^binary.Bin_Class,
	method: ^binary.Bin_Symbol,
) -> cstring {
	if !util.precondition(class != nil && method != nil) {
		return nil
	}
	if class.name == nil || method.name == nil {
		return nil
	}
	name := method.dname if method.dname != nil else method.name
	return member_flag_name("method", class.name, name, method.visibility_str, method.method_flags)
}

@(export)
rz_core_bin_field_build_flag_name :: proc "c" (
	class: ^binary.Bin_Class,
	field: ^binary.Bin_Class_Field,
) -> cstring {
	if !util.precondition(class != nil && field != nil) {
		return nil
	}
	if class.name == nil || field.name == nil {
		return nil
	}
	return member_flag_name("field", class.name, field.name, field.visibility_str, field.flags)
}

// Appends the names of the flags to the array which is open in pj. Flags
// without a name are written as numbers.
@(private)
bin_method_flags_to_json :: proc "contextless" (pj: ^util.Pj, flags: u64) {
	for index in uint(0) ..< 64 {
		flag := flags & (1 << index)
		if flag == 0 {
			continue
		}
		if name := binary.rz_bin_get_meth_flag_string(flag, false); name != nil {
			util.pj_s(pj, name)
			continue
		}
		number: [24]u8
		util.snprintf(&number[0], len(number), "0x%08llx", flag)
		util.pj_s(pj, cstring(&number[0]))
	}
}

// Returns the flags as an array in JSON, or else one character for each flag.
@(export)
rz_core_bin_method_flags_str :: proc "c" (flags: u64, mode: Output_Mode) -> cstring {
	buffer := util.rz_strbuf_new("")
	if mode == .Json {
		pj := util.pj_new()
		defer util.pj_free(pj)
		util.pj_a(pj)
		bin_method_flags_to_json(pj, flags)
		util.pj_end(pj)
		util.rz_strbuf_append(buffer, cstring(util.pj_string(pj)))
		return cstring(util.rz_strbuf_drain(buffer))
	}
	width := 0
	for index in uint(0) ..< 64 {
		flag := flags & (1 << index)
		if flag == 0 {
			continue
		}
		symbol := binary.rz_bin_get_meth_flag_string(flag, true)
		util.rz_strbuf_append(buffer, symbol if symbol != nil else "?")
		width += 1
	}
	for _ in width ..< FLAGS_WIDTH {
		util.rz_strbuf_append(buffer, " ")
	}
	return cstring(util.rz_strbuf_drain(buffer))
}
