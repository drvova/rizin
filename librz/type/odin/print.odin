// SPDX-FileCopyrightText: 2013-2020 sivaramaaa <sivaramaaa@gmail.com>
// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2019-2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
ANONYMOUS_PREFIX :: "anonymous "

@(private = "file")
TYPE_OPTIONS :: Print_Options{.Zero_Vla, .No_End_Semicolon, .Anonymous}

@(private = "file")
DECLARATION_OPTIONS :: Print_Options{.Zero_Vla, .No_End_Semicolon}

@(private = "file")
ARGUMENT_OPTIONS :: Print_Options{.Zero_Vla, .No_End_Semicolon, .Unfold_Anon_Only_Strict}

// A struct or union which is being unfolded. They are on the stack of the
// recursion, from the innermost to the outermost.
@(private = "file")
Unfolded :: struct {
	type:  ^Base_Type,
	outer: ^Unfolded,
}

append_text :: #force_inline proc "contextless" (buffer: ^util.String_Buffer, text: cstring) {
	util.rz_strbuf_append(buffer, text)
}

// Returns the content of the buffer, which the caller releases with free().
take_text :: #force_inline proc "contextless" (buffer: ^util.String_Buffer) -> cstring {
	return cstring(util.rz_strbuf_drain_nofree(buffer))
}

is_anonymous :: #force_inline proc "contextless" (name: cstring) -> bool {
	return libc.strncmp(name, ANONYMOUS_PREFIX, len(ANONYMOUS_PREFIX)) == 0
}

@(private = "file")
append_tabs :: proc "contextless" (buffer: ^util.String_Buffer, count: c.int) {
	for _ in 0 ..< count {
		append_text(buffer, "\t")
	}
}

// Appends "struct name". The names of anonymous types are only printed if
// options has .Anonymous.
@(private = "file")
append_composite_name :: proc "contextless" (
	buffer: ^util.String_Buffer,
	keyword: cstring,
	base: ^Base_Type,
	is_anon: bool,
	options: Print_Options,
) {
	append_text(buffer, keyword)
	if !is_anon || .Anonymous in options {
		append_text(buffer, " ")
		append_text(buffer, base.name)
	}
}

// Returns false if there is no representation.
@(private = "file")
append_identifier :: proc "contextless" (
	typedb: ^Type_DB,
	type: ^Type,
	base: ^Base_Type,
	buffer: ^util.String_Buffer,
	options: Print_Options,
) -> bool {
	name := type.identifier.name
	if base == nil && .Allow_Non_Existent_Base_Type not_in options {
		append_text(buffer, "unknown_t")
		return true
	}
	if base != nil && base.kind == .Typedef && .Show_Typedef in options {
		target: util.String_Buffer
		if !append_type(typedb, base.type, nil, &target, TYPE_OPTIONS, 0, 0, nil) {
			log_error(
				"Failed to get type representation of typedef of base type: %s\n",
				base.name,
				"type_decl_as_pretty_string",
			)
			util.rz_strbuf_fini(&target)
			return false
		}
		append_text(buffer, "typedef ")
		append_text(buffer, cstring(util.rz_strbuf_get(&target)))
		util.rz_strbuf_fini(&target)
		return true
	}
	if base != nil && base.kind > max(Base_Type_Kind) {
		util.warn_if_reached()
		return true
	}
	if type.identifier.is_const {
		append_text(buffer, "const ")
	}
	if base == nil {
		append_text(buffer, name)
		return true
	}
	is_anon := is_anonymous(name)
	switch base.kind {
	case .Struct:
		append_composite_name(buffer, "struct", base, is_anon, options)
	case .Union:
		append_composite_name(buffer, "union", base, is_anon, options)
	case .Enum:
		append_composite_name(buffer, "enum", base, is_anon, options)
	case .Typedef:
		append_text(buffer, base.name)
	case .Atomic:
		append_text(buffer, name)
	}
	return true
}

// The parts of a declaration: the type, the pointers in front of the identifier
// and the dimensions of the arrays after it.
@(private = "file")
Declaration :: struct {
	name:     ^util.String_Buffer,
	pointers: util.String_Buffer,
	arrays:   util.String_Buffer,
}

@(private = "file")
append_declaration :: proc "contextless" (
	typedb: ^Type_DB,
	type: ^Type,
	parts: ^Declaration,
	options: Print_Options,
) -> bool {
	if !util.precondition(typedb != nil && type != nil) {
		return false
	}
	switch type.kind {
	case .Identifier:
		if type.identifier.name == nil {
			return false
		}
		base := rz_type_db_get_base_type(typedb, type.identifier.name)
		return append_identifier(typedb, type, base, parts.name, options)
	case .Pointer:
		if rz_type_is_callable_ptr_nested(type) {
			append_callable_pointer(typedb, type, parts.name, .Zero_Vla in options)
			return true
		}
		append_declaration(typedb, type.pointer.type, parts, options)
		append_text(&parts.pointers, "* const " if type.pointer.is_const else "*")
	case .Array:
		if rz_type_is_callable_ptr_nested(type) {
			append_callable_pointer(typedb, type, parts.name, .Zero_Vla in options)
			return true
		}
		append_dimension(&parts.arrays, i64(type.array.count), .Zero_Vla in options)
		append_declaration(typedb, type.array.type, parts, options)
	case .Callable:
		if text := rz_type_callable_as_string(typedb, type.callable); text != nil {
			append_text(parts.name, text)
			util.free(rawptr(text))
		}
	case:
		util.warn_if_reached()
	}
	return true
}

// Appends the size of an array, where 0 means a variable length.
append_dimension :: proc "contextless" (buffer: ^util.String_Buffer, count: i64, zero_vla: bool) {
	if count != 0 {
		util.rz_strbuf_appendf(buffer, "[%lld]", count)
	} else {
		append_text(buffer, "[0]" if zero_vla else "[]")
	}
}

@(private = "file")
append_members :: proc "contextless" (
	typedb: ^Type_DB,
	base: ^Base_Type,
	buffer: ^util.String_Buffer,
	options: Print_Options,
	unfold_level, indent_level: c.int,
	outer: ^Unfolded,
) {
	is_multiline := .Multiline in options
	separator := cstring("\n") if is_multiline else cstring(" ")
	unfolded := Unfolded{base, outer}
	append_text(buffer, " {")
	members := members_of(base)
	if len(members) != 0 {
		append_text(buffer, separator)
	}
	for &member in members {
		if !append_type(
			typedb,
			member.type,
			member.name,
			buffer,
			options,
			unfold_level - 1,
			indent_level + 1,
			&unfolded,
		) {
			append_text(buffer, "(null)")
		} else if rz_type_struct_member_is_bitfield(&member) {
			// Every member ends with a semicolon.
			util.rz_strbuf_slice(buffer, 0, buffer.length - 1)
			util.rz_strbuf_appendf(buffer, " : %u;", c.uint(member.size))
		}
		append_text(buffer, separator)
	}
	if is_multiline {
		append_tabs(buffer, indent_level)
	}
	append_text(buffer, "}")
}

@(private = "file")
append_cases :: proc "contextless" (
	typedb: ^Type_DB,
	base: ^Base_Type,
	buffer: ^util.String_Buffer,
	options: Print_Options,
	indent_level: c.int,
) {
	is_multiline := .Multiline in options
	separator := cstring("\n") if is_multiline else cstring(" ")
	if base.type != nil {
		start := buffer.length
		append_text(buffer, " : ")
		if !append_type(typedb, base.type, nil, buffer, TYPE_OPTIONS, 0, 0, nil) {
			util.rz_strbuf_slice(buffer, 0, start)
		}
	}
	append_text(buffer, " {")
	cases := cases_of(base)
	if len(cases) != 0 {
		append_text(buffer, separator)
	}
	for item, i in cases {
		if is_multiline {
			append_tabs(buffer, indent_level + 1)
		}
		is_last := i == len(cases) - 1
		util.rz_strbuf_appendf(
			buffer,
			"%s = 0x%llx%s%s",
			item.name,
			item.val,
			cstring("") if is_last else cstring(","),
			separator,
		)
	}
	if is_multiline {
		append_tabs(buffer, indent_level)
	}
	append_text(buffer, "}")
}

@(private = "file")
is_unfolding :: proc "contextless" (type: ^Base_Type, outer: ^Unfolded) -> bool {
	for entry := outer; entry != nil; entry = entry.outer {
		if entry.type == type {
			return true
		}
	}
	return false
}

// Appends the type to buffer. Returns false without a change if there is no
// representation. outer has the types which are printed around this one. A type
// which contains itself by value is not unfolded again.
@(private = "file")
append_type :: proc "contextless" (
	typedb: ^Type_DB,
	type: ^Type,
	identifier: cstring,
	buffer: ^util.String_Buffer,
	options: Print_Options,
	unfold_level, indent_level: c.int,
	outer: ^Unfolded,
) -> bool {
	if !util.precondition(typedb != nil && type != nil) || unfold_level < 0 {
		return false
	}
	is_root := indent_level == 0
	identifier := identifier
	start := buffer.length
	if .Multiline in options {
		append_tabs(buffer, indent_level)
	}
	parts := Declaration {
		name = buffer,
	}
	defer {
		util.rz_strbuf_fini(&parts.pointers)
		util.rz_strbuf_fini(&parts.arrays)
	}
	if !append_declaration(typedb, type, &parts, options) {
		util.rz_strbuf_slice(buffer, 0, start)
		return false
	}

	base: ^Base_Type
	if type.kind == .Identifier {
		base = rz_type_db_get_base_type(typedb, type.identifier.name)
	} else if type.kind == .Callable || rz_type_is_callable_ptr_nested(type) {
		// It is part of the declaration of the callable.
		identifier = nil
	}
	if base != nil {
		is_anon_only := .Unfold_Anon_Only_Strict in options || (.Unfold_Anon_Only in options && !is_root)
		is_unfolded := unfold_level != 0 && (!is_anon_only || is_anonymous(type.identifier.name))
		switch base.kind {
		case .Struct, .Union:
			if is_unfolded && !is_unfolding(base, outer) {
				append_members(typedb, base, buffer, options, unfold_level, indent_level, outer)
			}
		case .Enum:
			if is_unfolded {
				append_cases(typedb, base, buffer, options, indent_level)
			}
		case .Typedef:
			if .Show_Typedef in options && !rz_type_is_callable_ptr_nested(base.type) {
				append_text(buffer, " ")
				append_text(buffer, base.name)
			}
		case .Atomic:
		case:
			util.warn_if_reached()
		}
	}

	if parts.pointers.length != 0 || identifier != nil || parts.arrays.length != 0 {
		append_text(buffer, " ")
		append_text(buffer, cstring(util.rz_strbuf_get(&parts.pointers)))
		append_text(buffer, text_or_empty(identifier))
		append_text(buffer, cstring(util.rz_strbuf_get(&parts.arrays)))
	}
	if !is_root || .No_End_Semicolon not_in options {
		append_text(buffer, ";")
	}
	if is_root && .End_Newline in options {
		append_text(buffer, "\n")
	}
	return true
}

// Appends the type like rz_type_as_string().
append_type_text :: proc "contextless" (typedb: ^Type_DB, type: ^Type, buffer: ^util.String_Buffer) -> bool {
	return append_type(typedb, type, nil, buffer, TYPE_OPTIONS, 0, 0, nil)
}

// Appends the declaration of an argument like
// rz_type_identifier_declaration_as_string().
append_argument_text :: proc "contextless" (
	typedb: ^Type_DB,
	type: ^Type,
	identifier: cstring,
	buffer: ^util.String_Buffer,
) -> bool {
	return append_type(typedb, type, identifier, buffer, ARGUMENT_OPTIONS, 1, 0, nil)
}

// Returns the type in C syntax. A negative unfold_level unfolds all nested
// types, 0 prints only their names. identifier is optional.
@(export)
rz_type_as_pretty_string :: proc "c" (
	typedb: ^Type_DB,
	type: ^Type,
	identifier: cstring,
	options: Print_Options,
	unfold_level: c.int,
) -> cstring {
	if !util.precondition(typedb != nil && type != nil) {
		return nil
	}
	level := unfold_level if unfold_level >= 0 else max(c.int)
	text: util.String_Buffer
	if !append_type(typedb, type, identifier, &text, options, level, 0, nil) {
		util.rz_strbuf_fini(&text)
		return nil
	}
	return take_text(&text)
}

// Returns the type in C syntax without its members.
@(export)
rz_type_as_string :: proc "c" (typedb: ^Type_DB, type: ^Type) -> cstring {
	if !util.precondition(typedb != nil && type != nil) {
		return nil
	}
	return rz_type_as_pretty_string(typedb, type, nil, TYPE_OPTIONS, 0)
}

// Returns the type in C syntax with its members, whose types are not unfolded.
@(export)
rz_type_declaration_as_string :: proc "c" (typedb: ^Type_DB, type: ^Type) -> cstring {
	if !util.precondition(typedb != nil && type != nil) {
		return nil
	}
	return rz_type_as_pretty_string(typedb, type, nil, DECLARATION_OPTIONS, 1)
}

// Returns the declaration of a variable. Only anonymous types are unfolded.
@(export)
rz_type_identifier_declaration_as_string :: proc "c" (
	typedb: ^Type_DB,
	type: ^Type,
	identifier: cstring,
) -> cstring {
	if !util.precondition(typedb != nil && type != nil) {
		return nil
	}
	return rz_type_as_pretty_string(typedb, type, identifier, ARGUMENT_OPTIONS, 1)
}
