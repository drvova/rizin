// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 Skia <skia@libskia.so>
// SPDX-License-Identifier: LGPL-3.0-only

// Conversion of types to `pf` formats, and the table of the named formats.
//
// A format has two parts separated by a space: the specifiers, and the names of
// the fields with their types, for example
//
//	"[2]Ex2t(unix32) (pe_machine)machine NumberOfSections TimeDateStamp"
//
// for
//
//	struct {
//		pe_machine machine; // An enum with 2 bytes
//		uint16_t NumberOfSections;
//		datetime_t TimeDateStamp;
//	};
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_type_db_base_type_unwrap_typedef :: proc(typedb: ^Type_DB, type: ^Base_Type) -> ^Type ---
	rz_type_db_get_base_type :: proc(typedb: ^Type_DB, name: cstring) -> ^Base_Type ---
	rz_type_db_load_pending :: proc(typedb: ^Type_DB) ---
	rz_type_get_base_type :: proc(typedb: ^Type_DB, type: ^Type) -> ^Base_Type ---
	rz_type_identifier :: proc(type: ^Type) -> cstring ---
	rz_type_is_atomic :: proc(typedb: ^Type_DB, type: ^Type) -> c.bool ---
	rz_type_is_callable_ptr :: proc(type: ^Type) -> c.bool ---
	rz_type_is_callable_ptr_nested :: proc(type: ^Type) -> c.bool ---
	rz_type_is_char_ptr :: proc(type: ^Type) -> c.bool ---
	rz_type_is_identifier :: proc(type: ^Type) -> c.bool ---
	rz_type_is_void_ptr :: proc(type: ^Type) -> c.bool ---
}

@(private = "file")
warn_unless :: proc "contextless" (ok: bool, expression := #caller_expression(ok), location := #caller_location) {
	if ok {
		return
	}
	util.rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: runtime check failed: (%.*s)\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
		c.int(len(expression)),
		raw_data(expression),
	)
}

// The typedefs which are being resolved, innermost first. A typedef can refer
// to itself in several steps or through a pointer.
@(private = "file")
Typedef_Chain :: struct {
	type:  ^Base_Type,
	outer: ^Typedef_Chain,
}

@(private = "file")
is_resolving :: proc "contextless" (chain: ^Typedef_Chain, type: ^Base_Type) -> bool {
	for current := chain; current != nil; current = current.outer {
		if current.type == type {
			return true
		}
	}
	return false
}

// The buffers for the two parts of a format.
@(private = "file")
Format_Pair :: struct {
	specifiers: util.String_Buffer,
	fields:     util.String_Buffer,
}

@(private = "file")
init_pair :: proc "contextless" (pair: ^Format_Pair) {
	util.rz_strbuf_init(&pair.specifiers)
	util.rz_strbuf_init(&pair.fields)
}

// Joins the parts and releases the buffers.
@(private = "file")
join_pair :: proc "contextless" (pair: ^Format_Pair) -> cstring {
	util.rz_strbuf_append(&pair.specifiers, " ")
	util.rz_strbuf_append(&pair.specifiers, cstring(util.rz_strbuf_get(&pair.fields)))
	util.rz_strbuf_fini(&pair.fields)
	text := util.rz_strbuf_drain_nofree(&pair.specifiers)
	util.rz_str_trim_tail(text)
	return cstring(text)
}

// Appends "name " or "(type)name " unless fields is nil.
@(private = "file")
append_field :: proc "contextless" (fields: ^util.String_Buffer, name: cstring, type: cstring = nil) {
	if fields == nil {
		return
	}
	if type != nil {
		util.rz_strbuf_appendf(fields, "(%s)%s ", type, name)
	} else {
		util.rz_strbuf_appendf(fields, "%s ", name)
	}
}

// Returns the name of the type, of the elements of an array, or of the target of
// a pointer.
@(private = "file")
name_of :: proc "contextless" (type: ^Type) -> cstring {
	current := type
	for {
		switch current.kind {
		case .Identifier:
			return current.identifier.name
		case .Array:
			current = current.array.type
		case .Pointer:
			current = current.pointer.type
		case .Callable:
			return current.callable.name
		case:
			util.warn_if_reached()
			return nil
		}
	}
}

// Whether type is a pointer to void. rz_type_is_void_ptr() does not see through
// typedefs like PVOID or LPVOID, which must not become a "*" with nothing behind
// it, since void has no format.
@(private = "file")
points_to_void :: proc "contextless" (typedb: ^Type_DB, type: ^Type) -> bool {
	// The typedefs can be circular.
	MAX_TYPEDEFS :: 16
	target := type.pointer.type
	if target == nil || target.kind != .Identifier || target.identifier.kind != .Unspecified {
		return false
	}
	name := target.identifier.name
	for i := 0; i < MAX_TYPEDEFS && name != nil; i += 1 {
		if util.strcmp(name, "void") == 0 {
			return true
		}
		base := rz_type_db_get_base_type(typedb, name)
		if base == nil {
			return false
		}
		if base.kind == .Atomic {
			return base.name != nil && util.strcmp(base.name, "void") == 0
		}
		if base.kind != .Typedef || base.type == nil || base.type.kind != .Identifier {
			return false
		}
		name = base.type.identifier.name
	}
	return false
}

@(private = "file")
append_count :: #force_inline proc "contextless" (specifiers: ^util.String_Buffer, type: ^Type) {
	util.rz_strbuf_appendf(specifiers, "[%lld]", type.array.count)
}

// Appends the specifiers of a type which is not unfolded.
@(private = "file")
append_type :: proc "contextless" (typedb: ^Type_DB, specifiers: ^util.String_Buffer, type: ^Type, chain: ^Typedef_Chain) {
	// There is nothing useful to print for a function.
	if type.kind == .Callable || rz_type_is_void_ptr(type) || rz_type_is_callable_ptr(type) {
		util.rz_strbuf_append(specifiers, "p")
	} else if rz_type_is_char_ptr(type) {
		util.rz_strbuf_append(specifiers, "z")
	} else {
		append_nested_type(typedb, specifiers, type, chain)
	}
}

// Like append_type(), but without the exceptions for the outermost type: a
// typedef of char * is "*c", so that the pointer is shown.
@(private = "file")
append_nested_type :: proc "contextless" (
	typedb: ^Type_DB,
	specifiers: ^util.String_Buffer,
	type: ^Type,
	chain: ^Typedef_Chain,
) {
	current := type
	for {
		if current.kind == .Array {
			append_count(specifiers, current)
			current = current.array.type
		} else if current.kind == .Pointer {
			if points_to_void(typedb, current) {
				util.rz_strbuf_append(specifiers, "p")
				return
			}
			util.rz_strbuf_append(specifiers, "*")
			current = current.pointer.type
		} else {
			break
		}
	}
	if current.kind != .Identifier {
		return
	}
	if format := rz_type_db_format_get(typedb, current.identifier.name); format != nil {
		util.rz_strbuf_append(specifiers, format)
		return
	}
	switch current.identifier.kind {
	case .Struct, .Union:
		util.rz_strbuf_append(specifiers, "?")
	case .Enum:
		util.rz_strbuf_append(specifiers, "E")
	case .Unspecified:
		if base := rz_type_get_base_type(typedb, current); base != nil {
			append_folded(typedb, specifiers, nil, base, current.identifier.name, chain)
		}
	}
}

// Appends a field with the type to the specifiers, and to the fields unless they
// are nil. Structs and unions are only referred to by name.
@(private = "file")
append_folded :: proc "contextless" (
	typedb: ^Type_DB,
	specifiers, fields: ^util.String_Buffer,
	type: ^Base_Type,
	name: cstring,
	chain: ^Typedef_Chain,
) {
	if !util.precondition(name != nil) {
		return
	}
	switch type.kind {
	case .Struct, .Union:
		util.rz_strbuf_append(specifiers, "?")
		append_field(fields, name, type.name)
	case .Enum:
		// The enums for bit flags have a format.
		util.rz_strbuf_append(specifiers, "B" if rz_type_db_format_get(typedb, type.name) != nil else "E")
		append_field(fields, name, type.name)
	case .Typedef:
		target := rz_type_identifier(type.type) if rz_type_is_identifier(type.type) else nil
		if is_equal(target, type.name) || is_resolving(chain, type) {
			util.rz_strbuf_append(specifiers, "p")
			append_field(fields, name)
			return
		}
		inner := Typedef_Chain{type, chain}
		append_type(typedb, specifiers, type.type, &inner)
		if rz_type_is_atomic(typedb, type.type) {
			append_field(fields, name)
		} else {
			append_field(fields, name, type.name)
		}
	case .Atomic:
		// Fields without a format are skipped.
		if format := rz_type_db_format_get(typedb, type.name); format != nil {
			util.rz_strbuf_append(specifiers, format)
			append_field(fields, name)
		}
	case:
		util.warn_if_reached()
	}
}

@(private = "file")
append_members :: proc "contextless" (typedb: ^Type_DB, pair: ^Format_Pair, type: ^Base_Type) {
	for &member in members_of(type) {
		if member.size > 0 {
			warn_unless(typedb.target != nil)
			// The bits are packed in the order of the bytes.
			is_big_endian := typedb.target != nil && typedb.target.big_endian
			util.rz_strbuf_appendf(
				&pair.specifiers,
				":%u%s",
				c.uint(member.size),
				cstring(">" if is_big_endian else "<"),
			)
			append_field(&pair.fields, member.name)
			continue
		}
		type_name := name_of(member.type)
		// A list has members which refer to the struct itself.
		if type_name == nil || is_equal(type_name, type.name) {
			continue
		}
		if member.type.kind == .Identifier {
			if base := rz_type_get_base_type(typedb, member.type); base != nil {
				append_folded(typedb, &pair.specifiers, &pair.fields, base, member.name, nil)
			}
			continue
		}
		append_type(typedb, &pair.specifiers, member.type, nil)
		if rz_type_is_atomic(typedb, member.type) {
			append_field(&pair.fields, member.name)
		} else {
			append_field(&pair.fields, member.name, type_name)
		}
	}
}

// Appends the members of a struct or union, and a single field for other types.
// The name is the one for a pointer and can be nil.
@(private = "file")
append_unfolded :: proc "contextless" (
	typedb: ^Type_DB,
	pair: ^Format_Pair,
	type: ^Base_Type,
	name: cstring,
	chain: ^Typedef_Chain,
) {
	switch type.kind {
	case .Struct:
		append_members(typedb, pair, type)
	case .Union:
		// Marks that all fields are at offset 0.
		util.rz_strbuf_append(&pair.specifiers, "0")
		append_members(typedb, pair, type)
	case .Enum, .Atomic:
		append_folded(typedb, &pair.specifiers, &pair.fields, type, type.name, chain)
	case .Typedef:
		if is_resolving(chain, type) {
			util.rz_strbuf_append(&pair.specifiers, "p")
			return
		}
		if target := rz_type_db_base_type_unwrap_typedef(typedb, type); target != nil {
			inner := Typedef_Chain{type, chain}
			append_unfolded_type(typedb, pair, target, name, &inner)
		}
	case:
		util.warn_if_reached()
	}
}

// Returns false if the type is not known.
@(private = "file")
append_unfolded_type :: proc "contextless" (
	typedb: ^Type_DB,
	pair: ^Format_Pair,
	type: ^Type,
	name: cstring,
	chain: ^Typedef_Chain,
) -> bool {
	current := type
	for {
		#partial switch current.kind {
		case .Identifier:
			if current.identifier.name == nil {
				return false
			}
			base := rz_type_db_get_base_type(typedb, current.identifier.name)
			if base == nil {
				return false
			}
			append_unfolded(typedb, pair, base, name, chain)
			return true
		case .Callable:
			util.rz_strbuf_append(&pair.specifiers, "p")
			if current.callable.name != nil {
				append_field(&pair.fields, current.callable.name)
			}
			return true
		case .Array:
			append_count(&pair.specifiers, current)
			current = current.array.type
		case .Pointer:
			if rz_type_is_callable_ptr_nested(current) {
				util.rz_strbuf_append(&pair.specifiers, "p")
				if callable_name := rz_type_identifier(current); callable_name != nil {
					append_field(&pair.fields, callable_name)
				}
				return true
			}
			if points_to_void(typedb, current) {
				util.rz_strbuf_append(&pair.specifiers, "p")
				if name != nil {
					append_field(&pair.fields, name)
				}
				return true
			}
			util.rz_strbuf_append(&pair.specifiers, "*")
			current = current.pointer.type
		case:
			return true
		}
		if !util.precondition(current != nil) {
			return false
		}
	}
}

// Returns the format "<specifiers> <fields>" of the type, with the members if it
// is a struct or union. Atomic types have the format from the type database.
@(export)
rz_base_type_as_format :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> cstring {
	if !util.precondition(typedb != nil && type != nil && type.name != nil) {
		return nil
	}
	pair: Format_Pair = ---
	init_pair(&pair)
	append_unfolded(typedb, &pair, type, nil, nil)
	return join_pair(&pair)
}

// Same as rz_base_type_as_format() for the name of a type. Returns nil if there
// is no such type.
@(export)
rz_type_format :: proc "c" (typedb: ^Type_DB, name: cstring) -> cstring {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	type := rz_type_db_get_base_type(typedb, name)
	return rz_base_type_as_format(typedb, type) if type != nil else nil
}

// Returns only the specifiers for the type. Structs and unions are not unfolded.
@(export)
rz_type_as_format :: proc "c" (typedb: ^Type_DB, type: ^Type) -> cstring {
	if !util.precondition(typedb != nil && type != nil) {
		return nil
	}
	specifiers: util.String_Buffer = ---
	util.rz_strbuf_init(&specifiers)
	append_type(typedb, &specifiers, type, nil)
	return cstring(util.rz_strbuf_drain_nofree(&specifiers))
}

// Returns the format "<specifiers> <fields>" of the type like
// rz_base_type_as_format(), or nil if the type is not known.
@(export)
rz_type_as_format_pair :: proc "c" (typedb: ^Type_DB, type: ^Type) -> cstring {
	if !util.precondition(typedb != nil && type != nil) {
		return nil
	}
	pair: Format_Pair = ---
	init_pair(&pair)
	if !append_unfolded_type(typedb, &pair, type, nil, nil) {
		util.rz_strbuf_fini(&pair.specifiers)
		util.rz_strbuf_fini(&pair.fields)
		return nil
	}
	return join_pair(&pair)
}

// Returns the named format, which belongs to the database, or nil.
@(export)
rz_type_db_format_get :: proc "c" (typedb: ^Type_DB, name: cstring) -> cstring {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	return util.ht_ss_find(typedb.formats, name, nil)
}

// Adds or replaces a named format. The text is copied.
@(export)
rz_type_db_format_set :: proc "c" (typedb: ^Type_DB, name, format: cstring) {
	if !util.precondition(typedb != nil && name != nil && format != nil) {
		return
	}
	rz_type_db_load_pending(typedb)
	util.ht_ss_update(typedb.formats, name, util.rz_str_dup(format))
}

// Returns a list with a ^Type_Format for each named format. The list owns them,
// but their texts belong to the database.
@(export)
rz_type_db_format_all :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	if !util.precondition(typedb != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	formats := util.rz_list_newf(util.free)
	util.ht_ss_foreach(typedb.formats, proc "c" (user: rawptr, name, body: cstring) -> c.bool {
			if !util.precondition(user != nil && name != nil && body != nil) {
				return false
			}
			format := (^Type_Format)(util.calloc(1, size_of(Type_Format)))
			if format == nil {
				return false
			}
			format^ = {name, body}
			util.rz_list_append((^util.List)(user), format)
			return true
		}, formats)
	return formats
}

@(export)
rz_type_db_format_delete :: proc "c" (typedb: ^Type_DB, name: cstring) {
	if !util.precondition(typedb != nil && name != nil) {
		return
	}
	rz_type_db_load_pending(typedb)
	util.ht_ss_delete(typedb.formats, name)
}
