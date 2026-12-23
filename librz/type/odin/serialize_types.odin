// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Loads and saves the base types. An SDB has these records for them:
//
//	s=struct             u=union            e=enum            t=typedef
//	struct.s=a,b         union.u=a,b        enum.e=A,B        typedef.t=<type>
//	struct.s.a=<member>  union.u.a=<member> enum.e.A=0x1
//	struct.s.b=<member>  union.u.b=<member> enum.e.0x1=A
//	                                        enum.e.@type=<type>
//
// and for an atomic type c:
//
//	c=type
//	type.c=<pf format>
//	type.c.size=8
//	type.c.typeclass=Signed Integral
//
// <type> is a C expression and <member> is <type>,<offset in bytes>,<bits>, with
// the width of a bitfield or 0. Types of any kind may have a format.
package rz_type

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

@(private = "file", default_calling_convention = "c")
foreign {
	rz_type_as_string :: proc(typedb: ^Type_DB, type: ^Type) -> cstring ---
	rz_type_base_type_free :: proc(type: ^Base_Type) ---
	rz_type_base_type_new :: proc(kind: Base_Type_Kind) -> ^Base_Type ---
	rz_type_db_load_pending :: proc(typedb: ^Type_DB) ---
	rz_type_parse_string_single :: proc(parser: ^Type_Parser, code: cstring, error_message: ^cstring) -> ^Type ---
	rz_type_typeclass_as_string :: proc(typeclass: Typeclass) -> cstring ---
	rz_type_typeclass_from_string :: proc(name: cstring) -> Typeclass ---
}

@(private = "file")
log_debug :: #force_inline proc "contextless" (format, name: cstring, location := #caller_location) {
	when BUILD_DEBUG {
		util.rz_log("sdb_save_base_type", #file, u32(location.line), .Debug, nil, format, name)
	}
}

// Splits a serialized "<type>,..." after the type and returns the rest, or nil
// if there is none. The type of a function pointer has commas between its
// arguments, so only a comma outside of parentheses ends the type.
split_serialized_type :: proc "contextless" (value: [^]u8) -> (rest: [^]u8) {
	depth := 0
	for i := 0; value[i] != 0; i += 1 {
		switch value[i] {
		case '(':
			depth += 1
		case ')':
			depth -= 1 if depth > 0 else 0
		case ',':
			if depth == 0 {
				value[i] = 0
				return value[i + 1:]
			}
		}
	}
	return nil
}

// Takes the next element from an array of the SDB, which starts at rest. An
// empty array has one empty element.
@(private = "file")
next_element :: proc "contextless" (rest: ^[^]u8) -> (element: cstring, ok: bool) {
	if rest^ == nil {
		return nil, false
	}
	next: [^]u8
	element = cstring(util.sdb_anext(rest^, &next))
	rest^ = next
	return element, true
}

// Returns the value of "<kind>.<name>", which the caller has to free, or nil.
@(private = "file")
get_type_data :: proc "contextless" (sdb: ^util.Sdb, kind, name: cstring) -> [^]u8 {
	key := util.rz_str_newf("%s.%s", kind, name)
	defer util.free(rawptr(key))
	return ([^]u8)(util.sdb_get(sdb, key)) if key != nil else nil
}

// Returns the value of "<kind>.<name>.<member>", which the caller has to free,
// or nil. The list of the members has the original names, but the keys have
// sanitized ones.
@(private = "file")
get_member_data :: proc "contextless" (sdb: ^util.Sdb, kind, name, member: cstring) -> [^]u8 {
	key := util.rz_str_newf("%s.%s.%s", kind, name, member)
	value := util.sdb_get(sdb, key) if key != nil else nil
	util.free(rawptr(key))
	if value != nil {
		return ([^]u8)(value)
	}
	sanitized := cstring(util.rz_str_sanitize_sdb_key(member))
	defer util.free(rawptr(sanitized))
	if sanitized == nil || util.strcmp(sanitized, member) == 0 {
		return nil
	}
	key = util.rz_str_newf("%s.%s.%s", kind, name, sanitized)
	defer util.free(rawptr(key))
	return ([^]u8)(util.sdb_get(sdb, key)) if key != nil else nil
}

@(private = "file")
parse_type :: proc "contextless" (typedb: ^Type_DB, text: [^]u8) -> ^Type {
	error_message: cstring
	type := rz_type_parse_string_single(typedb.parser, cstring(text), &error_message)
	util.free(rawptr(error_message))
	return type
}

@(private = "file")
load_members :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, type: ^Base_Type, kind: cstring) -> bool {
	names := get_type_data(sdb, kind, type.name)
	if names == nil {
		return true
	}
	defer util.free(names)
	if util.rz_vector_reserve(&type.members, c.size_t(util.sdb_alen(cstring(names)))) == nil {
		return false
	}
	names_left := names
	for name in next_element(&names_left) {
		value := get_member_data(sdb, kind, type.name, name)
		if value == nil {
			return false
		}
		defer util.free(value)
		offset := split_serialized_type(value)
		if offset == nil && type.kind == .Struct {
			return false
		}
		member := Member {
			type = parse_type(typedb, value),
		}
		if member.type == nil {
			return false
		}
		if offset != nil {
			size: [^]u8
			util.sdb_anext(offset, &size)
			if type.kind == .Struct {
				member.offset = c.size_t(libc.strtol(cstring(offset), nil, 10))
			}
			// Projects from before there were bitfields have no size.
			if size != nil {
				member.size = c.size_t(libc.strtoull(cstring(size), nil, 10))
			}
		}
		member.name = util.rz_str_dup(name)
		if util.rz_vector_push(&type.members, &member) == nil {
			return false
		}
	}
	return true
}

@(private = "file")
load_cases :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, type: ^Base_Type) -> bool {
	names := get_type_data(sdb, "enum", type.name)
	if names == nil {
		return false
	}
	defer util.free(names)
	if util.rz_vector_reserve(&type.cases, c.size_t(util.sdb_alen(cstring(names)))) == nil {
		return false
	}
	names_left := names
	for name in next_element(&names_left) {
		value := get_member_data(sdb, "enum", type.name, name)
		if value == nil {
			return false
		}
		// Negative values are stored as their two's complement.
		element := Enum_Case {
			name = util.rz_str_dup(name),
			val  = i64(libc.strtoull(cstring(value), nil, 16)),
		}
		util.free(value)
		if util.rz_vector_push(&type.cases, &element) == nil {
			return false
		}
	}
	// The type below the enum may not be loaded yet, because the order of the
	// records is unspecified. The parser returns an identifier for an unknown
	// name, which is resolved when it is used.
	key := util.rz_str_newf("enum.%s.@type", type.name)
	defer util.free(rawptr(key))
	if underlying := ([^]u8)(util.sdb_get(sdb, key)); underlying != nil {
		type.type = parse_type(typedb, underlying)
		util.free(underlying)
	}
	return true
}

@(private = "file")
load_target :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, type: ^Base_Type) -> bool {
	target := get_type_data(sdb, "typedef", type.name)
	if target == nil {
		return false
	}
	type.type = parse_type(typedb, target)
	util.free(target)
	return type.type != nil
}

@(private = "file")
load_atomic :: proc "contextless" (sdb: ^util.Sdb, type: ^Base_Type) -> bool {
	type.type = (^Type)(util.calloc(1, size_of(Type)))
	if type.type == nil {
		return false
	}
	type.type.identifier.name = util.rz_str_dup(type.name)
	key: util.String_Buffer
	defer util.rz_strbuf_fini(&key)
	type.size = util.sdb_num_get(sdb, cstring(util.rz_strbuf_initf(&key, "type.%s.size", type.name)))
	name := util.sdb_const_get(sdb, cstring(util.rz_strbuf_setf(&key, "type.%s.typeclass", type.name)))
	type.attrs = Attributes(rz_type_typeclass_from_string(name)) if name != nil else Attributes(Typeclass.None)
	return true
}

// The kind is the value of the record of the type.
@(private = "file")
parse_kind :: proc "contextless" (kind: cstring) -> (result: Base_Type_Kind, ok: bool) {
	switch string(kind) {
	case "struct":
		return .Struct, true
	case "enum":
		return .Enum, true
	case "union":
		return .Union, true
	case "typedef":
		return .Typedef, true
	case "type":
		return .Atomic, true
	}
	return .Struct, false
}

@(private = "file")
load_type :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, kind: Base_Type_Kind, name: cstring) -> ^Base_Type {
	if !util.precondition(!is_empty(name)) {
		return nil
	}
	type := rz_type_base_type_new(kind)
	if type == nil {
		return nil
	}
	type.name = util.rz_str_dup(name)
	loaded: bool
	switch kind {
	case .Struct:
		loaded = load_members(typedb, sdb, type, "struct")
	case .Union:
		loaded = load_members(typedb, sdb, type, "union")
	case .Enum:
		loaded = load_cases(typedb, sdb, type)
	case .Typedef:
		loaded = load_target(typedb, sdb, type)
	case .Atomic:
		loaded = load_atomic(sdb, type)
	}
	if !loaded {
		rz_type_base_type_free(type)
		return nil
	}
	return type
}

@(private = "file")
load_types :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb) -> bool {
	rz_type_db_load_pending(typedb)
	if !util.precondition(sdb != nil) {
		return false
	}
	pairs := util.sdb_get_items(sdb, false)
	if pairs == nil {
		return true
	}
	defer util.rz_pvector_free(pairs)
	for entry in util.pointers(pairs) {
		pair := (^util.SdbKv)(entry)
		kind, ok := parse_kind(pair.value)
		if !ok {
			continue
		}
		type := load_type(typedb, sdb, kind, pair.key)
		if type == nil {
			continue
		}
		util.ht_sp_update(typedb.types, type.name, type)
		// Types like void or anonymous ones have no format.
		if format := get_type_data(sdb, "type", type.name); format != nil {
			util.ht_ss_update(typedb.formats, type.name, cstring(format))
			when BUILD_DEBUG {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"inserting the \"%s\" type & format: \"%s\"\n",
					type.name,
					cstring(format),
				)
			}
		} else {
			util.ht_ss_delete(typedb.formats, type.name)
		}
	}
	return true
}

@(private = "file")
save_members :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, type: ^Base_Type, kind: cstring) {
	util.sdb_set(sdb, type.name, kind)
	names, key, value: util.String_Buffer
	util.rz_strbuf_init(&names)
	util.rz_strbuf_init(&key)
	util.rz_strbuf_init(&value)
	defer util.rz_strbuf_fini(&names)
	defer util.rz_strbuf_fini(&key)
	defer util.rz_strbuf_fini(&value)
	for &member, i in members_of(type) {
		sanitized := util.rz_str_sanitize_sdb_key(member.name)
		text := rz_type_as_string(typedb, member.type)
		util.sdb_set(
			sdb,
			cstring(util.rz_strbuf_setf(&key, "%s.%s.%s", kind, type.name, sanitized)),
			cstring(util.rz_strbuf_setf(&value, "%s,%zu,%u", text, member.offset, c.uint(member.size))),
		)
		util.free(rawptr(text))
		util.free(sanitized)
		util.rz_strbuf_appendf(&names, "%s" if i == 0 else ",%s", member.name)
	}
	util.sdb_set(sdb, cstring(util.rz_strbuf_setf(&key, "%s.%s", kind, type.name)), cstring(util.rz_strbuf_get(&names)))
}

@(private = "file")
save_enum :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, type: ^Base_Type) {
	util.sdb_set(sdb, type.name, "enum")
	names, key, value: util.String_Buffer
	util.rz_strbuf_init(&names)
	util.rz_strbuf_init(&key)
	util.rz_strbuf_init(&value)
	defer util.rz_strbuf_fini(&names)
	defer util.rz_strbuf_fini(&key)
	defer util.rz_strbuf_fini(&value)
	for &element, i in cases_of(type) {
		sanitized := util.rz_str_sanitize_sdb_key(element.name)
		util.sdb_set(
			sdb,
			cstring(util.rz_strbuf_setf(&key, "enum.%s.%s", type.name, sanitized)),
			cstring(util.rz_strbuf_setf(&value, "0x%llx", element.val)),
		)
		util.sdb_set(
			sdb,
			cstring(util.rz_strbuf_setf(&key, "enum.%s.0x%llx", type.name, element.val)),
			cstring(sanitized),
		)
		util.free(sanitized)
		util.rz_strbuf_appendf(&names, "%s" if i == 0 else ",%s", element.name)
	}
	util.sdb_set(sdb, cstring(util.rz_strbuf_setf(&key, "enum.%s", type.name)), cstring(util.rz_strbuf_get(&names)))
	if type.type == nil {
		return
	}
	// No case can have the name of this key.
	if underlying := rz_type_as_string(typedb, type.type); underlying != nil {
		util.sdb_set(sdb, cstring(util.rz_strbuf_setf(&key, "enum.%s.@type", type.name)), underlying)
		util.free(rawptr(underlying))
	}
}

@(private = "file")
save_atomic :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, type: ^Base_Type) {
	util.sdb_set(sdb, type.name, "type")
	key, value: util.String_Buffer
	util.rz_strbuf_init(&key)
	util.rz_strbuf_init(&value)
	defer util.rz_strbuf_fini(&key)
	defer util.rz_strbuf_fini(&value)
	util.sdb_set(
		sdb,
		cstring(util.rz_strbuf_setf(&key, "type.%s.size", type.name)),
		cstring(util.rz_strbuf_setf(&value, "%llu", type.size)),
	)
	util.sdb_set(
		sdb,
		cstring(util.rz_strbuf_setf(&key, "type.%s.typeclass", type.name)),
		rz_type_typeclass_as_string(Typeclass(type.attrs & ATTRIBUTE_TYPECLASS_MASK)),
	)
	util.sdb_set(
		sdb,
		cstring(util.rz_strbuf_setf(&key, "type.%s", type.name)),
		rz_type_db_format_get(typedb, type.name),
	)
}

@(private = "file")
save_typedef :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, type: ^Base_Type) {
	util.sdb_set(sdb, type.name, "typedef")
	key := util.rz_str_newf("typedef.%s", type.name)
	target := rz_type_as_string(typedb, type.type)
	util.sdb_set(sdb, key, target if target != nil else "(null)")
	util.free(rawptr(target))
	util.free(rawptr(key))
}

@(private = "file")
save_type :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, type: ^Base_Type) {
	if !util.precondition(type != nil && type.name != nil) {
		return
	}
	switch type.kind {
	case .Struct:
		log_debug("Serializing struct \"%s\"\n", type.name)
		save_members(typedb, sdb, type, "struct")
	case .Enum:
		log_debug("Serializing enum \"%s\"\n", type.name)
		save_enum(typedb, sdb, type)
	case .Union:
		log_debug("Serializing union \"%s\"\n", type.name)
		save_members(typedb, sdb, type, "union")
	case .Typedef:
		log_debug("Serializing type alias \"%s\"\n", type.name)
		save_typedef(typedb, sdb, type)
	case .Atomic:
		log_debug("Serializing atomic type \"%s\"\n", type.name)
		save_atomic(typedb, sdb, type)
	}
}

// Loads the types from a compiled SDB file.
@(export)
rz_type_db_load_sdb :: proc "c" (typedb: ^Type_DB, path: cstring) -> c.bool {
	if !util.precondition(typedb != nil && path != nil) {
		return false
	}
	if !util.rz_file_exists(path) {
		return false
	}
	sdb := util.sdb_new(nil, path, 0)
	defer util.sdb_free(sdb)
	loaded := load_types(typedb, sdb)
	util.sdb_close(sdb)
	return c.bool(loaded)
}

// Loads the types from the text of an SDB, one key=value per line.
@(export)
rz_type_db_load_sdb_str :: proc "c" (typedb: ^Type_DB, text: cstring) -> c.bool {
	if !util.precondition(typedb != nil && text != nil) {
		return false
	}
	if is_empty(text) {
		return false
	}
	sdb := util.sdb_new0()
	defer util.sdb_free(sdb)
	util.sdb_query_lines(sdb, text)
	loaded := load_types(typedb, sdb)
	util.sdb_close(sdb)
	return c.bool(loaded)
}

@(export)
rz_serialize_types_save :: proc "c" (sdb: ^util.Sdb, typedb: ^Type_DB) {
	if !util.precondition(sdb != nil && typedb != nil) {
		return
	}
	rz_type_db_load_pending(typedb)
	Target_SDB :: struct {
		typedb: ^Type_DB,
		sdb:    ^util.Sdb,
	}
	target := Target_SDB{typedb, sdb}
	// The table does not keep the pointer.
	util.ht_sp_foreach(typedb.types, proc "c" (user: rawptr, name: cstring, type: rawptr) -> c.bool {
			target := (^Target_SDB)(user)
			save_type(target.typedb, target.sdb, (^Base_Type)(type))
			return true
		}, rawptr(&target))
}

@(export)
rz_serialize_types_load :: proc "c" (sdb: ^util.Sdb, typedb: ^Type_DB, result: rawptr) -> c.bool {
	if !util.precondition(sdb != nil && typedb != nil) {
		return false
	}
	return c.bool(load_types(typedb, sdb))
}
