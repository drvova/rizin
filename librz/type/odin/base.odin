// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_type_db_format_get :: proc(typedb: ^Type_DB, name: cstring) -> cstring ---
	rz_type_db_format_set :: proc(typedb: ^Type_DB, name, format: cstring) ---
	rz_type_db_format_delete :: proc(typedb: ^Type_DB, name: cstring) ---
}

release_base_type :: proc "c" (type: rawptr) {
	rz_type_base_type_free((^Base_Type)(type))
}

// Releases what the case owns, but not the case.
@(export)
rz_type_base_enum_case_free :: proc "c" (element, user: rawptr) {
	util.free(rawptr((^Enum_Case)(element).name))
}

@(private = "file")
release_member :: #force_inline proc "contextless" (member: ^Member) {
	rz_type_free(member.type)
	util.free(rawptr(member.name))
}

// Releases what the member owns, but not the member.
@(export)
rz_type_base_struct_member_free :: proc "c" (element, user: rawptr) {
	release_member((^Member)(element))
}

@(export)
rz_type_base_union_member_free :: proc "c" (element, user: rawptr) {
	release_member((^Member)(element))
}

@(export)
rz_type_base_type_kind_as_string :: proc "c" (kind: Base_Type_Kind) -> cstring {
	switch kind {
	case .Struct:
		return "struct"
	case .Union:
		return "union"
	case .Enum:
		return "enum"
	case .Typedef:
		return "typedef"
	case .Atomic:
		return "atomic"
	}
	util.warn_if_reached()
	return "unknown"
}

@(export)
rz_type_db_get_base_type :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Base_Type {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	return (^Base_Type)(util.ht_sp_find(typedb.types, name, nil))
}

// Removes and frees the type.
@(export)
rz_type_db_delete_base_type :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> c.bool {
	if !util.precondition(typedb != nil && type != nil && type.name != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	util.ht_sp_delete(typedb.types, type.name)
	return true
}

@(private = "file")
Kind_Collector :: struct {
	types: ^util.List,
	kind:  Base_Type_Kind,
}

@(private = "file")
collect_of_kind :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	collector := (^Kind_Collector)(user)
	if (^Base_Type)(value).kind == collector.kind {
		util.rz_list_append(collector.types, value)
	}
	return true
}

@(private = "file")
collect_type :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	util.rz_list_append((^util.List)(user), value)
	return true
}

// Returns a list with the types, which the database still owns.
@(export)
rz_type_db_get_base_types_of_kind :: proc "c" (typedb: ^Type_DB, kind: Base_Type_Kind) -> ^util.List {
	if !util.precondition(typedb != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	collector := Kind_Collector{util.rz_list_new(), kind}
	util.ht_sp_foreach(typedb.types, collect_of_kind, &collector)
	return collector.types
}

// Returns a list with all types, which the database still owns.
@(export)
rz_type_db_get_base_types :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	if !util.precondition(typedb != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	types := util.rz_list_new()
	util.ht_sp_foreach(typedb.types, collect_type, types)
	return types
}

@(private = "file")
copy_member :: proc "c" (destination, source: rawptr) {
	if destination == nil || source == nil {
		return
	}
	from, to := (^Member)(source), (^Member)(destination)
	to^ = from^
	to.name = util.rz_str_dup(from.name)
	to.type = rz_type_clone_shallow(from.type)
}

@(private = "file")
copy_case :: proc "c" (destination, source: rawptr) {
	if destination == nil || source == nil {
		return
	}
	from, to := (^Enum_Case)(source), (^Enum_Case)(destination)
	to^ = from^
	to.name = util.rz_str_dup(from.name)
}

// Overwrites destination without releasing its previous content.
@(export)
rz_base_type_clone_into :: proc "c" (destination, source: ^Base_Type) -> c.bool {
	if !util.precondition(source != nil && destination != nil) {
		return false
	}
	destination^ = source^
	destination.name = util.rz_str_dup(source.name)
	destination.type = rz_type_clone_shallow(source.type) if source.type != nil else nil
	#partial switch source.kind {
	case .Enum:
		util.rz_vector_clone_intof(&destination.cases, &source.cases, copy_case)
	case .Struct, .Union:
		util.rz_vector_clone_intof(&destination.members, &source.members, copy_member)
	}
	return true
}

@(export)
rz_base_type_clone :: proc "c" (type: ^Base_Type) -> ^Base_Type {
	if type == nil {
		return nil
	}
	clone := (^Base_Type)(util.calloc(1, size_of(Base_Type)))
	if clone != nil {
		rz_base_type_clone_into(clone, type)
	}
	return clone
}

@(export)
rz_type_base_type_free :: proc "c" (type: ^Base_Type) {
	if type == nil {
		return
	}
	util.free(rawptr(type.name))
	rz_type_free(type.type)
	#partial switch type.kind {
	case .Struct, .Union:
		util.rz_vector_fini(&type.members)
	case .Enum:
		util.rz_vector_fini(&type.cases)
	}
	util.free(type)
}

@(export)
rz_type_base_type_new :: proc "c" (kind: Base_Type_Kind) -> ^Base_Type {
	type := (^Base_Type)(util.calloc(1, size_of(Base_Type)))
	if type == nil {
		return nil
	}
	type.kind = kind
	#partial switch kind {
	case .Struct:
		util.rz_vector_init(&type.members, size_of(Member), rz_type_base_struct_member_free, nil)
	case .Union:
		util.rz_vector_init(&type.members, size_of(Member), rz_type_base_union_member_free, nil)
	case .Enum:
		util.rz_vector_init(&type.cases, size_of(Enum_Case), rz_type_base_enum_case_free, nil)
	}
	return type
}

// Stores the type and takes ownership of it. If the name is already used, the
// type is freed and false returned.
@(export)
rz_type_db_save_base_type :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> c.bool {
	if !util.precondition(typedb != nil && type != nil && type.name != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	if !util.ht_sp_insert(typedb.types, type.name, type) {
		rz_type_base_type_free(type)
		return false
	}
	return true
}

// Same as rz_type_db_save_base_type(), but replaces and frees the type with the
// same name.
@(export)
rz_type_db_update_base_type :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> c.bool {
	if !util.precondition(typedb != nil && type != nil && type.name != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	if !util.ht_sp_update(typedb.types, type.name, type) {
		rz_type_base_type_free(type)
		return false
	}
	return true
}

@(private = "file")
rename_in_base_type :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	rename := (^Rename)(user)
	type := (^Base_Type)(value)
	switch type.kind {
	case .Struct, .Union:
		for member in members_of(type) {
			rz_type_rename_references(member.type, rename.from, rename.to)
		}
	case .Enum, .Typedef, .Atomic:
		rz_type_rename_references(type.type, rename.from, rename.to)
	}
	return true
}

// Replaces references like "(name)" in the formats. The formats which change are
// collected first, because the table cannot be modified while it is iterated.
@(private = "file")
Format_Rename :: struct {
	from_reference: cstring,
	to_reference:   cstring,
	// Pairs of a name and a new format.
	changes:        util.Pointer_Vector,
}

@(private = "file")
collect_changed_format :: proc "c" (user: rawptr, name, format: cstring) -> c.bool {
	rename := (^Format_Rename)(user)
	if format == nil || util.strstr(format, rename.from_reference) == nil {
		return true
	}
	changed := util.rz_str_replace(
		([^]u8)(util.rz_str_dup(format)),
		rename.from_reference,
		rename.to_reference,
		1,
	)
	if changed != nil {
		push_pointer(&rename.changes, rawptr(util.rz_str_dup(name)))
		push_pointer(&rename.changes, changed)
	}
	return true
}

@(private = "file")
rename_in_formats :: proc "contextless" (typedb: ^Type_DB, from, to: cstring) {
	rename := Format_Rename {
		from_reference = util.rz_str_newf("(%s)", from),
		to_reference   = util.rz_str_newf("(%s)", to),
	}
	util.rz_pvector_init(&rename.changes, util.free)
	util.ht_ss_foreach(typedb.formats, collect_changed_format, &rename)
	changes := util.pointers(&rename.changes)
	for i := 0; i < len(changes); i += 2 {
		name := cstring(changes[i])
		rz_type_db_format_delete(typedb, name)
		rz_type_db_format_set(typedb, name, cstring(changes[i + 1]))
	}
	util.rz_pvector_fini(&rename.changes)
	util.free(rawptr(rename.from_reference))
	util.free(rawptr(rename.to_reference))

	if format := rz_type_db_format_get(typedb, from); format != nil {
		moved := util.rz_str_dup(format)
		rz_type_db_format_delete(typedb, from)
		rz_type_db_format_set(typedb, to, moved)
		util.free(rawptr(moved))
	}
}

// Renames the base type and all references to it in types, callables and
// formats. Returns false if there is no type from or if to is already used.
@(export)
rz_type_db_rename_base_type :: proc "c" (typedb: ^Type_DB, from, to: cstring) -> c.bool {
	if !util.precondition(typedb != nil && from != nil && to != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	if util.strcmp(from, to) == 0 {
		return true
	}
	type := rz_type_db_get_base_type(typedb, from)
	if type == nil {
		log_error("Type \"%s\" does not exist\n", from, #procedure)
		return false
	}
	if rz_type_db_get_base_type(typedb, to) != nil {
		log_error("Type \"%s\" already exists\n", to, #procedure)
		return false
	}
	renamed := rz_base_type_clone(type)
	if renamed == nil {
		return false
	}
	util.free(rawptr(renamed.name))
	renamed.name = util.rz_str_dup(to)
	if !rz_type_db_save_base_type(typedb, renamed) {
		return false
	}
	// The references own the old names which are freed, and from can be one of them.
	old_name := util.rz_str_dup(from)
	rename := Rename{old_name, to}
	util.ht_sp_foreach(typedb.types, rename_in_base_type, &rename)
	util.ht_sp_foreach(typedb.callables, rename_in_callables, &rename)
	rename_in_formats(typedb, old_name, to)
	util.free(rawptr(old_name))
	// At the end, because the type can own from and to.
	rz_type_db_delete_base_type(typedb, type)
	return true
}

// Returns the type in C syntax without unfolding the types of its members.
@(export)
rz_type_db_base_type_as_string :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> cstring {
	return rz_type_db_base_type_as_pretty_string(typedb, type, {.No_End_Semicolon, .Zero_Vla}, 1)
}

// Same as rz_type_as_pretty_string() for a base type.
@(export)
rz_type_db_base_type_as_pretty_string :: proc "c" (
	typedb: ^Type_DB,
	type: ^Base_Type,
	options: Print_Options,
	unfold_level: c.int,
) -> cstring {
	if !util.precondition(typedb != nil && type != nil) {
		return nil
	}
	identifier := Type {
		kind = .Identifier,
	}
	identifier.identifier.name = type.name
	return rz_type_as_pretty_string(typedb, &identifier, nil, options, unfold_level)
}

@(export)
rz_type_struct_member_is_bitfield :: proc "c" (member: ^Member) -> c.bool {
	return util.precondition(member != nil) && member.size > 0
}

@(export)
rz_type_union_member_is_bitfield :: proc "c" (member: ^Member) -> c.bool {
	return util.precondition(member != nil) && member.size > 0
}

// Returns the type unless it is atomic.
@(export)
rz_type_db_get_compound_type :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Base_Type {
	if !util.precondition(name != nil) {
		return nil
	}
	type := rz_type_db_get_base_type(typedb, name)
	if type == nil {
		log_error("Cannot find type \"%s\"\n", name, #procedure)
		return nil
	}
	if type.kind == .Atomic {
		log_error("Atomic type \"%s\"\n", name, #procedure)
		return nil
	}
	return type
}

// Follows typedefs and returns the first type which is not one. It belongs to the
// last typedef. Returns nil if the typedefs form a loop.
@(export)
rz_type_db_base_type_unwrap_typedef :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> ^Type {
	if !util.precondition(typedb != nil && type != nil && type.kind == .Typedef) {
		return nil
	}
	// Brent's algorithm: in a loop the types reach the checkpoint again once the
	// distance between checkpoints is not less than its length.
	type, checkpoint := type, type
	steps, distance := u64(0), u64(1)
	for {
		target := type.type
		if target == nil {
			util.warn_if_reached()
			return nil
		}
		if target.kind != .Identifier {
			return target
		}
		next := rz_type_db_get_base_type(typedb, target.identifier.name)
		if next == nil || next.kind != .Typedef {
			return target
		}
		if next == checkpoint {
			return nil
		}
		steps += 1
		if steps == distance {
			checkpoint = next
			steps = 0
			distance *= 2
		}
		type = next
	}
}
