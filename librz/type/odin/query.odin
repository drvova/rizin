// SPDX-FileCopyrightText: 2013-2020 sivaramaaa <sivaramaaa@gmail.com>
// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2019-2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file")
Name_Collector :: struct {
	names: ^util.List,
	// Nil for all kinds.
	kind:  Maybe(Base_Type_Kind),
}

@(private = "file")
collect_name :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	collector := (^Name_Collector)(user)
	type := (^Base_Type)(value)
	kind, is_filtered := collector.kind.?
	if !is_filtered || type.kind == kind {
		util.rz_list_append(collector.names, rawptr(type.name))
	}
	return true
}

// Returns a list with the names, which the types still own.
@(private = "file")
names_of :: proc "contextless" (typedb: ^Type_DB, kind: Maybe(Base_Type_Kind)) -> ^util.List {
	rz_type_db_load_pending(typedb)
	collector := Name_Collector{util.rz_list_new(), kind}
	util.ht_sp_foreach(typedb.types, collect_name, &collector)
	return collector.names
}

@(export)
rz_type_db_enum_names :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	return names_of(typedb, .Enum) if util.precondition(typedb != nil) else nil
}

@(export)
rz_type_db_union_names :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	return names_of(typedb, .Union) if util.precondition(typedb != nil) else nil
}

@(export)
rz_type_db_struct_names :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	return names_of(typedb, .Struct) if util.precondition(typedb != nil) else nil
}

@(export)
rz_type_db_typedef_names :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	return names_of(typedb, .Typedef) if util.precondition(typedb != nil) else nil
}

// Returns the names of the base types of all kinds, which the types still own.
@(export)
rz_type_db_all :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	return names_of(typedb, nil) if util.precondition(typedb != nil) else nil
}

@(export)
rz_type_exists :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		// The C version converts its -1 to this.
		return true
	}
	return rz_type_db_get_base_type(typedb, name) != nil
}

// Returns the Base_Type_Kind, or -1 if there is no such type.
@(export)
rz_type_kind :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.int {
	if !util.precondition(typedb != nil && name != nil) {
		return -1
	}
	type := rz_type_db_get_base_type(typedb, name)
	return c.int(type.kind) if type != nil else -1
}

@(private = "file")
find_of_kind :: #force_inline proc "contextless" (typedb: ^Type_DB, name: cstring, kind: Base_Type_Kind) -> ^Base_Type {
	type := rz_type_db_get_base_type(typedb, name)
	return type if type != nil && type.kind == kind else nil
}

@(export)
rz_type_db_get_enum :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Base_Type {
	return find_of_kind(typedb, name, .Enum) if util.precondition(typedb != nil && name != nil) else nil
}

@(export)
rz_type_db_get_union :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Base_Type {
	return find_of_kind(typedb, name, .Union) if util.precondition(typedb != nil && name != nil) else nil
}

@(export)
rz_type_db_get_struct :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Base_Type {
	return find_of_kind(typedb, name, .Struct) if util.precondition(typedb != nil && name != nil) else nil
}

@(export)
rz_type_db_get_typedef :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Base_Type {
	return find_of_kind(typedb, name, .Typedef) if util.precondition(typedb != nil && name != nil) else nil
}

@(private = "file")
case_with_value :: proc "contextless" (type: ^Base_Type, value: u64) -> cstring {
	for item in cases_of(type) {
		if u64(item.val) == value {
			return item.name
		}
	}
	return nil
}

// Returns the name of the first case with this value, which the enum still owns.
@(export)
rz_type_db_enum_member_by_val :: proc "c" (typedb: ^Type_DB, name: cstring, value: u64) -> cstring {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	type := find_of_kind(typedb, name, .Enum)
	return case_with_value(type, value) if type != nil else nil
}

// Returns the value of the case, or -1 if there is none.
@(export)
rz_type_db_enum_member_by_name :: proc "c" (typedb: ^Type_DB, name, member: cstring) -> c.int {
	if !util.precondition(typedb != nil && name != nil) {
		return -1
	}
	type := find_of_kind(typedb, name, .Enum)
	if type == nil {
		return -1
	}
	for item in cases_of(type) {
		if util.strcmp(item.name, member) == 0 {
			return c.int(item.val)
		}
	}
	return -1
}

@(private = "file")
Value_Collector :: struct {
	names: ^util.List,
	value: u64,
}

@(private = "file")
collect_cases :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	collector := (^Value_Collector)(user)
	type := (^Base_Type)(value)
	if type.kind != .Enum {
		return true
	}
	for item in cases_of(type) {
		if u64(item.val) == collector.value {
			util.rz_list_append(collector.names, rawptr(util.rz_str_newf("%s.%s", type.name, item.name)))
		}
	}
	return true
}

// Returns "enum.case" for all cases with this value.
@(export)
rz_type_db_find_enums_by_val :: proc "c" (typedb: ^Type_DB, value: u64) -> ^util.List {
	if !util.precondition(typedb != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	collector := Value_Collector{util.rz_list_newf(util.free), value}
	util.ht_sp_foreach(typedb.types, collect_cases, &collector)
	return collector.names
}

// Returns the cases for the bits of value, like "access.W_OK | access.R_OK".
// Returns nil if name is not an enum, value is 0, or a bit has no case.
@(export)
rz_type_db_enum_get_bitfield :: proc "c" (typedb: ^Type_DB, name: cstring, value: u64) -> cstring {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	type := find_of_kind(typedb, name, .Enum)
	if type == nil || value == 0 {
		return nil
	}
	text: util.String_Buffer
	for bit in u32(0) ..< 64 {
		flag := u64(1) << bit
		if value & flag == 0 {
			continue
		}
		member := case_with_value(type, flag)
		if member == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Can't find matching enum \"%s\" member for %d bit\n",
				name,
				c.int(bit),
			)
			util.rz_strbuf_fini(&text)
			return nil
		}
		util.rz_strbuf_appendf(&text, "%s%s.%s", cstring(" | ") if text.length != 0 else cstring(""), name, member)
	}
	return cstring(util.rz_strbuf_drain_nofree(&text))
}
