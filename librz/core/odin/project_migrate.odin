// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Converts projects of older versions, one version after the other. project_migrate.c describes the
// change of the format in each version and how to add a migration.
package rz_core

import "core:c"
import util "rz:util/odin"

// Keeps the text, which was allocated with malloc(), or frees it without a list.
add_message :: proc "contextless" (result: ^util.List, text: cstring) {
	if result == nil {
		util.free(rawptr(text))
		return
	}
	util.rz_list_push(result, rawptr(text))
}

// Returns a namespace which has to exist, or nil after adding an error.
find_namespace :: proc "contextless" (db: ^util.Sdb, name: cstring, result: ^util.List) -> ^util.Sdb {
	namespace := util.sdb_ns(db, name, 0)
	if namespace == nil {
		add_message(result, util.rz_str_newf("missing %s namespace", name))
	}
	return namespace
}

@(private = "file")
find_subnamespace :: proc "contextless" (project: ^util.Sdb, name: cstring, result: ^util.List) -> ^util.Sdb {
	core_db := find_namespace(project, "core", result)
	return find_namespace(core_db, name, result) if core_db != nil else nil
}

@(private = "file")
rename_key :: proc "contextless" (db: ^util.Sdb, old, new: cstring) {
	value := util.sdb_get(db, old)
	if value == nil {
		return
	}
	util.sdb_unset(db, old)
	util.sdb_set_owned(db, new, ([^]u8)(value))
}

@(private = "file")
Renamed_Key :: struct {
	old: cstring,
	new: cstring,
}

@(private = "file")
rename_options :: proc "contextless" (project: ^util.Sdb, result: ^util.List, keys: []Renamed_Key) -> ^util.Sdb {
	db := find_subnamespace(project, "config", result)
	if db != nil {
		for key in keys {
			rename_key(db, key.old, key.new)
		}
	}
	return db
}

@(private = "file")
remove_option :: proc "contextless" (project: ^util.Sdb, result: ^util.List, name: cstring) -> c.bool {
	db := find_subnamespace(project, "config", result)
	if db == nil {
		return false
	}
	util.sdb_remove(db, name)
	return true
}

// Pairs of a database are not removed before the iteration over it has ended.
@(private = "file")
Moved_Keys :: struct {
	// Owned cstrings
	keys:         ^util.List,
	destinations: [2]^util.Sdb,
}

@(private = "file")
move_pairs :: proc "contextless" (
	source: ^util.Sdb,
	destinations: [2]^util.Sdb,
	callback: util.SdbKv_Callback,
) -> c.bool {
	moved := Moved_Keys {
		keys         = util.rz_list_newf(util.free),
		destinations = destinations,
	}
	if moved.keys == nil || destinations[0] == nil || destinations[1] == nil {
		util.rz_list_free(moved.keys)
		return false
	}
	util.sdb_foreach(source, callback, &moved)
	for node := moved.keys.head; node != nil; node = node.next {
		util.sdb_unset(source, cstring(node.val))
	}
	util.rz_list_free(moved.keys)
	return true
}

@(private = "file")
mark_moved :: proc "contextless" (moved: ^Moved_Keys, key: cstring) {
	util.rz_list_push(moved.keys, rawptr(util.rz_str_dup(key)))
}

@(private = "file")
move_noreturn :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	moved := (^Moved_Keys)(user)
	if util.rz_str_startswith(pair.key, "addr.") && util.rz_str_endswith(pair.key, ".noreturn") {
		util.sdb_set(moved.destinations[0], pair.key, pair.value)
		mark_moved(moved, pair.key)
	}
	return true
}

@(export)
rz_project_migrate_v1_v2 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	analysis_db := find_subnamespace(project, "analysis", result)
	if analysis_db == nil {
		return false
	}
	types_db := find_namespace(analysis_db, "types", result)
	if types_db == nil {
		return false
	}
	noreturn_db := util.sdb_ns(analysis_db, "noreturn", 1)
	return move_pairs(types_db, {noreturn_db, noreturn_db}, move_noreturn)
}

@(private = "file")
move_callables_and_links :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	LINK :: "link."
	moved := (^Moved_Keys)(user)
	if util.rz_str_startswith(pair.key, "func.") || pair.value == "func" {
		util.sdb_set(moved.destinations[0], pair.key, pair.value)
		mark_moved(moved, pair.key)
	} else if util.rz_str_startswith(pair.key, LINK) {
		// the addresses had no prefix 0x before
		key := util.rz_str_newf("0x%s", cstring(([^]u8)(pair.key)[len(LINK):]))
		util.sdb_set(moved.destinations[1], key, pair.value)
		util.free(rawptr(key))
		mark_moved(moved, pair.key)
	}
	return true
}

@(export)
rz_project_migrate_v2_v3 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	analysis_db := find_subnamespace(project, "analysis", result)
	if analysis_db == nil {
		return false
	}
	types_db := find_namespace(analysis_db, "types", result)
	if types_db == nil {
		return false
	}
	callables_db := util.sdb_ns(analysis_db, "callables", 1)
	links_db := util.sdb_ns(analysis_db, "typelinks", 1)
	return move_pairs(types_db, {callables_db, links_db}, move_callables_and_links)
}

@(export)
rz_project_migrate_v3_v4 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	analysis_db := find_subnamespace(project, "analysis", result)
	if analysis_db == nil {
		return false
	}
	util.sdb_ns(analysis_db, "vars", 1)
	return true
}

@(export)
rz_project_migrate_v4_v5 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	core_db := find_namespace(project, "core", result)
	if core_db == nil {
		return false
	}
	analysis_db := find_namespace(core_db, "analysis", result)
	if analysis_db == nil {
		return false
	}
	config_db := find_namespace(core_db, "config", result)
	if config_db == nil {
		return false
	}
	types_db := find_namespace(analysis_db, "types", result)
	if types_db == nil {
		return false
	}
	format, size := cstring("d"), cstring("32")
	switch c.int(util.sdb_num_get(config_db, "asm.bits")) {
	case 16:
		format, size = "w", "16"
	case 64:
		format, size = "q", "64"
	}
	util.sdb_set(types_db, "unknown_t", "type")
	util.sdb_set(types_db, "type.unknown_t.typeclass", "Integral")
	util.sdb_set(types_db, "type.unknown_t", format)
	util.sdb_set(types_db, "type.unknown_t.size", size)
	return true
}

@(export)
rz_project_migrate_v5_v6 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	core_db := find_namespace(project, "core", result)
	if core_db == nil {
		return false
	}
	util.sdb_ns(util.sdb_ns(core_db, "debug", 1), "breakpoints", 1)
	return true
}

@(export)
rz_project_migrate_v6_v7 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	analysis_db := find_subnamespace(project, "analysis", result)
	if analysis_db == nil {
		return false
	}
	util.sdb_ns_unset(analysis_db, "pins", nil)
	return true
}

@(rodata, private = "file")
REMOVED_SIGNATURE_OPTIONS := [?]cstring {
	"zign.autoload",
	"zign.diff.bthresh",
	"zign.diff.gthresh",
	"zign.match.bytes",
	"zign.match.graph",
	"zign.match.hash",
	"zign.match.offset",
	"zign.match.refs",
	"zign.match.types",
	"zign.maxsz",
	"zign.mincc",
	"zign.minsz",
	"zign.prefix",
	"zign.threshold",
}

@(export)
rz_project_migrate_v7_v8 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	analysis_db := find_subnamespace(project, "analysis", result)
	if analysis_db == nil {
		return false
	}
	util.sdb_ns_unset(analysis_db, "zigns", nil)
	config_db := find_subnamespace(project, "config", result)
	if config_db == nil {
		return false
	}
	for option in REMOVED_SIGNATURE_OPTIONS {
		util.sdb_unset(config_db, option)
	}
	return true
}

@(export)
rz_project_migrate_v8_v9 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	// the deserializer ignores the fingerprints
	return true
}

@(export)
rz_project_migrate_v9_v10 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	// the deserializer ignores the old stack pointers, which can not be converted
	return true
}

@(private = "file")
migrate_accesses_v10 :: proc "contextless" (accesses: ^util.Json, pj: ^util.Pj) {
	util.pj_ka(pj, accesses.key)
	for access := accesses.children.first; access != nil; access = access.next {
		if access.type != .Object {
			util.rz_json_to_pj(access, pj, false)
			continue
		}
		util.pj_o(pj)
		for member := access.children.first; member != nil; member = member.next {
			if member.type == .Integer && member.key == "sp" {
				util.pj_kN(pj, member.key, member.number.signed)
			} else {
				util.rz_json_to_pj(member, pj, true)
			}
		}
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

// Gets the place of a variable. In both cases of the stack, the delta was a stack address already.
@(private = "file")
read_place_v10 :: proc "contextless" (variable: ^util.Json) -> (stack: i64, is_register, ok: bool) {
	if variable.type != .Object {
		return 0, false, false
	}
	kind := util.rz_json_get(variable, "kind")
	if kind == nil || kind.type != .String {
		return 0, false, false
	}
	switch kind.text {
	case "r":
		return 0, true, true
	case "b", "s":
		delta := util.rz_json_get(variable, "delta")
		if delta == nil {
			return 0, false, true
		}
		return delta.number.signed, false, delta.type == .Integer
	}
	return 0, false, false
}

@(private = "file")
migrate_variable_v10 :: proc "contextless" (variable: ^util.Json, pj: ^util.Pj, result: ^util.List) {
	stack, is_register, ok := read_place_v10(variable)
	if !ok {
		add_message(result, util.rz_str_dup("invalid json contents for variable"))
		return
	}
	util.pj_o(pj)
	for member := variable.children.first; member != nil; member = member.next {
		switch member.key {
		case "arg", "delta", "kind":
			// removed
		case "accs":
			if member.type == .Array {
				migrate_accesses_v10(member, pj)
			} else {
				util.rz_json_to_pj(member, pj, true)
			}
		case:
			util.rz_json_to_pj(member, pj, true)
		}
	}
	if !is_register {
		util.pj_kN(pj, "stack", stack)
	}
	util.pj_end(pj)
}

@(private = "file")
Function_Migration :: struct {
	destination: ^util.Sdb,
	result:      ^util.List,
}

// A function which is parsed in a copy of its text.
@(private = "file")
Parsed_Function :: struct {
	text: cstring,
	json: ^util.Json,
}

@(private = "file")
parse_function :: proc "contextless" (pair: ^util.SdbKv, result: ^util.List) -> (function: Parsed_Function, ok: bool) {
	function.text = util.rz_str_dup(pair.value)
	if function.text != nil {
		function.json = util.rz_json_parse(([^]u8)(function.text))
	}
	if function.json == nil || function.json.type != .Object {
		add_message(result, util.rz_str_newf("invalid json in function key %s", pair.key))
		release_function(function)
		return {}, false
	}
	return function, true
}

@(private = "file")
release_function :: proc "contextless" (function: Parsed_Function) {
	util.rz_json_free(function.json)
	util.free(rawptr(function.text))
}

@(private = "file")
write_function_v10 :: proc "contextless" (json: ^util.Json, pj: ^util.Pj, result: ^util.List) -> bool {
	util.pj_o(pj)
	for member := json.children.first; member != nil; member = member.next {
		if member.key != "vars" {
			util.rz_json_to_pj(member, pj, true)
			continue
		}
		if member.type != .Array {
			add_message(result, util.rz_str_dup("invalid json contents for function -> vars"))
			return false
		}
		util.pj_ka(pj, "vars")
		for variable := member.children.first; variable != nil; variable = variable.next {
			migrate_variable_v10(variable, pj, result)
		}
		util.pj_end(pj)
	}
	util.pj_end(pj)
	return true
}

@(private = "file")
migrate_function_v10 :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	migration := (^Function_Migration)(user)
	function := parse_function(pair, migration.result) or_return
	defer release_function(function)
	maxstack := util.rz_json_get(function.json, "maxstack")
	if maxstack == nil || maxstack.type != .Integer {
		add_message(
			migration.result,
			util.rz_str_newf("missing or invalid maxstack in function key %s", pair.key),
		)
		return false
	}
	pj := util.pj_new()
	if pj == nil {
		return false
	}
	if !write_function_v10(function.json, pj, migration.result) {
		util.pj_free(pj)
		return false
	}
	text := util.pj_drain(pj)
	if text == nil {
		return false
	}
	util.sdb_set_owned(migration.destination, pair.key, text)
	return true
}

@(export)
rz_project_migrate_v10_v11 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	core_db := find_namespace(project, "core", result)
	if core_db == nil {
		return false
	}
	config_db := find_namespace(core_db, "config", result)
	if config_db == nil {
		return false
	}
	util.sdb_unset(config_db, "analysis.vars.stackname")
	analysis_db := find_namespace(core_db, "analysis", result)
	if analysis_db == nil {
		return false
	}
	old_db := find_namespace(analysis_db, "functions", result)
	if old_db == nil {
		return false
	}
	old_db.refs += 1
	util.sdb_ns_unset(analysis_db, "functions", nil)
	migration := Function_Migration {
		destination = util.sdb_ns(analysis_db, "functions", 1),
		result      = result,
	}
	is_migrated := util.sdb_foreach(old_db, migrate_function_v10, &migration)
	util.sdb_free(old_db)
	return is_migrated
}

@(export)
rz_project_migrate_v11_v12 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	@(static, rodata)
	keys := [?]Renamed_Key {
		{"asm.dwarf.abspath", "asm.debuginfo.abspath"},
		{"asm.dwarf.file", "asm.debuginfo.file"},
		{"asm.dwarf.lines", "asm.debuginfo.lines"},
		{"asm.dwarf", "asm.debuginfo"},
	}
	return rename_options(project, result, keys[:]) != nil
}

@(private = "file")
move_typelink :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	moved := (^Moved_Keys)(user)
	if !util.rz_str_startswith(pair.key, "0x") {
		return true
	}
	name: [32]u8
	util.snprintf(raw_data(&name), size_of(name), "gvar_%s", pair.key)
	pj := util.pj_new()
	util.pj_o(pj)
	util.pj_ks(pj, "name", cstring(raw_data(&name)))
	util.pj_ks(pj, "type", pair.value)
	util.pj_ks(pj, "addr", pair.key)
	util.pj_end(pj)
	util.sdb_set(moved.destinations[0], pair.key, cstring(util.pj_string(pj)))
	util.pj_free(pj)
	mark_moved(moved, pair.key)
	return true
}

@(export)
rz_project_migrate_v12_v13 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	analysis_db := find_subnamespace(project, "analysis", result)
	if analysis_db == nil {
		return false
	}
	variables_db := util.sdb_ns(analysis_db, "vars", 1)
	links_db := util.sdb_ns(analysis_db, "typelinks", 1)
	return move_pairs(links_db, {variables_db, variables_db}, move_typelink)
}

@(private = "file")
migrate_variable_v13 :: proc "contextless" (variable: ^util.Json, pj: ^util.Pj) {
	if variable.type != .Object {
		// the deserializer complains about it
		util.rz_json_to_pj(variable, pj, false)
		return
	}
	util.pj_o(pj)
	for member := variable.children.first; member != nil; member = member.next {
		if member.type == .Integer && member.key == "stack" {
			util.pj_ko(pj, "storage")
			util.pj_ks(pj, "type", "stack")
			util.pj_kN(pj, "stack", member.number.signed)
			util.pj_end(pj)
		} else if member.type == .String && member.key == "reg" {
			util.pj_ko(pj, "storage")
			util.pj_ks(pj, "type", "reg")
			util.pj_ks(pj, "reg", member.text)
			util.pj_end(pj)
		} else {
			util.rz_json_to_pj(member, pj, true)
		}
	}
	util.pj_end(pj)
}

@(private = "file")
migrate_function_v13 :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	migration := (^Function_Migration)(user)
	if !util.rz_str_startswith(pair.key, "0x") {
		return true
	}
	function := parse_function(pair, migration.result) or_return
	defer release_function(function)
	pj := util.pj_new()
	if pj == nil {
		return false
	}
	defer util.pj_free(pj)
	util.pj_o(pj)
	for member := function.json.children.first; member != nil; member = member.next {
		if member.type != .Array || member.key != "vars" {
			util.rz_json_to_pj(member, pj, true)
			continue
		}
		util.pj_ka(pj, "vars")
		for variable := member.children.first; variable != nil; variable = variable.next {
			migrate_variable_v13(variable, pj)
		}
		util.pj_end(pj)
	}
	util.pj_end(pj)
	util.sdb_set(migration.destination, pair.key, cstring(util.pj_string(pj)))
	return true
}

@(export)
rz_project_migrate_v13_v14 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	analysis_db := find_subnamespace(project, "analysis", result)
	if analysis_db == nil {
		return false
	}
	migration := Function_Migration {
		destination = util.sdb_ns(analysis_db, "functions", 1),
		result      = result,
	}
	return util.sdb_foreach(migration.destination, migrate_function_v13, &migration)
}

@(export)
rz_project_migrate_v14_v15 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	core_db := find_namespace(project, "core", result)
	if core_db == nil {
		return false
	}
	util.sdb_ns(core_db, "seek", 1)
	return true
}

@(export)
rz_project_migrate_v15_v16 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	@(static, rodata)
	keys := [?]Renamed_Key {
		{"bin.minstr", "str.search.min_length"},
		{"bin.str.enc", "str.search.encoding"},
		{"bin.maxstrbuf", "str.search.buffer_size"},
	}
	config_db := rename_options(project, result, keys[:])
	if config_db == nil {
		return false
	}
	util.sdb_unset(config_db, "bin.maxstr")
	return true
}

@(export)
rz_project_migrate_v16_v17 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	flags_db := find_subnamespace(project, "flags", result)
	if flags_db == nil {
		return false
	}
	util.sdb_unset(flags_db, "base")
	return true
}

@(export)
rz_project_migrate_v17_v18 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	config_db := find_subnamespace(project, "config", result)
	if config_db == nil {
		return false
	}
	util.sdb_unset(config_db, "rop.sdb")
	util.sdb_unset(config_db, "rop.db")
	util.sdb_set(config_db, "rop.cache", "false")
	return true
}

@(export)
rz_project_migrate_v18_v19 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	@(static, rodata)
	keys := [?]Renamed_Key {
		{"str.search.max_threads", "search.max_threads"},
		{"str.search.min_length", "search.str.min_length"},
		{"str.search.buffer_size", "search.str.max_length"},
		{"str.search.max_region_size", "search.str.max_region_size"},
		{"str.search.raw_alignment", "search.str.raw_alignment"},
		{"str.search.check_ascii_freq", "search.str.check_ascii_freq"},
		{"str.search.encoding", "str.encoding"},
	}
	return remove_option(project, result, "str.search.max_uni_blocks") && rename_options(project, result, keys[:]) != nil
}

@(export)
rz_project_migrate_v19_v20 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	core_db := find_namespace(project, "core", result)
	return core_db != nil && util.sdb_ns(core_db, "marks", 1) != nil
}

@(export)
rz_project_migrate_v20_v21 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	return remove_option(project, result, "bin.debase64")
}

@(export)
rz_project_migrate_v21_v22 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	@(static, rodata)
	keys := [?]Renamed_Key {
		{"rop.len", "gadget.len"},
		{"rop.cache", "gadget.cache"},
		{"rop.subchains", "gadget.subchains"},
		{"rop.conditional", "gadget.conditional"},
		{"rop.comments", "gadget.comments"},
	}
	return rename_options(project, result, keys[:]) != nil
}

@(export)
rz_project_migrate_v22_v23 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	// the deserializer reads a missing "enum.<name>.@type" as an enum without a type
	return true
}

@(export)
rz_project_migrate_v23_v24 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	// the deserializer reads a missing width of a member as a member which is not a bit field
	return true
}

@(export)
rz_project_migrate_v24_v25 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	return remove_option(project, result, "asm.demangle")
}

@(export)
rz_project_migrate_v25_v26 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	// a new type of references was added
	return true
}

@(export)
rz_project_migrate_v26_v27 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	return remove_option(project, result, "esil.stack.pattern")
}

@(export)
rz_project_migrate_v27_v28 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	// "baddr" was added to the file
	return true
}

@(export)
rz_project_migrate_v28_v29 :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool {
	// "laddr" was added to the file
	return true
}

@(private = "file")
Migration :: proc "c" (project: ^util.Sdb, result: ^util.List) -> c.bool

// The first one is for version 1.
@(rodata, private = "file")
MIGRATIONS := [PROJECT_VERSION - 1]Migration {
	rz_project_migrate_v1_v2,
	rz_project_migrate_v2_v3,
	rz_project_migrate_v3_v4,
	rz_project_migrate_v4_v5,
	rz_project_migrate_v5_v6,
	rz_project_migrate_v6_v7,
	rz_project_migrate_v7_v8,
	rz_project_migrate_v8_v9,
	rz_project_migrate_v9_v10,
	rz_project_migrate_v10_v11,
	rz_project_migrate_v11_v12,
	rz_project_migrate_v12_v13,
	rz_project_migrate_v13_v14,
	rz_project_migrate_v14_v15,
	rz_project_migrate_v15_v16,
	rz_project_migrate_v16_v17,
	rz_project_migrate_v17_v18,
	rz_project_migrate_v18_v19,
	rz_project_migrate_v19_v20,
	rz_project_migrate_v20_v21,
	rz_project_migrate_v21_v22,
	rz_project_migrate_v22_v23,
	rz_project_migrate_v23_v24,
	rz_project_migrate_v24_v25,
	rz_project_migrate_v25_v26,
	rz_project_migrate_v26_v27,
	rz_project_migrate_v27_v28,
	rz_project_migrate_v28_v29,
}

// Migrates the project in place to the current version.
@(export)
rz_project_migrate :: proc "c" (project: ^util.Sdb, version: c.ulong, result: ^util.List) -> c.bool {
	for current := version; current < PROJECT_VERSION; current += 1 {
		if !MIGRATIONS[current - 1](project, result) {
			add_message(
				result,
				util.rz_str_newf("project migration from version %lu to %lu failed.", current, current + 1),
			)
			return false
		}
		add_message(result, util.rz_str_newf("project migrated from version %lu to %lu.", current, current + 1))
	}
	return true
}
