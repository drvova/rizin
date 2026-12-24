// SPDX-FileCopyrightText: 2020-2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Saves the analysis of a project in an sdb and loads it again. The sdb has one
// namespace for each kind of information, whose format is documented in
// serialize_analysis.c. Everything that is loaded is untrusted: values of a wrong
// type are ignored, but a document which is not valid stops the loading.
package rz_arch

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_add_import :: proc(analysis: ^Analysis, name: cstring) ---
	rz_analysis_block_unref :: proc(block: ^Analysis_Block) ---
	rz_analysis_purge :: proc(analysis: ^Analysis) ---
}

// A parsed value of an sdb. The strings of the json point into the text.
Serialize_Document :: struct {
	text: [^]u8,
	json: ^util.Json,
}

// Close the document in any case.
serialize_open :: proc "contextless" (
	pair: ^util.SdbKv,
	type: util.Json_Type,
) -> (
	document: Serialize_Document,
	is_valid: bool,
) {
	document.text = util.sdbkv_dup_value(pair)
	if document.text == nil {
		return
	}
	document.json = util.rz_json_parse(document.text)
	return document, document.json != nil && document.json.type == type
}

serialize_close :: #force_inline proc "contextless" (document: ^Serialize_Document) {
	util.rz_json_free(document.json)
	util.free(document.text)
}

// Returns the address which a key like "0x1000" stands for, in any base that C
// takes. Fails if it does not fit.
serialize_parse_address :: proc "contextless" (key: cstring) -> (addr: u64, ok: bool) {
	digits, is_negative := util.binary_digits(key)
	posix.set_errno(.NONE)
	if digits != nil {
		addr = u64(libc.strtoull(digits, nil, 2))
		addr = -addr if is_negative else addr
	} else {
		addr = u64(libc.strtoull(key, nil, 0))
	}
	return addr, posix.get_errno() == .NONE
}

// The text of the key is only valid as long as the buffer.
serialize_address_key :: #force_inline proc "contextless" (buffer: ^[32]u8, addr: u64) -> cstring {
	util.snprintf(raw_data(buffer), len(buffer), "0x%llx", addr)
	return cstring(raw_data(buffer))
}

serialize_report :: proc "contextless" (result: ^util.List, message: cstring) {
	if result != nil {
		util.rz_list_push(result, rawptr(util.rz_str_dup(message)))
	}
}

// Set the key to the text of the json and free the json.
serialize_store :: proc "contextless" (db: ^util.Sdb, key: cstring, j: ^util.Pj) {
	util.sdb_set(db, key, cstring(util.pj_string(j)))
	util.pj_free(j)
}

// Returns the node at the position of the iterator and advances it.
serialize_next_node :: #force_inline proc "contextless" (
	iterator: ^util.RB_Iterator,
) -> (
	node: ^util.RB_Node,
	ok: bool,
) {
	if iterator.length <= 0 {
		return
	}
	node = iterator.path[iterator.length - 1]
	util.rz_rbtree_iter_next(iterator)
	return node, true
}

@(export)
rz_serialize_analysis_function_noreturn_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	util.sdb_copy(analysis.sdb_noret, db)
}

@(export)
rz_serialize_analysis_function_noreturn_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	_: ^util.List,
) -> c.bool {
	util.sdb_reset(analysis.sdb_noret)
	util.sdb_copy(db, analysis.sdb_noret)
	return true
}

@(export)
rz_serialize_analysis_classes_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	util.sdb_copy(analysis.sdb_classes, db)
}

@(export)
rz_serialize_analysis_classes_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	if util.sdb_ns(db, "attrs", 0) == nil {
		serialize_report(result, "missing attrs namespace")
		return false
	}
	util.sdb_reset(analysis.sdb_classes)
	util.sdb_reset(analysis.sdb_classes_attrs)
	// Includes the namespace of the attributes
	util.sdb_copy(db, analysis.sdb_classes)
	return true
}

@(export)
rz_serialize_analysis_types_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	types.rz_serialize_types_save(db, analysis.typedb)
}

@(export)
rz_serialize_analysis_types_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	return types.rz_serialize_types_load(db, analysis.typedb, result)
}

@(export)
rz_serialize_analysis_callables_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	types.rz_serialize_callables_save(db, analysis.typedb)
}

@(export)
rz_serialize_analysis_callables_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	return types.rz_serialize_callables_load(db, analysis.typedb, result)
}

@(export)
rz_serialize_analysis_imports_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	for node := analysis.imports.head if analysis.imports != nil else nil; node != nil; node = node.next {
		util.sdb_set(db, cstring(node.val), "i")
	}
}

@(private = "file")
load_import :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	rz_analysis_add_import((^Analysis)(user), pair.key)
	return true
}

@(export)
rz_serialize_analysis_imports_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	_: ^util.List,
) -> c.bool {
	return util.sdb_foreach(db, load_import, analysis)
}

@(export)
rz_serialize_analysis_cc_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	util.sdb_copy(analysis.sdb_cc, db)
}

@(export)
rz_serialize_analysis_cc_load :: proc "c" (db: ^util.Sdb, analysis: ^Analysis, _: ^util.List) -> c.bool {
	util.sdb_copy(db, analysis.sdb_cc)
	return true
}

@(export)
rz_serialize_analysis_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	rz_serialize_analysis_xrefs_save(util.sdb_ns(db, "xrefs", 1), analysis)
	rz_serialize_analysis_blocks_save(util.sdb_ns(db, "blocks", 1), analysis)
	rz_serialize_analysis_functions_save(util.sdb_ns(db, "functions", 1), analysis)
	rz_serialize_analysis_function_noreturn_save(util.sdb_ns(db, "noreturn", 1), analysis)
	rz_serialize_analysis_meta_save(util.sdb_ns(db, "meta", 1), analysis)
	rz_serialize_analysis_hints_save(util.sdb_ns(db, "hints", 1), analysis)
	rz_serialize_analysis_classes_save(util.sdb_ns(db, "classes", 1), analysis)
	rz_serialize_analysis_types_save(util.sdb_ns(db, "types", 1), analysis)
	rz_serialize_analysis_callables_save(util.sdb_ns(db, "callables", 1), analysis)
	rz_serialize_analysis_imports_save(util.sdb_ns(db, "imports", 1), analysis)
	rz_serialize_analysis_cc_save(util.sdb_ns(db, "cc", 1), analysis)
	rz_serialize_analysis_global_var_save(util.sdb_ns(db, "vars", 1), analysis)
}

@(private = "file")
Loader :: proc "c" (db: ^util.Sdb, analysis: ^Analysis, result: ^util.List) -> c.bool

@(private = "file")
Loading :: struct {
	db:       ^util.Sdb,
	analysis: ^Analysis,
	result:   ^util.List,
}

// Load a namespace, which must exist.
@(private = "file")
load :: proc "contextless" (loading: ^Loading, name, missing_message: cstring, loader: Loader) -> bool {
	namespace := util.sdb_ns(loading.db, name, 0)
	if namespace == nil {
		serialize_report(loading.result, missing_message)
		return false
	}
	return bool(loader(namespace, loading.analysis, loading.result))
}

// Give up the reference which each block still has from its creation. Then only
// functions keep blocks, and those without one are deleted.
@(private = "file")
release_blocks :: proc "contextless" (analysis: ^Analysis) {
	// Deleting a block changes the tree
	orphans := util.rz_pvector_new(nil)
	if orphans == nil {
		return
	}
	iterator := util.rz_rbtree_first(analysis.bb_tree)
	for node in serialize_next_node(&iterator) {
		block := container_of(node, Analysis_Block, "_rb")
		if block.ref <= 1 {
			util.rz_vector_push(&orphans.v, &block)
			continue
		}
		rz_analysis_block_unref(block)
	}
	for block in util.pointers(orphans) {
		rz_analysis_block_unref((^Analysis_Block)(block))
	}
	util.rz_pvector_free(orphans)
}

// Replaces the current analysis, which is purged first. After an error, the
// namespaces which were loaded before remain.
@(export)
rz_serialize_analysis_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	rz_analysis_purge(analysis)
	loading := Loading{db, analysis, result}
	if !load(&loading, "xrefs", "missing xrefs namespace", rz_serialize_analysis_xrefs_load) ||
	   !load(&loading, "blocks", "missing blocks namespace", rz_serialize_analysis_blocks_load) ||
	   !load(&loading, "classes", "missing classes namespace", rz_serialize_analysis_classes_load) ||
	   !load(&loading, "types", "missing types namespace", rz_serialize_analysis_types_load) ||
	   !load(&loading, "callables", "missing callables namespace", rz_serialize_analysis_callables_load) ||
	   !load(&loading, "functions", "missing functions namespace", rz_serialize_analysis_functions_load) ||
	   !load(&loading, "noreturn", "missing noreturn namespace", rz_serialize_analysis_function_noreturn_load) {
		return false
	}
	release_blocks(analysis)
	return(
		load(&loading, "meta", "missing meta namespace", rz_serialize_analysis_meta_load) &&
		load(&loading, "hints", "missing hints namespace", rz_serialize_analysis_hints_load) &&
		load(&loading, "imports", "missing imports namespace", rz_serialize_analysis_imports_load) &&
		load(&loading, "cc", "missing cc namespace", rz_serialize_analysis_cc_load) &&
		load(&loading, "vars", "missing vars namespace", rz_serialize_analysis_global_var_load) \
	)
}
