// SPDX-FileCopyrightText: 2013-2020 sivaramaaa <sivaramaaa@gmail.com>
// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2019-2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_type_parser_init :: proc(types, callables: ^util.HtSP) -> ^Type_Parser ---
	rz_type_parser_free :: proc(parser: ^Type_Parser) ---
	rz_type_parser_set_typedb :: proc(parser: ^Type_Parser, typedb: ^Type_DB) ---
	rz_type_parse_string_stateless :: proc(parser: ^Type_Parser, code: cstring, error: ^cstring) -> c.int ---
	rz_type_db_load_sdb :: proc(typedb: ^Type_DB, path: cstring) -> c.bool ---
	rz_type_db_load_callables_sdb :: proc(typedb: ^Type_DB, path: cstring) -> c.bool ---
}

BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

@(private = "file")
FORMAT_IDENT :: 4

// Files with types have names of at most this size.
@(private = "file")
FILE_NAME_SIZE :: 100

// A call of rz_type_db_init() whose type libraries are not loaded yet.
@(private = "file")
Pending_Load :: struct {
	types_dir: cstring,
	arch:      cstring,
	bits:      c.int,
	os:        cstring,
}

// Reports an error with one string as its argument.
log_error :: #force_no_inline proc "contextless" (
	format, argument, procedure: cstring,
	location := #caller_location,
) {
	util.rz_log(procedure, #file, u32(location.line), .Error, nil, format, argument)
}

log_debug :: #force_inline proc "contextless" (
	format, argument, procedure: cstring,
	location := #caller_location,
) {
	when BUILD_DEBUG {
		util.rz_log(procedure, #file, u32(location.line), .Debug, nil, format, argument)
	}
}

@(private = "file")
pending_load_fini :: proc "c" (element, user: rawptr) {
	load := (^Pending_Load)(element)
	util.free(rawptr(load.types_dir))
	util.free(rawptr(load.arch))
	util.free(rawptr(load.os))
}

// The tables own copies of the names and the values.
@(private = "file")
new_types :: proc "contextless" () -> ^util.HtSP {
	return util.ht_sp_new(.Duplicate, nil, release_base_type)
}

@(private = "file")
new_callables :: proc "contextless" () -> ^util.HtSP {
	return util.ht_sp_new(.Duplicate, nil, release_callable)
}

@(private = "file")
new_formats :: proc "contextless" () -> ^util.HtSS {
	return util.ht_ss_new(.Duplicate, .Own)
}

@(private = "file")
new_parser :: proc "contextless" (typedb: ^Type_DB) -> bool {
	typedb.parser = rz_type_parser_init(typedb.types, typedb.callables)
	if typedb.parser == nil {
		return false
	}
	rz_type_parser_set_typedb(typedb.parser, typedb)
	return true
}

@(private = "file")
type_db_fill :: proc "contextless" (typedb: ^Type_DB) -> bool {
	typedb.target = (^Target)(util.calloc(1, size_of(Target)))
	if typedb.target == nil {
		return false
	}
	typedb.target.default_type = util.rz_str_dup("int")
	typedb.types = new_types()
	typedb.formats = new_formats()
	typedb.callables = new_callables()
	if typedb.types == nil || typedb.formats == nil || typedb.callables == nil {
		return false
	}
	typedb.removed_callables = util.rz_pvector_new(release_callable)
	if !new_parser(typedb) || !util.rz_str_constpool_init(&typedb.cc_names) || typedb.removed_callables == nil {
		return false
	}
	typedb.format_internal_data = (^Format_Data)(util.calloc(1, size_of(Format_Data)))
	if typedb.format_internal_data == nil {
		return false
	}
	typedb.format_internal_data.ident = FORMAT_IDENT
	return true
}

@(export)
rz_type_db_new :: proc "c" () -> ^Type_DB {
	typedb := (^Type_DB)(util.calloc(1, size_of(Type_DB)))
	if typedb != nil && !type_db_fill(typedb) {
		rz_type_db_free(typedb)
		return nil
	}
	return typedb
}

@(export)
rz_type_db_free :: proc "c" (typedb: ^Type_DB) {
	util.rz_vector_free(typedb.pending_loads)
	if typedb.parser != nil {
		rz_type_parser_free(typedb.parser)
	}
	util.ht_sp_free(typedb.callables)
	util.ht_sp_free(typedb.types)
	util.ht_ss_free(typedb.formats)
	util.rz_str_constpool_fini(&typedb.cc_names)
	util.rz_pvector_free(typedb.removed_callables)
	if target := typedb.target; target != nil {
		util.free(rawptr(target.default_type))
		util.free(rawptr(target.os))
		util.free(rawptr(target.cpu))
		util.free(target)
	}
	util.free(typedb.format_internal_data)
	util.free(typedb)
}

// Removes all base types and callables, but keeps the formats.
@(export)
rz_type_db_purge :: proc "c" (typedb: ^Type_DB) {
	// Pending loads also set formats.
	rz_type_db_load_pending(typedb)
	util.ht_sp_free(typedb.callables)
	typedb.callables = new_callables()
	util.rz_pvector_clear(typedb.removed_callables)
	util.ht_sp_free(typedb.types)
	typedb.types = new_types()
	rz_type_parser_free(typedb.parser)
	new_parser(typedb)
}

@(export)
rz_type_db_format_purge :: proc "c" (typedb: ^Type_DB) {
	rz_type_db_load_pending(typedb)
	util.ht_ss_free(typedb.formats)
	typedb.formats = new_formats()
}

@(private = "file")
default_type_name :: proc "contextless" (bits: c.int) -> cstring {
	switch bits {
	case 8:
		return "int8_t"
	case 16:
		return "int16_t"
	case 32:
		return "int32_t"
	case 64:
		return "int64_t"
	}
	util.warn_if_reached()
	return "int"
}

@(private = "file")
replace_text :: proc "contextless" (field: ^cstring, value: cstring) {
	util.free(rawptr(field^))
	field^ = util.rz_str_dup(value)
}

// Sets the bits of the target and the default type of this size.
@(export)
rz_type_db_set_bits :: proc "c" (typedb: ^Type_DB, bits: c.int) {
	typedb.target.bits = bits
	replace_text(&typedb.target.default_type, default_type_name(bits))
}

// Sets the size of an address in bits. If it is <= 0, the value from
// rz_type_db_set_bits() is used.
@(export)
rz_type_db_set_address_bits :: proc "c" (typedb: ^Type_DB, addr_bits: c.int) {
	if util.precondition(typedb != nil) {
		typedb.target.addr_bits = addr_bits
	}
}

@(export)
rz_type_db_set_os :: proc "c" (typedb: ^Type_DB, os: cstring) {
	replace_text(&typedb.target.os, os)
}

@(export)
rz_type_db_set_cpu :: proc "c" (typedb: ^Type_DB, cpu: cstring) {
	replace_text(&typedb.target.cpu, cpu)
}

@(export)
rz_type_db_set_endian :: proc "c" (typedb: ^Type_DB, big_endian: c.bool) {
	typedb.target.big_endian = big_endian
}

// Returns the size of a pointer in bits.
@(export)
rz_type_db_pointer_size :: proc "c" (typedb: ^Type_DB) -> u8 {
	target := typedb.target
	return u8(target.addr_bits if target.addr_bits > 0 else target.bits)
}

// Removes the base type, or the callable if there is no such base type.
@(export)
rz_type_db_del :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		return false
	}
	if type := rz_type_db_get_base_type(typedb, name); type != nil {
		rz_type_db_delete_base_type(typedb, type)
		return true
	}
	if !rz_type_func_exist(typedb, name) {
		libc.fprintf(libc.stderr, "Unrecognized type \"%s\"\n", name)
		return false
	}
	rz_type_func_delete(typedb, name)
	return true
}

@(private = "file")
load_types :: proc "contextless" (typedb: ^Type_DB, types_dir, file: cstring) {
	path := cstring(util.rz_file_path_join(types_dir, file))
	if rz_type_db_load_sdb(typedb, path) {
		log_debug("types: loaded \"%s\"\n", path, "type_db_load")
	}
	util.free(rawptr(path))
}

@(private = "file")
load_callables :: proc "contextless" (typedb: ^Type_DB, types_dir, file: cstring) {
	path := cstring(util.rz_file_path_join(types_dir, file))
	if rz_type_db_load_callables_sdb(typedb, path) {
		log_debug("callable types: loaded \"%s\"\n", path, "type_db_load")
	}
	util.free(rawptr(path))
}

// Later files replace types of earlier ones, so the order goes from general to
// specific. Callables use the types and are loaded after all of them.
@(private = "file")
type_db_load :: proc "contextless" (typedb: ^Type_DB, load: Pending_Load) {
	types_dir, arch, bits, os := load.types_dir, load.arch, load.bits, load.os
	// Some macOS binaries are detected as Darwin.
	if os != nil && util.strcmp(os, "darwin") == 0 {
		os = "macos"
	}
	load_types(typedb, types_dir, "types-atomic.sdb")
	load_types(typedb, types_dir, "types-libc.sdb")
	if bits <= 0 {
		return
	}
	buffer: [FILE_NAME_SIZE]u8
	file := cstring(raw_data(&buffer))
	util.snprintf(raw_data(&buffer), FILE_NAME_SIZE, "types-%d.sdb", bits)
	load_types(typedb, types_dir, file)
	if arch == nil {
		return
	}
	util.snprintf(raw_data(&buffer), FILE_NAME_SIZE, "types-%s.sdb", arch)
	load_types(typedb, types_dir, file)
	util.snprintf(raw_data(&buffer), FILE_NAME_SIZE, "types-%s-%d.sdb", arch, bits)
	load_types(typedb, types_dir, file)
	if os != nil {
		util.snprintf(raw_data(&buffer), FILE_NAME_SIZE, "types-%s.sdb", os)
		load_types(typedb, types_dir, file)
		util.snprintf(raw_data(&buffer), FILE_NAME_SIZE, "types-%s-%d.sdb", os, bits)
		load_types(typedb, types_dir, file)
		util.snprintf(raw_data(&buffer), FILE_NAME_SIZE, "types-%s-%s.sdb", arch, os)
		load_types(typedb, types_dir, file)
		util.snprintf(raw_data(&buffer), FILE_NAME_SIZE, "types-%s-%s-%d.sdb", arch, os, bits)
		load_types(typedb, types_dir, file)
	}
	load_callables(typedb, types_dir, "functions-libc.sdb")
	if os != nil {
		util.snprintf(raw_data(&buffer), FILE_NAME_SIZE, "functions-%s.sdb", os)
		load_callables(typedb, types_dir, file)
	}
}

// Loads the type libraries for the target when the types are first used. An
// analysis session sets each part of the target on its own and often never
// looks up a type. The loads are applied in the order of the calls.
@(export)
rz_type_db_init :: proc "c" (typedb: ^Type_DB, types_dir, arch: cstring, bits: c.int, os: cstring) {
	if !util.precondition(typedb != nil && typedb.types != nil && typedb.formats != nil) {
		return
	}
	if typedb.pending_loads == nil {
		typedb.pending_loads = util.rz_vector_new(size_of(Pending_Load), pending_load_fini, nil)
	}
	if typedb.pending_loads != nil {
		load := Pending_Load {
			types_dir = util.rz_str_dup(types_dir),
			arch      = util.rz_str_dup(arch),
			bits      = bits,
			os        = util.rz_str_dup(os),
		}
		if util.rz_vector_push(typedb.pending_loads, &load) != nil {
			return
		}
		pending_load_fini(&load, nil)
	}
	type_db_load(typedb, {types_dir, arch, bits, os})
}

@(private = "file")
apply_pending :: #force_no_inline proc "contextless" (typedb: ^Type_DB) {
	// Detached first, because loading uses functions that call this one.
	pending := typedb.pending_loads
	typedb.pending_loads = nil
	for load in ([^]Pending_Load)(pending.a)[:pending.len] {
		type_db_load(typedb, load)
	}
	util.rz_vector_free(pending)
}

// Applies the calls of rz_type_db_init(). Every function that uses the tables
// or the parser calls it first.
@(export)
rz_type_db_load_pending :: proc "c" (typedb: ^Type_DB) {
	if util.precondition(typedb != nil) && typedb.pending_loads != nil {
		apply_pending(typedb)
	}
}

// Loads the type libraries for the current target.
@(export)
rz_type_db_reload :: proc "c" (typedb: ^Type_DB, types_dir: cstring) {
	target := typedb.target
	rz_type_db_init(typedb, types_dir, target.cpu, target.bits, target.os)
}

// Replaces the type by its new definition in C. If there is an error, the
// original type stays in the database.
@(export)
rz_type_db_edit_base_type :: proc "c" (typedb: ^Type_DB, name, definition: cstring) -> c.bool {
	if !util.precondition(name != nil && definition != nil) {
		return false
	}
	type := rz_type_db_get_compound_type(typedb, name)
	if type == nil {
		return false
	}
	pair := util.ht_sp_find_kv(typedb.types, type.name, nil)
	if pair == nil || pair.value != type {
		return false
	}
	// Keeps the type when its entry is removed.
	pair.value = nil
	util.ht_sp_delete(typedb.types, type.name)
	error: cstring
	if rz_type_parse_string_stateless(typedb.parser, definition, &error) != 0 {
		if error != nil {
			log_error("%s\n", error, #procedure)
		}
		util.free(rawptr(error))
		// Replaces a new definition that was stored before the error.
		util.ht_sp_update(typedb.types, type.name, type)
		return false
	}
	rz_type_base_type_free(type)
	return true
}
