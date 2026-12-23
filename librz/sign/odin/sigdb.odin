// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The database of the signature files in a directory, whose names have to be
// <bin>/<arch>/<bits>/<name>.sig or .pat.
package rz_sign

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("The paths of the sigdb are only known for POSIX systems")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_sign_flirt_node_free :: proc(node: ^Flirt_Node) ---
	rz_sign_flirt_info_fini :: proc(info: ^Flirt_Info) ---
	rz_sign_flirt_parse_header_compressed_pattern_from_buffer :: proc(buffer: ^util.Buffer, info: ^Flirt_Info) -> c.bool ---
}

// Levels of directories below the path of a database which are searched.
@(private = "file")
SEARCH_DEPTH :: 10

@(export)
rz_sign_sigdb_signature_free :: proc "c" (entry: ^Signature_Entry) {
	if entry == nil {
		return
	}
	// base_name and short_path point into file_path.
	util.free(rawptr(entry.bin_name))
	util.free(rawptr(entry.arch_name))
	util.free(rawptr(entry.file_path))
	util.free(rawptr(entry.details))
	util.free(entry)
}

@(private = "file")
release_entry :: proc "c" (entry: rawptr) {
	rz_sign_sigdb_signature_free((^Signature_Entry)(entry))
}

// Set the details and the number of modules from the file.
@(private = "file")
read_details :: proc "contextless" (entry: ^Signature_Entry) -> bool {
	O_RDONLY :: 0
	buffer := util.rz_buf_new_file(entry.file_path, O_RDONLY, 0)
	if buffer == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "sigdb: cannot open signature file '%s'.\n", entry.file_path)
		return false
	}
	defer util.rz_buf_free(buffer)
	info: Flirt_Info
	defer rz_sign_flirt_info_fini(&info)
	if util.rz_str_endswith(entry.base_name, ".sig") {
		if !rz_sign_flirt_parse_header_compressed_pattern_from_buffer(buffer, &info) {
			return false
		}
		entry.details = info.u.sig.name
		info.u.sig.name = nil
		entry.n_modules = info.u.sig.n_modules
		return true
	}
	node := rz_sign_flirt_parse_string_pattern_from_buffer(buffer, .None, &info)
	if node == nil {
		return false
	}
	rz_sign_flirt_node_free(node)
	entry.n_modules = info.u.pat.n_modules
	return true
}

// Returns the part of path before the first slash, or nil without a slash.
@(private = "file")
split_component :: proc "contextless" (path: cstring) -> (component: []u8, rest: cstring) {
	end := ([^]u8)(libc.strchr(path, '/'))
	if end == nil {
		return nil, nil
	}
	start := ([^]u8)(path)
	return start[:uintptr(end) - uintptr(start)], cstring(end[1:])
}

@(private = "file")
log_invalid_folder :: proc "contextless" (missing: cstring) {
	util.rz_log(
		"fill_entry",
		#file,
		#line,
		.Warn,
		nil,
		"sigdb: folder structure is invalid (missing %s).\n",
		missing,
	)
}

// Set the fields of the entry, which only has a file_path. root_length is the
// number of characters before its short_path.
@(private = "file")
fill_entry :: proc "contextless" (entry: ^Signature_Entry, root_length: c.size_t, with_details: bool) -> bool {
	entry.base_name = util.rz_file_basename(entry.file_path)
	entry.short_path = cstring(([^]u8)(entry.file_path)[root_length:])

	bin, after_bin := split_component(entry.short_path)
	if after_bin == nil {
		log_invalid_folder("bin name")
		return false
	}
	arch, after_arch := split_component(after_bin)
	if after_arch == nil {
		log_invalid_folder("arch name")
		return false
	}
	bits, after_bits := split_component(after_arch)
	if after_bits == nil {
		log_invalid_folder("arch bits")
		return false
	}
	if with_details && !read_details(entry) {
		return false
	}

	entry.bin_name = util.rz_str_ndup(raw_data(bin), len(bin))
	entry.arch_name = util.rz_str_ndup(raw_data(arch), len(arch))
	bits_text := util.rz_str_ndup(raw_data(bits), len(bits))
	defer util.free(rawptr(bits_text))
	entry.arch_bits = u32(util.rz_get_input_num_value(nil, bits_text))
	return true
}

// Returns a database of all signature files in the directory. It is nil if one of
// them is not where it has to be or, with with_details, can't be read.
@(export)
rz_sign_sigdb_load_database :: proc "c" (path: cstring, with_details: c.bool) -> ^Signature_Database {
	if !util.precondition(!is_empty(path)) {
		return nil
	}
	if !util.rz_file_is_directory(path) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "sigdb path is unknown or invalid (path: %s)\n", path)
		return nil
	}
	database := rz_sign_sigdb_new()
	if database == nil {
		log_error("cannot allocate signature database\n", #procedure)
		return nil
	}
	pattern := util.rz_str_newf("%s/**", path)
	if pattern == nil {
		rz_sign_sigdb_free(database)
		return nil
	}
	files := util.rz_file_globsearch(pattern, SEARCH_DEPTH)
	util.free(rawptr(pattern))
	defer util.rz_list_free(files)

	root_length := util.strlen(path) + 1
	for it := list_first(files); it != nil; it = it.next {
		file := cstring(it.val)
		if !util.rz_str_endswith(file, ".pat") && !util.rz_str_endswith(file, ".sig") {
			continue
		}
		entry := (^Signature_Entry)(util.calloc(1, size_of(Signature_Entry)))
		if entry != nil {
			entry.file_path = util.rz_str_dup(file)
		}
		if entry == nil || entry.file_path == nil || !fill_entry(entry, root_length, bool(with_details)) {
			rz_sign_sigdb_signature_free(entry)
			rz_sign_sigdb_free(database)
			return nil
		}
		rz_sign_sigdb_add_entry(database, entry)
	}
	return database
}

// Add the entry, which the database owns afterwards. Returns false, and leaves it
// to the caller, if the database has an equal one.
@(export)
rz_sign_sigdb_add_entry :: proc "c" (database: ^Signature_Database, entry: ^Signature_Entry) -> c.bool {
	if !util.precondition(database != nil && entry != nil) {
		return false
	}
	return util.ht_pu_insert(database.entries, entry, 1)
}

@(private = "file")
Move :: struct {
	source, destination: ^Signature_Database,
}

@(private = "file")
move_entry :: proc "c" (user: rawptr, key: rawptr, value: u64) -> c.bool {
	move := (^Move)(user)
	util.ht_pu_delete(move.source.entries, key)
	entry := (^Signature_Entry)(key)
	if !rz_sign_sigdb_add_entry(move.destination, entry) {
		rz_sign_sigdb_signature_free(entry)
	}
	return true
}

// Move all entries of source to database. Those which it already has are freed.
// Nothing happens if both are the same database.
@(export)
rz_sign_sigdb_merge :: proc "c" (database, source: ^Signature_Database) -> c.bool {
	if !util.precondition(database != nil && source != nil) {
		return false
	}
	if database == source {
		return true
	}
	move := Move{source, database}
	// The entries must not be freed while they are moved.
	finalize := source.entries.options.finalize
	source.entries.options.finalize = nil
	util.ht_pu_foreach(source.entries, move_entry, &move)
	source.entries.options.finalize = finalize
	return true
}

// nil is less than every string.
@(private = "file")
compare_text :: proc "contextless" (a, b: cstring) -> c.int {
	if a == nil || b == nil {
		return c.int(a != nil) - c.int(b != nil)
	}
	return util.strcmp(a, b)
}

// Like C, this compares the numbers as signed ones.
@(private = "file")
compare_number :: proc "contextless" (a, b: u32) -> c.int {
	return c.int(i32(a) > i32(b)) - c.int(i32(a) < i32(b))
}

@(private = "file")
compare_entry :: proc "c" (a, b: rawptr) -> c.int {
	a, b := (^Signature_Entry)(a), (^Signature_Entry)(b)
	results := [?]c.int {
		compare_text(a.bin_name, b.bin_name),
		compare_text(a.arch_name, b.arch_name),
		compare_number(a.arch_bits, b.arch_bits),
		compare_text(a.base_name, b.base_name),
		compare_text(a.short_path, b.short_path),
		compare_text(a.file_path, b.file_path),
		compare_text(a.details, b.details),
		compare_number(a.n_modules, b.n_modules),
	}
	for result in results {
		if result != 0 {
			return result
		}
	}
	return 0
}

@(private = "file")
hash_entry :: proc "c" (key: rawptr) -> u32 {
	entry := (^Signature_Entry)(key)
	return(
		util.sdb_hash(entry.bin_name) ~
		util.sdb_hash(entry.arch_name) ~
		entry.arch_bits ~
		util.sdb_hash(entry.short_path) \
	)
}

@(private = "file")
finalize_entry :: proc "c" (pair: ^util.HtPUKv, user: rawptr) {
	if pair != nil {
		release_entry(pair.key)
	}
}

@(export)
rz_sign_sigdb_new :: proc "c" () -> ^Signature_Database {
	database := (^Signature_Database)(util.calloc(1, size_of(Signature_Database)))
	if database == nil {
		return nil
	}
	options := util.HtPUOptions {
		compare  = compare_entry,
		hash     = hash_entry,
		finalize = finalize_entry,
	}
	database.entries = util.ht_pu_new_opt(&options)
	if database.entries == nil {
		util.free(database)
		return nil
	}
	return database
}

@(export)
rz_sign_sigdb_free :: proc "c" (database: ^Signature_Database) {
	if database == nil {
		return
	}
	util.ht_pu_free(database.entries)
	util.free(database)
}

@(private = "file")
collect_entry :: proc "c" (list: rawptr, key: rawptr, value: u64) -> c.bool {
	util.rz_list_append((^util.List)(list), key)
	return true
}

@(private = "file")
compare_short_path :: proc "c" (a, b, user: rawptr) -> c.int {
	return compare_text((^Signature_Entry)(a).short_path, (^Signature_Entry)(b).short_path)
}

// Returns the entries, sorted by their short path. The database still owns them,
// but the list frees them as well: the caller has to take care that only one of
// both does.
@(export)
rz_sign_sigdb_list :: proc "c" (database: ^Signature_Database) -> ^util.List {
	if !util.precondition(database != nil) {
		return nil
	}
	list := util.rz_list_newf(release_entry)
	if list == nil {
		return nil
	}
	util.ht_pu_foreach(database.entries, collect_entry, list)
	util.rz_list_sort(list, compare_short_path, nil)
	return list
}
