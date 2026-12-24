// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 dso <dso@rice.edu>
// SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Procedures of files which are still in C.
@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_file_strings :: proc(file: ^Bin_File, options: ^Bin_String_Search_Options) -> ^util.Pointer_Vector ---
}

// Takes the vector of ^Bin_String, which can be nil. If several strings have
// the same address, the last one is found.
@(export)
rz_bin_string_database_new :: proc "c" (strings: ^util.Pointer_Vector) -> ^Bin_String_Database {
	database := (^Bin_String_Database)(util.calloc(1, size_of(Bin_String_Database)))
	if database == nil {
		log_error("rz_bin: Cannot allocate RzBinStrDb\n", "rz_bin_string_database_new")
		util.rz_pvector_free(strings)
		return nil
	}
	database.pvec = strings if strings != nil else util.rz_pvector_new(rz_bin_string_free)
	database.phys = util.ht_up_new(nil, nil)
	database.virt = util.ht_up_new(nil, nil)
	if database.pvec == nil || database.phys == nil || database.virt == nil {
		log_error("rz_bin: Cannot allocate RzBinStrDb internal data structure.\n", "rz_bin_string_database_new")
		rz_bin_string_database_free(database)
		return nil
	}
	for text in elements(strings, Bin_String) {
		inserted := insert_string(
			database,
			text,
			"rz_bin: Cannot insert/update RzBinString in RzBinStrDb (phys)\n",
			"rz_bin: Cannot insert/update RzBinString in RzBinStrDb (virt)\n",
			"rz_bin_string_database_new",
		)
		if !inserted {
			rz_bin_string_database_free(database)
			return nil
		}
	}
	return database
}

@(export)
rz_bin_string_database_free :: proc "c" (database: ^Bin_String_Database) {
	if database == nil {
		return
	}
	util.rz_pvector_free(database.pvec)
	util.ht_up_free(database.phys)
	util.ht_up_free(database.virt)
	util.free(database)
}

@(private = "file")
insert_string :: proc "contextless" (
	database: ^Bin_String_Database,
	text: ^Bin_String,
	error_phys, error_virt, procedure: cstring,
) -> bool {
	if !util.ht_up_update(database.phys, text.paddr, text) {
		log_error(error_phys, procedure)
		return false
	}
	if !util.ht_up_update(database.virt, text.vaddr, text) {
		log_error(error_virt, procedure)
		return false
	}
	return true
}

// Takes the string if it returns true.
@(export)
rz_bin_string_database_add :: proc "c" (database: ^Bin_String_Database, text: ^Bin_String) -> c.bool {
	if !util.precondition(database != nil && text != nil) {
		return false
	}
	if !append_pointer(database.pvec, text) {
		log_error("rz_bin: Cannot add RzBinString in RzBinStrDb (list)\n", "rz_bin_string_database_add")
		return false
	}
	return insert_string(
		database,
		text,
		"rz_bin: Cannot add RzBinString in RzBinStrDb (phys)\n",
		"rz_bin: Cannot add RzBinString in RzBinStrDb (virt)\n",
		"rz_bin_string_database_add",
	)
}

@(private = "file")
remove_string_at :: proc "contextless" (strings: ^util.HtUP, address: u64, text: ^Bin_String) {
	// The address can belong to another string by now.
	if util.ht_up_find(strings, address, nil) == text {
		util.ht_up_delete(strings, address)
	}
}

// Frees the string at the address. Returns false if there is none.
@(export)
rz_bin_string_database_remove :: proc "c" (database: ^Bin_String_Database, address: u64, virtual: c.bool) -> c.bool {
	if !util.precondition(database != nil) {
		return false
	}
	text := (^Bin_String)(util.ht_up_find(database.virt if virtual else database.phys, address, nil))
	if text == nil {
		return false
	}
	remove_string_at(database.virt, text.vaddr, text)
	remove_string_at(database.phys, text.paddr, text)
	util.rz_pvector_remove_data(database.pvec, text)
	if release := util.Pointer_Free(database.pvec.v.free_user); release != nil {
		release(text)
	}
	return true
}

@(export)
rz_bin_object_get_string_at :: proc "c" (object: ^Bin_Object, address: u64, virtual: c.bool) -> ^Bin_String {
	if !util.precondition(object != nil) {
		return nil
	}
	if object.strings == nil {
		return nil
	}
	strings := object.strings.virt if virtual else object.strings.phys
	return (^Bin_String)(util.ht_up_find(strings, address, nil))
}

// Searches the strings of the object again.
@(export)
rz_bin_object_reset_strings :: proc "c" (bin: ^Bin, file: ^Bin_File, object: ^Bin_Object) -> c.bool {
	if !util.precondition(bin != nil && file != nil && object != nil) {
		return false
	}
	load_strings(file, object)
	return object.strings != nil
}

load_strings :: proc "contextless" (file: ^Bin_File, object: ^Bin_Object) {
	bin := file.rbin
	rz_bin_string_database_free(object.strings)
	object.strings = nil
	if bin.filter_rules & BIN_REQ_STRINGS == 0 {
		object.strings = rz_bin_string_database_new(nil)
		return
	}

	// The strings of the plugin are only used if the user did not choose
	// where to search.
	strings: ^util.Pointer_Vector
	if bin.str_search_cfg.mode == .Auto && object.plugin.strings != nil {
		strings = object.plugin.strings(file)
	}
	if strings == nil {
		#partial switch file.o.lang {
		case .Go, .Rust:
			bin.str_search_cfg.string_encoding = .Utf8
		}
		strings = rz_bin_file_strings(file, &bin.str_search_cfg)
	}
	for text in elements(strings, Bin_String) {
		text.paddr += object.opts.loadaddr
	}
	object.strings = rz_bin_string_database_new(strings)
}
