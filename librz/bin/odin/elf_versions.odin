// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The versions of the dynamic symbols of an ELF file, for the namespace versioninfo.
package rz_bin

import util "rz:util/odin"

// The highest bit of an entry of DT_VERSYM means that the symbol is hidden.
@(private = "file")
VERSION_MASK :: 0x7fff

@(private = "file")
KEY_SIZE :: 32

// Writes the format with one number, and returns the text in the storage.
@(private = "file")
format_key :: #force_inline proc "contextless" (storage: ^[KEY_SIZE]u8, format: cstring, number: u64) -> cstring {
	util.snprintf(raw_data(storage[:]), KEY_SIZE, format, number)
	return cstring(raw_data(storage[:]))
}

// The string, or nil if there is none or no table.
@(private = "file")
string_at :: proc "contextless" (object: ^Elf_Object($A, $P, $S), index: u32) -> cstring {
	return elf_string_at(object.dynstr, u64(index)) if object.dynstr != nil else nil
}

// Valid entries do not overlap, so there are not more than this. Without the limit
// all files of a crafted DT_VERNEED can share the same versions, whose number is
// then quadratic.
@(private = "file")
max_needed_versions :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	return object.size / size_of(Elf_Vernaux)
}

@(private = "file")
read_needed_file :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> (entry: Elf_Verneed, ok: bool) {
	storage: [size_of(Elf_Verneed)]u8
	record, is_read := elf_read_record(object, offset, storage[:])
	if !is_read {
		elf_log_number(.Warn, "Failed to read verneed entry at 0x%llx.\n", offset, "get_verneed_entry")
		return
	}
	entry.vn_version = elf_next(&record, u16)
	entry.vn_cnt = elf_next(&record, u16)
	entry.vn_file = elf_next(&record, u32)
	entry.vn_aux = elf_next(&record, u32)
	entry.vn_next = elf_next(&record, u32)
	return entry, true
}

@(private = "file")
read_needed_version :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> (entry: Elf_Vernaux, ok: bool) {
	storage: [size_of(Elf_Vernaux)]u8
	record, is_read := elf_read_record(object, offset, storage[:])
	if !is_read {
		elf_log_number(.Warn, "Failed to read vernaux entry at 0x%llx.\n", offset, "get_vernaux_entry")
		return
	}
	entry.vna_hash = elf_next(&record, u32)
	entry.vna_flags = elf_next(&record, u16)
	entry.vna_other = elf_next(&record, u16)
	entry.vna_name = elf_next(&record, u32)
	entry.vna_next = elf_next(&record, u32)
	return entry, true
}

@(private = "file")
read_defined_version :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> (entry: Elf_Verdef, ok: bool) {
	storage: [size_of(Elf_Verdef)]u8
	record, is_read := elf_read_record(object, offset, storage[:])
	if !is_read {
		elf_log_number(.Warn, "Failed to read verdef entry at 0x%llx.\n", offset, "get_verdef_entry")
		return
	}
	entry.vd_version = elf_next(&record, u16)
	entry.vd_flags = elf_next(&record, u16)
	entry.vd_ndx = elf_next(&record, u16)
	entry.vd_cnt = elf_next(&record, u16)
	entry.vd_hash = elf_next(&record, u32)
	entry.vd_aux = elf_next(&record, u32)
	entry.vd_next = elf_next(&record, u32)
	return entry, true
}

@(private = "file")
read_name_of_defined_version :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> cstring {
	index, ok := elf_read(object, offset, u32)
	if ok {
		_, ok = elf_read(object, offset + 4, u32)
	}
	if !ok {
		elf_log_number(.Warn, "Failed to read verdaux entry at 0x%llx.\n", offset, "get_verdaux_entry")
		return nil
	}
	return string_at(object, index)
}

// A list of entries in the file, whose address and length are in the dynamic section.
@(private = "file")
find_list :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	address_tag, count_tag: u64,
) -> (
	address, count: u64,
	ok: bool,
) {
	address = elf_find_dynamic(object, address_tag) or_return
	count = elf_find_dynamic(object, count_tag) or_return
	return address, count, true
}

// Adds the names of the versions in DT_VERNEED to names, up to the first entry which can not
// be read. The name of an invalid version is nil, and the first one of each version is kept.
@(private = "file")
add_needed_names :: proc "contextless" (object: ^Elf_Object($A, $P, $S), names: ^util.HtUP) {
	address, count, ok := find_list(object, DT_VERNEED, DT_VERNEEDNUM)
	offset := elf_address_to_offset(object, address) if ok else max(u64)
	if offset == max(u64) {
		return
	}
	left := max_needed_versions(object)
	for i := u64(0); i < count; i += 1 {
		file, is_read := read_needed_file(object, offset)
		if !is_read {
			return
		}
		version_offset := offset + u64(file.vn_aux)
		for _ in 0 ..< file.vn_cnt {
			if left == 0 {
				return
			}
			left -= 1
			version, is_version_read := read_needed_version(object, version_offset)
			if !is_version_read {
				return
			}
			util.ht_up_insert(names, u64(version.vna_other), rawptr(string_at(object, version.vna_name)))
			if version.vna_next == 0 {
				break
			}
			version_offset += u64(version.vna_next)
		}
		if file.vn_next == 0 {
			break
		}
		offset += u64(file.vn_next)
	}
}

// Like add_needed_names(), but for DT_VERDEF.
@(private = "file")
add_defined_names :: proc "contextless" (object: ^Elf_Object($A, $P, $S), names: ^util.HtUP) {
	address, count, ok := find_list(object, DT_VERDEF, DT_VERDEFNUM)
	offset := elf_address_to_offset(object, address) if ok else max(u64)
	if offset == max(u64) {
		return
	}
	for i := u64(0); i < count; i += 1 {
		version, is_read := read_defined_version(object, offset)
		if !is_read {
			return
		}
		if version.vd_cnt != 0 {
			// The first auxiliary entry has the name of the version, the others its parents.
			name := read_name_of_defined_version(object, offset + u64(version.vd_aux))
			util.ht_up_insert(names, u64(version.vd_ndx), rawptr(name))
		}
		if version.vd_next == 0 {
			break
		}
		offset += u64(version.vd_next)
	}
}

// Adds the version of each symbol. Hot loop.
@(private = "file")
add_symbol_versions :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	db: ^util.Sdb,
	needed, defined: ^util.HtUP,
	offset, count: u64,
) -> bool {
	offset := offset
	storage: [KEY_SIZE]u8
	for i in 0 ..< count {
		key := format_key(&storage, "entry%llu", i)
		entry := elf_read_next(object, &offset, u16) or_return
		switch entry {
		case VER_NDX_LOCAL:
			util.sdb_set(db, key, "0 (*local*)") or_return
			continue
		case VER_NDX_GLOBAL:
			util.sdb_set(db, key, "1 (*global*)") or_return
			continue
		}
		version := u32(entry & VERSION_MASK)
		name := cstring(util.ht_up_find(needed, u64(entry), nil))
		if name == nil {
			name = cstring(util.ht_up_find(defined, u64(version), nil))
		}
		if name == nil {
			return false
		}
		util.sdb_set_owned(db, key, ([^]u8)(util.rz_str_newf("%u (%s)", version, name))) or_return
	}
	return true
}

// The versions of the symbols in DT_VERSYM.
@(private = "file")
new_symbol_versions :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Sdb {
	address, ok := elf_find_dynamic(object, DT_VERSYM)
	offset := elf_address_to_offset(object, address) if ok else max(u64)
	if offset == max(u64) {
		return nil
	}
	count := u64(elf_count_dynamic_symbols(object))
	if count == 0 {
		return nil
	}
	db := util.sdb_new0()
	needed := util.ht_up_new(nil, nil)
	defined := util.ht_up_new(nil, nil)
	defer util.ht_up_free(needed)
	defer util.ht_up_free(defined)
	if db != nil &&
	   needed != nil &&
	   defined != nil &&
	   util.sdb_num_set(db, "num_entries", count) &&
	   util.sdb_num_set(db, "addr", address) &&
	   util.sdb_num_set(db, "offset", offset) {
		add_needed_names(object, needed)
		add_defined_names(object, defined)
		if add_symbol_versions(object, db, needed, defined, offset, count) {
			return db
		}
	}
	util.sdb_free(db)
	return nil
}

// Adds the database as a namespace and releases it, also if this fails.
@(private = "file")
add_namespace :: proc "contextless" (db: ^util.Sdb, name: cstring, namespace: ^util.Sdb) -> bool {
	is_added := util.sdb_ns_set(db, name, namespace) != 0
	util.sdb_free(namespace)
	return is_added
}

// A new text with the flags.
@(private = "file")
flags_text :: proc "contextless" (flags: u16) -> [^]u8 {
	if flags == 0 {
		return ([^]u8)(util.rz_str_dup("none"))
	}
	text: [^]u8
	if flags & VER_FLG_BASE != 0 {
		text = util.rz_str_append(text, "BASE ")
	}
	if flags & (VER_FLG_BASE | VER_FLG_WEAK) != 0 {
		text = util.rz_str_append(text, "| ")
	}
	if flags & VER_FLG_WEAK != 0 {
		text = util.rz_str_append(text, "WEAK ")
	}
	if flags &~ (VER_FLG_BASE | VER_FLG_WEAK) != 0 {
		text = util.rz_str_append(text, "| <unknown>")
	}
	return text
}

@(private = "file")
new_needed_version :: proc "contextless" (object: ^Elf_Object($A, $P, $S), version: ^Elf_Vernaux, offset: u64) -> ^util.Sdb {
	name := string_at(object, version.vna_name)
	if name == nil {
		return nil
	}
	db := util.sdb_new0()
	if db != nil &&
	   util.sdb_set_owned(db, "flags", flags_text(version.vna_flags)) &&
	   util.sdb_num_set(db, "idx", offset) &&
	   util.sdb_num_set(db, "version", u64(version.vna_other)) &&
	   util.sdb_set(db, "name", name) {
		return db
	}
	util.sdb_free(db)
	return nil
}

// Adds the versions of the file. left is the number of versions which the file can still have.
@(private = "file")
add_versions_of_file :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	db: ^util.Sdb,
	file: ^Elf_Verneed,
	offset: u64,
	left: ^u64,
) -> bool {
	version_offset := offset + u64(file.vn_aux)
	storage: [KEY_SIZE]u8
	for i in 0 ..< u64(file.vn_cnt) {
		if left^ == 0 {
			elf_log(.Warn, "The needed versions overlap.\n", "get_verneed_entry_sdb")
			return false
		}
		left^ -= 1
		version := read_needed_version(object, version_offset) or_return
		version_db := new_needed_version(object, &version, version_offset)
		if version_db == nil || !add_namespace(db, format_key(&storage, "vernaux%llu", i), version_db) {
			return false
		}
		if version.vna_next == 0 {
			break
		}
		version_offset += u64(version.vna_next)
	}
	return true
}

@(private = "file")
new_needed_file :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	file: ^Elf_Verneed,
	offset: u64,
	left: ^u64,
) -> ^util.Sdb {
	name := string_at(object, file.vn_file)
	if name == nil {
		return nil
	}
	db := util.sdb_new0()
	if db != nil &&
	   util.sdb_num_set(db, "cnt", u64(file.vn_cnt)) &&
	   util.sdb_num_set(db, "idx", offset) &&
	   util.sdb_num_set(db, "vn_version", u64(file.vn_version)) &&
	   util.sdb_set(db, "file_name", name) &&
	   add_versions_of_file(object, db, file, offset, left) {
		return db
	}
	util.sdb_free(db)
	return nil
}

@(private = "file")
add_needed_files :: proc "contextless" (object: ^Elf_Object($A, $P, $S), db: ^util.Sdb, offset, count: u64) -> bool {
	offset := offset
	left := max_needed_versions(object)
	storage: [KEY_SIZE]u8
	for i := u64(0); i < count; i += 1 {
		file := read_needed_file(object, offset) or_return
		file_db := new_needed_file(object, &file, offset, &left)
		if file_db == nil || !add_namespace(db, format_key(&storage, "version%llu", i), file_db) {
			return false
		}
		if file.vn_next == 0 {
			break
		}
		offset += u64(file.vn_next)
	}
	return true
}

// The files and versions in DT_VERNEED.
@(private = "file")
new_needed_versions :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Sdb {
	address, count, ok := find_list(object, DT_VERNEED, DT_VERNEEDNUM)
	if !ok {
		return nil
	}
	offset := elf_address_to_offset(object, address)
	if offset == max(u64) {
		elf_log(.Warn, "Failed to convert verneed virtual address to physical address.\n", "get_gnu_verneed")
		return nil
	}
	db := util.sdb_new0()
	if db != nil &&
	   util.sdb_num_set(db, "num_entries", count) &&
	   util.sdb_num_set(db, "addr", address) &&
	   util.sdb_num_set(db, "offset", offset) &&
	   add_needed_files(object, db, offset, count) {
		return db
	}
	util.sdb_free(db)
	return nil
}

// A new database with the namespaces verneed and versym, which are missing if the
// file has no valid ones. nil if it is not an executable or a library.
elf_new_versions :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Sdb {
	if !elf_is_executable(object) {
		return nil
	}
	db := util.sdb_new0()
	if db == nil {
		return nil
	}
	if needed := new_needed_versions(object); needed != nil && !add_namespace(db, "verneed", needed) {
		util.sdb_free(db)
		return nil
	}
	if versions := new_symbol_versions(object); versions != nil && !add_namespace(db, "versym", versions) {
		util.sdb_free(db)
		return nil
	}
	return db
}

@(export)
Elf32_rz_bin_elf_get_symbols_info :: proc "c" (object: ^Elf32_Object) -> ^util.Sdb {
	return elf_new_versions(object) if util.precondition(object != nil) else nil
}

@(export)
Elf64_rz_bin_elf_get_symbols_info :: proc "c" (object: ^Elf64_Object) -> ^util.Sdb {
	return elf_new_versions(object) if util.precondition(object != nil) else nil
}
