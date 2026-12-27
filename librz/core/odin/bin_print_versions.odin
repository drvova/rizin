// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the information about versions which is in PE and ELF files.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
PE_VERSION_PATH :: "bin/cur/info/vs_version_info/VS_VERSIONINFO0"

@(private = "file")
ELF_VERSION_PATH :: "bin/cur/info/versioninfo"

// The numbers of VS_FIXEDFILEINFO before and after the two versions
@(rodata, private = "file")
pe_format_numbers := []cstring{"Signature", "StrucVersion"}

@(rodata, private = "file")
pe_file_numbers := []cstring{"FileFlagsMask", "FileFlags", "FileOS", "FileType", "FileSubType"}

// Text is printed to the console if pj is nil.
@(private = "file")
Printer :: struct {
	console: ^cons.Cons,
	pj:      ^util.Pj,
}

@(private = "file")
print_numbers :: proc "contextless" (printer: Printer, database: ^util.Sdb, names: []cstring) {
	for name in names {
		value := util.sdb_num_get(database, name)
		if printer.pj != nil {
			util.pj_kn(printer.pj, name, value)
		} else {
			cons.rz_cons_printf(printer.console, "  %s: 0x%llx\n", name, value)
		}
	}
}

// Prints for example "10.0.19041.1", whose numbers are the halves of two others.
@(private = "file")
print_pe_version :: proc "contextless" (
	printer: Printer,
	database: ^util.Sdb,
	name, high_name, low_name: cstring,
) {
	high := u32(util.sdb_num_get(database, high_name))
	low := u32(util.sdb_num_get(database, low_name))
	version: [48]u8
	util.snprintf(
		&version[0],
		len(version),
		"%u.%u.%u.%u",
		high >> 16,
		high & 0xffff,
		low >> 16,
		low & 0xffff,
	)
	print_text(printer, name, cstring(&version[0]))
}

@(private = "file")
print_text :: proc "contextless" (printer: Printer, name, value: cstring) {
	if printer.pj != nil {
		util.pj_ks(printer.pj, name, value)
	} else {
		cons.rz_cons_printf(printer.console, "  %s: %s\n", name, value)
	}
}

@(private = "file")
print_pe_file_info :: proc "contextless" (printer: Printer, database: ^util.Sdb) {
	print_numbers(printer, database, pe_format_numbers)
	print_pe_version(printer, database, "FileVersion", "FileVersionMS", "FileVersionLS")
	print_pe_version(printer, database, "ProductVersion", "ProductVersionMS", "ProductVersionLS")
	print_numbers(printer, database, pe_file_numbers)
}

// Returns text which is stored as UTF-16 in base64. The caller owns it, it is
// nil if the text is malformed.
@(private = "file")
decode_text :: proc "contextless" (database: ^util.Sdb, key: cstring) -> cstring {
	size: c.int
	encoded := util.sdb_decode(util.sdb_const_get(database, key), &size)
	if encoded == nil {
		return nil
	}
	defer util.free(encoded)
	return cstring(util.rz_str_utf16_to_utf8(encoded, c.size_t(size), false))
}

@(private = "file")
print_pe_strings :: proc "contextless" (printer: Printer, root: ^util.Sdb) {
	path: [128]u8
	for index: c.int = 0;; index += 1 {
		util.snprintf(
			&path[0],
			len(path),
			"%s/string_file_info/stringtable0/string%d",
			cstring(PE_VERSION_PATH),
			index,
		)
		database := util.sdb_ns_path(root, cstring(&path[0]), 0)
		if database == nil {
			return
		}
		name := decode_text(database, "key")
		defer util.free(rawptr(name))
		value := decode_text(database, "value")
		defer util.free(rawptr(value))
		if name == nil || value == nil {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "core: cannot decode utf16 to utf8\n")
		} else {
			print_text(printer, name, value)
		}
	}
}

// Only the first version and its first table of strings are printed.
@(private = "file")
print_pe_versions :: proc "contextless" (printer: Printer, root: ^util.Sdb) {
	console, pj := printer.console, printer.pj
	if pj != nil {
		util.pj_o(pj)
	} else {
		cons.rz_cons_strcat(console, "=== VS_VERSIONINFO ===\n\n")
	}
	defer if pj != nil {
		util.pj_end(pj)
	}
	if util.sdb_ns_path(root, PE_VERSION_PATH, 0) == nil {
		return
	}
	if pj != nil {
		util.pj_ko(pj, "VS_FIXEDFILEINFO")
	} else {
		cons.rz_cons_strcat(console, "# VS_FIXEDFILEINFO\n\n")
	}
	file_info := util.sdb_ns_path(root, PE_VERSION_PATH + "/fixed_file_info", 0)
	if file_info != nil {
		print_pe_file_info(printer, file_info)
	}
	if pj != nil {
		util.pj_end(pj)
	}
	if file_info == nil {
		return
	}
	if pj != nil {
		util.pj_ko(pj, "StringTable")
	} else {
		cons.rz_cons_strcat(console, "\n# StringTable\n\n")
	}
	print_pe_strings(printer, root)
	if pj != nil {
		util.pj_end(pj)
	}
}

// Opens an array with an object, which has an array of entries.
@(private = "file")
open_elf_table :: proc "contextless" (pj: ^util.Pj, name: cstring, database: ^util.Sdb) {
	util.pj_ka(pj, name)
	util.pj_o(pj)
	util.pj_kn(pj, "address", util.sdb_num_get(database, "addr"))
	util.pj_kn(pj, "offset", util.sdb_num_get(database, "offset"))
	util.pj_ka(pj, "entries")
}

@(private = "file")
close_elf_table :: proc "contextless" (pj: ^util.Pj) {
	util.pj_end(pj)
	util.pj_end(pj)
	util.pj_end(pj)
}

@(private = "file")
print_elf_symbol_versions :: proc "contextless" (printer: Printer, root: ^util.Sdb) {
	database := util.sdb_ns_path(root, ELF_VERSION_PATH + "/versym", 0)
	if database == nil {
		return
	}
	console, pj := printer.console, printer.pj
	count := util.sdb_num_get(database, "num_entries")
	if pj != nil {
		open_elf_table(pj, "versym", database)
	} else {
		cons.rz_cons_printf(console, "Version symbols has %llu entries:\n", count)
		cons.rz_cons_printf(
			console,
			" Addr: 0x%08llx  Offset: 0x%08llx\n",
			util.sdb_num_get(database, "addr"),
			util.sdb_num_get(database, "offset"),
		)
	}
	for index in 0 ..< count {
		key: [32]u8
		util.snprintf(&key[0], len(key), "entry%llu", index)
		value := util.sdb_const_get(database, cstring(&key[0]))
		switch {
		case value == nil:
		case pj != nil:
			util.pj_o(pj)
			util.pj_kn(pj, "idx", index)
			util.pj_ks(pj, "value", value)
			util.pj_end(pj)
		case:
			cons.rz_cons_printf(console, "  0x%08llx: %s\n", index, value)
		}
	}
	if pj != nil {
		close_elf_table(pj)
	} else {
		cons.rz_cons_strcat(console, "\n\n")
	}
}

@(private = "file")
print_needed_version :: proc "contextless" (printer: Printer, database: ^util.Sdb) {
	console, pj := printer.console, printer.pj
	index := util.sdb_num_get(database, "idx")
	name := util.sdb_const_get(database, "name")
	flags := util.sdb_const_get(database, "flags")
	version := c.int(util.sdb_num_get(database, "version"))
	if pj == nil {
		cons.rz_cons_printf(console, "  0x%08llx:   Name: %s", index, name)
		cons.rz_cons_printf(console, "  Flags: %s Version: %d\n", flags, version)
		return
	}
	util.pj_o(pj)
	util.pj_kn(pj, "idx", index)
	util.pj_ks(pj, "name", name)
	util.pj_ks(pj, "flags", flags)
	util.pj_ki(pj, "version", version)
	util.pj_end(pj)
}

// Prints a library with the versions which are needed from it.
@(private = "file")
print_needed_file :: proc "contextless" (
	printer: Printer,
	root, database: ^util.Sdb,
	file_index: c.int,
) {
	console, pj := printer.console, printer.pj
	index := util.sdb_num_get(database, "idx")
	version := c.int(util.sdb_num_get(database, "vn_version"))
	count := c.int(util.sdb_num_get(database, "cnt"))
	name := util.sdb_const_get(database, "file_name")
	if pj != nil {
		util.pj_o(pj)
		util.pj_kn(pj, "idx", index)
		util.pj_ki(pj, "vn_version", version)
		if name != nil {
			util.pj_ks(pj, "file_name", name)
		}
		util.pj_ki(pj, "cnt", count)
		util.pj_ka(pj, "vernaux")
	} else {
		cons.rz_cons_printf(console, "  0x%08llx: Version: %d", index, version)
		if name != nil {
			cons.rz_cons_printf(console, "  File: %s", name)
		}
		cons.rz_cons_printf(console, "  Cnt: %d\n", count)
	}
	path: [128]u8
	for version_index: c.int = 0;; version_index += 1 {
		util.snprintf(
			&path[0],
			len(path),
			"%s/verneed/version%d/vernaux%d",
			cstring(ELF_VERSION_PATH),
			file_index,
			version_index,
		)
		needed := util.sdb_ns_path(root, cstring(&path[0]), 0)
		if needed == nil {
			break
		}
		print_needed_version(printer, needed)
	}
	if pj != nil {
		util.pj_end(pj)
		util.pj_end(pj)
	}
}

@(private = "file")
print_elf_needed_versions :: proc "contextless" (printer: Printer, root: ^util.Sdb) {
	database := util.sdb_ns_path(root, ELF_VERSION_PATH + "/verneed", 0)
	if database == nil {
		return
	}
	console, pj := printer.console, printer.pj
	if pj != nil {
		open_elf_table(pj, "verneed", database)
	} else {
		cons.rz_cons_printf(
			console,
			"Version need has %d entries:\n",
			c.int(util.sdb_num_get(database, "num_entries")),
		)
		cons.rz_cons_printf(
			console,
			" Addr: 0x%08llx  Offset: 0x%08llx\n",
			util.sdb_num_get(database, "addr"),
			util.sdb_num_get(database, "offset"),
		)
	}
	path: [128]u8
	for index: c.int = 0;; index += 1 {
		util.snprintf(&path[0], len(path), "%s/verneed/version%d", cstring(ELF_VERSION_PATH), index)
		file := util.sdb_ns_path(root, cstring(&path[0]), 0)
		if file == nil {
			break
		}
		print_needed_file(printer, root, file, index)
	}
	if pj != nil {
		close_elf_table(pj)
	}
}

@(private = "file")
print_versions :: proc "contextless" (core: ^Core, printer: Printer) {
	object := binary.rz_bin_cur_object(core.bin)
	info := binary.rz_bin_object_get_info(object) if object != nil else nil
	if info == nil || info.rclass == nil {
		return
	}
	pj := printer.pj
	if util.rz_str_startswith(info.rclass, "pe") {
		print_pe_versions(printer, core.sdb)
		return
	}
	if pj != nil {
		util.pj_o(pj)
	}
	switch {
	case bool(util.rz_str_startswith(info.rclass, "elf")):
		print_elf_symbol_versions(printer, core.sdb)
		print_elf_needed_versions(printer, core.sdb)
	case pj == nil && !util.rz_str_startswith(info.rclass, "mach0"):
		cons.rz_cons_println(printer.console, "Unknown format")
	}
	if pj != nil {
		util.pj_end(pj)
	}
}

@(export)
rz_core_bin_versions_print :: proc "c" (
	core: ^Core,
	_: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	#partial switch state.mode {
	case .Standard:
		print_versions(core, {console = core.cons})
	case .Json:
		print_versions(core, {console = core.cons, pj = state.d.pj})
	case:
		util.warn_if_reached()
	}
	return true
}
