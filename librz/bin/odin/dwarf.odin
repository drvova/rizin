// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Counterparts of rz_bin_dwarf_addr() and so on, which are inline in C. A split
// file uses the sections of its main file if it has none.

dwarf_addr :: proc "contextless" (dw: ^Dwarf) -> ^Dwarf_Addr {
	if !util.precondition(dw != nil) {
		return nil
	}
	return dw.addr if dw.addr != nil else dw.parent.addr if dw.parent != nil else nil
}

dwarf_line_str :: proc "contextless" (dw: ^Dwarf) -> ^Dwarf_Line_Str {
	if !util.precondition(dw != nil) {
		return nil
	}
	return dw.line_str if dw.line_str != nil else dw.parent.line_str if dw.parent != nil else nil
}

dwarf_line :: proc "contextless" (dw: ^Dwarf) -> ^Dwarf_Line {
	if !util.precondition(dw != nil) {
		return nil
	}
	return dw.line if dw.line != nil else dw.parent.line if dw.parent != nil else nil
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_bin_new :: proc() -> ^Bin ---
	rz_bin_free :: proc(bin: ^Bin) ---
	rz_bin_options_init :: proc(options: ^Bin_Options, fd: c.int, baseaddr, loadaddr: u64, patch_relocs: c.bool) ---
	rz_bin_open :: proc(bin: ^Bin, filename: cstring, options: ^Bin_Options) -> ^Bin_File ---
}

// Offsets in struct obj_t of mach0.h, which are the same for 32 and 64 bits.
// test_dwarf_layout checks them.
@(private = "file")
MACH0_KV_OFFSET :: 888
@(private = "file")
MACH0_UUIDN_OFFSET :: 912

// A binary which was opened only for its DWARF.
@(private = "file")
Debug_Binary :: struct {
	io:   ^io.Io,
	bin:  ^Bin,
	file: ^Bin_File,
}

// The caller closes the binary, also if it returns false.
@(private = "file")
open_binary :: proc "contextless" (binary: ^Debug_Binary, path: cstring) -> bool {
	binary.io = io.rz_io_new()
	if binary.io == nil {
		return false
	}
	binary.bin = rz_bin_new()
	if binary.bin == nil {
		return false
	}
	io.rz_io_bind(binary.io, &binary.bin.iob)
	options: Bin_Options
	rz_bin_options_init(&options, 0, 0, 0, false)
	binary.file = rz_bin_open(binary.bin, path, &options)
	return binary.file != nil
}

@(private = "file")
close_binary :: proc "contextless" (binary: ^Debug_Binary) {
	io.rz_io_free(binary.io)
	rz_bin_free(binary.bin)
}

@(private = "file")
load :: proc "contextless" (file: ^Bin_File, parent: ^Dwarf) -> ^Dwarf {
	if !util.precondition(file != nil) {
		return nil
	}
	dw := (^Dwarf)(util.calloc(1, size_of(Dwarf)))
	if dw == nil {
		return nil
	}
	dw.parent = parent
	dw.addr = rz_bin_dwarf_addr_from_file(file)
	dw.line_str = rz_bin_dwarf_line_str_from_file(file)
	dw.aranges = rz_bin_dwarf_aranges_from_file(file)
	dw.str = rz_bin_dwarf_str_from_file(file)
	dw.str_offsets = rz_bin_dwarf_str_offsets_from_file(file)
	dw.loclists = rz_bin_dwarf_loclists_new_from_file(file)
	dw.rnglists = rz_bin_dwarf_rnglists_new_from_file(file)
	// The units need all sections above, and the lines need the units.
	dw.abbrev = rz_bin_dwarf_abbrev_from_file(file)
	if dw.abbrev != nil {
		dw.info = rz_bin_dwarf_info_from_file(dw, file)
	}
	if dw.info != nil {
		dw.line = rz_bin_dwarf_line_from_file(dw, file)
	}
	if dw^ == {parent = parent} {
		// The parent still belongs to the caller.
		util.free(dw)
		return nil
	}
	return dw
}

@(export)
rz_bin_dwarf_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf {
	return load(file, nil)
}

// Loads the file with the path, for example a split file. The result owns
// parent, which can be nil. If it is nil, parent still belongs to the caller.
@(export)
rz_bin_dwarf_from_path :: proc "c" (path: cstring, parent: ^Dwarf) -> ^Dwarf {
	if !util.precondition(path != nil) {
		return nil
	}
	binary: Debug_Binary
	defer close_binary(&binary)
	return load(binary.file, parent) if open_binary(&binary, path) else nil
}

@(export)
rz_bin_dwarf_free :: proc "c" (dw: ^Dwarf) {
	if dw == nil {
		return
	}
	rz_bin_dwarf_free(dw.parent)
	dwarf_rnglists_free(dw.rnglists)
	rz_bin_dwarf_addr_free(dw.addr)
	rz_bin_dwarf_str_free(dw.str)
	rz_bin_dwarf_line_str_free(dw.line_str)
	rz_bin_dwarf_str_offsets_free(dw.str_offsets)
	rz_bin_dwarf_abbrev_free(dw.abbrev)
	rz_bin_dwarf_info_free(dw.info)
	rz_bin_dwarf_line_free(dw.line)
	rz_bin_dwarf_loclists_free(dw.loclists)
	rz_bin_dwarf_aranges_free(dw.aranges)
	util.free(dw)
}

@(private = "file")
section_reader_by_name :: proc "contextless" (file: ^Bin_File, name: cstring) -> ^Endian_Reader {
	section := dwarf_section_by_name(file, name)
	return dwarf_section_reader(file, section) if section != nil else nil
}

// Returns the name of the file with the symbols, which the caller frees.
@(private = "file")
read_debuglink :: proc "contextless" (file: ^Bin_File) -> cstring {
	reader := section_reader_by_name(file, ".gnu_debuglink")
	if reader == nil {
		return nil
	}
	defer reader_free(reader)
	name, ok := reader_read_string(reader)
	return cstring(util.rz_str_dup(name)) if ok else nil
}

// Returns the hexadecimal digits of the build id, which the caller frees.
@(private = "file")
read_build_id :: proc "contextless" (file: ^Bin_File) -> cstring {
	// Elf32_Nhdr and Elf64_Nhdr have the same size. The name "GNU" follows.
	NOTE_HEADER_SIZE :: 12 + 4

	reader := section_reader_by_name(file, ".note.gnu.build-id")
	if reader == nil {
		return nil
	}
	defer reader_free(reader)
	if reader.length <= NOTE_HEADER_SIZE {
		return nil
	}
	size := c.int(reader.length - NOTE_HEADER_SIZE)
	return cstring(util.rz_hex_bin2strdup(reader.data[NOTE_HEADER_SIZE:], size))
}

// Loads directory/subdirectory/name if this file exists.
@(private = "file")
load_from_directory :: proc "contextless" (directory, subdirectory, name: cstring) -> (dw: ^Dwarf, exists: bool) {
	full_directory := util.rz_file_path_join(directory, subdirectory)
	defer util.free(full_directory)
	path := util.rz_file_path_join(cstring(full_directory), name)
	defer util.free(path)
	if !util.rz_file_exists(cstring(path)) {
		return nil, false
	}
	return rz_bin_dwarf_from_path(cstring(path), nil), true
}

// Uses the first file which exists, also if it has no DWARF.
@(private = "file")
load_from_directories :: proc "contextless" (directories: ^util.List, subdirectory, name: cstring) -> ^Dwarf {
	node := directories.head
	for directory in next_value(&node) {
		if dw, exists := load_from_directory(cstring(directory), subdirectory, name); exists {
			return dw
		}
	}
	return nil
}

@(private = "file")
load_debuglink :: proc "contextless" (file_directory: cstring, directories: ^util.List, name: cstring) -> ^Dwarf {
	path := util.rz_file_path_join(file_directory, name)
	defer util.free(path)
	if util.rz_file_exists(cstring(path)) {
		return rz_bin_dwarf_from_path(cstring(path), nil)
	}
	if dw, exists := load_from_directory(file_directory, ".debug", name); exists {
		return dw
	}

	// C:\directory is /C\directory below the global directories.
	subdirectory: cstring
	bytes := ([^]u8)(file_directory)
	if bytes[0] != 0 && bytes[1] == ':' {
		subdirectory = util.rz_str_newf("/%c%s", c.int(bytes[0]), cstring(bytes[2:]))
	} else {
		subdirectory = cstring(util.rz_str_dup(file_directory))
	}
	defer util.free(rawptr(subdirectory))
	return load_from_directories(directories, subdirectory, name)
}

// Loads the separate file with the symbols of the file. It is searched by the
// build id in the directories, and by the name in .gnu_debuglink there and near
// the file. The elements of directories are strings.
@(export)
rz_bin_dwarf_search_debug_file_directory :: proc "c" (file: ^Bin_File, directories: ^util.List) -> ^Dwarf {
	if !util.precondition(file != nil && directories != nil) {
		return nil
	}
	if build_id := read_build_id(file); build_id != nil {
		defer util.free(rawptr(build_id))
		digits := ([^]u8)(build_id)
		name := util.rz_str_newf("%c%c/%s", c.int(digits[0]), c.int(digits[1]), cstring(digits[2:]))
		defer util.free(rawptr(name))
		if dw := load_from_directories(directories, ".build-id", name); dw != nil {
			return dw
		}
	}

	debuglink := read_debuglink(file)
	if debuglink == nil {
		return nil
	}
	defer util.free(rawptr(debuglink))
	path := util.rz_file_abspath(file.file)
	if path == nil {
		return nil
	}
	defer util.free(path)
	directory := util.rz_file_dirname(cstring(path))
	if directory == nil {
		return nil
	}
	defer util.free(directory)
	return load_debuglink(cstring(directory), directories, debuglink)
}

// Loads the symbols from the first server which has them. The elements of urls
// are strings.
@(export)
rz_bin_dwarf_from_debuginfod :: proc "c" (file: ^Bin_File, urls: ^util.List) -> ^Dwarf {
	if !util.precondition(file != nil && urls != nil) {
		return nil
	}
	build_id := read_build_id(file)
	if build_id == nil {
		return nil
	}
	defer util.free(rawptr(build_id))
	node := urls.head
	for server in next_value(&node) {
		url := util.rz_str_newf("%s/buildid/%s/debuginfo", cstring(server), build_id)
		if url == nil {
			break
		}
		defer util.free(rawptr(url))
		if dw := rz_bin_dwarf_from_path(url, nil); dw != nil {
			return dw
		}
	}
	return nil
}

@(private = "file")
mach0_uuid :: proc "contextless" (file: ^Bin_File) -> cstring {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	info := file.o.info
	if info == nil || info.rclass == nil || util.strcmp(info.rclass, "mach0") != 0 {
		return nil
	}
	object := ([^]u8)(file.o.bin_obj)
	count := (^c.int)(object[MACH0_UUIDN_OFFSET:])^
	if count <= 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "mach0 file don't contains uuid\n")
		return nil
	}
	if count > 1 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "mach0 file contains multiple uuids\n")
	}
	key: [32]u8
	util.snprintf(&key[0], size_of(key), "uuid.%d", count - 1)
	return util.sdb_const_get((^^util.Sdb)(object[MACH0_KV_OFFSET:])^, cstring(&key[0]))
}

// Loads the symbols from the .dSYM directory next to a Mach-O file, if both
// have the same UUID.
@(export)
rz_bin_dwarf_load_dsym :: proc "c" (file: ^Bin_File) -> ^Dwarf {
	if !util.precondition(file != nil && file.o != nil) || util.str_is_empty(file.file) {
		return nil
	}
	path := util.rz_file_abspath(file.file)
	defer util.free(path)
	symbols_path := util.rz_str_newf(
		"%s.dSYM/Contents/Resources/DWARF/%s",
		cstring(path),
		util.rz_file_basename(file.file),
	)
	defer util.free(rawptr(symbols_path))
	if !util.rz_file_exists(symbols_path) {
		return nil
	}

	binary: Debug_Binary
	defer close_binary(&binary)
	if !open_binary(&binary, symbols_path) {
		return nil
	}
	uuid := mach0_uuid(file)
	symbols_uuid := mach0_uuid(binary.file)
	if uuid == nil || symbols_uuid == nil || util.strcmp(uuid, symbols_uuid) != 0 {
		return nil
	}
	return load(binary.file, nil)
}

@(export)
rz_bin_dwarf_dump :: proc "c" (dw: ^Dwarf, sb: ^util.String_Buffer) {
	if !util.precondition(dw != nil && sb != nil) {
		return
	}
	if dw.abbrev != nil {
		rz_core_bin_dwarf_abbrevs_dump(dw.abbrev, sb)
	}
	if dw.info != nil {
		rz_bin_dwarf_debug_info_dump(dw.info, dw, sb)
	}
	if dw.loclists != nil {
		rz_bin_dwarf_loclists_dump(dw.loclists, dw, sb)
	}
	if dw.aranges != nil {
		rz_bin_dwarf_aranges_dump(dw.aranges, sb)
	}
	if dw.rnglists != nil {
		rz_bin_dwarf_rnglists_dump(dw.rnglists, sb)
	}
	if line := dwarf_line(dw); line != nil {
		rz_bin_dwarf_line_units_dump(line, sb)
	}
}
