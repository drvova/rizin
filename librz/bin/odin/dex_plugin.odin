// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
dex_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Bin_Dex {
	return (^Bin_Dex)(file.o.bin_obj)
}

@(private = "file")
get_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	dex := dex_of(file)
	info := new_zeroed(Bin_Info) if dex != nil else nil
	if info == nil {
		return nil
	}
	info.lang = "java"
	info.file = util.rz_str_dup(file.file)
	info.type = util.rz_str_dup("DEX CLASS")
	info.bclass = rz_bin_dex_version(dex)
	info.has_va = true
	info.rclass = util.rz_str_dup("class")
	info.os = util.rz_str_dup("linux")
	info.subsystem = util.rz_str_dup("any")
	info.machine = util.rz_str_dup("Dalvik VM")
	info.arch = util.rz_str_dup("dalvik")
	info.bits = 32
	info.dbg_info = rz_bin_dex_debug_info(dex)
	rz_bin_dex_checksum(dex, &info.sum[0])
	rz_bin_dex_sha1(dex, &info.sum[1])
	return info
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	dex := rz_bin_dex_new(buffer, object.opts.loadaddr, sdb)
	if dex == nil {
		return false
	}
	object.bin_obj = dex
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	rz_bin_dex_free(dex_of(file))
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if util.rz_buf_size(buffer) <= 32 {
		return false
	}
	magic: [4]u8
	return buffer_read(buffer, 0, &magic) && magic == {'d', 'e', 'x', '\n'}
}

@(private = "file")
get_baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return file.sdb
}

@(private = "file")
get_classes :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	dex := dex_of(file)
	return rz_bin_dex_classes(dex) if dex != nil else nil
}

@(private = "file")
get_imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	dex := dex_of(file)
	return rz_bin_dex_imports(dex) if dex != nil else nil
}

@(private = "file")
get_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	dex := dex_of(file)
	return rz_bin_dex_sections(dex) if dex != nil else nil
}

@(private = "file")
get_symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	dex := dex_of(file)
	return rz_bin_dex_symbols(dex) if dex != nil else nil
}

@(private = "file")
get_libraries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	dex := dex_of(file)
	return rz_bin_dex_libraries(dex) if dex != nil else nil
}

@(private = "file")
get_special_symbol :: proc "c" (file: ^Bin_File, symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	dex := dex_of(file)
	return rz_bin_dex_resolve_symbol(dex, symbol) if dex != nil else nil
}

@(private = "file")
get_entrypoints :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	dex := dex_of(file)
	return rz_bin_dex_entrypoints(dex) if dex != nil else nil
}

@(private = "file")
get_strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	dex := dex_of(file)
	return rz_bin_dex_strings(dex) if dex != nil else nil
}

@(private = "file")
get_virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	dex := dex_of(file)
	if dex == nil || dex.relocs_buffer == nil {
		return nil
	}
	free_file :: proc "c" (value: rawptr) {
		rz_bin_virtual_file_free((^Bin_Virtual_File)(value))
	}
	files := util.rz_pvector_new(free_file)
	entry := new_zeroed(Bin_Virtual_File) if files != nil else nil
	if entry == nil {
		return files
	}
	entry.buf = dex.relocs_buffer
	entry.name = util.rz_str_dup(DEX_RELOC_TARGETS)
	append_pointer(files, entry)
	return files
}

@(private = "file")
get_maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	maps := rz_bin_maps_of_file_sections(file)
	if maps == nil {
		return nil
	}
	for pointer in util.pointers(maps) {
		entry := (^Bin_Map)(pointer)
		if entry.name != nil && string(entry.name) == DEX_RELOC_TARGETS {
			entry.vfile_name = util.rz_str_dup(DEX_RELOC_TARGETS)
		}
	}
	return maps
}

@(private = "file")
get_demangle_type :: proc "c" (text: cstring) -> c.int {
	return c.int(Bin_Language.Java)
}

@(private = "file")
get_name :: proc "c" (file: ^Bin_File, type, index: c.int) -> cstring {
	dex := dex_of(file)
	if dex == nil {
		return nil
	}
	switch type {
	case 'm':
		return rz_bin_dex_resolve_method_by_idx(dex, u32(index))
	case 'f':
		return rz_bin_dex_resolve_field_by_idx(dex, u32(index))
	case 's':
		return rz_bin_dex_resolve_string_by_idx(dex, u32(index))
	case 'c':
		return rz_bin_dex_resolve_class_by_idx(dex, u32(index))
	case 'p':
		return rz_bin_dex_resolve_proto_by_idx(dex, u32(index))
	}
	return nil
}

@(private = "file")
get_offset :: proc "c" (file: ^Bin_File, type, index: c.int) -> u64 {
	dex := dex_of(file)
	if dex == nil {
		return max(u64)
	}
	switch type {
	case 'm':
		return rz_bin_dex_resolve_method_offset_by_idx(dex, u32(index))
	case 's':
		return rz_bin_dex_resolve_string_offset_by_idx(dex, u32(index))
	case 't', 'c':
		return rz_bin_dex_resolve_type_id_offset_by_idx(dex, u32(index))
	}
	return max(u64)
}

@(export)
rz_bin_plugin_dex: Bin_Plugin = {
	name          = "dex",
	desc          = "DEX (Dalvik Executable)",
	license       = "LGPL3",
	author        = "deroad",
	get_sdb       = get_sdb,
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	baddr         = get_baddr,
	binsym        = get_special_symbol,
	entries       = get_entrypoints,
	virtual_files = get_virtual_files,
	maps          = get_maps,
	sections      = get_sections,
	symbols       = get_symbols,
	imports       = get_imports,
	strings       = get_strings,
	get_name      = get_name,
	get_offset    = get_offset,
	info          = get_info,
	libs          = get_libraries,
	classes       = get_classes,
	demangle_type = get_demangle_type,
	bin_structure = dex_structure,
}
