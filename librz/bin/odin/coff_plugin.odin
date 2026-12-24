// SPDX-FileCopyrightText: 2019-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2014-2019 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
TARGETS_FILE :: "reloc-targets"

@(private = "file")
PATCHED_FILE :: "patched"

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Coff_Object {
	return (^Coff_Object)(file.o.bin_obj) if file.o != nil else nil
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	bin_object.bin_obj = rz_bin_coff_new_buf(buffer)
	return bin_object.bin_obj != nil
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	rz_bin_coff_free(object_of(file))
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	object := object_of(file)
	return object.kv if object != nil else nil
}

@(private = "file")
new_entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	entries := util.rz_pvector_new(util.free)
	if entries == nil {
		return nil
	}
	if entry := rz_coff_get_entry(object_of(file)); entry != nil {
		append_pointer(entries, entry)
	}
	return entries
}

@(private = "file")
append_virtual_file :: proc "contextless" (
	files: ^util.Pointer_Vector,
	name: cstring,
	buffer: ^util.Buffer,
	is_owned: bool,
) {
	if buffer == nil {
		return
	}
	file := (^Bin_Virtual_File)(util.calloc(1, size_of(Bin_Virtual_File)))
	if file == nil {
		if is_owned {
			util.rz_buf_free(buffer)
		}
		return
	}
	file^ = {util.rz_str_dup(name), buffer, c.bool(is_owned)}
	append_pointer(files, file)
}

// Returns the memory to which the relocations of imports refer, and the file with
// the relocations applied.
@(private = "file")
new_virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	files := util.rz_pvector_new(util.Pointer_Free(rz_bin_virtual_file_free))
	object := object_of(file)
	if files == nil || object == nil {
		return files
	}
	coff_create_symbols(file.rbin, object)
	if size := rz_coff_get_reloc_targets_vfile_size(object); size != 0 {
		append_virtual_file(files, TARGETS_FILE, util.rz_buf_new_empty(size), true)
	}
	append_virtual_file(files, PATCHED_FILE, rz_coff_get_patched_buf(object), false)
	return files
}

// Returns the permissions of a section. Some files have none, then they depend on
// the name.
@(private = "file")
section_permissions :: proc "contextless" (flags: u32, name: cstring) -> u32 {
	PROCEDURE :: "coff_guess_perms_from_section_name"
	if perm := rz_coff_perms_from_section_flags(flags); perm != 0 {
		return u32(perm)
	}
	if util.str_is_empty(name) {
		log_text(.Warn, "%s", "coff: found a no-named section with no permissions\n", PROCEDURE)
		return io.PERM_R
	}
	switch string(name) {
	case ".text":
		return io.PERM_RX
	case ".data", ".bss":
		return io.PERM_RW
	}
	log_text(.Info, "coff: unhandled section '%s' with no permissions\n", name, PROCEDURE)
	return io.PERM_R
}

@(private = "file")
new_section_map :: proc "contextless" (object: ^Coff_Object, index: int) -> ^Bin_Map {
	section := &coff_section_headers(object)[index]
	result := (^Bin_Map)(util.calloc(1, size_of(Bin_Map)))
	if result == nil {
		return nil
	}
	result.name = rz_coff_symbol_name(object, raw_data(section.name[:]))
	result.vsize = u64(section.size) * coff_section_scale(object, section)
	result.psize = result.vsize if section.data_offset != 0 else 0
	result.paddr = u64(section.data_offset)
	result.vaddr = object.section_vaddrs[index]
	result.perm = section_permissions(section.flags, result.name)
	if section.reloc_count != 0 {
		result.vfile_name = util.rz_str_dup(PATCHED_FILE)
	}
	return result
}

@(private = "file")
new_targets_map :: proc "contextless" (object: ^Coff_Object, size: u64) -> ^Bin_Map {
	result := (^Bin_Map)(util.calloc(1, size_of(Bin_Map)))
	if result != nil {
		result.name = util.rz_str_dup(TARGETS_FILE)
		result.psize = size
		result.vsize = size
		result.vaddr = rz_coff_get_reloc_targets_map_base(object)
		result.perm = io.PERM_R
		result.vfile_name = util.rz_str_dup(TARGETS_FILE)
	}
	return result
}

@(private = "file")
new_maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	maps := util.rz_pvector_new(util.Pointer_Free(rz_bin_map_free))
	object := object_of(file)
	if maps == nil || object == nil {
		return maps
	}
	coff_create_symbols(file.rbin, object)
	if size := rz_coff_get_reloc_targets_vfile_size(object); size != 0 {
		if targets := new_targets_map(object, size); targets != nil {
			append_pointer(maps, targets)
		}
	}
	for &section, i in coff_section_headers(object) {
		// The address of other sections in an executable is 0. There they would hide
		// the sections with code.
		if coff_is_executable(object) && section.flags & COFF_SECTION_LOADABLE == 0 {
			continue
		}
		if section_map := new_section_map(object, i); section_map != nil {
			append_pointer(maps, section_map)
		}
	}
	return maps
}

@(private = "file")
new_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	sections := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	object := object_of(file)
	if sections == nil || object == nil {
		return sections
	}
	for &header, i in coff_section_headers(object) {
		section := (^Bin_Section)(util.calloc(1, size_of(Bin_Section)))
		if section == nil {
			break
		}
		section.name = rz_coff_symbol_name(object, raw_data(header.name[:]))
		section.is_data = section.name != nil && util.strstr(section.name, "data") != nil
		section.size = u64(header.size) * coff_section_scale(object, &header)
		section.vsize = section.size
		section.paddr = u64(header.data_offset)
		section.vaddr = object.section_vaddrs[i]
		section.flags = u64(header.flags)
		section.perm = section_permissions(header.flags, section.name)
		append_pointer(sections, section)
	}
	return sections
}

@(private = "file")
new_symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return coff_new_symbols(file.rbin, object_of(file))
}

@(private = "file")
new_imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return coff_new_imports(object_of(file))
}

@(private = "file")
new_relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	coff_create_symbols(file.rbin, object)
	return rz_coff_get_relocs(object)
}

@(private = "file")
new_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return coff_new_info(object_of(file), file.file)
}

@(private = "file")
new_flag_names :: proc "c" (flags: u64) -> ^util.List {
	return coff_new_flag_names(flags)
}

@(export)
rz_bin_plugin_coff: Bin_Plugin = {
	name                   = "coff",
	desc                   = "COFF (Common Object File Format)",
	license                = "LGPL3",
	author                 = "Fedor Sakharov",
	get_sdb                = get_sdb,
	load_buffer            = load_buffer,
	destroy                = destroy,
	check_buffer           = rz_coff_supported_arch,
	entries                = new_entries,
	virtual_files          = new_virtual_files,
	maps                   = new_maps,
	sections               = new_sections,
	symbols                = new_symbols,
	imports                = new_imports,
	info                   = new_info,
	relocs                 = new_relocs,
	section_flag_to_rzlist = new_flag_names,
}
