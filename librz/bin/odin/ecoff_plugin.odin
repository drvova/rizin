// SPDX-FileCopyrightText: 2025-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Ecoff_Object {
	return (^Ecoff_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return ecoff_find_machine(buffer) != nil
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, bin_object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	object := ecoff_new(buffer)
	if object == nil {
		return false
	}
	bin_object.bin_obj = object
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	ecoff_free(object_of(file))
}

@(private = "file")
append_entry :: proc "contextless" (
	object: ^Ecoff_Object,
	entries: ^util.Pointer_Vector,
	type: Bin_Entry_Type,
	vaddr: u64,
) {
	if vaddr == 0 {
		return
	}
	entry := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if entry != nil {
		entry.type = c.int(type)
		entry.vaddr = vaddr
		entry.paddr = ecoff_find_offset(object, vaddr)
		append_pointer(entries, entry)
	}
}

@(private = "file")
new_entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object == nil {
		return nil
	}
	entries := util.rz_pvector_new(util.free)
	if entries != nil {
		append_entry(object, entries, .Init, object.optional_header.entry)
		append_entry(object, entries, .Main, ecoff_main_address(object))
	}
	return entries
}

@(private = "file")
new_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object == nil {
		return nil
	}
	sections := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	if sections == nil {
		return nil
	}
	for &header in vector_elements(&object.sections, Ecoff_Section) {
		section := (^Bin_Section)(util.calloc(1, size_of(Bin_Section)))
		if section == nil {
			break
		}
		section.name = util.rz_str_dup(header.name)
		section.size = header.size
		section.vsize = header.size
		section.paddr = header.data_offset
		section.vaddr = header.vaddr
		section.flags = u64(header.flags)
		section.perm = io.PERM_RWX if header.flags == 0 else 0
		for &flag in ecoff_section_flags {
			if ecoff_has_flag(header.flags, &flag) {
				section.perm |= flag.perm
				section.is_data |= c.bool(flag.is_data)
			}
		}
		append_pointer(sections, section)
	}
	return sections
}

@(private = "file")
new_symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	return ecoff_new_symbols(object) if object != nil else nil
}

// The names of external symbols are not read, so there are no imports.
@(private = "file")
new_imports :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if object_of(file) == nil {
		return nil
	}
	return util.rz_pvector_new(util.Pointer_Free(rz_bin_import_free))
}

@(private = "file")
debug_info :: proc "contextless" (header: ^Ecoff_Header) -> u64 {
	STRIPPED :: ECOFF_FLAG_RELOCS_STRIPPED | ECOFF_FLAG_LINES_STRIPPED | ECOFF_FLAG_LOCAL_SYMBOLS_STRIPPED
	if header.flags & STRIPPED != 0 || header.symbols_offset == 0 {
		return BIN_DBG_STRIPPED
	}
	return BIN_DBG_RELOCS | BIN_DBG_LINENUMS | BIN_DBG_SYMS
}

@(private = "file")
new_info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	object := object_of(file)
	if object == nil {
		return nil
	}
	info := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if info == nil {
		return nil
	}
	machine := object.machine
	info.file = util.rz_str_dup(file.file)
	info.rclass = util.rz_str_dup("ecoff64" if machine.is_64 else "ecoff")
	info.bclass = util.rz_str_dup("coff")
	info.type = util.rz_str_dup("ECOFF (Executable file)")
	info.os = util.rz_str_dup("any")
	info.subsystem = util.rz_str_dup("any")
	info.machine = util.rz_str_dup(machine.name)
	info.arch = util.rz_str_dup(machine.arch)
	info.cpu = util.rz_str_dup(machine.cpu)
	info.bits = c.int(machine.bits)
	info.big_endian = c.bool(machine.big_endian)
	info.has_va = true
	info.dbg_info = debug_info(&object.header)
	return info
}

@(private = "file")
new_flag_names :: proc "c" (flags: u64) -> ^util.List {
	return ecoff_new_flag_names(flags)
}

@(private = "file")
new_structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	object := object_of(file)
	return ecoff_new_structure(object) if object != nil else nil
}

@(export)
rz_bin_plugin_ecoff: Bin_Plugin = {
	name                   = "ecoff",
	desc                   = "ECOFF (Extended Common Object File Format)",
	license                = "LGPL3",
	author                 = "deroad",
	load_buffer            = load_buffer,
	destroy                = destroy,
	check_buffer           = check_buffer,
	entries                = new_entries,
	maps                   = rz_bin_maps_of_file_sections,
	sections               = new_sections,
	symbols                = new_symbols,
	imports                = new_imports,
	info                   = new_info,
	section_flag_to_rzlist = new_flag_names,
	bin_structure          = new_structure,
}
