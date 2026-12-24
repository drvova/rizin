// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
is_loaded :: #force_no_inline proc "contextless" (file: ^Bin_File) -> bool {
	return util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil)
}

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Mdt_Object {
	return (^Mdt_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return util.precondition(buffer != nil) && c.bool(mdt_check_buffer(buffer))
}

@(private = "file")
check_filename :: proc "c" (filename: cstring) -> c.bool {
	return util.precondition(filename != nil) && c.bool(mdt_check_filename(filename))
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(object != nil && buffer != nil) {
		return false
	}
	mdt := mdt_new(buffer, file.file)
	if mdt == nil {
		return false
	}
	object.bin_obj = mdt
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	if is_loaded(file) {
		mdt_free(object_of(file))
	}
}

@(private = "file")
virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !is_loaded(file) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_virtual_file_free))
	if result == nil {
		return nil
	}
	for part in elements(object_of(file).parts, Mdt_Part) {
		clone := rz_bin_virtual_file_clone(part.virtual_file)
		if clone == nil {
			continue
		}
		append_pointer(result, clone)
		if part.relocs == nil {
			continue
		}
		dump_append(
			result,
			Bin_Virtual_File{name = util.rz_str_dup(part.patched_file_name), buf = part.elf.buf_patched},
		)
		size := elf_reloc_targets_vfile_size(part.elf)
		targets := util.rz_buf_new_empty(size) if size != 0 else nil
		if targets != nil {
			dump_append(
				result,
				Bin_Virtual_File {
					name = util.rz_str_dup(part.targets_file_name),
					buf = targets,
					buf_owned = true,
				},
			)
		}
	}
	return result
}

@(private = "file")
add_clone :: proc "contextless" (maps: ^util.Pointer_Vector, mapping: ^Bin_Map) {
	if clone := rz_bin_map_clone(mapping); clone != nil {
		append_pointer(maps, clone)
	}
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !is_loaded(file) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_map_free))
	if result == nil {
		return nil
	}
	for part in elements(object_of(file).parts, Mdt_Part) {
		// The maps of the layout describe the other parts.
		if part.maps == nil || mdt_is_layout(part) {
			add_clone(result, part.mapping)
			continue
		}
		for mapping in elements(part.maps, Bin_Map) {
			add_clone(result, mapping)
		}
	}
	return result
}

// The entry point is a physical address. Without the page tables, its virtual address is
// known from the segments only.
@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !is_loaded(file) {
		return nil
	}
	header := object_of(file).header
	entry := elf_addr_new_from_paddr(header, u64(header.ehdr.e_entry))
	result := util.rz_pvector_new(util.free) if entry != nil else nil
	if result == nil {
		util.free(entry)
		return nil
	}
	for &segment in elf_segments_of(header) {
		data := &segment.data
		start := u64(data.p_paddr)
		end := u64(data.p_paddr + data.p_memsz)
		if start <= entry.paddr && entry.paddr < end {
			entry.paddr -= start
			entry.vaddr = u64(data.p_vaddr) + entry.paddr
			entry.type = c.int(Bin_Entry_Type.Init)
			entry.bits = header.bits
			break
		}
	}
	append_pointer(result, entry)
	return result
}

@(private = "file")
Records :: enum {
	Symbols,
	Sections,
	Relocs,
}

// Moves the records of all parts, so this works only once for a file.
@(private = "file")
take_records :: proc "contextless" (file: ^Bin_File, records: Records, release: util.Pointer_Free) -> ^util.Pointer_Vector {
	if !is_loaded(file) {
		return nil
	}
	result := util.rz_pvector_new(release)
	if result == nil {
		return nil
	}
	for part in elements(object_of(file).parts, Mdt_Part) {
		source: ^util.Pointer_Vector
		switch records {
		case .Symbols:
			source = part.symbols
		case .Sections:
			source = part.sections
		case .Relocs:
			source = part.relocs
		}
		mdt_move_elements(result, source)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return take_records(file, .Symbols, util.Pointer_Free(rz_bin_symbol_free))
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return take_records(file, .Sections, util.Pointer_Free(rz_bin_section_free))
}

@(private = "file")
relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return take_records(file, .Relocs, util.Pointer_Free(rz_bin_reloc_free))
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	if result == nil {
		return nil
	}
	header := object_of(file).header
	result.lang = ""
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("mdt")
	result.big_endian = c.bool(elf_is_big_endian(header))
	result.has_va = true
	result.has_nx = c.bool(elf_has_nx(header))
	result.intrp = elf_interpreter_text(header)
	result.compiler = elf_compiler_text(header)
	result.dbg_info = BIN_DBG_STRIPPED
	result.bits = 32
	result.arch = elf_architecture_text(header)
	result.cpu = elf_cpu_text(header)
	result.machine = elf_machine_text(header)
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !is_loaded(file) {
		return nil
	}
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	segments := util.rz_structured_data_map_add_array(root, "mdt_segments")
	if segments == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	for part in elements(object_of(file).parts, Mdt_Part) {
		segment := util.rz_structured_data_array_add_map(segments)
		if segment == nil {
			util.rz_structured_data_free(root)
			return nil
		}
		bits: [len("0b") + 64 + 1]u8
		copy(bits[:], "0b")
		util.rz_str_bits64(&bits[len("0b")], u64(mdt_private_flags(part)))
		util.rz_structured_data_map_add_string(segment, "priv_p_flags", cstring(&bits[0]))
		util.rz_structured_data_map_add_boolean(segment, "is_layout", c.bool(mdt_is_layout(part)))
		util.rz_structured_data_map_add_boolean(segment, "is_relocatable", c.bool(mdt_is_relocatable(part)))
		format: cstring
		content: ^util.Structured_Data
		switch part.format {
		case .Unidentified:
			format = "unidentified"
		case .Elf:
			format = "elf binary"
			content = elf_header_structure(part.elf)
		case .Mbn:
			format = "mbn signature"
			content = mbn_new_structure(part.header) if part.header != nil else nil
		}
		util.rz_structured_data_map_add_string(segment, "format", format)
		if content != nil {
			util.rz_structured_data_map_add(segment, "content", content)
		}
	}
	return root
}

@(export)
rz_bin_plugin_mdt: Bin_Plugin = {
	name           = "mdt",
	desc           = "Qualcomm Peripheral Image Loader (32bit only)",
	author         = "Rot127",
	license        = "LGPL3",
	check_filename = check_filename,
	load_buffer    = load_buffer,
	info           = info,
	bin_structure  = structure,
	maps           = maps,
	entries        = entries,
	check_buffer   = check_buffer,
	virtual_files  = virtual_files,
	destroy        = destroy,
	sections       = sections,
	symbols        = symbols,
	relocs         = relocs,
}
