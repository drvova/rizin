// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2016-2019 Oscar Salvador <osalvador.vilardaga@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// The name of the virtual file with the relocations.
@(private = "file")
PATCHED_FILE_NAME :: "patched"

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Bflt_Object {
	return (^Bflt_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [4]u8
	return c.bool(buffer_read(buffer, 0, &magic) && magic == "bFLT")
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	object.bin_obj = bflt_new(buffer, object.opts.baseaddr, bool(object.opts.patch_relocs))
	return object.bin_obj != nil
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	bflt_free(object_of(file))
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	entry := u64(object.header.entry)
	return loader_new_entry(entry, object.baddr + entry)
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	object := object_of(file)
	header := &object.header
	text_size := u64(header.data_start)
	segments := [?]Bin_Map {
		{name = "hdr+text", vaddr = object.baddr, psize = text_size, vsize = text_size},
		{
			name = "data+bss",
			paddr = u64(header.data_start),
			vaddr = bflt_data_address(object),
			psize = bflt_data_size(header),
			vsize = bflt_data_vsize(header),
		},
	}
	for segment in segments {
		mapping := new_zeroed(Bin_Map)
		if mapping == nil {
			util.rz_pvector_free(result)
			return nil
		}
		mapping^ = segment
		mapping.name = util.rz_str_dup(segment.name)
		mapping.perm = io.PERM_RWX
		mapping.vfile_name = util.rz_str_dup(PATCHED_FILE_NAME) if object.patched != nil else nil
		append_pointer(result, mapping)
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	Kind :: enum {
		Segment,
		Code,
		Data,
	}
	Part :: struct {
		name:         cstring,
		kind:         Kind,
		paddr, vaddr: u64,
		size, vsize:  u64,
	}
	HEADER_SIZE :: size_of(Bflt_Header)
	object := object_of(file)
	header := &object.header
	text := object.baddr
	text_size := u64(header.data_start)
	code_size := max(text_size, HEADER_SIZE) - HEADER_SIZE
	data := bflt_data_address(object)
	data_start := u64(header.data_start)
	data_size := bflt_data_size(header)
	data_vsize := bflt_data_vsize(header)
	parts := [?]Part {
		{"TEXT", .Segment, 0, text, text_size, text_size},
		{"DATA", .Segment, data_start, data, data_size, data_vsize},
		{"header", .Code, 0, text, HEADER_SIZE, HEADER_SIZE},
		{"text", .Code, HEADER_SIZE, text + HEADER_SIZE, code_size, code_size},
		{"data", .Data, data_start, data, data_size, data_size},
		{"bss", .Data, u64(header.data_end), data + data_size, 0, data_vsize - data_size},
	}
	result := loader_new_sections()
	if result == nil {
		return nil
	}
	for part in parts {
		section := loader_add_section(
			result,
			part.name,
			part.paddr,
			part.vaddr,
			part.size,
			part.vsize,
			io.PERM_RWX,
		)
		if section == nil {
			util.rz_pvector_free(result)
			return nil
		}
		section.is_segment = part.kind == .Segment
		section.is_data = part.kind == .Data
	}
	return result
}

@(private = "file")
virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_virtual_file_free)))
	object := object_of(file)
	if result == nil || object.patched == nil {
		return result
	}
	if patched := new_zeroed(Bin_Virtual_File); patched != nil {
		patched.buf = object.patched
		patched.name = util.rz_str_dup(PATCHED_FILE_NAME)
		append_pointer(result, patched)
	}
	return result
}

@(private = "file")
relocs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	object := object_of(file)
	if object == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_reloc_free)))
	if result == nil {
		return nil
	}
	for reloc in vector_elements(&object.relocs, Bflt_Reloc) {
		converted := new_zeroed(Bin_Reloc)
		if converted == nil {
			break
		}
		converted.type = .Bits_32
		converted.paddr = u64(reloc.paddr)
		converted.vaddr = bflt_paddr_to_vaddr(object, reloc.paddr)
		converted.target_vaddr = bflt_paddr_to_vaddr(object, reloc.target) if reloc.target != 0 else 0
		append_pointer(result, converted)
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if file == nil || file.o == nil || file.o.bin_obj == nil {
		return nil
	}
	object := object_of(file)
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.rclass = util.rz_str_dup("bflt")
	result.bclass = util.rz_str_dup("bflt")
	result.type = util.rz_str_dup("bFLT (Executable file)")
	result.os = util.rz_str_dup("Linux")
	result.subsystem = util.rz_str_dup("uClinux")
	result.arch = util.rz_str_dup(object.arch)
	result.machine = util.rz_str_dup("unknown")
	result.big_endian = c.bool(object.big_endian)
	result.bits = 32
	result.has_va = true
	result.has_pie = true
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	object := object_of(file)
	header := &object.header
	result, root := loader_new_structure("bflt")
	if result == nil {
		return nil
	}
	util.rz_structured_data_map_add_string(root, "guessed_arch", object.arch)
	loader_add_bytes(root, "Magic", &header.magic)
	loader_add_number(root, "Revision", u64(header.version), .Hexadecimal)
	loader_add_number(root, "Entry", u64(header.entry), .Hexadecimal)
	loader_add_number(root, "DataStart", u64(header.data_start), .Hexadecimal)
	loader_add_number(root, "DataEnd", u64(header.data_end), .Hexadecimal)
	loader_add_number(root, "BssEnd", u64(header.bss_end), .Hexadecimal)
	loader_add_number(root, "StackSize", u64(header.stack_size), .Decimal)
	loader_add_number(root, "RelocStart", u64(header.reloc_start), .Hexadecimal)
	loader_add_number(root, "RelocCount", u64(header.reloc_count), .Decimal)
	loader_add_number(root, "Flags", u64(header.flags), .Hexadecimal)
	loader_add_number(root, "BuildDate", u64(header.build_date), .Decimal)
	loader_add_bytes(root, "Padding", &header.padding)
	return result
}

@(export)
rz_bin_plugin_bflt: Bin_Plugin = {
	name          = "bflt",
	desc          = "bFLT uClinux binary",
	license       = "LGPL3",
	author        = "Oscar Salvador",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	virtual_files = virtual_files,
	maps          = maps,
	entries       = entries,
	sections      = sections,
	info          = info,
	bin_structure = structure,
	relocs        = relocs,
}
