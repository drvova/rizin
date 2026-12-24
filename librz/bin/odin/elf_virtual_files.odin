// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the relocations of an ELF file in memory, and describes the result with maps
// and virtual files.
package rz_bin

import "core:c"
import util "rz:util/odin"
import io "rz:io/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	Elf32_rz_bin_elf_relocs_read_addends :: proc(object: ^Elf32_Object) ---
	Elf64_rz_bin_elf_relocs_read_addends :: proc(object: ^Elf64_Object) ---
	Elf32_rz_bin_elf_patch_relocation :: proc(object: ^Elf32_Object, reloc: ^Elf_Reloc, S, Z, B, L, GOT: u64) ---
	Elf64_rz_bin_elf_patch_relocation :: proc(object: ^Elf64_Object, reloc: ^Elf_Reloc, S, Z, B, L, GOT: u64) ---
}

@(private = "file")
read_addends :: proc{Elf32_rz_bin_elf_relocs_read_addends, Elf64_rz_bin_elf_relocs_read_addends}

@(private = "file")
patch_relocation :: proc{Elf32_rz_bin_elf_patch_relocation, Elf64_rz_bin_elf_patch_relocation}

@(private = "file")
RELOC_TARGETS_NAME :: "reloc-targets"
@(private = "file")
PATCHED_NAME :: "patched"

@(private = "file")
relocs_of :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> []Elf_Reloc {
	return vector_elements(object.relocs, Elf_Reloc) if object.relocs != nil else nil
}

@(private = "file")
target_size :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	return u64(object.bits / 8) if object.bits != 0 else 8
}

// The size of the virtual file which has one target for each relocation.
@(private = "file")
reloc_targets_size :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	return u64(len(relocs_of(object))) * target_size(object)
}

// The address of the global offset table, 0 if there is none.
@(private = "file")
got_address :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	section := elf_find_section(object, ".got")
	if section == nil {
		section = elf_find_section(object, ".got.plt")
	}
	return section.rva if section != nil else 0
}

// Remembers the offset in the global offset table for each symbol. Both sections
// use the same base in the formulas of relocations.
@(private = "file")
index_got :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) {
	if util.ht_uu_size(object.got_sym_id_off) > 0 {
		return
	}
	got := got_address(object)
	for name in ([2]cstring{".got", ".got.plt"}) {
		section := elf_find_section(object, name)
		if section == nil {
			continue
		}
		for &reloc in relocs_of(object) {
			if elf_contains(section.rva, section.size, reloc.vaddr) {
				util.ht_uu_insert(object.got_sym_id_off, reloc.sym, reloc.vaddr - got)
			}
		}
	}
}

// Writes the relocations into an overlay of the buffer, which becomes object.buf_patched. Only
// done once, and only for relocatable files and libraries. The segments of MDT files are
// different: is_segment skips the relocations without a symbol.
@(private = "file")
patch_relocs :: proc "contextless" (object: ^Elf_Object($A, $P, $S), base: u64, buffer: ^util.Buffer, is_segment := false) {
	relocs := relocs_of(object)
	if object.relocs_patched || len(relocs) == 0 {
		return
	}
	object.relocs_patched = true
	if object.ehdr.e_type != ET_REL && object.ehdr.e_type != ET_DYN {
		return
	}
	targets := rz_bin_reloc_target_builder_new(target_size(object), object.reloc_targets_map_base)
	if targets == nil {
		return
	}
	defer rz_bin_reloc_target_builder_free(targets)
	object.buf_patched = util.rz_buf_new_sparse_overlay(buffer, .Sparse)
	if object.buf_patched == nil {
		return
	}
	if is_segment {
		index_got(object)
	}
	got := got_address(object)
	read_addends(object)
	for &reloc in relocs {
		if is_segment && reloc.sym == 0 {
			continue
		}
		address, size: u64
		if reloc.sym != 0 {
			symbol: ^Elf_Symbol
			if elf_find_symbol(elf_imports_of(object), u32(reloc.sym)) == nil {
				symbol = elf_find_symbol(elf_symbols_of(object), u32(reloc.sym))
			}
			if symbol != nil {
				address = symbol.vaddr
				size = symbol.size
				if object.ehdr.e_machine == EM_ARM &&
				   symbol.type == BIN_TYPE_FUNC_STR &&
				   elf_is_thumb_address(address) {
					address -= 1
					reloc.thumb = !is_segment || bool(reloc.thumb)
				}
			} else {
				address = rz_bin_reloc_target_builder_get_target(targets, reloc.sym)
			}
		}
		patch_relocation(object, &reloc, address, size, base, address, got)
		reloc.target_vaddr = address
	}
	// From now on, all writes go to the file.
	util.rz_buf_sparse_set_write_mode(object.buf_patched, .Through)
}

@(private = "file")
patch_file :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file: ^Bin_File) {
	if file.o.opts.patch_relocs {
		patch_relocs(object, file.o.opts.baseaddr, file.buf)
	}
}

// The name of the mapped file in a core dump which starts at the address, or nil.
@(private = "file")
find_mapped_file :: proc "contextless" (object: ^Elf_Object($A, $P, $S), address: A) -> cstring {
	if object.notes == nil {
		return nil
	}
	for &notes in vector_elements(object.notes, util.Vector) {
		for &note in vector_elements(&notes, Elf_Note(A)) {
			if note.type == NT_FILE && note.file.start_vaddr == address {
				return note.file.file
			}
		}
	}
	return nil
}

elf_section_permissions :: proc "contextless" (flags: u32) -> (permissions: u32) {
	if flags & SHF_EXECINSTR != 0 {
		permissions |= io.PERM_X
	}
	if flags & SHF_WRITE != 0 {
		permissions |= io.PERM_W
	}
	if flags & SHF_ALLOC != 0 {
		permissions |= io.PERM_R
	}
	return
}

// Adds a copy of the map, whose name must be on the heap.
@(private = "file")
add_map :: proc "contextless" (maps: ^util.Pointer_Vector, content: Bin_Map) -> bool {
	element := elf_allocate(Bin_Map)
	if element == nil {
		elf_free_text(content.name)
		return false
	}
	element^ = content
	if !append_pointer(maps, element) {
		rz_bin_map_free(element)
		return false
	}
	return true
}

@(private = "file")
add_segment_maps :: proc "contextless" (object: ^Elf_Object($A, $P, $S), maps: ^util.Pointer_Vector) {
	stack_pointer := elf_stack_pointer(object)
	has_stack := stack_pointer != 0 && stack_pointer != max(u64)
	number: c.int
	for &segment in elf_segments_of(object) {
		data := &segment.data
		if data.p_type != PT_LOAD {
			continue
		}
		name: cstring
		if has_stack && elf_contains(u64(data.p_vaddr), u64(data.p_memsz), stack_pointer) {
			name = cstring(util.rz_str_dup("[stack]"))
		} else {
			name = cstring(util.rz_str_dup(find_mapped_file(object, data.p_vaddr)))
		}
		if name == nil {
			name = util.rz_str_newf("LOAD%d", number)
		}
		number += 1
		add_map(
			maps,
			{
				paddr = u64(data.p_offset),
				psize = u64(data.p_filesz),
				vaddr = u64(data.p_vaddr),
				vsize = u64(data.p_memsz),
				name = name,
				perm = data.p_flags | io.PERM_R,
			},
		) or_break
	}
}

@(private = "file")
add_section_maps :: proc "contextless" (object: ^Elf_Object($A, $P, $S), maps: ^util.Pointer_Vector) {
	for &section in elf_sections_of(object) {
		add_map(
			maps,
			{
				paddr = section.offset,
				psize = section.size if section.type != SHT_NOBITS else 0,
				vaddr = section.rva,
				vsize = section.size,
				name = cstring(util.rz_str_dup(section.name)),
				perm = elf_section_permissions(section.flags),
			},
		) or_break
	}
}

// A new vector with maps of the segments, or the sections if there are none. A file without
// both has a map for everything. size is the size of the file.
@(private = "file")
new_file_maps :: proc "contextless" (object: ^Elf_Object($A, $P, $S), size: u64) -> ^util.Pointer_Vector {
	maps := util.rz_pvector_new(util.Pointer_Free(rz_bin_map_free))
	if maps == nil {
		return nil
	}
	if object.segments != nil {
		add_segment_maps(object, maps)
	} else {
		add_section_maps(object, maps)
	}
	if vector_length(maps) == 0 {
		content := Bin_Map {
			psize = size,
			vaddr = 0x10000,
			vsize = size,
			name  = cstring(util.rz_str_dup("uphdr")),
			perm  = io.PERM_R | io.PERM_W | io.PERM_X,
		}
		if !add_map(maps, content) {
			return maps
		}
	}
	if elf_is_relocatable(object) {
		header_size := min(size, size_of(object.ehdr))
		add_map(
			maps,
			{
				psize = header_size,
				vaddr = object.baddr,
				vsize = header_size,
				name = cstring(util.rz_str_dup("ehdr")),
				perm = io.PERM_R | io.PERM_W,
			},
		)
	}
	return maps
}

// The size of the targets, 0 if the file is not patched.
@(private = "file")
targets_size_of_file :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file: ^Bin_File) -> u64 {
	return reloc_targets_size(object) if file.o.opts.patch_relocs else 0
}

elf_new_maps :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file: ^Bin_File) -> ^util.Pointer_Vector {
	maps := new_file_maps(object, u64(file.size))
	if maps == nil {
		return nil
	}
	patch_file(object, file)
	rz_bin_relocs_patch_maps(
		maps,
		object.buf_patched,
		0,
		object.reloc_targets_map_base,
		targets_size_of_file(object, file),
		PATCHED_NAME,
		RELOC_TARGETS_NAME,
	)
	return maps
}

@(private = "file")
add_virtual_file :: proc "contextless" (files: ^util.Pointer_Vector, name: cstring, buffer: ^util.Buffer, is_owned: bool) -> bool {
	file := elf_allocate(Bin_Virtual_File)
	if file != nil {
		file^ = {
			name      = cstring(util.rz_str_dup(name)),
			buf       = buffer,
			buf_owned = c.bool(is_owned),
		}
		if append_pointer(files, file) {
			return true
		}
		util.free(rawptr(file.name))
		util.free(file)
	}
	if is_owned {
		util.rz_buf_free(buffer)
	}
	return false
}

elf_new_virtual_files :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file: ^Bin_File) -> ^util.Pointer_Vector {
	files := util.rz_pvector_new(util.Pointer_Free(rz_bin_virtual_file_free))
	if files == nil {
		return nil
	}
	index_got(object)
	patch_file(object, file)
	if size := targets_size_of_file(object, file); size != 0 {
		buffer := util.rz_buf_new_empty(size)
		if buffer == nil || !add_virtual_file(files, RELOC_TARGETS_NAME, buffer, true) {
			return files
		}
	}
	if object.buf_patched != nil {
		add_virtual_file(files, PATCHED_NAME, object.buf_patched, false)
	}
	return files
}

// A new vector of ^Bin_Reloc for all relocations which can be converted.
@(private = "file")
new_relocs :: proc "contextless" (object: ^Elf_Object($A, $P, $S), base: u64, buffer: ^util.Buffer) -> ^util.Pointer_Vector {
	patch_relocs(object, base, buffer)
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_reloc_free))
	if result == nil {
		return nil
	}
	got := got_address(object)
	if got == 0 {
		got = object.reloc_targets_map_base
	}
	for &reloc in relocs_of(object) {
		if converted := elf_convert_reloc(object, &reloc, got); converted != nil && !append_pointer(result, converted) {
			rz_bin_reloc_free(converted)
		}
	}
	return result
}

elf_new_relocs :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file: ^Bin_File) -> ^util.Pointer_Vector {
	return new_relocs(object, file.o.opts.baseaddr, file.buf) if len(relocs_of(object)) != 0 else nil
}

@(private = "file")
offset_in_got :: proc "contextless" (object: ^Elf_Object($A, $P, $S), symbol: u64) -> u64 {
	if !util.precondition(object != nil) {
		return max(u64)
	}
	found: c.bool
	offset := util.ht_uu_find(object.got_sym_id_off, symbol, &found)
	return offset if found else max(u64)
}

// The offset of the entry for the symbol in the global offset table, or max(u64).
@(export)
Elf32_rz_bin_get_reloc_sym_offset_in_got :: proc "c" (object: ^Elf32_Object, symbol: u64) -> u64 {
	return offset_in_got(object, symbol)
}

@(export)
Elf64_rz_bin_get_reloc_sym_offset_in_got :: proc "c" (object: ^Elf64_Object, symbol: u64) -> u64 {
	return offset_in_got(object, symbol)
}

// The next ones are used for the segments of MDT files. The names of both virtual files
// are given, because each segment has its own ones.

@(export)
patched_maps_elf_only :: proc "c" (
	object: ^Elf32_Object,
	size: u64,
	buffer: ^util.Buffer,
	base: u64,
	patched_name, targets_name: cstring,
) -> ^util.Pointer_Vector {
	if object == nil {
		return nil
	}
	maps := new_file_maps(object, size)
	if maps == nil {
		return nil
	}
	if util.precondition(buffer != nil) {
		patch_relocs(object, base, buffer, true)
	}
	rz_bin_relocs_patch_maps(
		maps,
		object.buf_patched,
		0,
		object.reloc_targets_map_base,
		reloc_targets_size(object),
		patched_name,
		targets_name,
	)
	return maps
}

@(export)
elf_reloc_targets_vfile_size :: proc "c" (object: ^Elf32_Object) -> u64 {
	return reloc_targets_size(object)
}

@(export)
elf_relocs_obj :: proc "c" (object: ^Elf32_Object, base: u64, buffer: ^util.Buffer) -> ^util.Pointer_Vector {
	return new_relocs(object, base, buffer) if util.precondition(object != nil && buffer != nil) else nil
}
