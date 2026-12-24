// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Peripheral firmware of Qualcomm. The ELF header is in <name>.mdt, and the data of the
// segment with the number NN in <name>.bNN next to it:
// https://github.com/torvalds/linux/blob/master/drivers/soc/qcom/mdt_loader.c
package rz_bin

import "core:c"
import util "rz:util/odin"

// The type of the segment in p_flags.
@(private = "file")
TYPE_MASK :: 7 << 24
@(private = "file")
TYPE_LAYOUT :: 7 << 24
@(private = "file")
TYPE_SIGNATURE :: 2 << 24
@(private = "file")
RELOCATABLE :: 1 << 27
// The flags of Qualcomm are above the ones of ELF.
@(private = "file")
PRIVATE_FLAGS_SHIFT :: 24

Mdt_Format :: enum u8 {
	Unidentified,
	Elf,
	// The signature for secure boot.
	Mbn,
}

Mdt_Part :: struct {
	// Name of the file without its directory, also of the virtual file and the map.
	name:               cstring,
	flags:              u32,
	format:             Mdt_Format,
	virtual_file:       ^Bin_Virtual_File,
	// Only one of them can be set, depending on the format. header is nil if the file is
	// too short.
	elf:                ^Elf32_Object,
	header:             ^Mbn_Header,
	mapping:            ^Bin_Map,
	// The names of the virtual files for relocations, only for ELF.
	patched_file_name:  cstring,
	targets_file_name:  cstring,
	// The records which are moved to the object when it is loaded. Except of sections they
	// are nil if the part is no ELF file or has none.
	symbols:            ^util.Pointer_Vector, // Bin_Symbol
	relocs:             ^util.Pointer_Vector, // Bin_Reloc
	sections:           ^util.Pointer_Vector, // Bin_Section
	// The maps of the ELF file.
	maps:               ^util.Pointer_Vector, // Bin_Map
}

Mdt_Object :: struct {
	header: ^Elf32_Object,
	parts:  ^util.Pointer_Vector, // Mdt_Part
}

@(private = "file")
free_text :: #force_inline proc "contextless" (text: cstring) {
	util.free(rawptr(text))
}

@(private = "file")
free_part :: proc "c" (part: ^Mdt_Part) {
	if part == nil {
		return
	}
	rz_bin_virtual_file_free(part.virtual_file)
	elf_free(part.elf)
	util.free(part.header)
	rz_bin_map_free(part.mapping)
	util.rz_pvector_free(part.relocs)
	util.rz_pvector_free(part.symbols)
	util.rz_pvector_free(part.sections)
	util.rz_pvector_free(part.maps)
	free_text(part.patched_file_name)
	free_text(part.targets_file_name)
	free_text(part.name)
	util.free(part)
}

mdt_free :: proc "contextless" (object: ^Mdt_Object) {
	elf_free(object.header)
	util.rz_pvector_free(object.parts)
	util.free(object)
}

mdt_private_flags :: #force_inline proc "contextless" (part: ^Mdt_Part) -> u32 {
	return part.flags >> PRIVATE_FLAGS_SHIFT
}

mdt_is_relocatable :: #force_inline proc "contextless" (part: ^Mdt_Part) -> bool {
	return part.flags & RELOCATABLE != 0
}

// The first segment is an ELF header with all segments.
mdt_is_layout :: #force_inline proc "contextless" (part: ^Mdt_Part) -> bool {
	return part.flags & TYPE_MASK == TYPE_LAYOUT
}

@(private = "file")
is_elf32 :: proc "contextless" (buffer: ^util.Buffer) -> bool {
	return elf_check_buffer_aux(buffer) == ELFCLASS32
}

mdt_check_buffer :: proc "contextless" (buffer: ^util.Buffer) -> bool {
	if !is_elf32(buffer) || util.rz_buf_size(buffer) <= ELF_TINY_SIZE {
		return false
	}
	options: Bin_Object_Load_Options
	elf := elf_new(Elf32_Object, buffer, &options)
	if elf == nil {
		return false
	}
	defer elf_free(elf)
	segments := elf_segments_of(elf)
	return len(segments) != 0 && segments[0].data.p_flags & TYPE_MASK == TYPE_LAYOUT
}

// The ELF functions do not always add the base address of the options, it depends on the
// relocations. So the file is loaded at 0 and everything is moved here.
@(private = "file")
move_elf :: proc "contextless" (elf: ^Elf32_Object, base: u64) {
	elf.baddr = base
	for &segment in elf_segments_of(elf) {
		segment.data.p_vaddr += u32(base)
	}
	for &section in elf_sections_of(elf) {
		if section.rva != max(u64) {
			section.rva += base
		}
	}
	for &reloc in elf_relocs_of(elf) {
		reloc.vaddr += base
		reloc.target_vaddr += base
	}
	for &symbol in elf_symbols_of(elf) {
		symbol.vaddr += base
	}
}

// Moves the elements to the end of another vector, the last one first.
mdt_move_elements :: proc "contextless" (target, source: ^util.Pointer_Vector) {
	for vector_length(source) != 0 {
		append_pointer(target, util.rz_pvector_pop(source))
	}
}

// Adds the name of the part, because all parts have sections with the same names.
@(private = "file")
prefix_name :: proc "contextless" (name: ^cstring, prefix: cstring) {
	is_empty := util.str_is_empty(name^)
	separator: cstring = "." if is_empty || ([^]u8)(name^)[0] != '.' else ""
	prefixed := util.rz_str_newf("%s%s%s", prefix, separator, "0x0" if is_empty else name^)
	free_text(name^)
	name^ = prefixed
}

@(private = "file")
load_elf_maps :: proc "contextless" (part: ^Mdt_Part) -> bool {
	mapping := part.mapping
	part.maps = patched_maps_elf_only(
		part.elf,
		mapping.psize,
		part.virtual_file.buf,
		mapping.vaddr,
		part.patched_file_name,
		part.targets_file_name,
	)
	if !util.precondition(part.maps != nil) {
		return false
	}
	for element in elements(part.maps, Bin_Map) {
		name := util.rz_str_newf("%s.%s", mapping.name, element.name)
		free_text(element.name)
		element.name = name
		if element.vfile_name == nil {
			// Without it, the data would be read from the .mdt file.
			element.vfile_name = util.rz_str_dup(mapping.name)
		}
		element.paddr += mapping.paddr
	}
	return true
}

@(private = "file")
load_elf :: proc "contextless" (part: ^Mdt_Part, is_loaded_segment, big_endian: bool) -> bool {
	options := Bin_Object_Load_Options {
		force_elf_to_use_baddr = true,
		elf_load_sections      = c.bool(is_loaded_segment),
		patch_relocs           = true,
		big_endian             = c.bool(big_endian),
	}
	part.elf = elf_new(Elf32_Object, part.virtual_file.buf, &options)
	if part.elf == nil {
		log_text(.Error, "Failed to load segment '%s' as ELF.\n", part.name, #procedure)
		return false
	}
	part.patched_file_name = util.rz_str_newf("patches.%s", part.name)
	part.targets_file_name = util.rz_str_newf("relocs.%s", part.name)
	base := part.mapping.vaddr
	move_elf(part.elf, base)
	if !load_elf_maps(part) {
		return false
	}
	if part.elf.symbols != nil {
		part.symbols = elf_new_symbols(part.elf)
		if !util.precondition(part.symbols != nil) {
			return false
		}
	}
	if part.elf.sections != nil {
		sections := elf_new_sections(part.elf, part.mapping.psize)
		if !util.precondition(sections != nil) {
			return false
		}
		for section in elements(sections, Bin_Section) {
			prefix_name(&section.name, part.name)
		}
		mdt_move_elements(part.sections, sections)
		util.rz_pvector_free(sections)
	}
	if len(elf_relocs_of(part.elf)) != 0 && part.elf.buf_patched != nil {
		part.relocs = elf_relocs_obj(part.elf, base, part.elf.buf_patched)
		if !util.precondition(part.relocs != nil) {
			return false
		}
	}
	return true
}

@(private = "file")
load_part_data :: proc "contextless" (part: ^Mdt_Part, is_loaded_segment, big_endian: bool) -> bool {
	buffer := part.virtual_file.buf
	if is_elf32(buffer) {
		part.format = .Elf
		return load_elf(part, is_loaded_segment, big_endian)
	}
	if part.flags & TYPE_MASK == TYPE_SIGNATURE {
		part.format = .Mbn
		part.header = mbn_new_header(buffer)
		if part.header == nil {
			// The binary can be used without it.
			log_text(
				.Warn,
				"%s",
				"Failed to load MBN signature segment. Header info won't be available.\n",
				#procedure,
			)
		}
	}
	return true
}

// Opens the file with the data of a segment. The result is nil if there is none, or if the
// file does not match the segment.
@(private = "file")
new_part_buffer :: proc "contextless" (segment: ^Elf32_Phdr, path: cstring) -> ^util.Buffer {
	exists := bool(util.rz_file_exists(path))
	if segment.p_filesz == 0 && exists {
		log_text(
			.Warn,
			"The segment size for '%s' is 0. But the file exists. Skip loading.\n",
			path,
			#procedure,
		)
		return nil
	}
	if segment.p_filesz != 0 && !exists {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"The segment size for '%s' is 0x%x. But the file doesn't exist. Skip loading.\n",
			path,
			segment.p_filesz,
		)
		return nil
	}
	O_RDONLY :: 0
	buffer :=
		util.rz_buf_new_file(path, O_RDONLY, 0) if segment.p_filesz != 0 else util.rz_buf_new_empty(u64(segment.p_memsz))
	if buffer == nil {
		log_text(.Error, "Failed to read '%s'\n", path, #procedure)
	}
	return buffer
}

@(private = "file")
fill_part :: proc "contextless" (part: ^Mdt_Part, segment: ^Elf32_Phdr, buffer: ^util.Buffer) -> bool {
	part.virtual_file = (^Bin_Virtual_File)(util.calloc(1, size_of(Bin_Virtual_File)))
	if part.virtual_file == nil {
		util.rz_buf_free(buffer)
		return false
	}
	part.virtual_file^ = {
		name      = util.rz_str_dup(part.name),
		buf       = buffer,
		buf_owned = true,
	}
	part.mapping = (^Bin_Map)(util.calloc(1, size_of(Bin_Map)))
	part.sections = util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	if part.mapping == nil || part.sections == nil {
		return false
	}
	part.mapping^ = {
		psize      = u64(segment.p_filesz),
		vsize      = u64(segment.p_memsz),
		vaddr      = u64(segment.p_vaddr),
		perm       = segment.p_flags & (PF_X | PF_W | PF_R),
		vfile_name = util.rz_str_dup(part.name),
		name       = util.rz_str_dup(part.name),
	}
	return dump_append(
		part.sections,
		Bin_Section {
			paddr = u64(segment.p_paddr),
			size = u64(segment.p_filesz),
			vsize = u64(segment.p_memsz),
			vaddr = u64(segment.p_vaddr),
			perm = segment.p_flags,
			is_segment = true,
			is_data = segment.p_flags & PF_X == 0,
			align = u64(segment.p_align),
			flags = u64(segment.p_flags),
			name = util.rz_str_dup(part.name),
		},
	)
}

// The files are always in the directory of the .mdt file, whose path without the suffix
// is given.
@(private = "file")
new_part :: proc "contextless" (segment: ^Elf32_Phdr, number: int, path_prefix: cstring, big_endian: bool) -> ^Mdt_Part {
	path := util.rz_str_newf("%s.b%02zu", path_prefix, number)
	if !util.precondition(path != nil) {
		return nil
	}
	defer free_text(path)
	buffer := new_part_buffer(segment, path)
	if buffer == nil {
		return nil
	}
	part := (^Mdt_Part)(util.calloc(1, size_of(Mdt_Part)))
	if part == nil {
		util.rz_buf_free(buffer)
		return nil
	}
	name := util.rz_file_basename(path)
	part.name = util.rz_str_dup(name if name != nil else path)
	part.flags = segment.p_flags
	if !fill_part(part, segment, buffer) || !load_part_data(part, segment.p_type == PT_LOAD, big_endian) {
		free_part(part)
		return nil
	}
	return part
}

mdt_check_filename :: proc "contextless" (filename: cstring) -> bool {
	return bool(util.rz_str_endswith_icase(filename, ".mdt"))
}

// Returns nil if this is not such a file. Parts which can not be loaded are missing in
// the result.
mdt_new :: proc "contextless" (buffer: ^util.Buffer, filename: cstring) -> ^Mdt_Object {
	if !mdt_check_buffer(buffer) {
		log_error("Unsupported binary.\n", #procedure)
		return nil
	}
	if !util.precondition(filename != nil) || !mdt_check_filename(filename) {
		log_text(
			.Error,
			"Filename \"%s\" doesn't indicate it is an .mdt peripheral image.\n",
			filename,
			#procedure,
		)
		return nil
	}
	path_prefix := util.rz_str_ndup(([^]u8)(filename), len(filename) - len(".mdt"))
	defer free_text(path_prefix)
	object := (^Mdt_Object)(util.calloc(1, size_of(Mdt_Object)))
	if object == nil {
		return nil
	}
	object.parts = util.rz_pvector_new(util.Pointer_Free(free_part))
	options := Bin_Object_Load_Options {
		baseaddr = max(u64),
	}
	object.header = elf_new(Elf32_Object, buffer, &options)
	if object.header == nil || object.parts == nil {
		log_error("Failed to parse .mdt ELF header.\n", #procedure)
		mdt_free(object)
		return nil
	}
	for &segment, number in elf_segments_of(object.header) {
		part := new_part(&segment.data, number, path_prefix, bool(object.header.big_endian))
		if part != nil && !append_pointer(object.parts, part) {
			free_part(part)
		}
	}
	return object
}
