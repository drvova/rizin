// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The program header of an ELF file, and the conversion between addresses and
// offsets with it.
package rz_bin

import "core:c"
import util "rz:util/odin"

// The segments of the object, none if there is no program header.
elf_segments_of :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> []Elf_Segment(P) {
	return vector_elements(object.segments, Elf_Segment(P)) if object.segments != nil else nil
}

@(private = "file")
read_segment :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> (segment: P, ok: bool) {
	storage: [size_of(P)]u8
	record := elf_read_record(object, offset, storage[:]) or_return
	segment.p_type = elf_next(&record, u32)
	when size_of(A) == 8 {
		segment.p_flags = elf_next(&record, u32)
	}
	segment.p_offset = elf_next(&record, A)
	segment.p_vaddr = elf_next(&record, A)
	segment.p_paddr = elf_next(&record, A)
	segment.p_filesz = elf_next(&record, A)
	segment.p_memsz = elf_next(&record, A)
	when size_of(A) == 4 {
		segment.p_flags = elf_next(&record, u32)
	}
	segment.p_align = elf_next(&record, A)
	return segment, true
}

// Scales the address of the segment and reports everything which is wrong.
@(private = "file")
scale_and_verify :: proc "contextless" (object: ^Elf_Object($A, $P, $S), options: ^Bin_Object_Load_Options, segment: ^P) -> bool {
	PROCEDURE :: "verify_phdr_entry"

	if !options.elf_checks_segments {
		return true
	}
	if segment.p_offset | segment.p_vaddr | segment.p_paddr | segment.p_filesz | segment.p_memsz == 0 {
		return true
	}
	is_valid := true
	end, fits := elf_add(segment.p_offset, segment.p_filesz)
	if !fits || u64(end) > object.size {
		file_size := i64(i32(segment.p_filesz)) when size_of(A) == 4 else i64(segment.p_filesz)
		util.rz_log(
			PROCEDURE,
			#file,
			#line,
			.Warn,
			nil,
			"phdr entry: p_offset (0x%llx) + p_filesz (%lld bytes) > binary size (%lld bytes).\n",
			u64(segment.p_offset),
			file_size,
			object.size,
		)
		is_valid = false
	}
	// The scaled address must fit into the type of the file.
	scale := A(elf_address_scale(object))
	if scale > 1 && segment.p_vaddr > max(A) / scale {
		elf_log_number(.Warn, "phdr entry: p_vaddr (0x%llx) does not fit once scaled.\n", u64(segment.p_vaddr), PROCEDURE)
		is_valid = false
	} else {
		segment.p_vaddr *= scale
	}
	if _, ok := elf_add(segment.p_vaddr, segment.p_memsz); !ok {
		elf_log(.Warn, "phdr entry: p_vaddr is invalid for p_memsz.\n", PROCEDURE)
		is_valid = false
	}
	if segment.p_type == PT_LOAD && (segment.p_memsz == 0 || segment.p_filesz > segment.p_memsz) {
		elf_log(.Warn, "phdr entry: p_memsz and/or p_filesz are invalid for a PT_LOAD segment.\n", PROCEDURE)
		is_valid = false
	}
	if segment.p_align != 0 && segment.p_offset % segment.p_align != segment.p_vaddr % segment.p_align {
		util.rz_log(
			PROCEDURE,
			#file,
			#line,
			.Warn,
			nil,
			"phdr entry: p_offset (0x%llx) and p_vaddr (0x%llx) are not congruent for p_align (0x%llx).\n",
			u64(segment.p_offset),
			u64(segment.p_vaddr),
			u64(segment.p_align),
		)
		is_valid = false
	}
	return is_valid
}

@(private = "file")
count_segments :: proc "contextless" (object: ^Elf_Object($A, $P, $S), sections: ^util.Vector) -> int {
	PROCEDURE :: "get_number_of_segments"

	if object.ehdr.e_phnum != PN_XNUM {
		return int(object.ehdr.e_phnum)
	}
	if sections == nil {
		elf_log(.Warn, "Failed to fetch the number of segments because there are no sections.\n", PROCEDURE)
		return 0
	}
	if sections.len == 0 {
		elf_log(.Warn, "Failed to fetch the number of segments from the section 0.\n", PROCEDURE)
		return 0
	}
	return int(vector_elements(sections, Elf_Shdr(A))[0].sh_info)
}

// Reads the program header, sections are the entries of the section header or nil.
elf_read_segments :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	sections: ^util.Vector,
	options: ^Bin_Object_Load_Options,
) -> ^util.Vector {
	count := count_segments(object, sections)
	if count == 0 {
		return nil
	}
	if !elf_is_array_in_file(object, object.ehdr.e_phoff, A(count), size_of(P)) {
		elf_log(.Warn, "Invalid program header (check array failed).\n", "rz_bin_elf_segments_new")
		return nil
	}
	segments := util.rz_vector_new(size_of(Elf_Segment(P)), nil, nil)
	if segments == nil {
		return nil
	}
	util.rz_vector_reserve(segments, c.size_t(count))
	offset := u64(object.ehdr.e_phoff)
	for i in 0 ..< count {
		data, ok := read_segment(object, offset)
		if !ok {
			elf_log_number(.Warn, "Failed to read segment entry at 0x%llx.\n", offset, "get_elf_segment")
			util.rz_vector_free(segments)
			return nil
		}
		is_valid := scale_and_verify(object, options, &data)
		if !is_valid {
			util.rz_log(
				"get_elf_segment",
				#file,
				#line,
				.Warn,
				nil,
				"The segment %zu at 0x%llx seems to be invalid.\n",
				uint(i),
				offset,
			)
		}
		segment := Elf_Segment(P){data, is_valid}
		if util.rz_vector_push(segments, &segment) == nil {
			util.rz_vector_free(segments)
			return nil
		}
		offset += size_of(P)
	}
	return segments
}

// The first segment of this type, or nil.
elf_find_segment :: proc "contextless" (object: ^Elf_Object($A, $P, $S), type: u32) -> ^Elf_Segment(P) {
	for &segment in elf_segments_of(object) {
		if segment.data.p_type == type {
			return &segment
		}
	}
	return nil
}

// Whether the address is in the range. The end of the range can be the end of the address space.
elf_contains :: #force_inline proc "contextless" (start, size, address: u64) -> bool {
	return address >= start && address - start < size
}

// The address at which the byte at the offset is mapped, or max(u64).
elf_offset_to_address :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> u64 {
	if object.segments == nil {
		return object.baddr + offset if elf_is_relocatable(object) else max(u64)
	}
	for &segment in elf_segments_of(object) {
		data := &segment.data
		if data.p_type == PT_LOAD && elf_contains(u64(data.p_offset), u64(data.p_filesz), offset) {
			return u64(data.p_vaddr) + offset - u64(data.p_offset)
		}
	}
	return max(u64)
}

// The offset of the byte which is mapped at the address, or max(u64).
elf_address_to_offset :: proc "contextless" (object: ^Elf_Object($A, $P, $S), address: u64) -> u64 {
	if object.segments == nil {
		return address - object.baddr if elf_is_relocatable(object) && address > object.baddr else max(u64)
	}
	for &segment in elf_segments_of(object) {
		data := &segment.data
		if data.p_type == PT_LOAD && elf_contains(u64(data.p_vaddr), u64(data.p_filesz), address) {
			return u64(data.p_offset) + address - u64(data.p_vaddr)
		}
	}
	return max(u64)
}

// The address of the map with the targets of the relocations. It is behind all
// segments, or behind all sections if there are no segments.
elf_relocation_targets_base :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	end := u64(0)
	if object.segments != nil {
		for &segment in elf_segments_of(object) {
			if segment.data.p_type == PT_LOAD {
				end = max(end, u64(segment.data.p_paddr + segment.data.p_memsz))
			}
		}
	} else {
		for &section in elf_sections_of(object) {
			if section.rva != max(u64) {
				end = max(end, section.rva + section.size)
			}
		}
	}
	// Do not overlap with symbols like _end.
	end += 8
	return end + -end % size_of(A)
}

@(export)
Elf32_rz_bin_elf_has_segments :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && object.segments != nil
}

@(export)
Elf32_rz_bin_elf_p2v :: proc "c" (object: ^Elf32_Object, offset: u64) -> u64 {
	return elf_offset_to_address(object, offset) if util.precondition(object != nil) else max(u64)
}

@(export)
Elf64_rz_bin_elf_p2v :: proc "c" (object: ^Elf64_Object, offset: u64) -> u64 {
	return elf_offset_to_address(object, offset) if util.precondition(object != nil) else max(u64)
}

@(export)
Elf32_rz_bin_elf_v2p :: proc "c" (object: ^Elf32_Object, address: u64) -> u64 {
	return elf_address_to_offset(object, address) if util.precondition(object != nil) else max(u64)
}

@(export)
Elf64_rz_bin_elf_v2p :: proc "c" (object: ^Elf64_Object, address: u64) -> u64 {
	return elf_address_to_offset(object, address) if util.precondition(object != nil) else max(u64)
}
