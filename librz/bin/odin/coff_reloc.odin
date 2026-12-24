// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The size of the memory to which the relocations of an import refer.
@(private = "file")
TARGET_SIZE :: 8

// Mirrors COFF_REL_*, the types which are supported.
@(private = "file")
RELOC_I386_DIR32 :: 6
@(private = "file")
RELOC_I386_REL32 :: 20
@(private = "file")
RELOC_AMD64_REL32 :: 4
@(private = "file")
RELOC_ARM_BRANCH24T :: 20
@(private = "file")
RELOC_ARM_BLX23T :: 21
@(private = "file")
RELOC_ARM64_BRANCH26 :: 3

// The members of a relocation in the file which are used.
Coff_Reloc :: struct {
	// Includes the address of the section in the file.
	vaddr:  u32,
	symbol: u32,
	type:   u16,
}

// The new bytes at a relocation, none if it is not applied.
Coff_Patch :: struct {
	bytes: [4]u8,
	size:  u32,
}

coff_byte_order :: #force_inline proc "contextless" (value: $T, big_endian: bool) -> T {
	when size_of(T) == 1 {
		return value
	} else {
		return pe_byte_order(value, big_endian)
	}
}

coff_patch :: #force_inline proc "contextless" (value: $T, big_endian := false) -> (patch: Coff_Patch) {
	(^T)(&patch.bytes)^ = coff_byte_order(value, big_endian)
	patch.size = size_of(T)
	return
}

// Where the relocations go. Only one of the members is set.
Coff_Reloc_Sink :: struct {
	// Elements are ^Bin_Reloc.
	relocs: ^util.Pointer_Vector,
	// Gets the patches.
	buffer: ^util.Buffer,
}

coff_emit_reloc :: proc "contextless" (sink: Coff_Reloc_Sink, reloc: ^Bin_Reloc, patch: ^Coff_Patch) {
	if sink.relocs != nil {
		element := (^Bin_Reloc)(util.calloc(1, size_of(Bin_Reloc)))
		if element != nil {
			element^ = reloc^
			append_pointer(sink.relocs, element)
		}
	} else if patch.size != 0 {
		util.rz_buf_write_at(sink.buffer, reloc.paddr, raw_data(patch.bytes[:]), u64(patch.size))
	}
}

// Returns the address of the memory to which the relocations of imports refer. It
// is after all sections.
@(export)
rz_coff_get_reloc_targets_map_base :: proc "c" (object: ^Coff_Object) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	if object.is_targets_base_known {
		return object.targets_base
	}
	if object.section_vaddrs == nil {
		return 0
	}
	end: u64
	for &section, i in coff_section_headers(object) {
		end = max(end, object.section_vaddrs[i] + u64(section.size) * coff_section_scale(object, &section))
	}
	end += TARGET_SIZE
	object.targets_base = (end + TARGET_SIZE - 1) &~ (TARGET_SIZE - 1)
	object.is_targets_base_known = true
	return object.targets_base
}

@(export)
rz_coff_import_index_addr :: proc "c" (object: ^Coff_Object, index: u64) -> u64 {
	return rz_coff_get_reloc_targets_map_base(object) + index * TARGET_SIZE
}

// Returns the size of the memory to which the relocations of imports refer.
@(export)
rz_coff_get_reloc_targets_vfile_size :: proc "c" (object: ^Coff_Object) -> u64 {
	if !util.precondition(object != nil) {
		return 0
	}
	count := u64(util.ht_uu_size(object.import_indices)) if object.import_indices != nil else 0
	return count * TARGET_SIZE
}

// Describes an entry in the file. All start with the address and the index of the
// symbol, which have 32 bits.
@(private = "file")
entry_layout :: proc "contextless" (object: ^Coff_Object) -> (size, type_offset: u64) {
	switch object.header.magic {
	case COFF_MACHINE_TI_1, COFF_MACHINE_TI_2:
		return 12, 10
	case COFF_MACHINE_H8300, COFF_MACHINE_H8500:
		return 16, 12
	}
	return 10, 8
}

coff_has_relocs_in_file :: proc "contextless" (object: ^Coff_Object, section: ^Coff_Section_Header) -> bool {
	size, _ := entry_layout(object)
	return u64(section.relocs_offset) + u64(section.reloc_count) * size <= u64(object.size)
}

// Reads the entry at the offset and moves on to the next one.
coff_read_reloc :: proc "contextless" (object: ^Coff_Object, offset: ^u64) -> (reloc: Coff_Reloc, ok: bool) {
	size, type_offset := entry_layout(object)
	start := offset^
	offset^ += size
	buffer_read(object.buffer, start, &reloc.vaddr) or_return
	buffer_read(object.buffer, start + size_of(u32), &reloc.symbol) or_return
	buffer_read(object.buffer, start + type_offset, &reloc.type) or_return
	big_endian := bool(object.big_endian)
	return {
			pe_byte_order(reloc.vaddr, big_endian),
			pe_byte_order(reloc.symbol, big_endian),
			pe_byte_order(reloc.type, big_endian),
		},
		true
}

// Sets the addresses of a relocation in the section with the index.
coff_set_reloc_address :: proc "contextless" (object: ^Coff_Object, reloc: ^Bin_Reloc, index: int, vaddr: u32) {
	section := &coff_section_headers(object)[index]
	offset := coff_section_offset(object, section, vaddr)
	reloc.paddr = u64(section.data_offset) + offset
	reloc.vaddr = object.section_vaddrs[index] + offset if object.section_vaddrs != nil else 0
}

// Adds the target to the 32 bits at the relocation. The result is relative to the
// next instruction if is_relative is set.
@(private = "file")
add_target :: proc "contextless" (
	object: ^Coff_Object,
	reloc: ^Bin_Reloc,
	target: u64,
	name: cstring,
	is_relative: bool,
) -> Coff_Patch {
	reloc.print_name = name
	reloc.type = .Bits_32
	reloc.additive = true
	value: u32
	if !buffer_read(object.buffer, reloc.paddr, &value) {
		return {}
	}
	reloc.addend = i64(i32(value))
	value += u32(target)
	if is_relative {
		value -= u32(reloc.vaddr) + size_of(value)
	}
	return coff_patch(value)
}

// Sets the target of the Thumb instructions BL, BLX (T1, T2) or B.W (T4). The
// offset from the next instruction has 25 bits. Its bits 23 and 22 are stored as
// J1 and J2, the inverted exclusive or of the bit with the sign.
@(private = "file")
set_thumb_branch :: proc "contextless" (
	object: ^Coff_Object,
	reloc: ^Bin_Reloc,
	target: u64,
	name: cstring,
) -> Coff_Patch {
	LIMIT :: 1 << 24
	reloc.print_name = name
	reloc.type = .Bits_32
	high, low: u16
	if !buffer_read(object.buffer, reloc.paddr, &high) || !buffer_read(object.buffer, reloc.paddr + size_of(high), &low) {
		return {}
	}
	distance := target - reloc.vaddr - 4
	if distance & 1 != 0 || distance + LIMIT >= 2 * LIMIT {
		return {}
	}
	sign := u16(distance >> 24) & 1
	j1 := (u16(distance >> 23) ~ 1) & 1 ~ sign
	j2 := (u16(distance >> 22) ~ 1) & 1 ~ sign
	high = high & 0xf800 | sign << 10 | u16(distance >> 12) & 0x3ff
	low = low & 0xd000 | j1 << 13 | j2 << 11 | u16(distance >> 1) & 0x7ff
	return coff_patch(u32(low) << 16 | u32(high))
}

// Sets the target of the instructions B or BL of ARM64.
@(private = "file")
set_arm64_branch :: proc "contextless" (object: ^Coff_Object, reloc: ^Bin_Reloc, target: u64) -> Coff_Patch {
	OFFSET_MASK :: 0x3ffffff
	reloc.type = .Bits_32
	instruction: u32
	if !buffer_read(object.buffer, reloc.paddr, &instruction) {
		return {}
	}
	reloc.print_name = "IMAGE_REL_ARM64_BRANCH26"
	return coff_patch(instruction | u32((target - reloc.vaddr) >> 2) & OFFSET_MASK)
}

@(private = "file")
log_unimplemented :: #force_no_inline proc "contextless" (format: cstring, number: u16) {
	util.rz_log("patch_reloc", #file, #line, .Debug, nil, format, c.int(number))
}

// Sets the members which depend on the type and returns the new bytes.
@(private = "file")
apply_reloc :: proc "contextless" (object: ^Coff_Object, reloc: ^Bin_Reloc, type: u16, target: u64) -> Coff_Patch {
	switch object.header.magic {
	case COFF_MACHINE_I386:
		switch type {
		case RELOC_I386_DIR32:
			return add_target(object, reloc, target, "IMAGE_REL_I386_32", false)
		case RELOC_I386_REL32:
			return add_target(object, reloc, target, "IMAGE_REL_I386_REL32", true)
		}
		log_unimplemented("Unimplemented/unknown COFF i386 relocation type: %d\n", type)
	case COFF_MACHINE_AMD64:
		if type == RELOC_AMD64_REL32 {
			return add_target(object, reloc, target, "IMAGE_REL_AMD64_REL32", true)
		}
		log_unimplemented("Unimplemented/unknown COFF AMD64 relocation type: %d\n", type)
	case COFF_MACHINE_ARMNT:
		switch type {
		case RELOC_ARM_BRANCH24T:
			return set_thumb_branch(object, reloc, target, "IMAGE_REL_ARM_BRANCH24T")
		case RELOC_ARM_BLX23T:
			return set_thumb_branch(object, reloc, target, "IMAGE_REL_ARM_BLX23T")
		}
		log_unimplemented("Unimplemented/unknown COFF ARM relocation type: %d\n", type)
	case COFF_MACHINE_ARM64:
		if type == RELOC_ARM64_BRANCH26 {
			return set_arm64_branch(object, reloc, target)
		}
		log_unimplemented("Unimplemented/unknown COFF ARM64 relocation type: %d\n", type)
	case:
		log_unimplemented("Unimplemented/unknown COFF architecture type: %d\n", object.header.magic)
	}
	return {}
}

@(private = "file")
emit_reloc :: proc "contextless" (object: ^Coff_Object, sink: Coff_Reloc_Sink, section: int, entry: Coff_Reloc) {
	index := u64(entry.symbol)
	symbol := (^Bin_Symbol)(util.ht_up_find(object.bin_symbols, index, nil))
	if symbol == nil {
		return
	}
	reloc := Bin_Reloc {
		symbol = symbol,
		type   = Bin_Reloc_Type(entry.type),
	}
	coff_set_reloc_address(object, &reloc, section, entry.vaddr)
	target := symbol.vaddr
	if symbol.is_imported {
		reloc.import_ = (^Bin_Import)(util.ht_up_find(object.bin_imports, index, nil))
		target = rz_coff_import_index_addr(object, util.ht_uu_find(object.import_indices, index, nil))
	}
	reloc.target_vaddr = target
	patch := apply_reloc(object, &reloc, entry.type, target)
	if target == max(u64) {
		// There is nothing to which the relocation could point.
		patch.size = 0
	}
	coff_emit_reloc(sink, &reloc, &patch)
}

@(private = "file")
emit_relocs :: proc "contextless" (object: ^Coff_Object, sink: Coff_Reloc_Sink) {
	if object.target == COFF_TARGET_C6000 {
		coff_emit_c6000_relocs(object, sink)
		return
	}
	for &section, i in coff_section_headers(object) {
		if section.reloc_count == 0 {
			continue
		}
		if !coff_has_relocs_in_file(object, &section) {
			break
		}
		offset := u64(section.relocs_offset)
		for _ in 0 ..< section.reloc_count {
			entry, ok := coff_read_reloc(object, &offset)
			if !ok {
				break
			}
			emit_reloc(object, sink, i, entry)
		}
	}
}

// Returns the relocations of all sections. Needs the symbols and imports.
@(export)
rz_coff_get_relocs :: proc "c" (object: ^Coff_Object) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	relocs := util.rz_pvector_new(util.free)
	if relocs != nil {
		emit_relocs(object, {relocs = relocs})
	}
	return relocs
}

// Returns a borrowed buffer with the contents of the file after the relocations
// are applied. Needs the symbols and imports.
@(export)
rz_coff_get_patched_buf :: proc "c" (object: ^Coff_Object) -> ^util.Buffer {
	if !util.precondition(object != nil) {
		return nil
	}
	if object.patched_buffer != nil {
		return object.patched_buffer
	}
	object.patched_buffer = util.rz_buf_new_sparse_overlay(object.buffer, .Sparse)
	if object.patched_buffer == nil {
		return nil
	}
	emit_relocs(object, {buffer = object.patched_buffer})
	// Later changes go to the file.
	util.rz_buf_sparse_set_write_mode(object.patched_buffer, .Through)
	return object.patched_buffer
}
