// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021-2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The size of an element of the map with the targets of the relocations.
MACH0_RELOC_TARGET_SIZE :: 8

// The low bits of n_desc of an undefined symbol.
@(private = "file")
REFERENCE_TYPE :: 7
@(private = "file")
REFERENCE_UNDEFINED_LAZY :: 1

// The second word of struct relocation_info. The order of the members depends on
// the byte order of the file.
@(private = "file")
Relocation_Bits :: bit_field u32 {
	symbol:   u32 | 24,
	pcrel:    u32 | 1,
	length:   u32 | 2,
	external: u32 | 1,
	type:     u32 | 4,
}

@(private = "file")
Relocation_Bits_Big :: bit_field u32 {
	type:     u32 | 4,
	external: u32 | 1,
	length:   u32 | 2,
	pcrel:    u32 | 1,
	symbol:   u32 | 24,
}

@(private = "file")
compare_relocs :: proc "c" (value, other, user: rawptr) -> c.int {
	a := (^Mach0_Reloc)(value).addr
	b := (^Mach0_Reloc)(other).addr
	return c.int(a > b) - c.int(a < b)
}

@(private = "file")
new_reloc :: #force_inline proc "contextless" () -> ^Mach0_Reloc {
	return (^Mach0_Reloc)(util.calloc(1, size_of(Mach0_Reloc)))
}

// Takes the relocation. Only the first one at an address is kept.
@(private = "file")
insert_reloc :: proc "contextless" (relocs: ^util.Skip_List, reloc: ^Mach0_Reloc) {
	node := util.rz_skiplist_insert(relocs, reloc)
	if node == nil || node.data != reloc {
		util.free(reloc)
	}
}

// Reads the external relocations of LC_DYSYMTAB.
@(private = "file")
add_external_relocs :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) {
	offset, count := object.dysymtab.extreloff, object.dysymtab.nextrel
	if object.symtab == nil || offset == 0 || count == 0 || count > u32(max(i32)) {
		return
	}
	Entry :: struct {
		address: i32,
		bits:    u32,
	}
	if u64(offset) + u64(count) * size_of(Entry) > object.size {
		return
	}
	source := mach0_source(object, buffer)
	cursor := u64(offset)
	for _ in 0 ..< count {
		entry: Entry
		if !mach0_read_words(source, &cursor, &entry) {
			return
		}
		bits := transmute(Relocation_Bits)entry.bits
		if object.big_endian {
			big := transmute(Relocation_Bits_Big)entry.bits
			bits.symbol = big.symbol
			bits.pcrel = big.pcrel
			bits.length = big.length
			bits.external = big.external
			bits.type = big.type
		}
		if bits.symbol >= u32(object.nsymtab) {
			continue
		}
		name := mach0_get_name(object, object.symtab[bits.symbol].n_strx, false)
		if name == nil {
			continue
		}
		reloc := new_reloc()
		if reloc == nil {
			util.free(rawptr(name))
			return
		}
		reloc.offset = u64(i64(entry.address))
		reloc.addr = mach0_find_vaddr(object, reloc.offset)
		reloc.ord = c.int(bits.symbol)
		reloc.type = u8(bits.type)
		reloc.external = bits.external != 0
		reloc.pc_relative = bits.pcrel != 0
		reloc.size = 1 << bits.length
		util.rz_str_ncpy(raw_data(reloc.name[:]), name, len(reloc.name) - 1)
		insert_reloc(object.relocs, reloc)
		util.free(rawptr(name))
	}
}

// Hot path. The index of the first element with the value, or -1.
mach0_index_of :: proc "contextless" (values: []u32, value: u32) -> int {
	LANES :: 8
	Lanes :: #simd[LANES]u32
	i := 0
	for ; i + LANES <= len(values); i += LANES {
		lanes := intrinsics.unaligned_load((^Lanes)(raw_data(values[i:])))
		equal := intrinsics.simd_lanes_eq(lanes, Lanes(value))
		if intrinsics.simd_reduce_or(equal) != 0 {
			break
		}
	}
	for ; i < len(values); i += 1 {
		if values[i] == value {
			return i
		}
	}
	return -1
}

// Sets the location of the pointer to the undefined symbol. It stays 0 if the
// first section with pointers of this type does not have the symbol. Returns
// false if there is no such section.
@(private = "file")
find_symbol_pointer :: proc "contextless" (object: ^Mach0_Object($W), reloc: ^Mach0_Reloc, symbol: u32) -> bool {
	if symbol >= u32(object.nsymtab) {
		return false
	}
	type := Mach0_Section_Type.Non_Lazy_Symbol_Pointers
	if object.symtab[symbol].n_desc & REFERENCE_TYPE == REFERENCE_UNDEFINED_LAZY {
		type = .Lazy_Symbol_Pointers
	}
	word_size := mach0_word_size(object)
	reloc.type = u8(word_size * 8)
	for &section in object.sects[:object.nsects] {
		if section.flags & MACH0_SECTION_TYPE != u32(type) {
			continue
		}
		if section.reserved1 < object.nindirectsyms {
			index := mach0_index_of(object.indirectsyms[section.reserved1:object.nindirectsyms], symbol)
			if index >= 0 {
				reloc.offset = u64(section.offset) + u64(index) * word_size
				reloc.addr = u64(section.addr) + u64(index) * word_size
			}
		}
		return true
	}
	return false
}

@(private = "file")
add_symbol_pointers :: proc "contextless" (object: ^Mach0_Object($W)) {
	if object.symtab == nil || object.symstr == nil || object.sects == nil || object.indirectsyms == nil {
		return
	}
	for i in 0 ..< c.int(object.dysymtab.nundefsym) {
		reloc := new_reloc()
		if reloc == nil || !find_symbol_pointer(object, reloc, object.dysymtab.iundefsym + u32(i)) {
			util.free(reloc)
			break
		}
		reloc.ord = i
		insert_reloc(object.relocs, reloc)
	}
}

@(private = "file")
add_chained_relocs :: proc "contextless" (object: ^Mach0_Object($W)) {
	for &fixup in vector_elements(&object.chained_fixups.fixups, Mach0_Chained_Fixup) {
		reloc := new_reloc()
		if reloc == nil {
			return
		}
		reloc.offset = fixup.paddr
		reloc.addr = mach0_find_vaddr(object, fixup.paddr)
		reloc.addend = i64(fixup.addend)
		reloc.type = u8(fixup.size * 8)
		reloc.ord = c.int(fixup.bind_ordinal) if fixup.is_bind else -1
		reloc.external = bool(fixup.is_bind)
		reloc.chained = true
		reloc.size = u8(fixup.size)
		if fixup.is_bind {
			entry, ok := mach0_get_chained_import(object, fixup.bind_ordinal)
			name := mach0_chained_import_name(object, &entry) if ok else nil
			if name != nil {
				util.rz_str_ncpy(raw_data(reloc.name[:]), name, len(reloc.name))
				util.free(rawptr(name))
			}
		}
		insert_reloc(object.relocs, reloc)
	}
}

// The threaded binds are chained fixups, which are parsed on their own.
@(private = "file")
ignore_table_size :: proc "c" (size: u64, user: rawptr) {}

@(private = "file")
ignore_apply :: proc "c" (segment: c.int, segment_offset: u64, user: rawptr) {}

@(private = "file")
add_bind :: proc "c" (
	paddr, vaddr: u64,
	addend: i64,
	reloc_type: u8,
	library_ordinal, symbol_ordinal: c.int,
	symbol_name: cstring,
	user: rawptr,
) {
	if symbol_ordinal < 0 && symbol_name == nil {
		return
	}
	reloc := new_reloc()
	if reloc == nil {
		return
	}
	reloc.addr = vaddr
	reloc.offset = paddr
	reloc.ord = symbol_ordinal
	reloc.type = reloc_type
	if symbol_name != nil {
		util.rz_str_ncpy(raw_data(reloc.name[:]), symbol_name, len(reloc.name))
	}
	insert_reloc((^util.Skip_List)(user), reloc)
}

mach0_parse_relocs :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) {
	object.relocs = util.rz_skiplist_new(util.free, compare_relocs)
	if object.relocs == nil {
		return
	}
	if mach0_has_chained_fixups(object) {
		add_chained_relocs(object)
		return
	}
	mach0_visit_binds(object, buffer, ignore_table_size, add_bind, ignore_apply, object.relocs)
	add_symbol_pointers(object)
	add_external_relocs(object, buffer)
}

// Only the external relocations are patched.
@(private = "file")
list_patchable_relocs :: proc "contextless" (object: ^Mach0_Object($W)) -> ^util.Pointer_Vector {
	if !object.options.patch_relocs || object.relocs == nil {
		return nil
	}
	patchable := util.rz_pvector_new(nil)
	if patchable == nil {
		return nil
	}
	head := object.relocs.head
	for node := head.forward[0]; node != head; node = node.forward[0] {
		reloc := (^Mach0_Reloc)(node.data)
		if reloc.external {
			append_pointer(patchable, reloc)
		}
	}
	return patchable
}

mach0_needs_reloc_patching :: #force_inline proc "contextless" (object: ^Mach0_Object($W)) -> bool {
	return vector_length(object.patchable_relocs) != 0
}

mach0_reloc_targets_vfile_size :: #force_inline proc "contextless" (object: ^Mach0_Object($W)) -> u64 {
	return u64(vector_length(object.patchable_relocs)) * MACH0_RELOC_TARGET_SIZE
}

mach0_reloc_targets_map_base :: #force_inline proc "contextless" (object: ^Mach0_Object($W)) -> u64 {
	return object.reloc_targets_map_base
}

mach0_needs_patched_vfile :: #force_inline proc "contextless" (object: ^Mach0_Object($W)) -> bool {
	return bool(object.has_patched_vfile)
}

// The value to write for a relocation whose symbol is at the address.
@(private = "file")
patched_value :: proc "contextless" (
	object: ^Mach0_Object($W),
	reloc: ^Mach0_Reloc,
	symbol: u64,
) -> (
	value: u64,
	ok: bool,
) {
	pc := reloc.addr
	instruction_length := u64(0)
	if !reloc.chained {
		#partial switch object.hdr.cputype {
		case .X86_64:
			switch reloc.type {
			case MACH0_RELOC_X86_64_UNSIGNED:
			case MACH0_RELOC_X86_64_BRANCH:
				pc -= 1
				instruction_length = 5
			case:
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Warn,
					nil,
					"mach0: unsupported reloc type for X86_64 (%d), please file a bug.\n",
					u32(reloc.type),
				)
				return 0, false
			}
		case .Arm64, .Arm64_32:
			pc &~= 3
			instruction_length = 4
		case .Arm:
		case:
			log_text(
				.Warn,
				"mach0: unsupported architecture for patching relocs, please file a bug. %s\n",
				rz_mach0_cputype_to_string(object.hdr.cputype),
				#procedure,
			)
			return 0, false
		}
	}
	return symbol - pc - instruction_length if reloc.pc_relative else symbol, true
}

@(private = "file")
add_patch :: #force_inline proc "contextless" (
	object: ^Mach0_Object($W),
	paddr: u64,
	size: u32,
	value: u64,
) {
	patch := Mach0_Patch{paddr, size, value}
	util.rz_vector_push(&object.patches, &patch)
}

// Computes what has to be written for the external relocations, which get an
// address in a map for this purpose, and for the chained pointers.
mach0_parse_patches :: proc "contextless" (object: ^Mach0_Object($W)) {
	object.patchable_relocs = list_patchable_relocs(object)
	maps := mach0_maps_unpatched(object, 0)
	object.reloc_targets_map_base = rz_bin_relocs_patch_find_targets_map_base(maps, MACH0_RELOC_TARGET_SIZE)
	util.rz_pvector_free(maps)

	if !mach0_needs_reloc_patching(object) && !mach0_has_chained_fixups(object) {
		return
	}
	object.has_patched_vfile = true
	if mach0_needs_reloc_patching(object) {
		targets := rz_bin_reloc_target_builder_new(MACH0_RELOC_TARGET_SIZE, object.reloc_targets_map_base)
		if targets == nil {
			return
		}
		for reloc in elements(object.patchable_relocs, Mach0_Reloc) {
			reloc.target = rz_bin_reloc_target_builder_get_target(targets, u64(i64(reloc.ord)))
			value, ok := patched_value(object, reloc, reloc.target)
			if ok {
				add_patch(object, reloc.offset, u32(min(reloc.size, size_of(u64))), value)
			}
		}
		rz_bin_reloc_target_builder_free(targets)
	}
	if !mach0_has_chained_fixups(object) {
		return
	}
	for &fixup in vector_elements(&object.chained_fixups.fixups, Mach0_Chained_Fixup) {
		if !fixup.is_bind {
			add_patch(object, fixup.paddr, fixup.size, fixup.result)
		}
	}
}

// Writes the patches to the buffer.
mach0_apply_patches :: proc "contextless" (object: ^Mach0_Object($W), output: ^util.Buffer) {
	for &patch in vector_elements(&object.patches, Mach0_Patch) {
		value := patch.value
		switch patch.size {
		case 1, 2, 4, 8:
		case:
			when BUILD_DEBUG {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"mach0: skipping patch of unsupported size %u at 0x%llx\n",
					patch.size,
					patch.paddr,
				)
			}
			continue
		}
		if object.big_endian {
			value = intrinsics.byte_swap(value) >> (64 - 8 * u64(patch.size))
		}
		bytes := transmute([8]u8)value
		util.rz_buf_write_at(output, patch.paddr, raw_data(bytes[:]), u64(patch.size))
	}
}
