// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// Mirrors ne.h and ne_specs.h, the format of 16 bit programs of Windows and OS/2.
// test_bin_le.c checks the C side of the layouts. Indices in the file start at 1.

// Mirrors NE_image_header. Offsets are relative to the header if there is no comment.
Ne_Header :: struct {
	signature:              [2]u8,
	major_linker_version:   u8,
	minor_linker_version:   u8,
	entry_table:            u16,
	// In bytes.
	entry_table_size:       u16,
	crc:                    u32,
	flags:                  u16,
	auto_data_segment:      u16,
	heap_size:              u16,
	stack_size:             u16,
	// Offset in the segment with the index cs.
	ip:                     u16,
	cs:                     u16,
	// SS:SP
	stack:                  u32,
	segment_count:          u16,
	module_count:           u16,
	non_resident_size:      u16,
	segment_table:          u16,
	resource_table:         u16,
	resident_names:         u16,
	module_table:           u16,
	import_names:           u16,
	// Offset in the file.
	non_resident_names:     u32,
	movable_entry_count:    u16,
	// Shift of the sectors, see Ne_File.alignment.
	alignment_shift:        u16,
	resource_entry_count:   u16,
	os:                     u8,
	os2_flags:              u8,
	return_thunks:          u16,
	segment_thunks:         u16,
	min_code_swap:          u16,
	// Minor and major version.
	windows_version:        [2]u8,
}

NE_SEGMENT_CODE :: 0
NE_SEGMENT_DATA :: 1
NE_SEGMENT_TYPE_MASK :: 0x7
NE_SEGMENT_MOVABLE :: 0x10
NE_SEGMENT_PRELOAD :: 0x40
NE_SEGMENT_HAS_RELOCS :: 0x100

// Mirrors NE_image_segment_entry.
Ne_Segment :: struct {
	// Offset in the file in sectors.
	sector:    u16,
	// 0 is 64 KiB, like in min_alloc.
	size:      u16,
	// NE_SEGMENT_*
	flags:     u16,
	min_alloc: u16,
}

NE_ENTRY_UNUSED :: 0
NE_ENTRY_MOVABLE :: 0xff

NE_ENTRY_EXPORTED :: 1
NE_ENTRY_GLOBAL_DATA :: 2

// Mirrors NE_segment_entry. The index is the ordinal minus 1.
Ne_Entry :: struct {
	// Index of the segment, or NE_ENTRY_*.
	indicator: u8,
	using _:   struct #raw_union {
		fixed:   struct {
			flags:  u8,
			offset: u16,
		},
		movable: struct {
			flags:     u8,
			// An interrupt instruction.
			interrupt: u16,
			segment:   u8,
			offset:    u16,
		},
	},
}

// Mirrors RELOC_SOURCE_*.
Ne_Reloc_Source :: enum u8 {
	Low_Byte    = 0x0,
	Segment     = 0x2,
	Far_Addr_32 = 0x3,
	Offset_16   = 0x5,
	Far_Addr_48 = 0xb,
	Offset_32   = 0xd,
}

// Mirrors RELOC_TARGET_*.
Ne_Reloc_Target :: enum u8 {
	Internal       = 0,
	Import_Ordinal = 1,
	Import_Name    = 2,
	Os_Fixup       = 3,
}

NE_RELOC_TARGET_MASK :: 0x3
NE_RELOC_ADDITIVE :: 0x4

// The segment of a target which is an ordinal and not an offset.
NE_RELOC_MOVABLE :: 0xff

// Mirrors NE_seg_relocation_entry.
Ne_Reloc_Entry :: struct {
	source:           Ne_Reloc_Source,
	flags_and_target: u8,
	chain:            u16,
	using _:          struct #raw_union {
		internal: struct {
			segment: u8,
			zero:    u8,
			// Offset in the segment, or the ordinal of an entry.
			index:   u16,
		},
		imported: struct {
			module:    u16,
			// The ordinal, or the offset of the name.
			procedure: u16,
		},
		os_fixup: struct {
			type: u16,
			zero: u16,
		},
	},
}

// Mirrors NE_relocation_entry.
Ne_Reloc :: struct {
	using entry: Ne_Reloc_Entry,
	// The segment with the relocation, borrowed.
	segment:     ^Ne_Segment,
	// nil if it is unknown.
	procedure:   cstring,
}

// Mirrors NE_resident_name_entry.
Ne_Name :: struct {
	name:    cstring,
	ordinal: u16,
}

NE_RESOURCE_MOVABLE :: 0x10
NE_RESOURCE_PURE :: 0x20
NE_RESOURCE_PRELOAD :: 0x40

// Mirrors rz_ne_resource_entry.
Ne_Resource_Entry :: struct {
	// Can be nil.
	name:   cstring,
	offset: u32,
	size:   u32,
	// NE_RESOURCE_*
	flags:  u16,
}

// Mirrors rz_ne_resource, all resources of a type.
Ne_Resource :: struct {
	// Can be nil.
	name:    cstring,
	// Elements are ^Ne_Resource_Entry.
	entries: ^util.List,
}

// Mirrors ne_t.
Ne_File :: struct {
	header:             ^Ne_Header,
	header_offset:      u16,
	// Size of a sector: 1 if the shift is 0, and 512 if the size does not fit.
	alignment:          u16,
	// Elements are of type Ne_Segment.
	segments:           ^util.Vector,
	// Elements are of type Ne_Name.
	resident_names:     ^util.Vector,
	non_resident_names: ^util.Vector,
	// Elements are of type Ne_Entry.
	entries:            ^util.Vector,
	// Elements are of type Ne_Reloc.
	relocs:             ^util.Vector,
	// Offsets of the names of the modules, elements are of type u16.
	module_refs:        ^util.Vector,
	// Elements are strings, nil if a name is empty.
	modules:            ^util.Pointer_Vector,
	// Elements are ^Ne_Resource.
	resources:          ^util.List,
	path:               ^util.Path,
	// Borrowed.
	os:                 cstring,
}

#assert(offset_of(Ne_Header, stack) == 0x18)
#assert(offset_of(Ne_Header, windows_version) == 0x3e)
#assert(size_of(Ne_Header) == 0x40)
#assert(size_of(Ne_Segment) == 8)
#assert(size_of(Ne_Entry) == 10)
#assert(offset_of(Ne_Entry, fixed) == 2)
#assert(size_of(Ne_Reloc_Entry) == 8)
#assert(offset_of(Ne_Reloc_Entry, imported) == 4)

when size_of(rawptr) == 8 {
	#assert(size_of(Ne_Reloc) == 24)
	#assert(size_of(Ne_Name) == 16)
	#assert(size_of(Ne_Resource_Entry) == 24)
	#assert(size_of(Ne_Resource) == 16)
	#assert(offset_of(Ne_File, header_offset) == 8)
	#assert(offset_of(Ne_File, alignment) == 10)
	#assert(offset_of(Ne_File, relocs) == 48)
	#assert(offset_of(Ne_File, os) == 88)
	#assert(size_of(Ne_File) == 96)
}
