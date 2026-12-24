// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Mirrors COFF_FILE_MACHINE_*. Only those which change how a file is parsed.
COFF_MACHINE_H8300 :: 0x0083
COFF_MACHINE_H8500 :: 0x8500
COFF_MACHINE_I386 :: 0x014c
COFF_MACHINE_AMD64 :: 0x8664
COFF_MACHINE_ARMNT :: 0x01c4
COFF_MACHINE_ARM64 :: 0xaa64
// Files of the tools of TI have the identifier of the target after the header.
COFF_MACHINE_TI_1 :: 0x00c1
COFF_MACHINE_TI_2 :: 0x00c2

// Mirrors COFF_FILE_TARGET_TI_*. The first one is also the magic number of files
// in the oldest format, which have no field for the target.
COFF_TARGET_C1X_C2X_C5X :: 0x0092
COFF_TARGET_C5400 :: 0x0098
COFF_TARGET_C6000 :: 0x0099
COFF_TARGET_C2800 :: 0x009d

// Mirrors COFF_FLAGS_TI_F_*.
COFF_FLAG_RELOCS_STRIPPED :: 0x0001
COFF_FLAG_EXECUTABLE :: 0x0002
COFF_FLAG_LINES_STRIPPED :: 0x0004
COFF_FLAG_LOCAL_SYMBOLS_STRIPPED :: 0x0008

// Mirrors COFF_SCN_*.
COFF_SECTION_CODE :: 0x00000020
COFF_SECTION_DATA :: 0x00000040
COFF_SECTION_BSS :: 0x00000080
COFF_SECTION_SHARED :: 0x10000000
COFF_SECTION_EXECUTE :: 0x20000000
COFF_SECTION_READ :: 0x40000000
COFF_SECTION_WRITE :: 0x80000000
// One of them is set if the section is loaded into the memory of the target.
COFF_SECTION_LOADABLE :: COFF_SECTION_CODE | COFF_SECTION_DATA | COFF_SECTION_BSS

// Mirrors COFF_SYM_SCNUM_*.
COFF_SECTION_NUMBER_UNDEFINED :: 0
COFF_SECTION_NUMBER_ABSOLUTE :: 0xffff

// Mirrors COFF_SYM_CLASS_*, the storage class of a symbol.
COFF_CLASS_EXTERNAL :: 2
COFF_CLASS_STATIC :: 3
COFF_CLASS_LABEL :: 6
COFF_CLASS_FUNCTION :: 101
COFF_CLASS_FILE :: 103
COFF_CLASS_SECTION :: 104

// The size of a symbol in the file.
COFF_SYMBOL_SIZE :: 18

// Mirrors struct coff_hdr.
Coff_Header :: struct {
	magic:           u16,
	section_count:   u16,
	time_date_stamp: u32,
	// The offset of the symbols, after which the names are.
	symbols_offset:  u32,
	symbol_count:    u32,
	optional_size:   u16,
	flags:           u16,
}

// Mirrors struct coff_opt_hdr.
Coff_Optional_Header :: struct {
	magic:              u16,
	version:            u16,
	text_size:          u32,
	data_size:          u32,
	uninitialized_size: u32,
	entry:              u32,
	text_start:         u32,
	data_start:         u32,
}

// Mirrors struct coff_scn_hdr.
Coff_Section_Header :: struct {
	name:          [8]u8,
	using members: struct {
		paddr:         u32,
		vaddr:         u32,
		size:          u32,
		// The offset is 0 if the section has no data in the file.
		data_offset:   u32,
		relocs_offset: u32,
		lines_offset:  u32,
		reloc_count:   u16,
		line_count:    u16,
		flags:         u32,
	},
}

// Mirrors struct coff_symbol.
Coff_Symbol :: struct {
	name:          [8]u8,
	using members: struct {
		value:          u32,
		section_number: u16,
		type:           u16,
		class:          u8,
		// The number of symbols after this one which only have details about it.
		aux_count:      u8,
	},
}

// Mirrors struct rz_bin_coff_obj.
Coff_Object :: struct {
	header:                  Coff_Header,
	optional_header:         Coff_Optional_Header,
	// The elements of the vectors are Coff_Section_Header and Coff_Symbol.
	section_headers:         ^util.Vector,
	symbols:                 ^util.Vector,
	// COFF_TARGET_*, or 0.
	target:                  u16,
	buffer:                  ^util.Buffer,
	size:                    c.size_t,
	big_endian:              c.bool,
	kv:                      ^util.Sdb,
	// These map the index of a symbol. They do not own the values.
	bin_symbols:             ^util.HtUP, // ^Bin_Symbol
	bin_imports:             ^util.HtUP, // ^Bin_Import
	// To the index of its target in the memory for the targets of relocations.
	import_indices:          ^util.HtUU,
	// The addresses of the sections.
	section_vaddrs:          [^]u64,
	targets_base:            u64,
	is_targets_base_known:   c.bool,
	// The file with the relocations applied, or nil.
	patched_buffer:          ^util.Buffer,
	// Not used.
	are_relocations_patched: c.bool,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Coff_Header) == 20)
	#assert(size_of(Coff_Optional_Header) == 28)
	#assert(size_of(Coff_Section_Header) == 40)
	#assert(size_of(Coff_Symbol) == 20)
	#assert(offset_of(Coff_Symbol, aux_count) == COFF_SYMBOL_SIZE - 1)
	#assert(offset_of(Coff_Object, optional_header) == 20)
	#assert(offset_of(Coff_Object, section_headers) == 48)
	#assert(offset_of(Coff_Object, target) == 64)
	#assert(offset_of(Coff_Object, buffer) == 72)
	#assert(offset_of(Coff_Object, big_endian) == 88)
	#assert(offset_of(Coff_Object, bin_symbols) == 104)
	#assert(offset_of(Coff_Object, section_vaddrs) == 128)
	#assert(offset_of(Coff_Object, patched_buffer) == 152)
	#assert(offset_of(Coff_Object, are_relocations_patched) == 160)
	#assert(size_of(Coff_Object) == 168)
}
