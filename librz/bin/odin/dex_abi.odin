// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// Mirrors dex.h. rz_core and rz_arch read these structures directly.
// test_dex_layout checks the C side of all layouts in this file.

DEX_RELOC_TARGETS :: "reloc-targets"
DEX_VIRT_ADDRESS :: 0x0100000000
DEX_RELOC_ADDRESS :: 0x8000000000

// Mirror DexAccessFlag. Java classes have the same values.
ACCESS_FLAG_PUBLIC :: 0x00001
ACCESS_FLAG_PRIVATE :: 0x00002
ACCESS_FLAG_PROTECTED :: 0x00004
ACCESS_FLAG_STATIC :: 0x00008
ACCESS_FLAG_FINAL :: 0x00010
ACCESS_FLAG_SYNCHRONIZED :: 0x00020
ACCESS_FLAG_BRIDGE :: 0x00040
ACCESS_FLAG_VARARGS :: 0x00080
ACCESS_FLAG_NATIVE :: 0x00100
ACCESS_FLAG_INTERFACE :: 0x00200
ACCESS_FLAG_ABSTRACT :: 0x00400
ACCESS_FLAG_STRICT :: 0x00800
ACCESS_FLAG_SYNTHETIC :: 0x01000
ACCESS_FLAG_ANNOTATION :: 0x02000
ACCESS_FLAG_ENUM :: 0x04000
ACCESS_FLAG_MODULE :: 0x08000
ACCESS_FLAG_CONSTRUCTOR :: 0x10000
ACCESS_FLAG_DECLARED_SYNCHRONIZED :: 0x20000

Dex_String :: struct {
	// Number of bytes without the NUL byte.
	size:   u64,
	offset: u64,
	data:   [^]u8,
}

Dex_Proto_Id :: struct {
	shorty_idx:      u32,
	return_type_idx: u32,
	type_list_size:  u32,
	type_list:       [^]u16,
	offset:          u64,
}

Dex_Field_Id :: struct {
	class_idx: u16,
	type_idx:  u16,
	name_idx:  u32,
	offset:    u64,
}

Dex_Method_Id :: struct {
	class_idx:   u16,
	proto_idx:   u16,
	name_idx:    u32,
	offset:      u64,
	// Of the encoded method, of an inherited method or of a relocation.
	code_offset: u64,
	code_size:   u64,
}

Dex_Encoded_Field :: struct {
	offset:       u64,
	field_idx:    u64,
	access_flags: u64,
}

Dex_Encoded_Method :: struct {
	offset:            u64,
	method_idx:        u64,
	access_flags:      u64,
	registers_size:    u16,
	ins_size:          u16,
	outs_size:         u16,
	tries_size:        u16,
	debug_info_offset: u32,
	code_size:         u32,
	code_offset:       u64,
}

Dex_Class_Def :: struct {
	class_idx:            u16,
	_padding1:            u16,
	access_flags:         u32,
	superclass_idx:       u16,
	_padding2:            u16,
	interfaces_offset:    u32,
	source_file_idx:      u32,
	annotations_offset:   u32,
	class_data_offset:    u32,
	static_values_offset: u32,
	offset:               u64,
	n_interfaces:         u32,
	interfaces:           [^]u16,
	// Elements are ^Dex_Encoded_Field.
	static_fields:        ^util.List,
	instance_fields:      ^util.List,
	// Elements are ^Dex_Encoded_Method.
	direct_methods:       ^util.List,
	virtual_methods:      ^util.List,
}

Bin_Dex :: struct {
	header_offset:     u64,
	magic:             [4]u8,
	version:           [4]u8,
	checksum:          u32,
	checksum_offset:   u64,
	signature:         [20]u8,
	signature_offset:  u64,
	file_size:         u32,
	header_size:       u32,
	endian_tag:        u32,
	link_size:         u32,
	link_offset:       u32,
	map_offset:        u32,
	string_ids_size:   u32,
	string_ids_offset: u32,
	type_ids_size:     u32,
	type_ids_offset:   u32,
	proto_ids_size:    u32,
	proto_ids_offset:  u32,
	field_ids_size:    u32,
	field_ids_offset:  u32,
	method_ids_size:   u32,
	method_ids_offset: u32,
	class_defs_size:   u32,
	class_defs_offset: u32,
	data_size:         u32,
	data_offset:       u32,
	// Elements are ^Dex_String, ^Dex_Proto_Id, ^Dex_Field_Id, ^Dex_Method_Id and
	// ^Dex_Class_Def.
	strings:           ^util.Pointer_Vector,
	proto_ids:         ^util.Pointer_Vector,
	field_ids:         ^util.Pointer_Vector,
	method_ids:        ^util.Pointer_Vector,
	class_defs:        ^util.Pointer_Vector,
	// Indices of strings.
	types:             [^]u32,
	relocs_offset:     u64,
	relocs_size:       u32,
	relocs_code:       [^]u8,
	relocs_buffer:     ^util.Buffer,
}

#assert(size_of(Dex_String) == 24)
#assert(offset_of(Dex_String, data) == 16)
#assert(size_of(Dex_Proto_Id) == 32)
#assert(offset_of(Dex_Proto_Id, type_list_size) == 8)
#assert(offset_of(Dex_Proto_Id, type_list) == 16)
#assert(offset_of(Dex_Proto_Id, offset) == 24)
#assert(size_of(Dex_Field_Id) == 16)
#assert(offset_of(Dex_Field_Id, name_idx) == 4)
#assert(size_of(Dex_Method_Id) == 32)
#assert(offset_of(Dex_Method_Id, offset) == 8)
#assert(offset_of(Dex_Method_Id, code_offset) == 16)
#assert(offset_of(Dex_Method_Id, code_size) == 24)
#assert(size_of(Dex_Encoded_Field) == 24)
#assert(size_of(Dex_Encoded_Method) == 48)
#assert(offset_of(Dex_Encoded_Method, registers_size) == 24)
#assert(offset_of(Dex_Encoded_Method, tries_size) == 30)
#assert(offset_of(Dex_Encoded_Method, debug_info_offset) == 32)
#assert(offset_of(Dex_Encoded_Method, code_size) == 36)
#assert(offset_of(Dex_Encoded_Method, code_offset) == 40)
#assert(size_of(Dex_Class_Def) == 88)
#assert(offset_of(Dex_Class_Def, offset) == 32)
#assert(offset_of(Dex_Class_Def, n_interfaces) == 40)
#assert(offset_of(Dex_Class_Def, interfaces) == 48)
#assert(offset_of(Dex_Class_Def, static_fields) == 56)
#assert(offset_of(Dex_Class_Def, virtual_methods) == 80)
#assert(size_of(Bin_Dex) == 224)
#assert(offset_of(Bin_Dex, magic) == 8)
#assert(offset_of(Bin_Dex, version) == 12)
#assert(offset_of(Bin_Dex, checksum) == 16)
#assert(offset_of(Bin_Dex, checksum_offset) == 24)
#assert(offset_of(Bin_Dex, signature) == 32)
#assert(offset_of(Bin_Dex, signature_offset) == 56)
#assert(offset_of(Bin_Dex, file_size) == 64)
#assert(offset_of(Bin_Dex, map_offset) == 84)
#assert(offset_of(Bin_Dex, string_ids_size) == 88)
#assert(offset_of(Bin_Dex, class_defs_offset) == 132)
#assert(offset_of(Bin_Dex, data_offset) == 140)
#assert(offset_of(Bin_Dex, strings) == 144)
#assert(offset_of(Bin_Dex, class_defs) == 176)
#assert(offset_of(Bin_Dex, types) == 184)
#assert(offset_of(Bin_Dex, relocs_offset) == 192)
#assert(offset_of(Bin_Dex, relocs_size) == 200)
#assert(offset_of(Bin_Dex, relocs_code) == 208)
#assert(offset_of(Bin_Dex, relocs_buffer) == 216)
