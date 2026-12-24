// SPDX-FileCopyrightText: 2015 ampotos <mercie_i@epitech.eu>
// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Mirrors the structs of omf_common.h, omf96.h, omf51.h, omf166.h and c166_raw.h.
// The debug information of OMF in rz_arch accesses their members. test_omf_layout
// checks the C side of the layout.
package rz_bin

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

// The size of the arrays for names, which always have a terminator.
OMF_NAME_SIZE :: 255
Omf_Name :: [OMF_NAME_SIZE]u8

// Mirrors C16xCpuType.
C166_Cpu :: enum c.uint {
	C166,
	C167,
	St10,
}

// Mirrors rz_bin_c166_obj.
C166_Object :: struct {
	bits:       u8,
	base_addr:  u64,
	cpu:        C166_Cpu,
	// The addresses of the vectors, elements are u64.
	interrupts: ^util.Vector,
}

// Mirrors OMF_record.
Omf_Record :: struct {
	type:     u8,
	// Of the content and the checksum.
	size:     u16,
	checksum: u8,
}

// Mirrors OMF_pes, a piece of the memory image.
Omf_Image_Data :: struct {
	size:           u32,
	segment_number: u8,
	use32:          c.bool,
	seg_idx:        u16,
	// The piece is an interrupt vector.
	is_vector:      c.bool,
	data_type:      u8,
	offset:         u32,
	paddr:          u32,
	psize:          u32,
}

// Mirrors OMF_linnums.
Omf_Line :: struct {
	index:       u16,
	line_number: u16,
	address:     u64,
	n:           u8,
	filename:    Omf_Name,
}

// Mirrors OMF_lnames.
Omf_Logical_Name :: struct {
	index: u16,
	name:  Omf_Name,
}

// Mirrors OMF_ledatas.
Omf_Logical_Data :: struct {
	seg_idx: u16,
	offset:  u16,
}

// Mirrors OMF_debug_includes.
Omf_Include :: struct {
	index:     u16,
	n:         u8,
	name:      Omf_Name,
	timestamp: u32,
}

// Mirrors OMF_blocks.
Omf_Block :: struct {
	group_index:   u16,
	section_index: u16,
	frame_number:  u16,
	n:             u8,
	name:          Omf_Name,
	offset:        u16,
	length:        u16,
	is_procedure:  c.bool,
	type_index:    u16,
}

// Mirrors OMF_coments.
Omf_Comment :: struct {
	index:       u16,
	nopurge:     c.bool,
	nolist:      c.bool,
	is_filename: c.bool,
	n:           u8,
	text:        Omf_Name,
}

// Mirrors OMF_sections, a section of OMF166 and OMF51.
Omf_Section :: struct {
	index:          u16,
	class_index:    u8,
	type:           u8,
	is_xhuge:       c.bool,
	is_huge:        c.bool,
	bit_position:   u8,
	attributes:     u8,
	segment_number: u8,
	offset:         u32,
	length:         u32,
	is_xsec:        c.bool,
	// Only used by OMF51, the names of the others are in a table.
	name_length:    u8,
	name:           Omf_Name,
}

// Mirrors OMF_symbol.
Omf_Symbol :: struct {
	is_data:        c.bool,
	base:           u32,
	n:              u8,
	name:           Omf_Name,
	size:           u64,
	seg_idx:        u16,
	offset:         u32,
	rec_type:       u8,
	type_index:     u16,
	is_negative:    c.bool,
	representation: u8,
	rep8:           u8,
	bit_position:   u8,
	type51:         u8,
	is_extdef:      c.bool,
}

// Mirrors OMF_types, a type which is not defined by a record.
Omf_Final_Type :: struct {
	index:   u16,
	is_data: c.bool,
	size:    u16,
	label:   cstring,
	user:    rawptr,
}

// Mirrors OMF_component, a member of a struct or a parameter.
Omf_Component :: struct {
	index:      u16,
	type_index: u16,
	offset:     u32,
	rep8:       u8,
	pos8:       u8,
	n:          u8,
	name:       Omf_Name,
}

// Mirrors OMF_components.
Omf_Component_List :: struct {
	index: u16,
	count: u16,
	comp:  [^]Omf_Component,
}

Omf_Pointer :: struct {
	size:       u8,
	attributes: u8,
	type_index: u16,
}

Omf_Function :: struct {
	attributes:      u8,
	return_type:     u16,
	// The index of a component list.
	parameter_types: u16,
}

Omf_Array :: struct {
	dimensions: u8,
	attributes: u8,
	type_index: u16,
	// max(u32) if it is unknown.
	length:     u32,
}

Omf_Struct :: struct {
	is_struct:    c.bool,
	n:            u8,
	tag:          Omf_Name,
	size:         u32,
	// The index of a component list.
	member_types: u16,
}

// The values of Omf_Type.descr_type.
Omf_Descriptor_Type :: enum u8 {
	Final          = 0x00,
	Component_List = 0x20,
	Pointer        = 0x21,
	Array          = 0x22,
	Function       = 0x23,
	Struct         = 0x24,
	Bitfield       = 0x25,
}

// Mirrors OMF_type.
Omf_Type :: struct {
	index:      u16,
	// Other values than those of the enumeration are possible.
	descr_type: Omf_Descriptor_Type,
	is_data:    c.bool,
	descriptor: struct #raw_union {
		final:      Omf_Final_Type,
		components: Omf_Component_List,
		pointer:    Omf_Pointer,
		function:   Omf_Function,
		array:      Omf_Array,
		aggregate:  Omf_Struct,
	},
	label:      cstring,
	// The ^types.Callable of a function, or nil.
	rz_type:    rawptr,
}

// Mirrors OMF_groupdef, a source file in OMF51.
Omf51_Group :: struct {
	index:       u16,
	path_length: u8,
	path:        Omf_Name,
	name_length: u8,
	name:        Omf_Name,
}

// Mirrors OMF_regs.
Omf51_Register :: struct {
	unknown1: u16,
	type:     u8,
	unknown2: u16,
	unknown3: u16,
	addr:     u32,
	unknown4: u16,
	unknown5: u16,
	unknown6: u16,
	n:        u8,
	name:     Omf_Name,
}

// Mirrors OMF1_1_sections, a segment of OMF96.
Omf96_Segment :: struct {
	// Starts at 1, wraps after 255.
	index:            u8,
	attributes:       u8,
	alignment:        u8,
	combination:      u8,
	is_big:           c.bool,
	is_32bit:         c.bool,
	length:           u32,
	// Indices of Omf96_Object.names.
	name_idx:         u16,
	class_name_idx:   u16,
	overlay_name_idx: u16,
	frame_number:     u16,
	offset:           u32,
	paddr:            u32,
	bits:             u8,
	in_group:         c.bool,
	vaddr:            u64,
}

// Mirrors OMF1_1_relocs.
Omf96_Fixup :: struct {
	locat:              u16,
	is_segment_based:   c.bool,
	location:           u8,
	data_record_offset: u32,
	fix_data:           u8,
	has_frame_thread:   c.bool,
	frame:              u8,
	has_target_thread:  c.bool,
	has_no_target_disp: c.bool,
	target:             u8,
	target_disp:        u32,
	ledata_index:       u8,
	ledata_seg_index:   u8,
	frame_datum:        u8,
	target_datum:       u8,
}

// Mirrors OMF_group.
Omf96_Group :: struct {
	index:    u16,
	count:    u8,
	sections: [OMF_NAME_SIZE]u32,
	vaddr:    u32,
}

// Mirrors OMF_extdef.
Omf96_External :: struct {
	type_index:  u16,
	n:           u8,
	name:        Omf_Name,
	record_type: u8,
}

// Mirrors rz_bin_omf166_obj.
Omf166_Object :: struct {
	bits:       u8,
	base_addr:  u64,
	cpu:        C166_Cpu,
	modinfo:    u8,
	// The index of the next type.
	type_index: u8,
	sec_index:  c.int,
	// Set by rz_arch.
	typedb:     ^types.Type_DB,
	// Type index to ^Omf_Type.
	types:      ^util.HtUP,
	// The elements of the vectors are pointers to the type in the comment.
	includes:   ^util.Pointer_Vector, // Omf_Include
	data:       ^util.Pointer_Vector, // Omf_Logical_Data
	names:      ^util.Pointer_Vector, // Omf_Logical_Name
	deplsts:    ^util.Pointer_Vector, // always empty
	lines:      ^util.Pointer_Vector, // Omf_Line
	regmsks:    ^util.Pointer_Vector, // always nil
	comments:   ^util.Pointer_Vector, // Omf_Comment
	sections:   ^util.Pointer_Vector, // Omf_Section
	symbols:    ^util.Pointer_Vector, // Omf_Symbol
	blocks:     ^util.Pointer_Vector, // Omf_Block
	image:      ^util.Pointer_Vector, // Omf_Image_Data
	// The addresses of the vectors, elements are u64.
	interrupts: ^util.Vector,
	nb_symbol:  u32,
}

// Mirrors rz_bin_omf51_obj.
Omf51_Object :: struct {
	bits:       u8,
	base_addr:  u64,
	cpu:        C166_Cpu,
	modinfo:    u8,
	type_index: c.int,
	sec_index:  c.int,
	// Set by rz_arch.
	typedb:     ^types.Type_DB,
	types:      ^util.HtUP,
	// The elements of the vectors are pointers to the type in the comment. Those
	// without a comment have no element, because no record of OMF51 fills them.
	registers:  ^util.Pointer_Vector, // Omf51_Register
	groups:     ^util.Pointer_Vector, // Omf51_Group
	includes:   ^util.Pointer_Vector, // Omf_Include
	data:       ^util.Pointer_Vector,
	names:      ^util.Pointer_Vector,
	deplsts:    ^util.Pointer_Vector,
	lines:      ^util.Pointer_Vector, // Omf_Line
	regmsks:    ^util.Pointer_Vector,
	comments:   ^util.Pointer_Vector,
	sections:   ^util.Pointer_Vector, // Omf_Section
	symbols:    ^util.Pointer_Vector, // Omf_Symbol
	blocks:     ^util.Pointer_Vector,
	image:      ^util.Pointer_Vector, // Omf_Image_Data
	interrupts: ^util.Vector,
}

// Mirrors rz_bin_omf96_obj.
Omf96_Object :: struct {
	bits:            u8,
	base_addr:       u64,
	modinfo:         u8,
	// The first members of the C struct with the names and sections are not used.
	unused_names:    rawptr,
	unused_nb_name:  u32,
	unused_sections: rawptr,
	sec_index:       c.int,
	nb_section:      u32,
	source_filename: Omf_Name,
	unused_records:  rawptr,
	// The elements of the vectors are pointers to the type in the comment.
	names:           ^util.Pointer_Vector, // Omf_Logical_Name
	image:           ^util.Pointer_Vector, // Omf_Image_Data
	comments:        ^util.Pointer_Vector, // Omf_Comment
	lines:           ^util.Pointer_Vector, // Omf_Line
	symbols:         ^util.Pointer_Vector, // Omf_Symbol
	externals:       ^util.Pointer_Vector, // Omf96_External
	groups:          ^util.Pointer_Vector, // Omf96_Group
	segments:        ^util.Pointer_Vector, // Omf96_Segment
	fixups:          ^util.Pointer_Vector, // Omf96_Fixup
}

// Mirrors rz_bin_omf_base_obj: the parsed file, and what depends on the dialect.
Omf_Object :: struct {
	b:                     ^util.Buffer,
	size:                  u64,
	bits:                  u8,
	base_addr:             u64,
	target_id:             u16,
	// ^Omf166_Object, ^Omf51_Object or ^Omf96_Object, the argument of the procedures.
	target_obj:            rawptr,
	load_record:           rawptr,
	init_internal_storage: proc "c" (target: rawptr) -> c.bool,
	get_bits:              proc "c" (target: rawptr) -> u8,
	// buffer_size covers the record with its header and its checksum.
	load_omf_content:      proc "c" (
		target: rawptr,
		record: ^Omf_Record,
		buffer: [^]u8,
		file_offset: u64,
		buffer_size: c.size_t,
	) -> c.bool,
	is_valid_omf_type:     proc "c" (type: u8) -> c.bool,
	// Can be nil.
	omf_structure:         proc "c" (target: rawptr) -> ^util.Structured_Data,
	free_all_omf_obj:      proc "c" (target: rawptr),
	post_init:             proc "c" (target: rawptr) -> c.bool,
	max_record_size:       proc "c" () -> u16,
	sections:              proc "c" (target: rawptr) -> ^util.Pointer_Vector,
	maps:                  proc "c" (target: rawptr) -> ^util.Pointer_Vector,
	symbols:               proc "c" (target: rawptr) -> ^util.Pointer_Vector,
	get_entry:             proc "c" (target: rawptr) -> ^Bin_Addr,
	info:                  proc "c" (target: rawptr) -> ^Bin_Info,
	baddr:                 proc "c" (target: rawptr) -> u64,
}

#assert(offset_of(Omf_Object, size) == 8)
#assert(offset_of(Omf_Object, bits) == 16)
#assert(offset_of(Omf_Object, base_addr) == 24)
#assert(offset_of(Omf_Object, target_id) == 32)
#assert(offset_of(Omf_Object, target_obj) == 40)
#assert(offset_of(Omf_Object, load_record) == 48)
#assert(offset_of(Omf_Object, init_internal_storage) == 56)
#assert(offset_of(Omf_Object, get_bits) == 64)
#assert(offset_of(Omf_Object, load_omf_content) == 72)
#assert(offset_of(Omf_Object, is_valid_omf_type) == 80)
#assert(offset_of(Omf_Object, omf_structure) == 88)
#assert(offset_of(Omf_Object, free_all_omf_obj) == 96)
#assert(offset_of(Omf_Object, post_init) == 104)
#assert(offset_of(Omf_Object, max_record_size) == 112)
#assert(offset_of(Omf_Object, sections) == 120)
#assert(offset_of(Omf_Object, maps) == 128)
#assert(offset_of(Omf_Object, symbols) == 136)
#assert(offset_of(Omf_Object, get_entry) == 144)
#assert(offset_of(Omf_Object, info) == 152)
#assert(offset_of(Omf_Object, baddr) == 160)
#assert(size_of(Omf_Object) == 168)

#assert(offset_of(Omf166_Object, base_addr) == 8)
#assert(offset_of(Omf166_Object, cpu) == 16)
#assert(offset_of(Omf166_Object, modinfo) == 20)
#assert(offset_of(Omf166_Object, type_index) == 21)
#assert(offset_of(Omf166_Object, sec_index) == 24)
#assert(offset_of(Omf166_Object, typedb) == 32)
#assert(offset_of(Omf166_Object, types) == 40)
#assert(offset_of(Omf166_Object, includes) == 48)
#assert(offset_of(Omf166_Object, data) == 56)
#assert(offset_of(Omf166_Object, names) == 64)
#assert(offset_of(Omf166_Object, deplsts) == 72)
#assert(offset_of(Omf166_Object, lines) == 80)
#assert(offset_of(Omf166_Object, regmsks) == 88)
#assert(offset_of(Omf166_Object, comments) == 96)
#assert(offset_of(Omf166_Object, sections) == 104)
#assert(offset_of(Omf166_Object, symbols) == 112)
#assert(offset_of(Omf166_Object, blocks) == 120)
#assert(offset_of(Omf166_Object, image) == 128)
#assert(offset_of(Omf166_Object, interrupts) == 136)
#assert(offset_of(Omf166_Object, nb_symbol) == 144)
#assert(size_of(Omf166_Object) == 152)

#assert(offset_of(Omf51_Object, base_addr) == 8)
#assert(offset_of(Omf51_Object, cpu) == 16)
#assert(offset_of(Omf51_Object, modinfo) == 20)
#assert(offset_of(Omf51_Object, type_index) == 24)
#assert(offset_of(Omf51_Object, sec_index) == 28)
#assert(offset_of(Omf51_Object, typedb) == 32)
#assert(offset_of(Omf51_Object, types) == 40)
#assert(offset_of(Omf51_Object, registers) == 48)
#assert(offset_of(Omf51_Object, groups) == 56)
#assert(offset_of(Omf51_Object, includes) == 64)
#assert(offset_of(Omf51_Object, data) == 72)
#assert(offset_of(Omf51_Object, names) == 80)
#assert(offset_of(Omf51_Object, deplsts) == 88)
#assert(offset_of(Omf51_Object, lines) == 96)
#assert(offset_of(Omf51_Object, regmsks) == 104)
#assert(offset_of(Omf51_Object, comments) == 112)
#assert(offset_of(Omf51_Object, sections) == 120)
#assert(offset_of(Omf51_Object, symbols) == 128)
#assert(offset_of(Omf51_Object, blocks) == 136)
#assert(offset_of(Omf51_Object, image) == 144)
#assert(offset_of(Omf51_Object, interrupts) == 152)
#assert(size_of(Omf51_Object) == 160)

#assert(offset_of(Omf96_Object, base_addr) == 8)
#assert(offset_of(Omf96_Object, modinfo) == 16)
#assert(offset_of(Omf96_Object, unused_names) == 24)
#assert(offset_of(Omf96_Object, unused_nb_name) == 32)
#assert(offset_of(Omf96_Object, unused_sections) == 40)
#assert(offset_of(Omf96_Object, sec_index) == 48)
#assert(offset_of(Omf96_Object, nb_section) == 52)
#assert(offset_of(Omf96_Object, source_filename) == 56)
#assert(offset_of(Omf96_Object, unused_records) == 312)
#assert(offset_of(Omf96_Object, names) == 320)
#assert(offset_of(Omf96_Object, image) == 328)
#assert(offset_of(Omf96_Object, comments) == 336)
#assert(offset_of(Omf96_Object, lines) == 344)
#assert(offset_of(Omf96_Object, symbols) == 352)
#assert(offset_of(Omf96_Object, externals) == 360)
#assert(offset_of(Omf96_Object, groups) == 368)
#assert(offset_of(Omf96_Object, segments) == 376)
#assert(offset_of(Omf96_Object, fixups) == 384)
#assert(size_of(Omf96_Object) == 392)

#assert(offset_of(Omf_Image_Data, size) == 0)
#assert(offset_of(Omf_Image_Data, segment_number) == 4)
#assert(offset_of(Omf_Image_Data, use32) == 5)
#assert(offset_of(Omf_Image_Data, seg_idx) == 6)
#assert(offset_of(Omf_Image_Data, is_vector) == 8)
#assert(offset_of(Omf_Image_Data, data_type) == 9)
#assert(offset_of(Omf_Image_Data, offset) == 12)
#assert(offset_of(Omf_Image_Data, paddr) == 16)
#assert(offset_of(Omf_Image_Data, psize) == 20)
#assert(size_of(Omf_Image_Data) == 24)

#assert(offset_of(Omf_Line, line_number) == 2)
#assert(offset_of(Omf_Line, address) == 8)
#assert(offset_of(Omf_Line, n) == 16)
#assert(offset_of(Omf_Line, filename) == 17)
#assert(size_of(Omf_Line) == 272)

#assert(offset_of(Omf_Logical_Name, name) == 2)
#assert(size_of(Omf_Logical_Name) == 258)

#assert(offset_of(Omf_Logical_Data, offset) == 2)
#assert(size_of(Omf_Logical_Data) == 4)

#assert(offset_of(Omf_Include, n) == 2)
#assert(offset_of(Omf_Include, name) == 3)
#assert(offset_of(Omf_Include, timestamp) == 260)
#assert(size_of(Omf_Include) == 264)

#assert(offset_of(Omf_Block, section_index) == 2)
#assert(offset_of(Omf_Block, frame_number) == 4)
#assert(offset_of(Omf_Block, n) == 6)
#assert(offset_of(Omf_Block, name) == 7)
#assert(offset_of(Omf_Block, offset) == 262)
#assert(offset_of(Omf_Block, length) == 264)
#assert(offset_of(Omf_Block, is_procedure) == 266)
#assert(offset_of(Omf_Block, type_index) == 268)
#assert(size_of(Omf_Block) == 270)

#assert(offset_of(Omf_Comment, nopurge) == 2)
#assert(offset_of(Omf_Comment, nolist) == 3)
#assert(offset_of(Omf_Comment, is_filename) == 4)
#assert(offset_of(Omf_Comment, n) == 5)
#assert(offset_of(Omf_Comment, text) == 6)
#assert(size_of(Omf_Comment) == 262)

#assert(offset_of(Omf_Section, class_index) == 2)
#assert(offset_of(Omf_Section, type) == 3)
#assert(offset_of(Omf_Section, is_xhuge) == 4)
#assert(offset_of(Omf_Section, is_huge) == 5)
#assert(offset_of(Omf_Section, bit_position) == 6)
#assert(offset_of(Omf_Section, attributes) == 7)
#assert(offset_of(Omf_Section, segment_number) == 8)
#assert(offset_of(Omf_Section, offset) == 12)
#assert(offset_of(Omf_Section, length) == 16)
#assert(offset_of(Omf_Section, is_xsec) == 20)
#assert(offset_of(Omf_Section, name_length) == 21)
#assert(offset_of(Omf_Section, name) == 22)
#assert(size_of(Omf_Section) == 280)

#assert(offset_of(Omf_Symbol, base) == 4)
#assert(offset_of(Omf_Symbol, n) == 8)
#assert(offset_of(Omf_Symbol, name) == 9)
#assert(offset_of(Omf_Symbol, size) == 264)
#assert(offset_of(Omf_Symbol, seg_idx) == 272)
#assert(offset_of(Omf_Symbol, offset) == 276)
#assert(offset_of(Omf_Symbol, rec_type) == 280)
#assert(offset_of(Omf_Symbol, type_index) == 282)
#assert(offset_of(Omf_Symbol, is_negative) == 284)
#assert(offset_of(Omf_Symbol, representation) == 285)
#assert(offset_of(Omf_Symbol, rep8) == 286)
#assert(offset_of(Omf_Symbol, bit_position) == 287)
#assert(offset_of(Omf_Symbol, type51) == 288)
#assert(offset_of(Omf_Symbol, is_extdef) == 289)
#assert(size_of(Omf_Symbol) == 296)

#assert(offset_of(Omf_Final_Type, is_data) == 2)
#assert(offset_of(Omf_Final_Type, size) == 4)
#assert(offset_of(Omf_Final_Type, label) == 8)
#assert(offset_of(Omf_Final_Type, user) == 16)
#assert(size_of(Omf_Final_Type) == 24)

#assert(offset_of(Omf_Component, type_index) == 2)
#assert(offset_of(Omf_Component, offset) == 4)
#assert(offset_of(Omf_Component, rep8) == 8)
#assert(offset_of(Omf_Component, pos8) == 9)
#assert(offset_of(Omf_Component, n) == 10)
#assert(offset_of(Omf_Component, name) == 11)
#assert(size_of(Omf_Component) == 268)

#assert(offset_of(Omf_Component_List, count) == 2)
#assert(offset_of(Omf_Component_List, comp) == 8)
#assert(size_of(Omf_Component_List) == 16)

#assert(offset_of(Omf_Type, descr_type) == 2)
#assert(offset_of(Omf_Type, is_data) == 3)
#assert(offset_of(Omf_Type, descriptor) == 8)
#assert(offset_of(Omf_Pointer, attributes) == 1)
#assert(offset_of(Omf_Pointer, type_index) == 2)
#assert(offset_of(Omf_Function, return_type) == 2)
#assert(offset_of(Omf_Function, parameter_types) == 4)
#assert(offset_of(Omf_Array, attributes) == 1)
#assert(offset_of(Omf_Array, type_index) == 2)
#assert(offset_of(Omf_Array, length) == 4)
#assert(offset_of(Omf_Struct, n) == 1)
#assert(offset_of(Omf_Struct, tag) == 2)
#assert(offset_of(Omf_Struct, size) == 260)
#assert(offset_of(Omf_Struct, member_types) == 264)
#assert(offset_of(Omf_Type, label) == 280)
#assert(offset_of(Omf_Type, rz_type) == 288)
#assert(size_of(Omf_Type) == 296)

#assert(offset_of(Omf51_Group, path_length) == 2)
#assert(offset_of(Omf51_Group, path) == 3)
#assert(offset_of(Omf51_Group, name_length) == 258)
#assert(offset_of(Omf51_Group, name) == 259)
#assert(size_of(Omf51_Group) == 514)

#assert(offset_of(Omf51_Register, type) == 2)
#assert(offset_of(Omf51_Register, unknown2) == 4)
#assert(offset_of(Omf51_Register, unknown3) == 6)
#assert(offset_of(Omf51_Register, addr) == 8)
#assert(offset_of(Omf51_Register, unknown4) == 12)
#assert(offset_of(Omf51_Register, unknown5) == 14)
#assert(offset_of(Omf51_Register, unknown6) == 16)
#assert(offset_of(Omf51_Register, n) == 18)
#assert(offset_of(Omf51_Register, name) == 19)
#assert(size_of(Omf51_Register) == 276)

#assert(offset_of(Omf96_Segment, attributes) == 1)
#assert(offset_of(Omf96_Segment, alignment) == 2)
#assert(offset_of(Omf96_Segment, combination) == 3)
#assert(offset_of(Omf96_Segment, is_big) == 4)
#assert(offset_of(Omf96_Segment, is_32bit) == 5)
#assert(offset_of(Omf96_Segment, length) == 8)
#assert(offset_of(Omf96_Segment, name_idx) == 12)
#assert(offset_of(Omf96_Segment, class_name_idx) == 14)
#assert(offset_of(Omf96_Segment, overlay_name_idx) == 16)
#assert(offset_of(Omf96_Segment, frame_number) == 18)
#assert(offset_of(Omf96_Segment, offset) == 20)
#assert(offset_of(Omf96_Segment, paddr) == 24)
#assert(offset_of(Omf96_Segment, bits) == 28)
#assert(offset_of(Omf96_Segment, in_group) == 29)
#assert(offset_of(Omf96_Segment, vaddr) == 32)
#assert(size_of(Omf96_Segment) == 40)

#assert(offset_of(Omf96_Fixup, is_segment_based) == 2)
#assert(offset_of(Omf96_Fixup, location) == 3)
#assert(offset_of(Omf96_Fixup, data_record_offset) == 4)
#assert(offset_of(Omf96_Fixup, fix_data) == 8)
#assert(offset_of(Omf96_Fixup, has_frame_thread) == 9)
#assert(offset_of(Omf96_Fixup, frame) == 10)
#assert(offset_of(Omf96_Fixup, has_target_thread) == 11)
#assert(offset_of(Omf96_Fixup, has_no_target_disp) == 12)
#assert(offset_of(Omf96_Fixup, target) == 13)
#assert(offset_of(Omf96_Fixup, target_disp) == 16)
#assert(offset_of(Omf96_Fixup, ledata_index) == 20)
#assert(offset_of(Omf96_Fixup, ledata_seg_index) == 21)
#assert(offset_of(Omf96_Fixup, frame_datum) == 22)
#assert(offset_of(Omf96_Fixup, target_datum) == 23)
#assert(size_of(Omf96_Fixup) == 24)

#assert(offset_of(Omf96_Group, count) == 2)
#assert(offset_of(Omf96_Group, sections) == 4)
#assert(offset_of(Omf96_Group, vaddr) == 1024)
#assert(size_of(Omf96_Group) == 1028)

#assert(offset_of(Omf96_External, n) == 2)
#assert(offset_of(Omf96_External, name) == 3)
#assert(offset_of(Omf96_External, record_type) == 258)
#assert(size_of(Omf96_External) == 260)

#assert(offset_of(C166_Object, base_addr) == 8)
#assert(offset_of(C166_Object, cpu) == 16)
#assert(offset_of(C166_Object, interrupts) == 24)
#assert(size_of(C166_Object) == 32)

#assert(offset_of(Omf_Record, size) == 2)
#assert(offset_of(Omf_Record, checksum) == 4)
#assert(size_of(Omf_Record) == 6)
