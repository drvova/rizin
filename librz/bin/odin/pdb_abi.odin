// SPDX-FileCopyrightText: 2014-2020 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// This file mirrors rz_pdb.h and the headers in librz/bin/pdb. rz_arch, rz_core
// and rz_type access the members directly. test_pdb_layout in test_pdb.c checks
// the C side of the same layouts, for which bit fields start at the lowest bit.

PDB_SIGNATURE_LENGTH :: 32

Pdb_Section_Offset :: struct {
	offset:        u32,
	// Starts with 1.
	section_index: u16,
}

// Mirrors RzPdbMsfSuperBlock, the header of the container.
Pdb_Super_Block :: struct {
	file_magic:           [PDB_SIGNATURE_LENGTH]u8,
	block_size:           u32,
	free_block_map_block: u32,
	num_blocks:           u32,
	num_directory_bytes:  u32,
	unknown:              u32,
	block_map_addr:       u32,
}

// Mirrors RzPdbMsfStream.
Pdb_Stream :: struct {
	index:       u32,
	size:        u32,
	block_count: u32,
	// The content of the blocks of the stream, never nil.
	data:        ^util.Buffer,
}

// Mirrors RzPdbMsfStreamDirectory.
Pdb_Stream_Directory :: struct {
	stream_count: u32,
	stream_sizes: [^]u32,
	data:         ^util.Buffer,
}

Pdb_Guid :: struct {
	data1: u32,
	data2: u16,
	data3: u16,
	data4: [8]u8,
}

// Mirrors RzPdbStream.
Pdb_Info_Stream :: struct {
	version:   u32,
	signature: u32,
	age:       u32,
	unique_id: Pdb_Guid,
}

// Mirrors RzPdbRzPdbDbiStreamHdr.
Pdb_Dbi_Header :: struct {
	version_signature:         i32,
	version_header:            u32,
	age:                       u32,
	global_stream_index:       u16,
	build_number:              u16,
	public_stream_index:       u16,
	pdb_dll_version:           u16,
	sym_record_stream:         u16,
	pdb_dll_rbld:              u16,
	mod_info_size:             u32,
	section_contribution_size: u32,
	section_map_size:          u32,
	source_info_size:          u32,
	type_server_map_size:      u32,
	mfc_type_server_index:     u32,
	optional_dbg_header_size:  u32,
	ec_substream_size:         u32,
	flags:                     u16,
	machine:                   u16,
	padding:                   u32,
}

// Mirrors RzPdbRzPdbDbiStreamDbgHeader, indices of optional streams. They are -1
// if there is no such stream.
Pdb_Dbi_Debug_Header :: struct {
	fpo:              i16,
	exception:        i16,
	fixup:            i16,
	omap_to_src:      i16,
	omap_from_src:    i16,
	section_hdr:      i16,
	token_rid_map:    i16,
	xdata:            i16,
	pdata:            i16,
	new_fpo:          i16,
	section_hdr_orig: i16,
}

Pdb_Dbi_Stream :: struct {
	header:       Pdb_Dbi_Header,
	header_size:  u64,
	// Elements are ^Pdb_Dbi_Module.
	modules:      ^util.Pointer_Vector,
	debug_header: Pdb_Dbi_Debug_Header,
}

// Mirrors PDB_DBISectionContrbution.
Pdb_Section_Contribution :: struct {
	offset:          Pdb_Section_Offset,
	size:            u32,
	characteristics: u32,
	module:          u16,
	pad:             u16,
	data_crc:        u32,
	reloc_crc:       u32,
}

Pdb_Dbi_Module :: struct {
	opened:           u32,
	section:          Pdb_Section_Contribution,
	flags:            u16,
	stream:           u16,
	symbols_size:     u32,
	line_size:        u32,
	c13_line_size:    u32,
	files:            u16,
	pad:              u16,
	filename_offsets: u32,
	source:           u32,
	compiler:         u32,
	module_name:      [^]u8,
	object_file_name: [^]u8,
}

// Mirrors PDBModuleInfo.
Pdb_Module_Info :: struct {
	// Borrowed from the stream of the module, nil if it has no symbols.
	data:         ^util.Buffer,
	symbols_size: u32,
	stream_index: u16,
	// Elements are ^Pdb_Symbol.
	symbols:      ^util.Pointer_Vector,
}

// Mirrors RzPdbGDataStream.
Pdb_Global_Symbols :: struct {
	// Elements are ^Pdb_Symbol.
	symbols: ^util.Pointer_Vector,
}

Pdb_Omap_Entry :: struct {
	from: u32,
	to:   u32,
}

Pdb_Omap_Stream :: struct {
	// Elements are ^Pdb_Omap_Entry.
	entries: ^util.List,
	// Source addresses of all entries, followed by the targets. Created by the
	// first lookup.
	froms:   [^]u64,
}

// Mirrors PeImageSectionHeader.
Pdb_Section_Header :: struct {
	name:                    [8]u8,
	physical_address:        u32,
	virtual_address:         u32,
	size_of_raw_data:        u32,
	pointer_to_raw_data:     u32,
	pointer_to_relocations:  u32,
	pointer_to_line_numbers: u32,
	number_of_relocations:   u16,
	number_of_line_numbers:  u16,
	characteristics:         u32,
}

Pdb_Pe_Stream :: struct {
	// Elements are ^Pdb_Section_Header.
	section_headers: ^util.List,
}

// Mirrors RzPdb.
Pdb :: struct {
	buffer:              ^util.Buffer,
	super_block:         ^Pdb_Super_Block,
	directory:           ^Pdb_Stream_Directory,
	// Elements are ^Pdb_Stream.
	streams:             ^util.Pointer_Vector,
	info:                ^Pdb_Info_Stream,
	dbi:                 ^Pdb_Dbi_Stream,
	tpi:                 ^Pdb_Tpi_Stream,
	global_symbols:      ^Pdb_Global_Symbols,
	omap:                ^Pdb_Omap_Stream,
	pe:                  ^Pdb_Pe_Stream,
	// Elements are ^Pdb_Module_Info.
	module_infos:        ^util.Pointer_Vector,
	// Set and used by the analysis of the Windows heap.
	heap_globals_offset: c.size_t,
	lfh_key_offset:      c.size_t,
}

// The kinds of symbols which have data. Mirrors the enum in PDBSymbol.
Pdb_Symbol_Kind :: enum c.uint {
	Data   = 6,
	Public = 7,
}

Pdb_Symbol :: struct {
	// The offset of the record in its stream.
	index:    u32,
	raw_kind: Pdb_Symbol_Record,
	length:   u16,
	kind:     Pdb_Symbol_Kind,
	// Pdb_Data_Symbol or Pdb_Public_Symbol
	data:     rawptr,
}

// Mirrors PDBSData.
Pdb_Data_Symbol :: struct {
	using flags: bit_field u8 {
		global:  bool | 1,
		managed: bool | 1,
	},
	type_index:  u32,
	offset:      Pdb_Section_Offset,
	name:        [^]u8,
}

// Mirrors PDBSPublic.
Pdb_Public_Symbol :: struct {
	using flags: bit_field u8 {
		code:     bool | 1,
		function: bool | 1,
		managed:  bool | 1,
		msil:     bool | 1,
	},
	offset:      Pdb_Section_Offset,
	name:        [^]u8,
}

// Mirrors the members S_* that the parser knows of the enum in symbol_enum.h.
Pdb_Symbol_Record :: enum u16 {
	Local_Data_St          = 0x1007,
	Global_Data_St         = 0x1008,
	Public_St              = 0x1009,
	Local_Managed_Data_St  = 0x1020,
	Global_Managed_Data_St = 0x1021,
	// The names of records with a lower number start with their length, the
	// others end with a NUL.
	St_Max                 = 0x1100,
	Local_Data             = 0x110c,
	Global_Data            = 0x110d,
	Public                 = 0x110e,
	Local_Managed_Data     = 0x111c,
	Global_Managed_Data    = 0x111d,
}

Pdb_Symbol_Callback :: proc "c" (pdb: ^Pdb, symbol: ^Pdb_Symbol, user: rawptr) -> c.bool

// Mirrors RzPdbTpiCallingConvention.
Pdb_Calling_Convention :: enum c.uint {
	Near_C      = 0x00,
	Far_C       = 0x01,
	Near_Pascal = 0x02,
	Far_Pascal  = 0x03,
	Near_Fast   = 0x04,
	Far_Fast    = 0x05,
	Skipped     = 0x06,
	Near_Std    = 0x07,
	Far_Std     = 0x08,
	Near_Sys    = 0x09,
	Far_Sys     = 0x0a,
	This_Call   = 0x0b,
	Mips_Call   = 0x0c,
	Generic     = 0x0d,
	Alpha_Call  = 0x0e,
	Ppc_Call    = 0x0f,
	Sh_Call     = 0x10,
	Arm_Call    = 0x11,
	Am33_Call   = 0x12,
	Tri_Call    = 0x13,
	Sh5_Call    = 0x14,
	M32r_Call   = 0x15,
	Clr_Call    = 0x16,
	Inline_Call = 0x17,
	Near_Vec    = 0x18,
	Reserved    = 0x19,
}

// Mirrors RzPdbTpiStreamHeader.
Pdb_Tpi_Header :: struct {
	version:                    u32,
	header_size:                u32,
	type_index_begin:           u32,
	type_index_end:             u32,
	type_record_bytes:          u32,
	hash_stream_index:          u16,
	hash_aux_stream_index:      u16,
	hash_key_size:              u32,
	hash_bucket_count:          u32,
	hash_value_buffer_offset:   i32,
	hash_value_buffer_length:   u32,
	index_offset_buffer_offset: i32,
	index_offset_buffer_length: u32,
	hash_adj_buffer_offset:     i32,
	hash_adj_buffer_length:     u32,
}

Pdb_Tpi_Stream :: struct {
	header:          Pdb_Tpi_Header,
	// The nodes are embedded in Pdb_Type and sorted by its index.
	types:           ^util.RB_Node,
	type_index_base: u64,
	// Elements are ^Base_Type of rz_type.
	print_type:      ^util.List,
}

// Mirrors RzPDBTpiKind.
Pdb_Type_Kind :: enum c.uint {
	Invalid,
	Field_List,
	Enum,
	Enumerate,
	Class,
	Union,
	Bitfield,
	Pointer,
	Array,
	Modifier,
	Arglist,
	Member_Function,
	Method_List,
	Procedure,
	Vtable_Shape,
	Vftable,
	Label,
	Nested_Type,
	Member,
	Method,
	One_Method,
	Base_Class,
	Vfunc_Table,
	Static_Member,
	Virtual_Base_Class,
	Index,
	Simple_Type,
}

// Mirrors RzPdbTpiType.
Pdb_Type :: struct {
	using node: util.RB_Node,
	index:      u32,
	leaf:       Pdb_Leaf,
	length:     u16,
	kind:       Pdb_Type_Kind,
	// One of the types Pdb_*_Type below, given by kind. It is nil if and only if
	// the kind is .Invalid.
	data:       rawptr,
	parsed:     c.bool,
}

// Mirrors the members that the parser knows of TpiLeafType in tpi.h.
Pdb_Leaf :: enum u16 {
	Vtable_Shape        = 0x000a,
	Label               = 0x000e,
	Enumerate_St        = 0x0403,
	Modifier            = 0x1001,
	Pointer             = 0x1002,
	Array_St            = 0x1003,
	Class_St            = 0x1004,
	Structure_St        = 0x1005,
	Union_St            = 0x1006,
	Enum_St             = 0x1007,
	Procedure           = 0x1008,
	Member_Function     = 0x1009,
	Arglist             = 0x1201,
	Field_List          = 0x1203,
	Bitfield            = 0x1205,
	Method_List         = 0x1206,
	Base_Class          = 0x1400,
	Virtual_Base_Class  = 0x1401,
	Indirect_Base_Class = 0x1402,
	Index               = 0x1404,
	Member_St           = 0x1405,
	Static_Member_St    = 0x1406,
	Method_St           = 0x1407,
	Nested_Type_St      = 0x1408,
	Vfunc_Table         = 0x1409,
	One_Method_St       = 0x140b,
	Nested_Type_Ex_St   = 0x140d,
	// The names of records with a lower number start with their length, the
	// others end with a NUL.
	St_Max              = 0x1500,
	Enumerate           = 0x1502,
	Array               = 0x1503,
	Class               = 0x1504,
	Structure           = 0x1505,
	Union               = 0x1506,
	Enum                = 0x1507,
	Member              = 0x150d,
	Static_Member       = 0x150e,
	Method              = 0x150f,
	Nested_Type         = 0x1510,
	One_Method          = 0x1511,
	Nested_Type_Ex      = 0x1512,
	Strided_Array       = 0x1516,
	Interface           = 0x1519,
	Base_Interface      = 0x151a,
	Vftable             = 0x151d,
	Class_19            = 0x1608,
	Structure_19        = 0x1609,
	Union_19            = 0x160a,
	Interface_19        = 0x160b,
	// Made up for the types which have no record.
	Simple_Type         = 0xefff,
}

// Mirrors TpiCVProperty.
Pdb_Property :: bit_field u16 {
	packed:          bool | 1,
	ctor:            bool | 1,
	ovlops:          bool | 1,
	is_nested:       bool | 1,
	has_nested:      bool | 1,
	op_assign:       bool | 1,
	op_cast:         bool | 1,
	fwdref:          bool | 1,
	scoped:          bool | 1,
	has_unique_name: bool | 1,
	sealed:          bool | 1,
	hfa:             u16  | 2,
	intrinsic:       bool | 1,
	mocom:           u16  | 2,
}

// Mirrors TpiCVMProp.
Pdb_Method_Property :: enum u16 {
	Vanilla,
	Virtual,
	Static,
	Friend,
	Intro_Virtual,
	Pure_Virtual,
	Pure_Intro_Virtual,
}

// Mirrors TpiCVFldattr.
Pdb_Field_Attributes :: bit_field u16 {
	access:       u16                 | 2,
	property:     Pdb_Method_Property | 3,
	pseudo:       bool                | 1,
	no_inherit:   bool                | 1,
	no_construct: bool                | 1,
	compgenx:     bool                | 1,
	sealed:       bool                | 1,
	unused:       u16                 | 6,
}

// Mirrors TpiCVModifier.
Pdb_Modifier :: bit_field u16 {
	is_const:    bool | 1,
	is_volatile: bool | 1,
	unaligned:   bool | 1,
	unused:      u16  | 13,
}

// Mirrors TpiCVPtrMode.
Pdb_Pointer_Mode :: enum u32 {
	Pointer,
	Lvalue_Reference,
	Member,
	Member_Function,
	Rvalue_Reference,
	Reserved,
}

// Mirrors TpiCVPointerAttr.
Pdb_Pointer_Attributes :: bit_field u32 {
	type:        u32              | 5,
	mode:        Pdb_Pointer_Mode | 3,
	flat32:      bool             | 1,
	is_volatile: bool             | 1,
	is_const:    bool             | 1,
	unaligned:   bool             | 1,
	is_restrict: bool             | 1,
	size:        u32              | 6,
	mocom:       bool             | 1,
	lref:        bool             | 1,
	rref:        bool             | 1,
	unused:      u32              | 10,
}

// Mirrors TpiCVFuncattr.
Pdb_Function_Attributes :: struct {
	calling_convention: Pdb_Calling_Convention,
	using flags:        bit_field u8 {
		returns_udt:          bool | 1,
		ctor:                 bool | 1,
		ctor_of_virtual_base: bool | 1,
		unused:               u8   | 5,
	},
}

// Mirrors TpiVariant.
Pdb_Variant :: struct {
	tag:         enum c.uint {
		U64,
		U32,
		U16,
		U8,
		I64,
		I32,
		I16,
		I8,
	},
	using value: struct #raw_union {
		u64: u64,
		u32: u32,
		u16: u16,
		u8:  u8,
		i64: i64,
		i32: i32,
		i16: i16,
		i8:  i8,
	},
}

Pdb_Class_Kind :: enum c.uint {
	Class,
	Struct,
	Interface,
}

Pdb_Procedure_Type :: struct {
	return_type:     u32,
	attributes:      Pdb_Function_Attributes,
	parameter_count: u16,
	arglist:         u32,
	pad:             u8,
}

// Mirrors Tpi_LF_MFcuntion.
Pdb_Member_Function_Type :: struct {
	return_type:     u32,
	class_type:      u32,
	this_type:       u32,
	attributes:      Pdb_Function_Attributes,
	parameter_count: u16,
	arglist:         u32,
	this_adjust:     i32,
	pad:             u8,
}

Pdb_Arglist_Type :: struct {
	count: u32,
	// nil if count is 0
	types: [^]u32,
	pad:   u8,
}

Pdb_Modifier_Type :: struct {
	modified_type: u32,
	modifier:      Pdb_Modifier,
	pad:           u8,
}

Pdb_Pointer_Type :: struct {
	utype:            u32,
	attributes:       Pdb_Pointer_Attributes,
	// Only set for pointers to members.
	containing_class: u32,
	pad:              u8,
}

Pdb_Array_Type :: struct {
	element_type: u32,
	index_type:   u32,
	stride:       u32,
	// Elements are u32.
	dimensions:   util.Vector,
	pad:          u8,
}

Pdb_Class_Type :: struct {
	count:        u16,
	kind:         Pdb_Class_Kind,
	property:     Pdb_Property,
	field_list:   u32,
	derived:      u32,
	vshape:       u32,
	size:         u64,
	name:         [^]u8,
	mangled_name: [^]u8,
	pad:          u8,
}

Pdb_Union_Type :: struct {
	count:        u16,
	property:     Pdb_Property,
	field_list:   u32,
	size:         u64,
	name:         [^]u8,
	mangled_name: [^]u8,
	pad:          u32,
}

Pdb_Bitfield_Type :: struct {
	base_type: u32,
	length:    u8,
	position:  u8,
	pad:       u8,
}

Pdb_Vtable_Shape_Type :: struct {
	count:       u16,
	// Elements are u8.
	descriptors: util.Vector,
	pad:         u8,
}

Pdb_Vftable_Type :: struct {
	leaf:             u16,
	complete_class:   u32,
	override_vftable: u32,
	vfptr_offset:     u32,
	// Elements are strings: the name of the table, then those of the methods.
	method_names:     util.Pointer_Vector,
}

Pdb_Label_Type :: struct {
	mode: u32,
}

Pdb_Enum_Type :: struct {
	count:        u16,
	property:     Pdb_Property,
	utype:        u32,
	field_list:   u32,
	name:         [^]u8,
	mangled_name: [^]u8,
	pad:          u8,
}

Pdb_Enumerate_Type :: struct {
	attributes: Pdb_Field_Attributes,
	value:      Pdb_Variant,
	name:       [^]u8,
	pad:        u8,
}

Pdb_Nested_Type :: struct {
	attributes: Pdb_Field_Attributes,
	index:      u32,
	name:       [^]u8,
}

Pdb_Vfunc_Table_Type :: struct {
	pad:   u16,
	index: u32,
}

Pdb_Method_Type :: struct {
	count:       u16,
	method_list: u32,
	name:        [^]u8,
	pad:         u8,
}

// Mirrors Tpi_Type_MethodListMember.
Pdb_Method_List_Member :: struct {
	attributes:      Pdb_Field_Attributes,
	pad:             u16,
	type:            u32,
	optional_offset: u32,
}

Pdb_Method_List_Type :: struct {
	// Elements are ^Pdb_Method_List_Member.
	members: util.Pointer_Vector,
}

Pdb_Member_Type :: struct {
	attributes: Pdb_Field_Attributes,
	field_type: u32,
	offset:     u64,
	name:       [^]u8,
	pad:        u8,
}

Pdb_Static_Member_Type :: struct {
	attributes: Pdb_Field_Attributes,
	field_type: u32,
	name:       [^]u8,
	pad:        u8,
}

Pdb_Index_Type :: struct {
	leaf:  Pdb_Leaf,
	pad:   u16,
	index: u32,
}

Pdb_One_Method_Type :: struct {
	attributes:       Pdb_Field_Attributes,
	index:            u32,
	// Only set if the method introduces a virtual function.
	offset_in_vtable: u32,
	name:             [^]u8,
	pad:              u8,
}

Pdb_Base_Class_Type :: struct {
	kind:       Pdb_Class_Kind,
	attributes: Pdb_Field_Attributes,
	index:      u32,
	offset:     u64,
	pad:        u8,
}

Pdb_Virtual_Base_Class_Type :: struct {
	attributes:               Pdb_Field_Attributes,
	direct_base:              u32,
	base_pointer:             u32,
	base_pointer_offset:      u64,
	base_offset_from_vbtable: u64,
}

Pdb_Field_List_Type :: struct {
	// Elements are ^Pdb_Type. None of them is a field list.
	members: ^util.Pointer_Vector,
}

Pdb_Simple_Type :: struct {
	size: u32,
	name: cstring,
}

// Mirrors SPDBOptions.
Pdb_Options :: struct {
	symbol_server:     cstring,
	symbol_store_path: cstring,
	extract:           c.bool,
}

// Mirrors SPDBDownloaderOpt.
Pdb_Downloader_Options :: struct {
	// Several servers are separated by semicolons.
	symbol_server:     cstring,
	dbg_file:          cstring,
	guid:              cstring,
	symbol_store_path: cstring,
	extract:           c.bool,
}

#assert(size_of(Pdb_Section_Offset) == 8)
#assert(size_of(Pdb_Super_Block) == 56)
#assert(size_of(Pdb_Info_Stream) == 28)
#assert(size_of(Pdb_Dbi_Header) == 64)
#assert(offset_of(Pdb_Dbi_Header, sym_record_stream) == 20)
#assert(offset_of(Pdb_Dbi_Header, machine) == 58)
#assert(size_of(Pdb_Dbi_Debug_Header) == 22)
#assert(size_of(Pdb_Section_Contribution) == 28)
#assert(size_of(Pdb_Omap_Entry) == 8)
#assert(size_of(Pdb_Section_Header) == 40)
#assert(size_of(Pdb_Tpi_Header) == 56)
#assert(size_of(Pdb_Property) == 2)
#assert(size_of(Pdb_Field_Attributes) == 2)
#assert(size_of(Pdb_Modifier) == 2)
#assert(size_of(Pdb_Pointer_Attributes) == 4)
#assert(size_of(Pdb_Function_Attributes) == 8)
#assert(size_of(Pdb_Variant) == 16)
#assert(offset_of(Pdb_Variant, value) == 8)
#assert(size_of(Pdb_Procedure_Type) == 24)
#assert(offset_of(Pdb_Procedure_Type, arglist) == 16)
#assert(size_of(Pdb_Member_Function_Type) == 36)
#assert(offset_of(Pdb_Member_Function_Type, arglist) == 24)
#assert(size_of(Pdb_Modifier_Type) == 8)
#assert(size_of(Pdb_Pointer_Type) == 16)
#assert(size_of(Pdb_Bitfield_Type) == 8)
#assert(size_of(Pdb_Label_Type) == 4)
#assert(size_of(Pdb_Vfunc_Table_Type) == 8)
#assert(size_of(Pdb_Method_List_Member) == 12)
#assert(size_of(Pdb_Index_Type) == 8)
#assert(size_of(Pdb_Base_Class_Type) == 32)
#assert(offset_of(Pdb_Base_Class_Type, offset) == 16)
#assert(size_of(Pdb_Virtual_Base_Class_Type) == 32)
#assert(offset_of(Pdb_Virtual_Base_Class_Type, base_pointer_offset) == 16)

when size_of(rawptr) == 8 {
	#assert(size_of(Pdb_Stream) == 24)
	#assert(offset_of(Pdb_Stream, data) == 16)
	#assert(size_of(Pdb_Stream_Directory) == 24)
	#assert(size_of(Pdb_Dbi_Stream) == 104)
	#assert(offset_of(Pdb_Dbi_Stream, modules) == 72)
	#assert(offset_of(Pdb_Dbi_Stream, debug_header) == 80)
	#assert(size_of(Pdb_Dbi_Module) == 80)
	#assert(offset_of(Pdb_Dbi_Module, symbols_size) == 36)
	#assert(offset_of(Pdb_Dbi_Module, module_name) == 64)
	#assert(size_of(Pdb_Module_Info) == 24)
	#assert(offset_of(Pdb_Module_Info, stream_index) == 12)
	#assert(size_of(Pdb_Global_Symbols) == 8)
	#assert(size_of(Pdb_Omap_Stream) == 16)
	#assert(size_of(Pdb_Pe_Stream) == 8)
	#assert(size_of(Pdb) == 104)
	#assert(offset_of(Pdb, pe) == 72)
	#assert(offset_of(Pdb, lfh_key_offset) == 96)
	#assert(size_of(Pdb_Symbol) == 24)
	#assert(offset_of(Pdb_Symbol, raw_kind) == 4)
	#assert(offset_of(Pdb_Symbol, kind) == 8)
	#assert(size_of(Pdb_Data_Symbol) == 24)
	#assert(offset_of(Pdb_Data_Symbol, type_index) == 4)
	#assert(offset_of(Pdb_Data_Symbol, name) == 16)
	#assert(size_of(Pdb_Public_Symbol) == 24)
	#assert(offset_of(Pdb_Public_Symbol, offset) == 4)
	#assert(offset_of(Pdb_Public_Symbol, name) == 16)
	#assert(size_of(Pdb_Tpi_Stream) == 80)
	#assert(offset_of(Pdb_Tpi_Stream, types) == 56)
	#assert(offset_of(Pdb_Tpi_Stream, print_type) == 72)
	#assert(size_of(Pdb_Type) == 56)
	#assert(offset_of(Pdb_Type, index) == 24)
	#assert(offset_of(Pdb_Type, leaf) == 28)
	#assert(offset_of(Pdb_Type, length) == 30)
	#assert(offset_of(Pdb_Type, kind) == 32)
	#assert(offset_of(Pdb_Type, data) == 40)
	#assert(offset_of(Pdb_Type, parsed) == 48)
	#assert(size_of(Pdb_Arglist_Type) == 24)
	#assert(size_of(Pdb_Array_Type) == 80)
	#assert(offset_of(Pdb_Array_Type, dimensions) == 16)
	#assert(size_of(Pdb_Class_Type) == 56)
	#assert(offset_of(Pdb_Class_Type, property) == 8)
	#assert(offset_of(Pdb_Class_Type, size) == 24)
	#assert(offset_of(Pdb_Class_Type, mangled_name) == 40)
	#assert(size_of(Pdb_Union_Type) == 40)
	#assert(offset_of(Pdb_Union_Type, name) == 16)
	#assert(size_of(Pdb_Vtable_Shape_Type) == 72)
	#assert(size_of(Pdb_Vftable_Type) == 72)
	#assert(offset_of(Pdb_Vftable_Type, method_names) == 16)
	#assert(size_of(Pdb_Enum_Type) == 40)
	#assert(size_of(Pdb_Enumerate_Type) == 40)
	#assert(offset_of(Pdb_Enumerate_Type, name) == 24)
	#assert(size_of(Pdb_Nested_Type) == 16)
	#assert(size_of(Pdb_Method_Type) == 24)
	#assert(size_of(Pdb_Method_List_Type) == 56)
	#assert(size_of(Pdb_Member_Type) == 32)
	#assert(size_of(Pdb_Static_Member_Type) == 24)
	#assert(size_of(Pdb_One_Method_Type) == 32)
	#assert(offset_of(Pdb_One_Method_Type, name) == 16)
	#assert(size_of(Pdb_Field_List_Type) == 8)
	#assert(size_of(Pdb_Simple_Type) == 16)
	#assert(size_of(Pdb_Options) == 24)
	#assert(size_of(Pdb_Downloader_Options) == 40)
}
