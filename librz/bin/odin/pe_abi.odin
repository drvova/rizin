// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2022. The YARA Authors. All Rights Reserved.
// SPDX-FileCopyrightText: 2022 wingdeans <wingdeans@protonmail.com>
// SPDX-FileCopyrightText: 2024 Roee Toledano <roeetoledano10@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import hash "rz:hash/odin"
import util "rz:util/odin"

// This file mirrors pe.h, pe_specs.h and dotnet.h in librz/bin/format/pe, whose
// layouts test_pe_layout.c checks. The code for minidumps, which is C, accesses the
// members of the object directly.
//
// C compiles its files twice, for PE32 and PE32+. Here types and procedures have
// a parameter $A instead, the unsigned integer for an address: u32 or u64. The
// exported procedures for both classes are in pe.odin.

// The structures of the format are copied from the file without a conversion.
#assert(ODIN_ENDIAN == .Little)

PE_DOS_SIGNATURE :: 0x5a4d
PE_NT_SIGNATURE :: 0x4550
// Of the Phar Lap TNT DOS extender.
PE_PHAR_LAP_SIGNATURE :: 0x4c50

PE_NAME_LENGTH :: 256
PE_SHORT_NAME_LENGTH :: 8
// Of a record in the COFF symbol table.
PE_SYMBOL_SIZE :: 18
// Limits for malformed files, Windows uses three levels.
PE_MAX_RESOURCES :: 2056
PE_MAX_RESOURCE_DEPTH :: 32

Pe_Dos_Header :: struct {
	e_magic:    u16,
	e_cblp:     u16,
	e_cp:       u16,
	e_crlc:     u16,
	e_cparhdr:  u16,
	e_minalloc: u16,
	e_maxalloc: u16,
	e_ss:       u16,
	e_sp:       u16,
	e_csum:     u16,
	e_ip:       u16,
	e_cs:       u16,
	e_lfarlc:   u16,
	e_ovno:     u16,
	e_res:      [4]u16,
	e_oemid:    u16,
	e_oeminfo:  u16,
	e_res2:     [10]u16,
	// Offset of the NT headers.
	e_lfanew:   u32,
}

PE_MACHINE_ALPHA :: 0x0184
PE_MACHINE_ALPHA64 :: 0x0284
PE_MACHINE_AM33 :: 0x01d3
PE_MACHINE_AMD64 :: 0x8664
PE_MACHINE_ARM :: 0x01c0
PE_MACHINE_ARMNT :: 0x01c4
PE_MACHINE_ARM64 :: 0xaa64
PE_MACHINE_CEE :: 0xc0ee
PE_MACHINE_CEF :: 0x0cef
PE_MACHINE_EBC :: 0x0ebc
PE_MACHINE_I386 :: 0x014c
PE_MACHINE_IA64 :: 0x0200
PE_MACHINE_LOONGARCH32 :: 0x6232
PE_MACHINE_LOONGARCH64 :: 0x6234
PE_MACHINE_M32R :: 0x9041
PE_MACHINE_M68K :: 0x0268
PE_MACHINE_MIPS16 :: 0x0266
PE_MACHINE_MIPSFPU :: 0x0366
PE_MACHINE_MIPSFPU16 :: 0x0466
PE_MACHINE_POWERPC :: 0x01f0
PE_MACHINE_POWERPCFP :: 0x01f1
PE_MACHINE_POWERPCBE :: 0x01f2
PE_MACHINE_R10000 :: 0x0168
PE_MACHINE_R3000 :: 0x0162
PE_MACHINE_R4000 :: 0x0166
PE_MACHINE_SH3 :: 0x01a2
PE_MACHINE_SH3DSP :: 0x01a3
PE_MACHINE_SH3E :: 0x01a4
PE_MACHINE_SH4 :: 0x01a6
PE_MACHINE_SH5 :: 0x01a8
PE_MACHINE_THUMB :: 0x01c2
PE_MACHINE_TRICORE :: 0x0520
PE_MACHINE_WCEMIPSV2 :: 0x0169
PE_MACHINE_RISCV32 :: 0x5032
PE_MACHINE_RISCV64 :: 0x5064
PE_MACHINE_RISCV128 :: 0x5128

PE_FILE_RELOCS_STRIPPED :: 0x0001
PE_FILE_LINE_NUMS_STRIPPED :: 0x0004
PE_FILE_LOCAL_SYMS_STRIPPED :: 0x0008
PE_FILE_DEBUG_STRIPPED :: 0x0200
PE_FILE_DLL :: 0x2000
PE_FILE_BYTES_REVERSED_HI :: 0x8000

Pe_File_Header :: struct {
	machine:                 u16,
	number_of_sections:      u16,
	time_date_stamp:         u32,
	pointer_to_symbol_table: u32,
	number_of_symbols:       u32,
	size_of_optional_header: u16,
	characteristics:         u16,
}

Pe_Directory :: enum c.int {
	Export,
	Import,
	Resource,
	Exception,
	Security,
	Base_Reloc,
	Debug,
	Architecture,
	Global_Pointer,
	Tls,
	Load_Config,
	Bound_Import,
	Iat,
	Delay_Import,
	Com_Descriptor,
	Reserved,
}

Pe_Data_Directory :: struct {
	virtual_address: u32,
	size:            u32,
}

Pe_Data_Directories :: [Pe_Directory]Pe_Data_Directory

PE_DLL_HIGH_ENTROPY_VA :: 0x0020
PE_DLL_DYNAMIC_BASE :: 0x0040
PE_DLL_FORCE_INTEGRITY :: 0x0080
PE_DLL_NX_COMPAT :: 0x0100
PE_DLL_NO_ISOLATION :: 0x0200
PE_DLL_NO_SEH :: 0x0400
PE_DLL_NO_BIND :: 0x0800
PE_DLL_APPCONTAINER :: 0x1000
PE_DLL_WDM_DRIVER :: 0x2000
PE_DLL_GUARD_CF :: 0x4000
PE_DLL_TERMINAL_SERVER_AWARE :: 0x8000

Pe_Optional_Header :: struct($A: typeid) {
	magic:                          u16,
	major_linker_version:           u8,
	minor_linker_version:           u8,
	size_of_code:                   u32,
	size_of_initialized_data:       u32,
	size_of_uninitialized_data:     u32,
	address_of_entry_point:         u32,
	base_of_code:                   u32,
	// Only PE32 has this member.
	base_of_data:                   [(8 - size_of(A)) / 4]u32,
	image_base:                     A,
	section_alignment:              u32,
	file_alignment:                 u32,
	major_operating_system_version: u16,
	minor_operating_system_version: u16,
	major_image_version:            u16,
	minor_image_version:            u16,
	major_subsystem_version:        u16,
	minor_subsystem_version:        u16,
	win32_version_value:            u32,
	size_of_image:                  u32,
	size_of_headers:                u32,
	check_sum:                      u32,
	subsystem:                      u16,
	dll_characteristics:            u16,
	size_of_stack_reserve:          A,
	size_of_stack_commit:           A,
	size_of_heap_reserve:           A,
	size_of_heap_commit:            A,
	loader_flags:                   u32,
	number_of_rva_and_sizes:        u32,
	data_directory:                 Pe_Data_Directories,
}

Pe_Nt_Headers :: struct($A: typeid) {
	signature:       u32,
	file_header:     Pe_File_Header,
	optional_header: Pe_Optional_Header(A),
}

PE_SECTION_READ :: 0x40000000
PE_SECTION_WRITE :: 0x80000000
PE_SECTION_EXECUTE :: 0x20000000
PE_SECTION_SHARED :: 0x10000000
PE_SECTION_ALIGN_MASK :: 0x00f00000

Pe_Section_Header :: struct {
	name:                    [PE_SHORT_NAME_LENGTH]u8,
	virtual_size:            u32,
	virtual_address:         u32,
	size_of_raw_data:        u32,
	pointer_to_raw_data:     u32,
	pointer_to_relocations:  u32,
	pointer_to_line_numbers: u32,
	number_of_relocations:   u16,
	number_of_line_numbers:  u16,
	characteristics:         u32,
}

Pe_Export_Directory :: struct {
	characteristics:       u32,
	time_date_stamp:       u32,
	major_version:         u16,
	minor_version:         u16,
	name:                  u32,
	base:                  u32,
	number_of_functions:   u32,
	number_of_names:       u32,
	address_of_functions:  u32,
	address_of_names:      u32,
	address_of_ordinals:   u32,
}

Pe_Import_Directory :: struct {
	// RVA of the import lookup table, OriginalFirstThunk.
	characteristics: u32,
	time_date_stamp: u32,
	forwarder_chain: u32,
	name:            u32,
	first_thunk:     u32,
}

Pe_Delay_Import_Directory :: struct {
	// The addresses are relative to the image if this is not 0.
	attributes:                 u32,
	name:                       u32,
	module_plugin:              u32,
	delay_import_address_table: u32,
	delay_import_name_table:    u32,
	bound_delay_import_table:   u32,
	unload_delay_import_table:  u32,
	time_stamp:                 u32,
}

Pe_Tls_Directory :: struct($A: typeid) {
	start_address_of_raw_data: A,
	end_address_of_raw_data:   A,
	address_of_index:          A,
	address_of_callbacks:      A,
	size_of_zero_fill:         u32,
	characteristics:           u32,
}

Pe_Code_Integrity :: struct {
	flags:          u16,
	catalog:        u16,
	catalog_offset: u32,
	reserved:       u32,
}

// Mirrors Pe32_image_load_config_directory and Pe64_image_load_config_directory.
Pe_Load_Config_Directory :: struct($A: typeid) {
	size:                                           u32,
	time_date_stamp:                                u32,
	major_version:                                  u16,
	minor_version:                                  u16,
	global_flags_clear:                             u32,
	global_flags_set:                               u32,
	critical_section_default_timeout:               u32,
	decommit_free_block_threshold:                  A,
	decommit_total_free_threshold:                  A,
	lock_prefix_table:                              A,
	maximum_allocation_size:                        A,
	virtual_memory_threshold:                       A,
	process_affinity_mask:                          A,
	process_heap_flags:                             u32,
	csd_version:                                    u16,
	dependent_load_flags:                           u16,
	edit_list:                                      A,
	security_cookie:                                A,
	se_handler_table:                               A,
	se_handler_count:                               A,
	guard_cf_check_function:                        A,
	guard_cf_check_dispatch:                        A,
	guard_cf_function_table:                        A,
	guard_cf_function_count:                        A,
	guard_flags:                                    u32,
	code_integrity:                                 Pe_Code_Integrity,
	guard_address_taken_iat_entry_table:            A,
	guard_address_taken_iat_entry_count:            A,
	guard_long_jump_target_table:                   A,
	guard_long_jump_target_count:                   A,
	dynamic_value_reloc_table:                      A,
	chpe_metadata_pointer:                          A,
	guard_rf_failure_routine:                       A,
	guard_rf_failure_routine_function_pointer:      A,
	dynamic_value_reloc_table_offset:               u32,
	dynamic_value_reloc_table_section:              u16,
	reserved2:                                      u16,
	guard_rf_verify_stack_pointer_function_pointer: A,
	hot_patch_table_offset:                         u32,
	reserved3:                                      u32,
	enclave_configuration_pointer:                  A,
	volatile_metadata_pointer:                      A,
	guard_eh_continuation_table:                    A,
	guard_eh_continuation_count:                    A,
	guard_xfg_check_function_pointer:               A,
	guard_xfg_dispatch_function_pointer:            A,
	guard_xfg_table_dispatch_function_pointer:      A,
	cast_guard_os_determined_failure_mode:          A,
}

PE_CERTIFICATE_PKCS_SIGNED_DATA :: 0x0002

Pe_Certificate :: struct {
	length:           u32,
	revision:         u16,
	certificate_type: u16,
	// length - 6 bytes.
	certificate:      [^]u8,
}

Pe_Security_Directory :: struct {
	length:       u32,
	certificates: [^]^Pe_Certificate,
}

PE_DEBUG_TYPE_CODEVIEW :: 2

Pe_Debug_Directory_Entry :: struct {
	characteristics:     u32,
	time_date_stamp:     u32,
	major_version:       u16,
	minor_version:       u16,
	type:                u32,
	size_of_data:        u32,
	address_of_raw_data: u32,
	pointer_to_raw_data: u32,
}

Pe_Rich_Entry :: struct {
	product_id:   u16,
	min_version:  u16,
	times_used:   u32,
	product_name: cstring,
}

Pe_Resource_Directory :: struct {
	characteristics:         u32,
	time_date_stamp:         u32,
	major_version:           u16,
	minor_version:           u16,
	number_of_named_entries: u16,
	number_of_id_entries:    u16,
}

// The highest bit of the name is set if it is the offset of a string, that of
// the offset if it belongs to another directory.
Pe_Resource_Directory_Entry :: struct {
	name:           u32,
	offset_to_data: u32,
}

Pe_Resource_Data_Entry :: struct {
	offset_to_data: u32,
	size:           u32,
	code_page:      u32,
	reserved:       u32,
}

Pe_Resource :: struct {
	timestr:  cstring,
	type:     cstring,
	language: cstring,
	name:     cstring,
	data:     ^Pe_Resource_Data_Entry,
}

Pe_Reloc_Block :: struct {
	page_rva:   u32,
	block_size: u32,
}

// The type is in the highest 4 bits of the value, the offset in the others.
Pe_Reloc :: struct {
	raw_value: u16,
	page_rva:  u32,
}

PE_RELOC_ABSOLUTE :: 0

Pe_Address :: struct {
	vaddr: u64,
	paddr: u64,
	haddr: u64,
}

// The arrays of the following types end with an element whose last is not 0.

Pe_Section :: struct {
	name:  [PE_SHORT_NAME_LENGTH * 3]u8,
	size:  u64,
	vsize: u64,
	vaddr: u64,
	paddr: u64,
	flags: u64,
	perm:  u64,
	last:  c.int,
}

Pe_Name :: [PE_NAME_LENGTH + 1]u8

Pe_Import :: struct {
	name:    Pe_Name,
	libname: Pe_Name,
	vaddr:   u64,
	paddr:   u64,
	hint:    u64,
	ordinal: u64,
	last:    c.int,
}

Pe_Export :: struct {
	name:      Pe_Name,
	libname:   Pe_Name,
	// "NONE" if the function is in this file.
	forwarder: Pe_Name,
	vaddr:     u64,
	paddr:     u64,
	ordinal:   u64,
	last:      c.int,
}

PE_GUID_LENGTH :: 41
PE_DEBUG_FILE_NAME_LENGTH :: 255

Pe_Debug_Info :: struct {
	guid:      [PE_GUID_LENGTH]u8,
	file_name: [PE_DEBUG_FILE_NAME_LENGTH]u8,
}

// Mirrors Pe_image_clr_header.
Pe_Clr_Header :: struct {
	header_size:                        u32,
	major_runtime_version:              u16,
	minor_runtime_version:              u16,
	metadata_directory_address:         u32,
	metadata_directory_size:            u32,
	flags:                              u32,
	entry_point_token:                  u32,
	resources_directory_address:        u32,
	resources_directory_size:           u32,
	strong_name_signature_address:      u32,
	strong_name_signature_size:         u32,
	code_manager_table_address:         u32,
	code_manager_table_size:            u32,
	vtable_fixups_address:              u32,
	vtable_fixups_size:                 u32,
	export_address_table_jumps_address: u32,
	export_address_table_jumps_size:    u32,
	managed_native_header_address:      u32,
	managed_native_header_size:         u32,
}

// Mirrors Pe_image_metadata_header. It is not a copy of the bytes in the file.
Pe_Metadata_Header :: struct {
	signature:             u64,
	major_version:         u16,
	minor_version:         u16,
	reserved:              u32,
	version_string_length: u32,
	version_string:        cstring,
	flags:                 u16,
	number_of_streams:     u16,
}

Pe_Metadata_Stream :: struct {
	offset: u32,
	size:   u32,
	name:   cstring,
}

Pe_Metadata_Tilde_Header :: struct {
	reserved1:     u32,
	major_version: u8,
	minor_version: u8,
	heap_sizes:    u8,
	reserved2:     u8,
	// One bit per table.
	valid:         u64,
	sorted:        u64,
}

Pe_Method_Def :: struct {
	rva:        u32,
	impl_flags: u16,
	flags:      u16,
	name:       u32,
	signature:  u32,
	param_list: u32,
}

Pe_Type_Def :: struct {
	flags:       u32,
	name:        u32,
	namespace:   u32,
	extends:     u32,
	field_list:  u32,
	method_list: u32,
}

Pe_Manifest_Resource :: struct {
	offset:         u32,
	flags:          u32,
	name:           u32,
	implementation: u32,
}

// Mirrors Pe_image_clr, the information about .NET.
Pe_Clr :: struct {
	header:             ^Pe_Clr_Header,
	metadata_header:    ^Pe_Metadata_Header,
	// Of ^Pe_Metadata_Stream, owned like the vectors and lists below.
	streams:            ^util.List,

	// Borrowed from the list of streams.
	tilde_stream:       ^Pe_Metadata_Stream,
	strings_stream:     ^Pe_Metadata_Stream,
	blob_stream:        ^Pe_Metadata_Stream,
	us_stream:          ^Pe_Metadata_Stream,

	tilde:              ^Pe_Metadata_Tilde_Header,
	strings:            ^util.Buffer,
	us:                 ^util.Buffer,
	// Of ^Pe_Method_Def.
	method_defs:        ^util.Pointer_Vector,
	// Of ^Pe_Type_Def.
	type_defs:          ^util.List,
	// Of ^Pe_Manifest_Resource.
	manifest_resources: ^util.Pointer_Vector,
}

// Mirrors struct Pe32_rz_bin_pe_obj_t and struct Pe64_rz_bin_pe_obj_t.
Pe_Object :: struct($A: typeid) {
	dos_header:                    ^Pe_Dos_Header,
	nt_headers:                    ^Pe_Nt_Headers(A),
	// Both are parts of nt_headers.
	optional_header:               ^Pe_Optional_Header(A),
	data_directory:                ^Pe_Data_Directories,
	// Can have fewer elements than the file header claims, see num_sections.
	section_header:                [^]Pe_Section_Header,
	export_directory:              ^Pe_Export_Directory,
	import_directory:              [^]Pe_Import_Directory,
	tls_directory:                 ^Pe_Tls_Directory(A),
	resource_directory:            ^Pe_Resource_Directory,
	delay_import_directory:        [^]Pe_Delay_Import_Directory,
	security_directory:            ^Pe_Security_Directory,
	// Nil if this is not a .NET file.
	clr:                           ^Pe_Clr,
	// num_sections elements and one for the end. rz_bin_pe_check_sections() can
	// add another one which num_sections does not count.
	sections:                      [^]Pe_Section,
	rich_header_offset:            u64,
	nt_header_offset:              u64,
	section_header_offset:         u64,
	import_directory_offset:       u64,
	export_directory_offset:       u64,
	resource_directory_offset:     u64,
	delay_import_directory_offset: u64,
	import_directory_size:         c.int,
	size:                          u64,
	num_sections:                  c.int,
	verbose:                       c.bool,
	big_endian:                    c.int,
	// Of ^Pe_Rich_Entry.
	rich_entries:                  ^util.List,
	// Of ^Pe_Resource.
	resources:                     ^util.List,
	// Of Pe_Reloc. Nil if there are none.
	relocs:                        ^util.Vector,
	file:                          cstring,
	b:                             ^util.Buffer,
	kv:                            ^util.Sdb,
	cms:                           ^util.Pkcs7_Cms,
	spcinfo:                       ^util.Spc_Indirect_Data_Content,
	authentihash:                  cstring,
	is_authhash_valid:             c.bool,
	is_signed:                     c.bool,
	hash:                          ^hash.Hash,
}

// The exception directory of x64.

PE_UNWIND_EXCEPTION_HANDLER :: 1
PE_UNWIND_TERMINATION_HANDLER :: 2
PE_UNWIND_CHAIN_INFO :: 4

Pe_Runtime_Function :: struct {
	begin_address:       u32,
	end_address:         u32,
	// Or that of another function if the lowest bit is set.
	unwind_info_address: u32,
}

// Codes of two bytes follow, then the handler or a chained function.
Pe_Unwind_Info :: struct {
	using _:        bit_field u8 {
		version: u8 | 3,
		flags:   u8 | 5,
	},
	size_of_prolog: u8,
	count_of_codes: u8,
	using _:        bit_field u8 {
		frame_register: u8 | 4,
		frame_offset:   u8 | 4,
	},
}

Pe_Scope_Record :: struct {
	begin_address:   u32,
	end_address:     u32,
	handler_address: u32,
	jump_target:     u32,
}

#assert(size_of(Pe_Dos_Header) == 64)
#assert(offset_of(Pe_Dos_Header, e_lfanew) == 60)
#assert(size_of(Pe_File_Header) == 20)
#assert(size_of(Pe_Data_Directories) == 16 * 8)
#assert(size_of(Pe_Optional_Header(u32)) == 224)
#assert(offset_of(Pe_Optional_Header(u32), image_base) == 28)
#assert(offset_of(Pe_Optional_Header(u32), check_sum) == 64)
#assert(offset_of(Pe_Optional_Header(u32), data_directory) == 96)
#assert(size_of(Pe_Optional_Header(u64)) == 240)
#assert(offset_of(Pe_Optional_Header(u64), image_base) == 24)
#assert(offset_of(Pe_Optional_Header(u64), check_sum) == 64)
#assert(offset_of(Pe_Optional_Header(u64), data_directory) == 112)
#assert(size_of(Pe_Nt_Headers(u32)) == 248)
#assert(size_of(Pe_Nt_Headers(u64)) == 264)
#assert(size_of(Pe_Section_Header) == 40)
#assert(size_of(Pe_Export_Directory) == 40)
#assert(size_of(Pe_Import_Directory) == 20)
#assert(size_of(Pe_Delay_Import_Directory) == 32)
#assert(size_of(Pe_Tls_Directory(u32)) == 24)
#assert(size_of(Pe_Tls_Directory(u64)) == 40)
#assert(offset_of(Pe_Load_Config_Directory(u32), security_cookie) == 60)
#assert(offset_of(Pe_Load_Config_Directory(u64), security_cookie) == 88)
#assert(size_of(Pe_Load_Config_Directory(u32)) == 188)
#assert(size_of(Pe_Load_Config_Directory(u64)) == 312)
#assert(size_of(Pe_Debug_Directory_Entry) == 28)
#assert(size_of(Pe_Resource_Directory) == 16)
#assert(size_of(Pe_Resource_Directory_Entry) == 8)
#assert(size_of(Pe_Resource_Data_Entry) == 16)
#assert(size_of(Pe_Reloc_Block) == 8)
#assert(size_of(Pe_Reloc) == 8)
#assert(size_of(Pe_Address) == 24)
#assert(size_of(Pe_Section) == 80)
#assert(offset_of(Pe_Section, size) == 24)
#assert(offset_of(Pe_Section, last) == 72)
#assert(size_of(Pe_Import) == 560)
#assert(offset_of(Pe_Import, vaddr) == 520)
#assert(offset_of(Pe_Import, last) == 552)
#assert(size_of(Pe_Export) == 808)
#assert(offset_of(Pe_Export, forwarder) == 514)
#assert(offset_of(Pe_Export, vaddr) == 776)
#assert(size_of(Pe_Debug_Info) == 296)
#assert(size_of(Pe_Clr_Header) == 72)
#assert(size_of(Pe_Metadata_Tilde_Header) == 24)
#assert(size_of(Pe_Method_Def) == 20)
#assert(size_of(Pe_Type_Def) == 24)
#assert(size_of(Pe_Manifest_Resource) == 16)
#assert(size_of(Pe_Runtime_Function) == 12)
#assert(size_of(Pe_Unwind_Info) == 4)
#assert(size_of(Pe_Scope_Record) == 16)

when size_of(rawptr) == 8 {
	#assert(size_of(Pe_Certificate) == 16)
	#assert(size_of(Pe_Security_Directory) == 16)
	#assert(size_of(Pe_Rich_Entry) == 16)
	#assert(size_of(Pe_Resource) == 40)
	#assert(size_of(Pe_Metadata_Header) == 40)
	#assert(size_of(Pe_Metadata_Stream) == 16)
	#assert(size_of(Pe_Clr) == 104)
	#assert(offset_of(Pe_Clr, method_defs) == 80)
	#assert(size_of(Pe_Object(u32)) == 280)
	#assert(size_of(Pe_Object(u64)) == 280)
	#assert(offset_of(Pe_Object(u64), sections) == 96)
	#assert(offset_of(Pe_Object(u64), rich_header_offset) == 104)
	#assert(offset_of(Pe_Object(u64), size) == 168)
	#assert(offset_of(Pe_Object(u64), big_endian) == 184)
	#assert(offset_of(Pe_Object(u64), b) == 224)
	#assert(offset_of(Pe_Object(u64), kv) == 232)
	#assert(offset_of(Pe_Object(u64), hash) == 272)
}
