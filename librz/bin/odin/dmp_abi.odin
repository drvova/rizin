// SPDX-FileCopyrightText: 2020 abcSup <zifan.tan@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The records of a crash dump of the 64 bit Windows kernel as they are in the file, and the
// object which the debugger reads. test_bin_layout.c checks the C side of the layouts.
package rz_bin

import "core:c"
import util "rz:util/odin"

DMP_MAGIC :: "PAGEDU64"
DMP_BITMAP_MAGIC :: "SDMPDUMP"
DMP_BITMAP_FULL_MAGIC :: "FDMPDUMP"
// The start of unused parts of the header.
DMP_UNUSED_MAGIC :: "PAGE"

DMP_PAGE_SIZE :: 0x1000

DMP_TYPE_FULL :: 1
DMP_TYPE_TRIAGE :: 4
DMP_TYPE_BITMAP_FULL :: 5
DMP_TYPE_BITMAP_KERNEL :: 6

DMP_MACHINE_ARM64 :: 0xaa64

Dmp_Memory_Run :: struct {
	base_page:  u64,
	page_count: u64,
}

DMP_MEMORY_BLOCK_SIZE :: 700
DMP_MAX_MEMORY_RUNS :: (DMP_MEMORY_BLOCK_SIZE - 16) / size_of(Dmp_Memory_Run)

Dmp_Memory_Block :: struct {
	number_of_runs:  u32,
	padding:         u32,
	number_of_pages: u64,
	runs:            [DMP_MAX_MEMORY_RUNS]Dmp_Memory_Run,
	rest:            [DMP_MEMORY_BLOCK_SIZE - 16 - DMP_MAX_MEMORY_RUNS * size_of(Dmp_Memory_Run)]u8,
}

DMP_CONTEXT_SIZE :: 3000

// Mirrors dmp64_header, which has the size of two pages.
Dmp_Header :: struct {
	signature:              [4]u8,
	valid_dump:             [4]u8,
	major_version:          u32,
	minor_version:          u32,
	directory_table_base:   u64,
	pfn_data_base:          u64,
	ps_loaded_module_list:  u64,
	ps_active_process_head: u64,
	machine_image_type:     u32,
	number_processors:      u32,
	bugcheck_code:          u32,
	padding_1:              u32,
	bugcheck_parameter_1:   u64,
	bugcheck_parameter_2:   u64,
	bugcheck_parameter_3:   u64,
	bugcheck_parameter_4:   u64,
	version_user:           [32]u8,
	kd_debugger_data_block: u64,
	physical_memory_block:  Dmp_Memory_Block,
	context_record:         [DMP_CONTEXT_SIZE]u8,
	exception:              [152]u8,
	dump_type:              u32,
	padding_2:              u32,
	required_dump_space:    u64,
	system_time:            u64,
	comment:                [128]u8,
	system_up_time:         u64,
	mini_dump_fields:       u32,
	secondary_data_state:   u32,
	product_type:           u32,
	suite_mask:             u32,
	writer_status:          u32,
	unused_1:               u8,
	kd_secondary_version:   u8,
	unused_2:               [2]u8,
	reserved:               [4016]u8,
}

// Mirrors dmp_bmp_header, the bitmap follows. A bit is set if the page is in the file.
Dmp_Bitmap_Header :: struct {
	signature:           [8]u8,
	padding:             [24]u8,
	first_page:          u64,
	total_present_pages: u64,
	// The number of bits.
	pages:               u64,
}

// Mirrors dmp64_triage.
Dmp_Triage :: struct {
	service_pack_build: u32,
	size_of_dump: u32,
	valid_offset: u32,
	context_offset: u32,
	exception_offset: u32,
	mm_offset: u32,
	unloaded_drivers_offset: u32,
	prcb_offset: u32,
	process_offset: u32,
	thread_offset: u32,
	call_stack_offset: u32,
	size_of_call_stack: u32,
	driver_list_offset: u32,
	driver_count: u32,
	string_pool_offset: u32,
	string_pool_size: u32,
	broken_driver_offset: u32,
	triage_options: u32,
	top_of_stack: u64,
	bstore_offset: u32,
	size_of_bstore: u32,
	limit_of_bstore: u64,
	data_page_address: u64,
	data_page_offset: u32,
	data_page_size: u32,
	debugger_data_offset: u32,
	debugger_data_size: u32,
	data_blocks_offset: u32,
	data_blocks_count: u32,
}

// Mirrors dmp64_triage_datablock.
Dmp_Data_Block :: struct {
	virtual_address: u64,
	offset:          u32,
	size:            u32,
}

// Mirrors dmp_driver_entry64, an entry of the list of drivers in a triage dump.
Dmp_Driver_Entry :: struct {
	driver_name_offset: u32,
	padding_1:          u32,
	links:              [2]u64,
	undefined_1:        [3]u64,
	debug_info:         u64,
	dll_base:           u64,
	entry_point:        u64,
	size_of_image:      u32,
	padding_2:          u32,
	names:              [4]u64,
	flags:              u32,
	load_count:         u16,
	undefined_2:        u16,
	undefined_3:        u64,
	check_sum:          u32,
	padding_3:          u32,
	time_date_stamp:    u32,
	padding_4:          u32,
}

// Mirrors dmp_page_desc, a range of pages which follow each other in the file too.
Dmp_Pages :: struct {
	start:       u64,
	file_offset: u64,
	size:        u64,
}

// Mirrors dmp_driver_desc.
Dmp_Driver :: struct {
	// Owned.
	file:      cstring,
	size:      u32,
	timestamp: u32,
	base:      u64,
}

// Mirrors struct rz_bin_dmp64_obj_t.
Dmp_Object :: struct {
	// Owned, nil if the type of the dump does not have them.
	header:               ^Dmp_Header,
	bitmap_header:        ^Dmp_Bitmap_Header,
	triage:               ^Dmp_Triage,
	// Always nil, only there for the layout.
	runs:                 rawptr,
	bitmap:               [^]u8,
	directory_table_base: u64,
	pages:                ^util.List, // Dmp_Pages
	data_blocks:          ^util.List, // Dmp_Data_Block
	drivers:              ^util.List, // Dmp_Driver
	b:                    ^util.Buffer,
	size:                 c.int,
	kv:                   ^util.Sdb,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Dmp_Header, bugcheck_parameter_1) == 0x40)
	#assert(offset_of(Dmp_Header, kd_debugger_data_block) == 0x80)
	#assert(offset_of(Dmp_Header, physical_memory_block) == 0x88)
	#assert(offset_of(Dmp_Header, context_record) == 0x348)
	#assert(offset_of(Dmp_Header, exception) == 0xf00)
	#assert(offset_of(Dmp_Header, dump_type) == 0xf98)
	#assert(offset_of(Dmp_Header, system_up_time) == 0x1030)
	#assert(size_of(Dmp_Header) == 0x2000)
	#assert(size_of(Dmp_Bitmap_Header) == 0x38)
	#assert(offset_of(Dmp_Triage, top_of_stack) == 72)
	#assert(offset_of(Dmp_Triage, data_page_address) == 96)
	#assert(size_of(Dmp_Triage) == 128)
	#assert(size_of(Dmp_Data_Block) == 16)
	#assert(offset_of(Dmp_Driver_Entry, dll_base) == 56)
	#assert(offset_of(Dmp_Driver_Entry, size_of_image) == 72)
	#assert(offset_of(Dmp_Driver_Entry, time_date_stamp) == 136)
	#assert(size_of(Dmp_Driver_Entry) == 144)
	#assert(size_of(Dmp_Pages) == 24)
	#assert(offset_of(Dmp_Driver, base) == 16)
	#assert(size_of(Dmp_Driver) == 24)
	#assert(offset_of(Dmp_Object, triage) == 16)
	#assert(offset_of(Dmp_Object, pages) == 48)
	#assert(offset_of(Dmp_Object, drivers) == 64)
	#assert(offset_of(Dmp_Object, kv) == 88)
	#assert(size_of(Dmp_Object) == 96)
}
