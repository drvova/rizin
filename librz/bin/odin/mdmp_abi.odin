// SPDX-FileCopyrightText: 2016 Davis
// SPDX-FileCopyrightText: 2016 Alex Kornitzer <alex.kornitzer@countercept.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The records of a minidump as they are in the file, see minidumpapiset.h of Windows. An
// rva is the offset in the file.
package rz_bin

MDMP_MAGIC :: "MDMP\x93\xa7"

MDMP_STREAM_MODULE_LIST :: 4
MDMP_STREAM_MEMORY_LIST :: 5
MDMP_STREAM_SYSTEM_INFO :: 7
MDMP_STREAM_MEMORY64_LIST :: 9
MDMP_STREAM_MEMORY_INFO_LIST :: 16

MDMP_PAGE_READONLY :: 0x02
MDMP_PAGE_READWRITE :: 0x04
MDMP_PAGE_EXECUTE :: 0x10
MDMP_PAGE_EXECUTE_READ :: 0x20
MDMP_PAGE_EXECUTE_READWRITE :: 0x40

MDMP_ARCHITECTURE_INTEL :: 0
MDMP_ARCHITECTURE_ARM :: 5
MDMP_ARCHITECTURE_IA64 :: 6
MDMP_ARCHITECTURE_AMD64 :: 9

MDMP_PRODUCT_WORKSTATION :: 1
MDMP_PRODUCT_DOMAIN_CONTROLLER :: 2
MDMP_PRODUCT_SERVER :: 3

Mdmp_Header :: struct {
	signature:            u32,
	version:              u32,
	number_of_streams:    u32,
	stream_directory_rva: u32,
	check_sum:            u32,
	time_date_stamp:      u32,
	flags:                u64,
}
#assert(size_of(Mdmp_Header) == 32)

Mdmp_Location :: struct {
	data_size: u32,
	rva:       u32,
}

Mdmp_Directory :: struct {
	stream_type: u32,
	location:    Mdmp_Location,
}
#assert(size_of(Mdmp_Directory) == 12)

Mdmp_Memory :: struct {
	address:  u64,
	location: Mdmp_Location,
}
#assert(size_of(Mdmp_Memory) == 16)

// The data of all ranges is at base_rva of the list, one after the other.
Mdmp_Memory64 :: struct {
	address:   u64,
	data_size: u64,
}

Mdmp_Memory64_List :: struct {
	number_of_ranges: u64,
	base_rva:         u64,
}

Mdmp_Memory_Info_List :: struct {
	size_of_header:    u32,
	size_of_entry:     u32,
	number_of_entries: u64,
}
#assert(size_of(Mdmp_Memory_Info_List) == 16)

Mdmp_Memory_Info :: struct {
	base_address:       u64,
	// 0 if the memory is free.
	allocation_base:    u64,
	allocation_protect: u32,
	alignment_1:        u32,
	region_size:        u64,
	state:              u32,
	// MDMP_PAGE_*
	protect:            u32,
	type:               u32,
	alignment_2:        u32,
}
#assert(size_of(Mdmp_Memory_Info) == 48)

Mdmp_Module :: struct #packed {
	base_of_image:   u64,
	size_of_image:   u32,
	check_sum:       u32,
	time_date_stamp: u32,
	// The size of the name in bytes and the name in UTF-16.
	module_name_rva: u32,
	// VS_FIXEDFILEINFO
	version_info:    [13]u32,
	cv_record:       Mdmp_Location,
	misc_record:     Mdmp_Location,
	reserved:        [2]u64,
}
#assert(size_of(Mdmp_Module) == 108)

Mdmp_System_Info :: struct {
	// MDMP_ARCHITECTURE_*
	processor_architecture: u16,
	processor_level:        u16,
	processor_revision:     u16,
	number_of_processors:   u8,
	// MDMP_PRODUCT_*
	product_type:           u8,
	major_version:          u32,
	minor_version:          u32,
	build_number:           u32,
	platform_id:            u32,
	csd_version_rva:        u32,
	suite_mask:             u16,
	reserved:               u16,
	processor_features:     [2]u64,
}
#assert(size_of(Mdmp_System_Info) == 48)
