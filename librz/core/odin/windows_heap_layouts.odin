// SPDX-FileCopyrightText: 2021 Pulak Malhotra <pulakmalhotra2000@gmail.com>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Where the fields of an NT heap are, which depends on the version of Windows and on the size of a
// pointer. Mirrors subprojects/rzheap/rz_windows/windows_heap_versions.h.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"

@(private = "file")
Pointer_Size :: enum u8 {
	Bytes_4,
	Bytes_8,
}

// The first versions of Windows 10 that have a layout.
@(private = "file")
Heap_Version :: enum u8 {
	Version_1511,
	Version_1607,
	Version_21H1,
}

@(private = "file", rodata)
build_numbers := [Heap_Version]c.int {
	.Version_1511 = 10586,
	.Version_1607 = 14393,
	.Version_21H1 = 19043,
}

@(private = "file")
Version_Name :: struct {
	name:    cstring,
	version: Heap_Version,
}

// The other values of dbg.windows.version have the layout of 1511.
@(private = "file", rodata)
version_names := [?]Version_Name {
	{"auto", .Version_21H1},
	{"21H1", .Version_21H1},
	{"21H2", .Version_21H1},
	{"22H2", .Version_21H1},
	{"1607", .Version_1607},
	{"1703", .Version_1607},
	{"1709", .Version_1607},
	{"1803", .Version_1607},
	{"1809", .Version_1607},
	{"1903", .Version_1607},
	{"1909", .Version_1607},
	{"2004", .Version_1607},
	{"20H2", .Version_1607},
}

// The first field does not exist with pointers of 4 bytes.
@(private = "file", rodata)
entry_layouts := [Pointer_Size]Windows_Heap_Entry_Layout {
	.Bytes_4 = {
		previous_block_private_data = 0x0,
		size                        = 0x0,
		flags                       = 0x2,
		small_tag_index             = 0x3,
		previous_size               = 0x4,
		segment_offset              = 0x6,
		unused_bytes                = 0x7,
		struct_size                 = 0x8,
		header_offset               = 0x0,
	},
	.Bytes_8 = {
		previous_block_private_data = 0x0,
		size                        = 0x8,
		flags                       = 0xa,
		small_tag_index             = 0xb,
		previous_size               = 0xc,
		segment_offset              = 0xe,
		unused_bytes                = 0xf,
		struct_size                 = 0x10,
		header_offset               = 0x8,
	},
}

@(private = "file", rodata)
segment_layouts := [Pointer_Size]Windows_Heap_Segment_Layout {
	.Bytes_4 = {
		entry              = 0x0,
		segment_signature  = 0x8,
		segment_flags      = 0xc,
		segment_list_entry = 0x10,
		heap_ptr           = 0x18,
		base_address       = 0x1c,
		number_of_pages    = 0x20,
		first_entry        = 0x24,
		last_valid_entry   = 0x28,
		struct_size        = 0x40,
	},
	.Bytes_8 = {
		entry              = 0x0,
		segment_signature  = 0x10,
		segment_flags      = 0x14,
		segment_list_entry = 0x18,
		heap_ptr           = 0x28,
		base_address       = 0x30,
		number_of_pages    = 0x38,
		first_entry        = 0x40,
		last_valid_entry   = 0x48,
		struct_size        = 0x70,
	},
}

@(private = "file", rodata)
heap_layouts := [Heap_Version][Pointer_Size]Windows_Heap_Layout {
	.Version_1511 = {
		.Bytes_4 = {
			flags                = 0x40,
			force_flags          = 0x44,
			compatibility_flags  = 0x48,
			encode_flag_mask     = 0x4c,
			encoding             = 0x50,
			interceptor          = 0x58,
			virtual_mem_thresh   = 0x5c,
			signature            = 0x60,
			virtual_alloc_blocks = 0x9c,
			segment_list         = 0xa4,
			front_end_heap       = 0xd0,
			front_end_heap_type  = 0xd6,
			counters             = 0x1e0,
			tuning_parameters    = 0x23c,
			struct_size          = 0x248,
		},
		.Bytes_8 = {
			flags                = 0x70,
			force_flags          = 0x74,
			compatibility_flags  = 0x78,
			encode_flag_mask     = 0x7c,
			encoding             = 0x80,
			interceptor          = 0x90,
			virtual_mem_thresh   = 0x94,
			signature            = 0x98,
			virtual_alloc_blocks = 0x110,
			segment_list         = 0x120,
			front_end_heap       = 0x170,
			front_end_heap_type  = 0x17a,
			counters             = 0x210,
			tuning_parameters    = 0x288,
			struct_size          = 0x298,
		},
	},
	.Version_1607 = {
		.Bytes_4 = {
			flags                = 0x40,
			force_flags          = 0x44,
			compatibility_flags  = 0x48,
			encode_flag_mask     = 0x4c,
			encoding             = 0x50,
			interceptor          = 0x58,
			virtual_mem_thresh   = 0x5c,
			signature            = 0x60,
			virtual_alloc_blocks = 0x9c,
			segment_list         = 0xa4,
			front_end_heap       = 0xd4,
			front_end_heap_type  = 0xda,
			counters             = 0x1e4,
			tuning_parameters    = 0x240,
			struct_size          = 0x248,
		},
		.Bytes_8 = {
			flags                = 0x70,
			force_flags          = 0x74,
			compatibility_flags  = 0x78,
			encode_flag_mask     = 0x7c,
			encoding             = 0x80,
			interceptor          = 0x90,
			virtual_mem_thresh   = 0x94,
			signature            = 0x98,
			virtual_alloc_blocks = 0x110,
			segment_list         = 0x120,
			front_end_heap       = 0x178,
			front_end_heap_type  = 0x182,
			counters             = 0x218,
			tuning_parameters    = 0x290,
			struct_size          = 0x2a0,
		},
	},
	.Version_21H1 = {
		.Bytes_4 = {
			flags                = 0x40,
			force_flags          = 0x44,
			compatibility_flags  = 0x48,
			encode_flag_mask     = 0x4c,
			encoding             = 0x50,
			interceptor          = 0x58,
			virtual_mem_thresh   = 0x5c,
			signature            = 0x60,
			virtual_alloc_blocks = 0x9c,
			segment_list         = 0xa4,
			front_end_heap       = 0xe4,
			front_end_heap_type  = 0xea,
			counters             = 0x1f4,
			tuning_parameters    = 0x250,
			struct_size          = 0x258,
		},
		.Bytes_8 = {
			flags                = 0x70,
			force_flags          = 0x74,
			compatibility_flags  = 0x78,
			encode_flag_mask     = 0x7c,
			encoding             = 0x80,
			interceptor          = 0x90,
			virtual_mem_thresh   = 0x94,
			signature            = 0x98,
			virtual_alloc_blocks = 0x110,
			segment_list         = 0x120,
			front_end_heap       = 0x198,
			front_end_heap_type  = 0x1a2,
			counters             = 0x238,
			tuning_parameters    = 0x2b0,
			struct_size          = 0x2c0,
		},
	},
}

@(private = "file")
configured_version :: proc "contextless" (core: ^Core) -> Heap_Version {
	name := config.rz_config_get(core.config, "dbg.windows.version")
	if name == nil {
		return .Version_21H1
	}
	for &entry in version_names {
		if name == entry.name {
			return entry.version
		}
	}
	return .Version_1511
}

@(private = "file")
pointer_size :: proc "contextless" (core: ^Core) -> Pointer_Size {
	bits := arch.rz_asm_get_bits(core.rasm)
	if bits == 0 && core.analysis != nil {
		bits = core.analysis.bits
	}
	return .Bytes_4 if bits == 32 else .Bytes_8
}

// Describes the heaps of the version of Windows in the configuration.
@(private)
windows_heap_config :: proc "contextless" (core: ^Core) -> Windows_Heap_Config {
	version, size := configured_version(core), pointer_size(core)
	return {
		ptr_size = 4 if size == .Bytes_4 else 8,
		build_number = build_numbers[version],
		entry = entry_layouts[size],
		segment = segment_layouts[size],
		heap = heap_layouts[version][size],
		entry_granularity = entry_layouts[size].struct_size,
	}
}

// Reads the address of the heap at the address 0 of the dump. The result is 0 if this fails.
@(private)
windows_heap_base :: proc "contextless" (io_handle: ^io.Io, heap_config: ^Windows_Heap_Config) -> u64 {
	memory: [8]u8
	pointer := memory[:heap_config.ptr_size]
	addr := u64(heap_config.segment.base_address)
	if !io.rz_io_read_at_mapped(io_handle, addr, raw_data(pointer), uint(len(pointer))) {
		return 0
	}
	return heap_load_word(pointer, 0, heap_config.ptr_size)
}
