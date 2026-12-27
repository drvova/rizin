// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Walks the first segment of an NT heap in a dump.
package rz_core

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors RzW32HeapEntryLayout, the offsets of the fields of _HEAP_ENTRY.
Windows_Heap_Entry_Layout :: struct {
	previous_block_private_data: u32,
	size:                        u32,
	flags:                       u32,
	small_tag_index:             u32,
	previous_size:               u32,
	segment_offset:              u32,
	unused_bytes:                u32,
	struct_size:                 u32,
	// First byte that is encoded
	header_offset:               u32,
}

#assert(size_of(Windows_Heap_Entry_Layout) == 36)

// Mirrors RzW32HeapSegmentLayout, the offsets of the fields of _HEAP_SEGMENT.
Windows_Heap_Segment_Layout :: struct {
	entry:              u32,
	segment_signature:  u32,
	segment_flags:      u32,
	segment_list_entry: u32,
	heap_ptr:           u32,
	base_address:       u32,
	number_of_pages:    u32,
	first_entry:        u32,
	last_valid_entry:   u32,
	struct_size:        u32,
}

#assert(size_of(Windows_Heap_Segment_Layout) == 40)

// Mirrors RzW32HeapLayout, the offsets of the fields of _HEAP.
Windows_Heap_Layout :: struct {
	flags:                u32,
	force_flags:          u32,
	compatibility_flags:  u32,
	encode_flag_mask:     u32,
	encoding:             u32,
	interceptor:          u32,
	virtual_mem_thresh:   u32,
	signature:            u32,
	virtual_alloc_blocks: u32,
	segment_list:         u32,
	front_end_heap:       u32,
	front_end_heap_type:  u32,
	counters:             u32,
	tuning_parameters:    u32,
	struct_size:          u32,
}

#assert(size_of(Windows_Heap_Layout) == 60)

// Mirrors RzWindowsHeapConfig.
Windows_Heap_Config :: struct {
	ptr_size:          u8,
	is_big_endian:     c.bool,
	build_number:      c.int,
	entry:             Windows_Heap_Entry_Layout,
	segment:           Windows_Heap_Segment_Layout,
	heap:              Windows_Heap_Layout,
	entry_granularity: u32,
}

#assert(size_of(Windows_Heap_Config) == 148)
#assert(offset_of(Windows_Heap_Config, build_number) == 4)
#assert(offset_of(Windows_Heap_Config, entry) == 8)
#assert(offset_of(Windows_Heap_Config, segment) == 44)
#assert(offset_of(Windows_Heap_Config, heap) == 84)
#assert(offset_of(Windows_Heap_Config, entry_granularity) == 144)

// Mirrors RzWindowsHeapEntry.
Windows_Heap_Entry :: struct {
	header_address: u64,
	user_address:   u64,
	size:           u64,
	flags:          u8,
	unused_bytes:   u8,
	is_busy:        c.bool,
}

#assert(size_of(Windows_Heap_Entry) == 32)
#assert(offset_of(Windows_Heap_Entry, flags) == 24)
#assert(offset_of(Windows_Heap_Entry, is_busy) == 26)

// Mirrors RzWindowsHeapInfo.
Windows_Heap_Info :: struct {
	base_address:        u64,
	first_entry:         u64,
	last_valid_entry:    u64,
	segment_signature:   u32,
	heap_signature:      u32,
	flags:               u32,
	encode_flag_mask:    u32,
	// Key of the encoded headers of entries
	encoding:            [16]u8,
	number_of_pages:     u32,
	front_end_heap_type: u8,
	front_end_heap:      u64,
	total_blocks:        u32,
	busy_blocks:         u32,
	free_blocks:         u32,
}

#assert(size_of(Windows_Heap_Info) == 88)
#assert(offset_of(Windows_Heap_Info, segment_signature) == 24)
#assert(offset_of(Windows_Heap_Info, encoding) == 40)
#assert(offset_of(Windows_Heap_Info, front_end_heap_type) == 60)
#assert(offset_of(Windows_Heap_Info, front_end_heap) == 64)
#assert(offset_of(Windows_Heap_Info, free_blocks) == 80)

@(private = "file")
NT_HEAP_SIGNATURE :: 0xffee_ffee
@(private = "file")
SEGMENT_HEAP_SIGNATURE :: 0xddee_ddee
@(private = "file")
ENTRY_BUSY :: 0x01

@(private = "file")
read_info :: proc "contextless" (
	io_handle: ^io.Io,
	heap_base: u64,
	info: ^Windows_Heap_Info,
	heap_config: ^Windows_Heap_Config,
) -> bool {
	header := heap_read_new(io_handle, heap_base, heap_config.heap.struct_size) or_return
	defer util.free(raw_data(header))
	segment := &heap_config.segment
	heap := &heap_config.heap
	ptr_size := heap_config.ptr_size

	info.segment_signature = heap_load32(header, segment.segment_signature)
	info.base_address = heap_load_word(header, segment.base_address, ptr_size)
	info.number_of_pages = heap_load32(header, segment.number_of_pages)
	info.first_entry = heap_load_word(header, segment.first_entry, ptr_size)
	info.last_valid_entry = heap_load_word(header, segment.last_valid_entry, ptr_size)
	info.flags = heap_load32(header, heap.flags)
	info.encode_flag_mask = heap_load32(header, heap.encode_flag_mask)
	info.heap_signature = heap_load32(header, heap.signature)
	info.front_end_heap = heap_load_word(header, heap.front_end_heap, ptr_size)
	info.front_end_heap_type = header[heap.front_end_heap_type]
	copy(info.encoding[:heap_config.entry.struct_size], header[heap.encoding:])
	return true
}

@(private = "file")
check_signature :: proc "contextless" (signature: u32) -> bool {
	switch signature {
	case NT_HEAP_SIGNATURE:
		return true
	case SEGMENT_HEAP_SIGNATURE:
		message := cstring("Segment Heap detected (0x%08x) - not supported version\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, signature)
	case:
		message := cstring("Invalid NT heap signgature: 0x%08x (expected 0x%08x)\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message, signature, u32(NT_HEAP_SIGNATURE))
	}
	return false
}

// The caller owns the result, which is nil unless there is an NT heap.
@(export)
rz_w32_heap_info_parse :: proc "c" (
	io_handle: ^io.Io,
	heap_base: u64,
	heap_config: ^Windows_Heap_Config,
) -> ^Windows_Heap_Info {
	if !util.precondition(io_handle != nil && heap_config != nil) {
		return nil
	}
	info := (^Windows_Heap_Info)(util.calloc(1, size_of(Windows_Heap_Info)))
	if info == nil {
		return nil
	}
	if !read_info(io_handle, heap_base, info, heap_config) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read heap header at 0x%llx\n", heap_base)
		util.free(info)
		return nil
	}
	if !check_signature(info.segment_signature) {
		util.free(info)
		return nil
	}
	if info.base_address == 0 {
		info.base_address = heap_base
	}
	return info
}

// The heap in the open file. The caller owns the result, which is nil unless there is an NT heap.
@(private)
windows_heap_info :: proc "contextless" (core: ^Core, heap_config: ^Windows_Heap_Config) -> ^Windows_Heap_Info {
	return rz_w32_heap_info_parse(core.io, windows_heap_base(core.io, heap_config), heap_config)
}

// The caller owns the result, a list of ^Windows_Heap_Entry, which can be nil.
@(export)
rz_heap_windows_blocks_list :: proc "c" (core: ^Core) -> ^util.List {
	heap_config := windows_heap_config(core)
	info := windows_heap_info(core, &heap_config)
	if info == nil {
		return nil
	}
	defer util.free(info)
	return rz_w32_heap_blocks_list(core.io, info, &heap_config)
}

// Fails if the checksum of the header is wrong.
@(private = "file")
decode_entry :: proc "contextless" (
	entry: []u8,
	info: ^Windows_Heap_Info,
	layout: ^Windows_Heap_Entry_Layout,
) -> bool {
	if heap_load32(entry, layout.header_offset) & info.encode_flag_mask != 0 {
		for index in layout.header_offset ..< layout.struct_size {
			entry[index] ~= info.encoding[index]
		}
	}
	return entry[layout.size] ~ entry[layout.size + 1] ~ entry[layout.flags] ~ entry[layout.small_tag_index] == 0
}

// The entries of the first segment up to a damaged one or the end of the file. The caller owns
// the result, a list of ^Windows_Heap_Entry, which can be nil.
@(export)
rz_w32_heap_blocks_list :: proc "c" (
	io_handle: ^io.Io,
	info: ^Windows_Heap_Info,
	heap_config: ^Windows_Heap_Config,
) -> ^util.List {
	if !util.precondition(io_handle != nil && info != nil && heap_config != nil) {
		return nil
	}
	list := util.rz_list_newf(util.free)
	if list == nil {
		return nil
	}
	layout := &heap_config.entry
	granularity := u64(heap_config.entry_granularity)
	io_size := io.rz_io_size(io_handle)
	buffer: [size_of(info.encoding)]u8
	bytes := buffer[:layout.struct_size]

	offset := info.first_entry - info.base_address
	for offset + granularity <= io_size && info.base_address + offset < info.last_valid_entry {
		if !heap_read(io_handle, offset, bytes) {
			message := cstring("Failed to read heap entry at offset 0x%llx\n")
			util.rz_log(#procedure, #file, #line, .Error, nil, message, offset)
			break
		}
		if !decode_entry(bytes, info, layout) {
			break
		}
		size := u64(heap_load16(bytes, layout.size)) * granularity
		if size == 0 {
			// The entry behind the last one
			break
		}
		entry := (^Windows_Heap_Entry)(util.calloc(1, size_of(Windows_Heap_Entry)))
		if entry == nil {
			break
		}
		entry^ = {
			header_address = info.base_address + offset,
			user_address   = info.base_address + offset + granularity,
			size           = size,
			flags          = bytes[layout.flags],
			unused_bytes   = bytes[layout.unused_bytes],
			is_busy        = bytes[layout.flags] & ENTRY_BUSY != 0,
		}
		util.rz_list_append(list, entry)
		offset += size
	}
	return list
}
