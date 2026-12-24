// SPDX-FileCopyrightText: 2025 Zapper9982
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Baseband firmware of Apple C4000 (GNS1.bin). It starts with a table of segments,
// which ends with a segment of size 0. The names of the regions do not say anything
// about their meaning, which is not known.
//
// Reference: https://github.com/nlitsme/AppleC4000/blob/master/loadgns.py

@(private = "file")
MIN_FILE_SIZE :: 64
@(private = "file")
MIN_SEGMENT_OFFSET :: 0x64
@(private = "file")
MAX_INVALID_SEGMENTS :: 3
@(private = "file")
MAX_SEGMENTS :: 1000
@(private = "file")
REGION_A_BASE :: 0x12000000
@(private = "file")
REGION_B_BASE :: 0x15000000
@(private = "file")
INTERNAL_BASE :: 0x10000000
@(private = "file")
OFFSET_MASK :: 0xffffff

@(private = "file")
Region :: enum {
	Unknown,
	A,
	B,
}

// An entry of the table as it is in the file.
@(private = "file")
Segment :: struct {
	size:   u32le,
	paddr:  u32le,
	offset: u32le,
}

@(private = "file")
Firmware :: struct {
	segments: ^util.Vector, // Segment
}

@(private = "file")
is_text :: #force_inline proc "contextless" (segment: Segment) -> bool {
	return u32(segment.paddr) & OFFSET_MASK == 0
}

@(private = "file")
region_of :: proc "contextless" (segment: Segment) -> Region {
	switch paddr := u32(segment.paddr); {
	case paddr >= REGION_B_BASE:
		return .B
	case paddr >= REGION_A_BASE:
		return .A
	}
	return .Unknown
}

@(private = "file")
region_name :: proc "contextless" (region: Region) -> cstring {
	switch region {
	case .A:
		return "region_a"
	case .B:
		return "region_b"
	case .Unknown:
		return "unknown"
	}
	return "unknown"
}

// Both regions are visible at the same internal address.
@(private = "file")
virtual_address :: proc "contextless" (segment: Segment) -> u64 {
	paddr := u32(segment.paddr)
	switch paddr &~ OFFSET_MASK {
	case REGION_A_BASE, REGION_B_BASE:
		return INTERNAL_BASE + u64(paddr & OFFSET_MASK)
	}
	return u64(paddr)
}

@(private = "file")
is_in_file :: proc "contextless" (segment: Segment, file_size: u64) -> bool {
	return u64(segment.offset) < file_size && u64(segment.size) <= file_size - u64(segment.offset)
}

// The members are read one by one, as buffers of several parts read one part at once.
@(private = "file")
read_segment :: proc "contextless" (buffer: ^util.Buffer, offset: u64) -> (segment: Segment, ok: bool) {
	buffer_read(buffer, offset, &segment.size) or_return
	buffer_read(buffer, offset + size_of(u32), &segment.paddr) or_return
	buffer_read(buffer, offset + 2 * size_of(u32), &segment.offset) or_return
	return segment, true
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	size := util.rz_buf_size(buffer)
	if size < MIN_FILE_SIZE {
		return false
	}
	first := read_segment(buffer, 0) or_return
	if first.size == 0 || first.offset < MIN_SEGMENT_OFFSET || !is_in_file(first, size) {
		return false
	}
	// The data of the first segment is behind the end of the table.
	marker: u32le
	return buffer_read(buffer, u64(first.offset) - size_of(marker), &marker) && marker == 0
}

@(private = "file")
load_segments :: proc "contextless" (buffer: ^util.Buffer, segments: ^util.Vector) {
	file_size := util.rz_buf_size(buffer)
	invalid := 0
	offset: u64
	for {
		segment, ok := read_segment(buffer, offset)
		if !ok || segment.size == 0 {
			return
		}
		offset += size_of(segment)
		if !is_in_file(segment, file_size) {
			invalid += 1
			if invalid >= MAX_INVALID_SEGMENTS {
				log_error("GNS1: 3 invalid segments found, Stop parsing segments\n", "gns1_load_buffer")
				return
			}
			continue
		}
		util.rz_vector_push(segments, &segment)
		if segments.len > MAX_SEGMENTS {
			log_error("GNS1: too many segments, file may be corrupted\n", "gns1_load_buffer")
			return
		}
	}
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && object != nil && buffer != nil) {
		return false
	}
	firmware := new_zeroed(Firmware)
	if firmware == nil {
		return false
	}
	firmware.segments = util.rz_vector_new(size_of(Segment), nil, nil)
	if firmware.segments == nil {
		util.free(firmware)
		return false
	}
	load_segments(buffer, firmware.segments)
	if firmware.segments.len == 0 {
		log_error("GNS1: no valid segments found\n", "gns1_load_buffer")
		free_firmware(firmware)
		return false
	}
	object.bin_obj = firmware
	return true
}

@(private = "file")
free_firmware :: proc "contextless" (firmware: ^Firmware) {
	util.rz_vector_free(firmware.segments)
	util.free(firmware)
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	if file != nil && file.o != nil && file.o.bin_obj != nil {
		free_firmware((^Firmware)(file.o.bin_obj))
	}
}

@(private = "file")
has_firmware :: #force_inline proc "contextless" (file: ^Bin_File) -> bool {
	return util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil)
}

@(private = "file")
segments_of :: #force_inline proc "contextless" (file: ^Bin_File) -> []Segment {
	segments := (^Firmware)(file.o.bin_obj).segments
	return ([^]Segment)(segments.a)[:segments.len]
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return INTERNAL_BASE
}

// The entry points are the first segments with code of both regions.
@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !has_firmware(file) {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	first: [Region]^Segment
	for &segment in segments_of(file) {
		region := region_of(segment)
		if is_text(segment) && (first[region] == nil || segment.paddr < first[region].paddr) {
			first[region] = &segment
		}
	}
	for region in Region.A ..= Region.B {
		segment := first[region]
		if segment == nil {
			continue
		}
		if entry := new_zeroed(Bin_Addr); entry != nil {
			entry.paddr = u64(segment.offset)
			entry.vaddr = virtual_address(segment^)
			append_pointer(result, entry)
		}
	}
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !has_firmware(file) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	for segment, i in segments_of(file) {
		section := new_zeroed(Bin_Section)
		if section == nil {
			return result
		}
		type := cstring("text") if is_text(segment) else cstring("data")
		if region := region_of(segment); region == .Unknown {
			section.name = util.rz_str_newf("%s_%u", type, c.uint(i))
		} else {
			section.name = util.rz_str_newf("%s_%s_%u", region_name(region), type, c.uint(i))
		}
		section.paddr = u64(segment.offset)
		section.size = u64(segment.size)
		section.vsize = u64(segment.size)
		section.vaddr = virtual_address(segment)
		section.perm = io.PERM_RX if is_text(segment) else io.PERM_RW
		append_pointer(result, section)
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("GNS1")
	result.machine = util.rz_str_dup("Apple C4000 Baseband")
	result.arch = util.rz_str_dup("arc")
	result.rclass = util.rz_str_dup("firmware")
	result.subsystem = util.rz_str_dup("baseband")
	result.cpu = util.rz_str_dup("ARC700")
	result.has_va = true
	result.bits = 16
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	add :: util.rz_structured_data_map_add_unsigned
	add_string :: util.rz_structured_data_map_add_string
	if !has_firmware(file) {
		return nil
	}
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	segments := segments_of(file)
	add(root, "num_segments", u64(len(segments)), false)
	add(root, "region_a_base", REGION_A_BASE, true)
	add(root, "region_b_base", REGION_B_BASE, true)
	add(root, "internal_base", INTERNAL_BASE, true)
	list := util.rz_structured_data_map_add_array(root, "segments")
	if list == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	for segment in segments {
		output := util.rz_structured_data_array_add_map(list)
		if output == nil {
			continue
		}
		add(output, "size", u64(segment.size), true)
		add(output, "physical_addr", u64(segment.paddr), true)
		add(output, "file_offset", u64(segment.offset), true)
		add_string(output, "region", region_name(region_of(segment)))
		add_string(output, "type", ".text" if is_text(segment) else ".data")
		add(output, "virtual_addr", virtual_address(segment), true)
	}
	return root
}

@(export)
rz_bin_plugin_gns1: Bin_Plugin = {
	name          = "gns1",
	desc          = "Apple C4000 baseband firmware (GNS1.bin)",
	license       = "LGPL3",
	author        = "Zapper9982",
	check_buffer  = check_buffer,
	load_buffer   = load_buffer,
	destroy       = destroy,
	baddr         = baddr,
	entries       = entries,
	sections      = sections,
	maps          = rz_bin_maps_of_file_sections,
	info          = info,
	bin_structure = structure,
}
