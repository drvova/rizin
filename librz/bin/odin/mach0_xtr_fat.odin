// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The plugin which extracts the slices of fat Mach-O files.

// Java classes start with the same number, so the first slice is checked too.
@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	MIN_SIZE :: 0x300
	if !util.precondition(buffer != nil) {
		return false
	}
	size := util.rz_buf_size(buffer)
	if size < MIN_SIZE {
		return false
	}
	source := Mach0_Source{buffer, true}
	start: struct {
		header: Mach0_Fat_Header,
		arch:   Mach0_Fat_Arch,
	}
	cursor := u64(0)
	if !mach0_read_words(source, &cursor, &start) || start.header.magic != u32(Mach0_Magic.Fat) {
		return false
	}
	offset := start.arch.offset
	if offset == 0 || u64(offset + size_of(u32)) >= size {
		return false
	}
	magic: Mach0_Magic
	cursor = u64(offset)
	if !mach0_read_words(source, &cursor, &magic) {
		return false
	}
	#partial switch magic {
	case .Mach_32, .Mach_32_Swapped, .Mach_64, .Mach_64_Swapped:
		return true
	}
	return false
}

@(private = "file")
free_object :: proc "c" (object: rawptr) {
	fatmach0_free((^Mach0_Fat_Object)(object))
}

@(private = "file")
destroy :: proc "c" (bin: ^Bin) {
	free_object(bin.cur.xtr_obj)
}

@(private = "file")
load :: proc "c" (bin: ^Bin) -> c.bool {
	bin.cur.xtr_obj = fatmach0_new(bin.file)
	return bin.cur.xtr_obj != nil
}

@(private = "file")
size :: proc "c" (bin: ^Bin) -> c.int {
	return 0
}

// Describes a slice with its header, whose class does not matter.
mach0_xtr_metadata :: proc "contextless" (metadata: ^Bin_Xtr_Metadata, header: ^Mach0_Header($W)) {
	metadata.arch = util.rz_str_dup(rz_mach0_cputype_to_string(header.cputype))
	metadata.bits = mach0_header_bits(header)
	metadata.machine = util.rz_str_dup(rz_mach0_cpusubtype_tostring(header.cputype, header.cpusubtype))
	metadata.type = util.rz_str_dup(mach0_file_type_name(header.filetype))
}

@(private = "file")
describe :: proc "contextless" (buffer: ^util.Buffer) -> ^Bin_Xtr_Metadata {
	big_endian: bool
	header := mach0_header_new(u32, buffer, &big_endian)
	if header == nil {
		return nil
	}
	metadata := (^Bin_Xtr_Metadata)(util.calloc(1, size_of(Bin_Xtr_Metadata)))
	if metadata != nil {
		mach0_xtr_metadata(metadata, header)
		metadata.big_endian = c.bool(big_endian)
		metadata.xtr_type = "fat"
	}
	util.free(header)
	return metadata
}

@(private = "file")
extract_slice :: proc "contextless" (object: rawptr, buffer: ^util.Buffer, index: c.int) -> ^Bin_Xtr_Data {
	count: c.int
	slice := fatmach0_extract((^Mach0_Fat_Object)(object), index, &count)
	if slice == nil {
		return nil
	}
	data: ^Bin_Xtr_Data
	if metadata := describe(slice.b); metadata != nil {
		data = rz_bin_xtrdata_new(slice.b, u64(slice.offset), u64(slice.size), u32(count), metadata)
	}
	util.rz_buf_free(slice.b)
	util.free(slice)
	return data
}

@(private = "file")
extract :: proc "c" (bin: ^Bin, index: c.int) -> ^Bin_Xtr_Data {
	return extract_slice(bin.cur.xtr_obj, nil, index)
}

// The current file can be another one than that of the buffer or nil, so its
// object is not used.
@(private = "file")
extract_from_buffer :: proc "c" (bin: ^Bin, buffer: ^util.Buffer, index: c.int) -> ^Bin_Xtr_Data {
	if !util.precondition(buffer != nil) {
		return nil
	}
	object := fatmach0_from_buffer_new(buffer)
	defer fatmach0_free(object)
	return extract_slice(object, buffer, index)
}

@(private = "file")
extract_all_from_buffer :: proc "c" (bin: ^Bin, buffer: ^util.Buffer) -> ^util.List {
	if !util.precondition(buffer != nil) {
		return nil
	}
	object := fatmach0_from_buffer_new(buffer)
	defer fatmach0_free(object)
	return mach0_xtr_extract_all(object, buffer, extract_slice, false)
}

// Returns the data of the slices, nil if the first one is malformed. Another
// malformed slice is skipped, or is the end if skip_malformed is not set.
mach0_xtr_extract_all :: proc "contextless" (
	object: rawptr,
	buffer: ^util.Buffer,
	extract_one: proc "contextless" (object: rawptr, buffer: ^util.Buffer, index: c.int) -> ^Bin_Xtr_Data,
	skip_malformed: bool,
) -> ^util.List {
	first := extract_one(object, buffer, 0)
	if first == nil {
		return nil
	}
	list := util.rz_list_newf(rz_bin_xtrdata_free)
	if list == nil {
		rz_bin_xtrdata_free(first)
		return nil
	}
	util.rz_list_append(list, first)
	count := first.file_count
	for i in 1 ..< count {
		data := extract_one(object, buffer, i)
		if data != nil {
			util.rz_list_append(list, data)
		} else if !skip_malformed {
			break
		}
	}
	return list
}

@(export)
rz_bin_xtr_plugin_fatmach0: Bin_Xtr_Plugin = {
	name                   = "xtr.fatmach0",
	desc                   = "Fat Mach-O binary extractor",
	license                = "LGPL3",
	load                   = load,
	size                   = size,
	extract                = extract,
	destroy                = destroy,
	extract_from_buffer    = extract_from_buffer,
	extractall_from_buffer = extract_all_from_buffer,
	free_xtr               = free_object,
	check_buffer           = check_buffer,
}
