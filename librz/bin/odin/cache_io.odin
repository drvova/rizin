// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// Return an array to be released with free(), the last element has last set.
	get_sections :: proc(object: ^Mach0_Object(u32)) -> [^]Mach0_Section ---
	get_sections_64 :: proc(object: ^Mach0_Object(u64)) -> [^]Mach0_Section ---
}

// Helpers of the parsers for dyld caches, kernelcaches and their metadata.

// Counterpart of UT64_MAX as an address that is not mapped.
CACHE_UNMAPPED :: max(u64)

// Read a little endian value, which must be completely in the buffer.
cache_read :: #force_inline proc "contextless" (buffer: ^util.Buffer, address: u64, value: ^$T) -> bool {
	return util.rz_buf_read_at(buffer, address, ([^]u8)(value), size_of(T)) == size_of(T)
}

// Load a little endian value from the start of data, which must be large enough.
cache_load :: #force_inline proc "contextless" (data: []u8, $T: typeid) -> T {
	#assert(size_of(T) > 0)
	return intrinsics.unaligned_load((^T)(raw_data(data[:size_of(T)])))
}

cache_read_slice :: proc "contextless" (buffer: ^util.Buffer, address: u64, values: []$T) -> bool {
	size := u64(len(values)) * size_of(T)
	return util.rz_buf_read_at(buffer, address, ([^]u8)(raw_data(values)), size) == i64(size)
}

// Whether size bytes from offset are in a buffer of buffer_size bytes.
cache_in_buffer :: #force_inline proc "contextless" (buffer_size, offset, size: u64) -> bool {
	return offset <= buffer_size && size <= buffer_size - offset
}

// Allocate a zeroed value to be released with free().
cache_new :: #force_inline proc "contextless" ($T: typeid) -> ^T {
	return (^T)(util.calloc(1, size_of(T)))
}

// Allocate a zeroed array to be released with free().
cache_new_array :: #force_inline proc "contextless" ($T: typeid, count: u64) -> [^]T {
	return ([^]T)(util.calloc(c.size_t(count), size_of(T)))
}

CACHE_PATH_SIZE :: 256

// Read a path of up to 255 characters. It fails if there are less than 256
// bytes from offset to the end of the buffer.
cache_read_path :: proc "contextless" (buffer: ^util.Buffer, offset: u64, path: ^[CACHE_PATH_SIZE]u8) -> bool {
	if !cache_read(buffer, offset, path) {
		return false
	}
	path[CACHE_PATH_SIZE - 1] = 0
	return true
}

// Returns the index of the last slash, or -1.
cache_last_slash :: proc "contextless" (text: []u8) -> int {
	#reverse for character, i in text {
		if character == '/' {
			return i
		}
	}
	return -1
}

// Returns the sections of a Mach-O file, or nil on failure. The slice is not nil
// if there is none, and has to be released by cache_free_sections().
cache_sections :: proc "contextless" (object: ^Mach0_Object($W)) -> []Mach0_Section {
	when W == u64 {
		sections := get_sections_64(object)
	} else {
		sections := get_sections(object)
	}
	if sections == nil {
		return nil
	}
	count := 0
	for sections[count].last == 0 {
		count += 1
	}
	return sections[:count]
}

cache_free_sections :: proc "contextless" (sections: []Mach0_Section) {
	util.free(raw_data(sections))
}

// The name of a section consists of the segment, a dot and the section.
cache_section_name_has :: #force_inline proc "contextless" (section: ^Mach0_Section, text: cstring) -> bool {
	return util.strstr(cstring(&section.name[0]), text) != nil
}

// Mirrors RZ_META_TYPE_DATA in rz_analysis.h.
CACHE_META_TYPE_DATA :: 1

// Whether the content of a section with this name is shown as data.
cache_has_strings :: proc "contextless" (name: cstring) -> bool {
	@(static, rodata)
	parts := [?]cstring{"_cstring", "_os_log", "_objc_methname", "_objc_classname", "_objc_methtype"}
	for i in 0 ..< len(parts) {
		if util.strstr(name, parts[i]) != nil {
			return true
		}
	}
	return false
}

// Mach-O has the permissions in the opposite order.
cache_permissions :: proc "contextless" (protection: u32) -> (result: u32) {
	if protection & MACH0_PROT_READ != 0 {
		result |= io.PERM_R
	}
	if protection & MACH0_PROT_WRITE != 0 {
		result |= io.PERM_W
	}
	if protection & MACH0_PROT_EXECUTE != 0 {
		result |= io.PERM_X
	}
	return
}
