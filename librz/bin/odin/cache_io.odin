// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import io "rz:io/odin"
import util "rz:util/odin"

// Helpers of the parsers for dyld caches, kernelcaches and their metadata.

// Counterpart of UT64_MAX as an address that is not mapped.
CACHE_UNMAPPED :: max(u64)

CACHE_PATH_SIZE :: 256

// Read a path of up to 255 characters. It fails if there are less than 256
// bytes from offset to the end of the buffer.
cache_read_path :: proc "contextless" (buffer: ^util.Buffer, offset: u64, path: ^[CACHE_PATH_SIZE]u8) -> bool {
	if !buffer_read(buffer, offset, path) {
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
	sections := mach0_get_sections(object)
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
