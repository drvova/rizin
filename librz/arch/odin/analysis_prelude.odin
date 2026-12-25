// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import search "rz:search/odin"
import util "rz:util/odin"

// Compares the keyword in chunks of 8, 4, 2 and 1 bytes. The mask applies to a chunk
// only if it covers all of it.
@(private = "file")
is_keyword_at :: proc "contextless" (keyword: ^search.Keyword, data: []u8) -> bool {
	if len(data) < int(keyword.length) {
		return false
	}
	expected := keyword.bytes[:keyword.length]
	mask := keyword.mask[:keyword.mask_length] if keyword.mask != nil else nil
	offset := 0
	for size := 8; size > 0; size /= 2 {
		for len(expected) - offset >= size {
			end := offset + size
			is_masked := len(mask) >= end
			for i in offset ..< end {
				value := data[i] & mask[i] if is_masked else data[i]
				if value != expected[i] {
					return false
				}
			}
			offset = end
		}
	}
	return true
}

// Whether data starts with one of the preludes of the plugin.
@(export)
rz_analysis_is_prelude :: proc "c" (analysis: ^Analysis, data: [^]u8, size: c.size_t) -> c.bool {
	preludes := rz_analysis_preludes(analysis)
	if preludes == nil {
		return false
	}
	defer util.rz_list_free(preludes)
	for node := preludes.head; node != nil; node = node.next {
		if is_keyword_at((^search.Keyword)(node.val), data[:size]) {
			return true
		}
	}
	return false
}
