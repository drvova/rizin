// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 LemonBoy <thatlemon@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// PCRE2_UNSET, the start of a group which is not a part of the match.
@(private = "file")
UNSET :: max(c.size_t)

// Search for the keywords as regular expressions in a block. Matches do not span
// several blocks. Each match and each of its groups is a hit, whose length
// becomes the one of the keyword.
@(export)
rz_search_regexp_update :: proc "c" (search: ^Search, from: u64, data: [^]u8, length: c.int) -> c.int {
	if length < 0 {
		return -1
	}
	old_count := search.hit_count
	compile_context := util.rz_regex_compile_context_new()
	defer util.rz_regex_compile_context_free(compile_context)
	util.rz_regex_set_nul_as_newline(compile_context)

	for node := search.keywords.head; node != nil; node = node.next {
		keyword := (^Keyword)(node.val)
		flags: u32 = util.REGEX_EXTENDED | util.REGEX_MULTILINE
		if keyword.is_caseless != 0 {
			flags |= util.REGEX_CASELESS
		}
		regex := util.rz_regex_new(cstring(keyword.bytes), flags, 0, compile_context)
		if regex == nil {
			libc.fprintf(libc.stderr, "Cannot compile '%s' regexp\n", keyword.bytes)
			return -1
		}
		defer util.rz_regex_free(regex)
		matches := util.rz_regex_match_all_not_grouped(regex, cstring(data), c.size_t(length), 0, 0)
		if matches == nil {
			continue
		}
		defer util.rz_pvector_free(matches)
		for value in util.pointers(matches) {
			match := (^util.Regex_Match)(value)
			if match.start == UNSET {
				continue
			}
			keyword.length = u32(match.length)
			switch rz_search_legacy_hit_new(search, keyword, from + u64(match.start)) {
			case 0:
				return -1
			case 1:
			case:
				return new_hits(search, old_count)
			}
		}
	}
	return new_hits(search, old_count)
}
