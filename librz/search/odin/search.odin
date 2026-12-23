// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024-2025 Rot127 <rot127@posteo.com>
// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// The search for keywords in one block of memory after the other.
package rz_search

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Mirrors RZ_SEARCH_DISTANCE_MAX.
@(private = "file")
DISTANCE_LIMIT :: 10

@(private = "file")
DEFAULT_STRING_MIN :: 3
@(private = "file")
DEFAULT_STRING_MAX :: 255

@(private = "file")
free_keyword :: proc "c" (keyword: rawptr) {
	rz_search_keyword_free((^Keyword)(keyword))
}

@(private = "file")
free_detected_string :: proc "c" (detected: rawptr) {
	util.rz_detected_string_free((^util.Detected_String)(detected))
}

@(private = "file")
report_mode :: proc "contextless" (mode: Mode) {
	libc.fprintf(libc.stderr, "Cannot init search for mode %d\n", c.int(mode))
}

@(export)
rz_search_new :: proc "c" (mode: Mode) -> ^Search {
	search := (^Search)(util.calloc(1, size_of(Search)))
	if search == nil {
		return nil
	}
	if rz_search_set_mode(search, mode) == 0 {
		util.free(search)
		report_mode(mode)
		return nil
	}
	search.alignment = 1
	search.string_min = DEFAULT_STRING_MIN
	search.string_max = DEFAULT_STRING_MAX
	search.hits = util.rz_list_newf(util.free)
	search.keywords = util.rz_list_newf(free_keyword)
	if search.hits == nil || search.keywords == nil {
		return rz_search_free(search)
	}
	return search
}

// Returns nil.
@(export)
rz_search_free :: proc "c" (search: ^Search) -> ^Search {
	if search != nil {
		util.rz_list_free(search.hits)
		util.rz_list_free(search.keywords)
		util.free(search.data)
		util.free(search)
	}
	return nil
}

@(export)
rz_search_set_string_limits :: proc "c" (search: ^Search, min, max: u32) -> c.int {
	if max < min {
		return 0
	}
	search.string_min = min
	search.string_max = max
	return 1
}

// Returns 0 if the mode has no search.
@(export)
rz_search_set_mode :: proc "c" (search: ^Search, mode: Mode) -> c.int {
	search.update = nil
	#partial switch mode {
	case .Keyword:
		search.update = rz_search_mybinparse_update
	case .Regexp:
		search.update = rz_search_regexp_update
	case .String:
		search.update = rz_search_strings_update
	case .Delta_Key:
		search.update = rz_search_deltakey_update
	case .Magic:
		search.update = rz_search_magic_update
	case .Pattern:
	case:
		return 0
	}
	search.mode = mode
	return 1
}

@(export)
rz_search_begin :: proc "c" (search: ^Search) -> c.int {
	for node := search.keywords.head; node != nil; node = node.next {
		keyword := (^Keyword)(node.val)
		keyword.count = 0
		keyword.last = 0
	}
	return 1
}

// The number of hits since there were old_count.
new_hits :: #force_inline proc "contextless" (search: ^Search, old_count: u64) -> c.int {
	return c.int(search.hit_count - old_count)
}

// Hand over a hit to the callback, or append it to the hits if there is none.
// Hits at a wrong alignment are ignored, and those next to the previous one if
// is_contiguous is not set. Returns 0 on failure, more than 1 if the search has to
// stop because of the callback or max_hits, and otherwise 1.
@(export)
rz_search_legacy_hit_new :: proc "c" (search: ^Search, keyword: ^Keyword, address: u64) -> c.int {
	if search.alignment > 1 && address % u64(search.alignment) != 0 {
		libc.fprintf(libc.stderr, "0x%08llx unaligned\n", address)
		return 1
	}
	is_next := search.is_contiguous == 0 && keyword.last != 0 && address == keyword.last
	keyword.last = address + u64(keyword.length)
	if is_next {
		keyword.count -= 1
		libc.fprintf(libc.stderr, "0x%08llx Sequential hit ignored.\n", address)
		return 1
	}

	if search.callback != nil {
		result := search.callback(keyword, search.user, address)
		keyword.count += 1
		search.hit_count += 1
		if result == 0 || result > 1 {
			return result
		}
	} else {
		keyword.count += 1
		search.hit_count += 1
		hit := (^Legacy_Hit)(util.malloc(size_of(Legacy_Hit)))
		if hit != nil {
			hit^ = {keyword, address}
			util.rz_list_append(search.hits, hit)
		}
	}
	return 2 if search.max_hits != 0 && search.hit_count >= search.max_hits else 1
}

// Maps each byte to lower case.
@(private = "file")
Case_Table :: [256]u8

// The last bytes before the next block, in Search.data. They are followed by
// space for the same number of bytes, to append the start of this block.
@(private = "file")
Leftover :: struct {
	// Address after the last byte.
	end:        u64,
	// Maximum of length.
	capacity:   int,
	length:     int,
	// Kept from block to block, because they can be small.
	lower_case: Case_Table,
}

@(private = "file")
leftover_bytes :: #force_inline proc "contextless" (leftover: ^Leftover) -> [^]u8 {
	return ([^]u8)(leftover)[size_of(Leftover):]
}

// Returns the bytes before address from, with space for at least capacity bytes.
// Keywords can be added between two blocks, so this may be more than before.
@(private = "file")
prepare_leftover :: proc "contextless" (search: ^Search, from: u64, capacity: int) -> ^Leftover {
	leftover := (^Leftover)(search.data)
	length := 0
	if leftover != nil {
		if leftover.end != from {
			leftover.length = 0
		}
		if leftover.capacity >= capacity {
			return leftover
		}
		length = leftover.length
	}
	is_new := leftover == nil
	leftover = (^Leftover)(util.realloc(leftover, c.size_t(size_of(Leftover) + 2 * capacity)))
	if leftover == nil {
		return nil
	}
	leftover.end = from
	leftover.capacity = capacity
	leftover.length = length
	if is_new {
		for &value, index in leftover.lower_case {
			value = u8(libc.tolower(c.int(index)))
		}
	}
	search.data = leftover
	return leftover
}

// How to compare the bytes at a position with a keyword.
@(private = "file")
Matcher :: struct {
	key:        []u8,
	// Empty if all bits count.
	mask:       []u8,
	// nil if the case counts.
	lower_case: ^Case_Table,
	// Allowed number of different bytes.
	distance:   c.int,
	// The result of a comparison, 0 or 1, which is no hit.
	is_inverse: c.int,
	// Only equal bytes are a hit.
	is_exact:   bool,
}

@(private = "file")
is_similar :: proc "contextless" (matcher: ^Matcher, data: [^]u8) -> bool {
	distance: c.int = 0
	for wanted, index in matcher.key {
		difference := data[index] ~ wanted
		if difference != 0 && matcher.lower_case != nil {
			difference = matcher.lower_case[data[index]] ~ matcher.lower_case[wanted]
		}
		if len(matcher.mask) > 0 {
			difference &= matcher.mask[index % len(matcher.mask)]
		}
		if difference != 0 {
			distance += 1
			if distance > matcher.distance {
				return false
			}
		}
	}
	return distance <= matcher.distance
}

// Finds the keyword itself.
@(private = "file")
Bytes_Finder :: struct {}

// Finds the keyword in the differences of two consecutive bytes.
@(private = "file")
Delta_Finder :: struct {}

// Returns the index of the first match which starts from start to before limit,
// or -1.
@(private = "file")
find :: proc {
	find_bytes,
	find_deltas,
}

@(private = "file")
find_bytes :: proc "contextless" (_: Bytes_Finder, matcher: ^Matcher, data: []u8, start, limit: int) -> int {
	end := min(limit, len(data) - len(matcher.key) + 1)
	if start >= end {
		return -1
	}
	if matcher.is_exact {
		key := matcher.key
		for index := start; index < end; index += 1 {
			found := libc.memchr(&data[index], c.int(key[0]), uint(end - index))
			if found == nil {
				return -1
			}
			index = intrinsics.ptr_sub(([^]u8)(found), raw_data(data))
			if libc.memcmp(found, raw_data(key), len(key)) == 0 {
				return index
			}
		}
		return -1
	}
	candidates := raw_data(data)
	for index in start ..< end {
		if c.int(is_similar(matcher, candidates[index:])) != matcher.is_inverse {
			return index
		}
	}
	return -1
}

@(private = "file")
find_deltas :: proc "contextless" (_: Delta_Finder, matcher: ^Matcher, data: []u8, start, limit: int) -> int {
	key := matcher.key
	first := key[0]
	bytes := raw_data(data)
	next: for index in start ..< min(limit, len(data) - len(key)) {
		if bytes[index + 1] - bytes[index] != first {
			continue
		}
		window := data[index:][:len(key) + 1]
		for position in 1 ..< len(key) {
			if window[position + 1] - window[position] != key[position] {
				continue next
			}
		}
		return index
	}
	return -1
}

@(private = "file")
Scan_Result :: enum {
	Done,
	Failure,
	// The search has to stop.
	Stopped,
}

// Report the matches of the keyword which start in data[start:limit]. address is
// the one of data.
@(private = "file")
scan :: proc "contextless" (
	search: ^Search,
	keyword: ^Keyword,
	matcher: ^Matcher,
	finder: $Finder,
	data: []u8,
	start, limit: int,
	address: u64,
) -> Scan_Result {
	// A delta needs one more byte.
	EXTRA :: 1 when Finder == Delta_Finder else 0
	step := 1 if search.overlap else len(matcher.key) + EXTRA
	for position := start;; position += step {
		position = find(finder, matcher, data, position, limit)
		if position < 0 {
			return .Done
		}
		result := rz_search_legacy_hit_new(search, keyword, address + u64(position))
		keyword.last += EXTRA
		if result == 0 {
			return .Failure
		}
		if result > 1 {
			return .Stopped
		}
	}
}

// Search a block for all keywords, also at the end of the previous block if from
// is the address after it.
@(private = "file")
update :: proc "contextless" (
	search: ^Search,
	from: u64,
	data: [^]u8,
	length: c.int,
	finder: $Finder,
) -> c.int {
	if length < 0 {
		return -1
	}
	EXTRA :: 1 when Finder == Delta_Finder else 0
	block := data[:length]
	old_count := search.hit_count
	longest := 0
	for node := search.keywords.head; node != nil; node = node.next {
		keyword := (^Keyword)(node.val)
		longest = max(longest, int(keyword.length) + EXTRA)
	}
	if longest == 0 {
		return 0
	}
	// The part of a match which can be in the previous block.
	kept := longest - 1
	leftover := prepare_leftover(search, from, kept)
	if leftover == nil {
		return -1
	}
	boundary := leftover_bytes(leftover)[:leftover.length + min(kept, len(block))]
	copy(boundary[leftover.length:], block)

	for node := search.keywords.head; node != nil; node = node.next {
		keyword := (^Keyword)(node.val)
		if keyword.length == 0 {
			// Length of the last match of a regexp search
			continue
		}
		matcher := Matcher {
			key        = keyword.bytes[:keyword.length],
			mask       = keyword.mask[:keyword.mask_length],
			lower_case = &leftover.lower_case if keyword.is_caseless != 0 else nil,
			distance   = search.distance,
			is_inverse = search.is_inverse,
		}
		matcher.is_exact =
			len(matcher.mask) == 0 && matcher.lower_case == nil && matcher.distance == 0 && matcher.is_inverse == 0

		// Skip the last hit, and matches which end in the previous block.
		start := max(leftover.length - len(matcher.key) - EXTRA + 1, 0)
		if gap := from - keyword.last; !search.overlap && gap < u64(leftover.length) {
			start = max(start, leftover.length - int(gap))
		}
		result := scan(
			search,
			keyword,
			&matcher,
			finder,
			boundary,
			start,
			leftover.length,
			from - u64(leftover.length),
		)
		if result == .Done {
			start = 0
			if !search.overlap && from < keyword.last {
				start = int(min(keyword.last - from, u64(len(block))))
			}
			result = scan(search, keyword, &matcher, finder, block, start, len(block), from)
		}
		switch result {
		case .Failure:
			return -1
		case .Stopped:
			return new_hits(search, old_count)
		case .Done:
		}
	}

	tail := block if len(block) >= kept else boundary
	tail = tail[max(len(tail) - kept, 0):]
	intrinsics.mem_copy(leftover_bytes(leftover), raw_data(tail), len(tail))
	leftover.length = len(tail)
	leftover.end = from + u64(len(block))
	return new_hits(search, old_count)
}

// Search for the differences between the consecutive bytes of a text.
@(export)
rz_search_deltakey_update :: proc "c" (search: ^Search, from: u64, data: [^]u8, length: c.int) -> c.int {
	return update(search, from, data, length, Delta_Finder{})
}

// Search for the bytes of the keywords. This honours all options of the search
// and the keywords.
@(export)
rz_search_mybinparse_update :: proc "c" (search: ^Search, from: u64, data: [^]u8, length: c.int) -> c.int {
	return update(search, from, data, length, Bytes_Finder{})
}

// Every string in the block is a hit of every keyword.
@(export)
rz_search_strings_update :: proc "c" (search: ^Search, from: u64, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(search != nil && data != nil && length != 0) || length < 0 {
		return -1
	}
	strings := util.rz_list_newf(free_detected_string)
	if strings == nil {
		return 0
	}
	defer util.rz_list_free(strings)
	options := util.Scan_Options {
		max_str_length = c.size_t(length),
		min_str_length = c.size_t(search.string_min),
	}
	if util.rz_scan_strings_raw(data, strings, &options, from, from + u64(length), .Guess) <= 0 {
		return 0
	}
	old_count := search.hit_count
	for node := search.keywords.head; node != nil; node = node.next {
		for found := strings.head; found != nil; found = found.next {
			address := (^util.Detected_String)(found.val).address
			switch rz_search_legacy_hit_new(search, (^Keyword)(node.val), address) {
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

@(export)
rz_search_magic_update :: proc "c" (search: ^Search, from: u64, data: [^]u8, length: c.int) -> c.int {
	libc.fprintf(libc.stderr, "TODO: import librz/core/cmd_search.c /m implementation into rsearch\n")
	return 0
}

// Set the number of bytes in which a hit may differ from the keyword.
@(export)
rz_search_set_distance :: proc "c" (search: ^Search, distance: c.int) {
	if distance >= DISTANCE_LIMIT {
		libc.fprintf(libc.stderr, "Invalid distance\n")
		search.distance = 0
	} else {
		search.distance = max(distance, 0)
	}
}

@(export)
rz_search_pattern_size :: proc "c" (search: ^Search, size: c.int) {
	search.pattern_size = u32(size)
}

@(export)
rz_search_set_callback :: proc "c" (search: ^Search, callback: Hit_Callback, user: rawptr) {
	search.callback = callback
	search.user = user
}

// Search the block at address from. Returns the number of new hits, or -1 on
// failure, which includes a length that is negative or more than max(c.int).
@(export)
rz_search_update :: proc "c" (search: ^Search, from: u64, data: [^]u8, length: c.long) -> c.int {
	if length < 0 || i64(length) > i64(max(c.int)) {
		return -1
	}
	if search.update == nil {
		libc.fprintf(libc.stderr, "rz_search_update: No search method defined\n")
		return -1
	}
	if search.max_hits != 0 && search.hit_count >= search.max_hits {
		return 0
	}
	return search.update(search, from, data, c.int(length))
}

@(export)
rz_search_update_i :: proc "c" (search: ^Search, from: u64, data: [^]u8, length: c.long) -> c.int {
	return rz_search_update(search, from, data, length)
}

@(private = "file")
append_hit :: proc "c" (keyword: ^Keyword, hits: rawptr, address: u64) -> c.int {
	hit := (^Legacy_Hit)(util.malloc(size_of(Legacy_Hit)))
	if hit == nil {
		return 0
	}
	hit^ = {keyword, address}
	util.rz_list_append((^util.List)(hits), hit)
	return 1
}

// Returns the hits in the block as a list of ^Legacy_Hit, which the caller frees
// together with its elements. It replaces the callback of the search.
@(export)
rz_search_find :: proc "c" (search: ^Search, address: u64, data: [^]u8, length: c.int) -> ^util.List {
	hits := util.rz_list_new()
	rz_search_set_callback(search, append_hit, hits)
	rz_search_update(search, address, data, c.long(length))
	return hits
}

// Takes ownership of the keyword. Returns 0 if it is nil or empty, in which case
// it stays with the caller.
@(export)
rz_search_kw_add :: proc "c" (search: ^Search, keyword: ^Keyword) -> c.int {
	if keyword == nil || keyword.length == 0 {
		return 0
	}
	keyword.index = search.keyword_count
	search.keyword_count += 1
	util.rz_list_append(search.keywords, keyword)
	return 1
}

@(export)
rz_search_reset :: proc "c" (search: ^Search, mode: Mode) {
	search.hit_count = 0
	if rz_search_set_mode(search, mode) == 0 {
		report_mode(mode)
	}
}

// Remove all keywords and hits.
@(export)
rz_search_kw_reset :: proc "c" (search: ^Search) {
	util.rz_list_purge(search.keywords)
	util.rz_list_purge(search.hits)
	util.free(search.data)
	search.data = nil
}
