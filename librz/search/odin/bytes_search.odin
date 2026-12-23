// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
BYTE_PATTERN_REGEX :: "^(0x)?([a-fA-F.0-9]+)(:(0x)?([a-fA-F0-9.]+))?$"

// The groups of BYTE_PATTERN_REGEX.
@(private = "file")
BYTES_GROUP :: 2

@(private = "file")
MASK_GROUP :: 5

// The number of addresses which are checked at once for a pattern.
@(private = "file")
BLOCK_SIZE :: 16

@(private = "file")
Block :: #simd[BLOCK_SIZE]u8

// Returns a pattern which searches bytes, or the matches of the regex in bytes.
// It owns bytes and mask, but not the description. Mask and description can be
// nil. Returns nil on failure, also if the regex is invalid.
@(export)
rz_search_bytes_pattern_new :: proc "c" (
	bytes, mask: [^]u8,
	length: c.size_t,
	description: cstring,
	compile_regex: c.bool,
) -> ^Bytes_Pattern {
	if !util.precondition(bytes != nil && length > 0) {
		return nil
	}
	pattern := (^Bytes_Pattern)(util.calloc(1, size_of(Bytes_Pattern)))
	if pattern == nil {
		log_error("Failed to allocate pattern struct.\n")
		util.free(bytes)
		util.free(mask)
		return nil
	}
	pattern^ = {
		description = description,
		bytes       = bytes,
		mask        = mask,
		length      = length,
	}
	if compile_regex {
		pattern.regex = util.rz_regex_new_bytes(bytes, length, util.REGEX_EXTENDED, 0, nil)
		if pattern.regex == nil {
			rz_search_bytes_pattern_free(pattern)
			return nil
		}
	}
	return pattern
}

@(export)
rz_search_bytes_pattern_free :: proc "c" (pattern: ^Bytes_Pattern) {
	if pattern == nil {
		return
	}
	util.free(pattern.bytes)
	util.rz_regex_free(pattern.regex)
	util.free(pattern.mask)
	util.free(pattern)
}

// Returns the description, or nil if there is none.
@(export)
rz_search_bytes_pattern_desc :: proc "c" (pattern: ^Bytes_Pattern) -> cstring {
	if !util.precondition(pattern != nil) {
		return nil
	}
	return pattern.description
}

// Returns the number of bytes.
@(export)
rz_search_bytes_pattern_len :: proc "c" (pattern: ^Bytes_Pattern) -> c.size_t {
	if !util.precondition(pattern != nil) {
		return 0
	}
	return pattern.length
}

@(export)
rz_search_bytes_pattern_copy :: proc "c" (pattern: ^Bytes_Pattern) -> ^Bytes_Pattern {
	if !util.precondition(pattern != nil) {
		return nil
	}
	return rz_search_bytes_pattern_new(
		copy_bytes(pattern.bytes, pattern.length),
		copy_bytes(pattern.mask, pattern.length),
		pattern.length,
		pattern.description,
		pattern.regex != nil,
	)
}

@(private = "file")
parse_custom_mask :: proc "contextless" (
	text: [^]u8,
	mask_match, bytes_match: ^util.Regex_Match,
	mask: [^]u8,
) -> bool {
	if mask_match.length != bytes_match.length {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Mask and bytes must have the same number of nibbles. But they mismatch: %zu != %zu\n",
			mask_match.length,
			bytes_match.length,
		)
		return false
	}
	if libc.strchr(cstring(text[bytes_match.start:]), '.') != nil {
		log_error("With a custom mask no wildcards are allowed.\n")
		return false
	}
	util.rz_hex_str2bin_mask(text[mask_match.start:], mask, nil, false)
	return true
}

// Fills bytes and mask, which have space for text. Returns the number of bytes,
// and if the mask has to be used. ok is false if text is not a valid pattern.
@(private = "file")
parse_byte_pattern :: proc "contextless" (text: cstring, bytes, mask: [^]u8) -> (size: c.size_t, use_mask, ok: bool) {
	colon_count := util.rz_str_char_count(text, ':')
	if colon_count > 1 {
		log_error("More than one ':' is invalid.\n")
		return
	}
	has_wildcard := libc.strchr(text, '.') != nil
	has_custom_mask := colon_count == 1

	if util.rz_regex_contains("[^a-fA-F0-9.:x]", text, util.REGEX_ZERO_TERMINATED, 0, 0) {
		log_error(
			"Pattern contains forbitten characters. Allowed is only '0x', '0-9', 'a-f', 'A-F', '.' and ':'.\n",
		)
		return
	}
	regex := util.rz_regex_new(BYTE_PATTERN_REGEX, 0, 0, nil)
	matches := util.rz_regex_match_all_not_grouped(regex, text, util.REGEX_ZERO_TERMINATED, 0, 0)
	util.rz_regex_free(regex)
	if matches == nil {
		log_error("Regex matching failed.\n")
		return
	}
	defer util.rz_pvector_free(matches)

	groups := pointer_elements(matches, util.Regex_Match)
	if len(groups) <= (MASK_GROUP if has_custom_mask else BYTES_GROUP) {
		log_error("Regex matching failed. Wrong group count.\n")
		return
	}
	bytes_match := groups[BYTES_GROUP]
	characters := ([^]u8)(text)
	if has_custom_mask {
		mask_match := groups[MASK_GROUP]
		if libc.strchr(cstring(characters[mask_match.length:]), '.') != nil {
			log_error("The mask cannot contain wildcards.\n")
			return
		}
		if !parse_custom_mask(characters, mask_match, bytes_match, mask) {
			return
		}
	}

	digits := util.rz_str_newlen(cstring(characters[bytes_match.start:]), c.int(bytes_match.length))
	size = util.rz_hex_str2bin_mask(digits, bytes, nil if has_custom_mask else mask, false)
	util.free(digits)
	return size, has_custom_mask || has_wildcard || bytes_match.length % 2 == 1, true
}

// Parses `<bytes>` or `<bytes>:<mask>`, both are hexadecimal and may start with
// 0x. The mask must be as long as the bytes. Without a mask a '.' stands for any
// nibble. An odd number of nibbles is extended with a wildcard on the left.
//
// Examples: `a987`, `.a9...c.99`, `a907:ff0f`, `0xa907:0xff0f`.
@(export)
rz_search_parse_byte_pattern :: proc "c" (text, description: cstring) -> ^Bytes_Pattern {
	if !util.precondition(text != nil) {
		return nil
	}
	capacity := util.strlen(text) + 1
	bytes := ([^]u8)(util.calloc(capacity, 1))
	mask := ([^]u8)(util.calloc(capacity, 1))
	size: c.size_t
	use_mask, ok: bool
	if bytes == nil || mask == nil {
		log_error("Allocation falied.\n")
	} else {
		size, use_mask, ok = parse_byte_pattern(text, bytes, mask)
	}
	if !ok {
		util.free(mask)
		util.free(bytes)
		return nil
	}
	if !use_mask {
		util.free(mask)
		mask = nil
	}
	return rz_search_bytes_pattern_new(bytes, mask, size, description, false)
}

@(private = "file")
find_regex :: proc "contextless" (
	options: ^Find_Options,
	pattern: ^Bytes_Pattern,
	address: u64,
	data: []u8,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> bool {
	match_all := util.rz_regex_match_all_overlap if options.match_overlap else util.rz_regex_match_all
	matches := match_all(pattern.regex, cstring(raw_data(data)), c.size_t(len(data)), 0, 0)
	defer util.rz_pvector_free(matches)
	for match in pointer_elements(matches, util.Pointer_Vector) {
		whole := pointer_elements(match, util.Regex_Match)[0]
		start := address + u64(whole.start)
		if alignment_padding(start, options.alignment) != 0 {
			continue
		}
		push_hit(hits, hit_count, rz_search_hit_new(pattern.description, start, whole.length, nil)) or_return
	}
	return true
}

// Returns the first offset from which on the bytes of the pattern are in data,
// or -1. Performance critical.
@(private = "file")
index_pattern :: proc "contextless" (
	pattern: ^Bytes_Pattern,
	address: u64,
	data: []u8,
	start: int,
	alignment: c.size_t,
) -> int #no_bounds_check {
	if u64(pattern.length) > u64(len(data)) {
		return -1
	}
	length := int(pattern.length)
	last := len(data) - length
	bytes := pattern.bytes
	if mask := pattern.mask; mask != nil {
		first_mask := mask[0]
		first := bytes[0] & first_mask
		search: for offset := start; offset <= last; offset += 1 {
			if padding := alignment_padding(address + u64(offset), alignment); padding != 0 {
				offset += padding
				if offset > last {
					break
				}
			}
			if data[offset] & first_mask != first {
				continue
			}
			for i in 1 ..< length {
				if (data[offset + i] ~ bytes[i]) & mask[i] != 0 {
					continue search
				}
			}
			return offset
		}
		return -1
	}
	if alignment > 1 {
		for offset := start; offset <= last; offset += 1 {
			offset += alignment_padding(address + u64(offset), alignment)
			if offset > last {
				break
			}
			if data[offset] == bytes[0] && libc.memcmp(&data[offset], bytes, c.size_t(length)) == 0 {
				return offset
			}
		}
		return -1
	}
	// Few places have the first and the last byte, even if one of them is common.
	firsts, lasts: Block = bytes[0], bytes[length - 1]
	offset := start
	for ; offset + BLOCK_SIZE <= last + 1; offset += BLOCK_SIZE {
		candidates := intrinsics.simd_extract_msbs(
			intrinsics.simd_bit_and(
				intrinsics.simd_lanes_eq(intrinsics.unaligned_load((^Block)(&data[offset])), firsts),
				intrinsics.simd_lanes_eq(intrinsics.unaligned_load((^Block)(&data[offset + length - 1])), lasts),
			),
		)
		for i in candidates {
			if libc.memcmp(&data[offset + i], bytes, c.size_t(length)) == 0 {
				return offset + i
			}
		}
	}
	for ; offset <= last; offset += 1 {
		if data[offset] == bytes[0] && libc.memcmp(&data[offset], bytes, c.size_t(length)) == 0 {
			return offset
		}
	}
	return -1
}

@(private = "file")
bytes_find :: proc "c" (
	options: ^Find_Options,
	user: rawptr,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> c.bool {
	if options == nil {
		log_error("bytes_find requires valid find options.\n")
		return false
	}
	data := buffer_bytes(buffer)
	hit_count^ = 0
	for pattern in pointer_elements((^util.Pointer_Vector)(user), Bytes_Pattern) {
		if pattern.regex != nil {
			find_regex(options, pattern, address, data, hits, hit_count) or_return
			continue
		}
		step := 1 if options.match_overlap else int(pattern.length)
		offset := 0
		for {
			offset = index_pattern(pattern, address, data, offset, options.alignment)
			if offset < 0 {
				break
			}
			hit := rz_search_hit_new(pattern.description, address + u64(offset), pattern.length, nil)
			push_hit(hits, hit_count, hit) or_return
			offset += step
		}
	}
	return true
}

@(private = "file")
bytes_is_empty :: proc "c" (user: rawptr) -> c.bool {
	return len(pointer_elements((^util.Pointer_Vector)(user), Bytes_Pattern)) == 0
}

@(private = "file")
free_patterns :: proc "c" (user: rawptr) {
	util.rz_pvector_free((^util.Pointer_Vector)(user))
}

// Returns a collection to search for sequences of bytes, or nil on failure.
@(export)
rz_search_collection_bytes :: proc "c" () -> ^Collection {
	patterns := util.rz_pvector_new(util.Pointer_Free(rz_search_bytes_pattern_free))
	if patterns == nil {
		log_error("search: failed to initialize bytes collection\n")
		return nil
	}
	return rz_search_collection_new_bytes_space(bytes_find, bytes_is_empty, free_patterns, patterns)
}

@(private = "file")
add_pattern :: proc "contextless" (collection: ^Collection, pattern: ^Bytes_Pattern) -> bool {
	element := pattern
	return util.rz_vector_push(&(^util.Pointer_Vector)(collection.user).v, &element) != nil
}

// Adds a pattern, which is always released by this function on failure.
@(export)
rz_search_collection_bytes_add_pattern :: proc "c" (collection: ^Collection, pattern: ^Bytes_Pattern) -> c.bool {
	if !util.precondition(collection != nil && pattern != nil) {
		return false
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(bytes_find)) {
		log_error("search: cannot add hex to non-bytes collection\n")
		rz_search_bytes_pattern_free(pattern)
		return false
	}
	if !add_pattern(collection, pattern) {
		log_error("search: cannot add byte pattern to search.\n")
		rz_search_bytes_pattern_free(pattern)
		return false
	}
	return true
}

// Adds a copy of the bytes and the mask, which can be nil. The description must
// outlive the collection.
@(export)
rz_search_collection_bytes_add :: proc "c" (
	collection: ^Collection,
	description: cstring,
	bytes, mask: [^]u8,
	length: c.size_t,
) -> c.bool {
	if !util.precondition(collection != nil && description != nil && bytes != nil) {
		return false
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(bytes_find)) {
		log_error("search: cannot add bytes to non-bytes collection\n")
		return false
	}
	if length < 1 {
		log_error("search: cannot add an empty byte sequence to a bytes collection\n")
		return false
	}
	if ([^]u8)(description)[0] == 0 {
		log_error("search: metadata is empty for the bytes collection\n")
		return false
	}
	pattern := rz_search_bytes_pattern_new(
		copy_bytes(bytes, length),
		copy_bytes(mask, length),
		length,
		description,
		false,
	)
	if pattern == nil {
		return false
	}
	if !add_pattern(collection, pattern) {
		log_error("search: cannot add bytes pattern.\n")
		rz_search_bytes_pattern_free(pattern)
		return false
	}
	return true
}
