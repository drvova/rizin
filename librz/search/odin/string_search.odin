// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024-2025 Rot127 <rot127@posteo.com>
// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
String_Search :: struct {
	options:   util.Scan_Options,
	// The strings to search as a ^util.Pointer_Vector of ^util.Detected_String for
	// each thread, because a regex can only be used by one thread at a time.
	strings:   ^util.Pointer_Vector,
	// The vectors in strings which no thread uses.
	available: ^util.Thread_Queue,
}

// Enough for "string." and the name of every encoding.
@(private = "file")
Hit_Name :: [64]u8

@(private = "file")
UTF32_CODE_POINT_WIDTH :: 4

// Returns true if strings of this encoding are searched in the decoded data,
// and false if the regex matches the data itself.
@(export)
rz_search_str_enc_needs_scanning :: proc "c" (encoding: util.String_Encoding) -> c.bool {
	switch encoding {
	case .Ascii, .Utf8, .Mutf8, .Utf16_LE, .Utf32_LE, .Utf16_BE, .Utf32_BE:
		return false
	case .Ibm037, .Ibm290, .Ebcdic_UK, .Ebcdic_US, .Ebcdic_ES, .Guess:
		return true
	case .Settings:
	}
	util.warn_if_reached()
	return true
}

// Checks if every aligned address is also aligned to the code points.
@(private = "file")
code_points_align :: proc "contextless" (encoding: util.String_Encoding, alignment: c.size_t) -> bool {
	if !util.precondition(alignment != 0) {
		return false
	}
	width := util.rz_string_enc_code_point_width(encoding)
	if width == alignment {
		return true
	}
	#partial switch encoding {
	case .Settings:
		util.warn_if_reached()
		return false
	case .Guess:
		return false
	}
	return width != 0 && alignment % width == 0
}

@(private = "file")
can_match_directly :: proc "contextless" (encoding: util.String_Encoding, alignment: c.size_t) -> bool {
	return bool(util.rz_string_enc_is_utf_native_endian(encoding)) && code_points_align(encoding, alignment)
}

@(private = "file")
hit_name :: proc "contextless" (name: ^Hit_Name, encoding: util.String_Encoding) -> cstring {
	libc.snprintf(&name[0], len(name), "string.%s", util.rz_str_enc_as_string(encoding))
	return cstring(&name[0])
}

// Finds the string in data, which has the encoding and the byte order of the
// regex and starts at the offset shift of the searched chunk. The alignment of
// the hits is relative to the chunk.
@(private = "file")
find_native :: proc "contextless" (
	find: ^util.Detected_String,
	alignment: c.size_t,
	match_overlap: bool,
	chunk_address: u64,
	shift: int,
	data: []u8,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> bool {
	match_all := util.rz_regex_match_all_overlap_multi if match_overlap else util.rz_regex_match_all_multi
	matches := match_all(find.regex, raw_data(data), c.size_t(len(data)), 0, 0)
	if matches == nil {
		return false
	}
	defer util.rz_pvector_free(matches)
	name_buffer: Hit_Name
	name: cstring
	width := util.rz_string_enc_code_point_width(find.encoding)
	for match in pointer_elements(matches, util.Pointer_Vector) {
		groups := pointer_elements(match, util.Regex_Match)
		if len(groups) == 0 || groups[0] == nil {
			log_error("search: Failed to get group of match.\n")
			return false
		}
		whole := groups[0]
		offset := u64(shift) + u64(whole.start * width)
		if alignment_padding(offset, alignment) != 0 {
			continue
		}
		if name == nil {
			name = hit_name(&name_buffer, find.encoding)
		}
		detail := rz_search_hit_detail_unsigned_new(u64(whole.length))
		hit := rz_search_hit_new(name, chunk_address + offset, whole.length * width, detail)
		push_hit(hits, hit_count, hit) or_return
	}
	return true
}

// Finds a string in UTF-8, UTF-16 or UTF-32 if the hits can have an offset which
// is not aligned to the code points, or if the string has the other byte order.
@(private = "file")
find_adjusted :: proc "contextless" (
	options: ^Find_Options,
	find: ^util.Detected_String,
	alignment: c.size_t,
	address: u64,
	data: []u8,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> bool {
	if options.alignment == 0 || options.alignment == 3 || raw_data(data) == nil || len(data) == 0 {
		util.warn_if_reached()
		return false
	}
	width := util.rz_string_enc_code_point_width(find.encoding)
	swap := !util.rz_string_enc_is_utf_native_endian(find.encoding)
	// The strings can start at any aligned offset, so all distinct sequences of
	// code points are searched.
	for shift: c.size_t = 0; shift < min(width, c.size_t(len(data))); shift += alignment {
		shifted := data[shift:]
		copied: [^]u8
		if shift != 0 || swap {
			copied = copy_bytes(raw_data(shifted), c.size_t(len(shifted)))
			if copied == nil {
				util.warn_if_reached()
				return false
			}
			shifted = copied[:len(shifted)]
		}
		defer util.free(copied)
		if swap {
			if width == UTF32_CODE_POINT_WIDTH {
				util.rz_mem_swap_bytes_4_inplace(copied, c.size_t(len(shifted)))
			} else {
				util.rz_mem_swap_bytes_2_inplace(copied, c.size_t(len(shifted)))
			}
		}
		find_native(find, alignment, bool(options.match_overlap), address, int(shift), shifted, hits, hit_count) or_return
	}
	return true
}

// Returns the position of a match in the data from which the string was decoded.
@(private = "file")
encoded_range :: proc "contextless" (detected: ^util.Detected_String, match: ^util.Regex_Match) -> (offset, size: u64) {
	#partial switch detected.encoding {
	case .Utf8, .Ascii:
	case:
		if detected.byte_mem_map != nil {
			offset = detected.byte_mem_map[match.start]
			return offset, detected.byte_mem_map[match.start + match.length] - offset
		}
	}
	return detected.address + u64(match.start), u64(match.length)
}

// Decodes all strings in the buffer and finds the string in them. This is slow,
// so it is only used for encodings which a regex cannot match.
@(private = "file")
find_decoded :: proc "contextless" (
	search: ^String_Search,
	find: ^util.Detected_String,
	alignment: c.size_t,
	match_overlap: bool,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> bool {
	found := util.rz_list_newf(util.List_Free(util.rz_detected_string_free))
	if found == nil {
		log_error("search: failed to allocate found list for strings collection\n")
		return false
	}
	defer util.rz_list_free(found)
	// The scan changes the options, which all threads share.
	options := search.options
	if util.rz_scan_strings_whole_buf(buffer, found, &options, find.encoding) < 0 {
		log_error("Failed to scan buffer for strings.\n")
		return false
	}
	match_all := util.rz_regex_match_all_overlap if match_overlap else util.rz_regex_match_all
	for node := found.head; node != nil; node = node.next {
		detected := (^util.Detected_String)(node.val)
		matches := match_all(find.regex.code, cstring(detected.text), util.REGEX_ZERO_TERMINATED, 0, 0)
		defer util.rz_pvector_free(matches)
		name_buffer: Hit_Name
		name: cstring
		for match in pointer_elements(matches, util.Pointer_Vector) {
			groups := pointer_elements(match, util.Regex_Match)
			if len(groups) == 0 || groups[0] == nil {
				log_error("search: Failed to get group of match.\n")
				return false
			}
			offset, size := encoded_range(detected, groups[0])
			if alignment_padding(offset, alignment) != 0 {
				continue
			}
			if name == nil {
				name = hit_name(&name_buffer, detected.encoding)
			}
			detail := rz_search_hit_detail_unsigned_new(u64(find.length))
			push_hit(hits, hit_count, rz_search_hit_new(name, address + offset, c.size_t(size), detail)) or_return
		}
	}
	return true
}

@(private = "file")
string_find :: proc "c" (
	options: ^Find_Options,
	user: rawptr,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> c.bool {
	if !util.precondition(options != nil) {
		return false
	}
	search := (^String_Search)(user)
	strings: rawptr
	if !util.rz_th_queue_pop(search.available, false, &strings) || strings == nil {
		return false
	}
	defer util.rz_th_queue_push(search.available, strings, true)

	data := buffer_bytes(buffer)
	match_overlap := bool(options.match_overlap)
	hit_count^ = 0
	for find in pointer_elements((^util.Pointer_Vector)(strings), util.Detected_String) {
		// Both are powers of 2, so the larger one satisfies both.
		alignment := max(options.alignment, find.alignment)
		if can_match_directly(find.encoding, options.alignment) {
			find_native(find, alignment, match_overlap, address, 0, data, hits, hit_count) or_return
		} else if util.rz_string_enc_is_utf(find.encoding) {
			find_adjusted(options, find, alignment, address, data, hits, hit_count) or_return
		} else {
			find_decoded(search, find, alignment, match_overlap, address, buffer, hits, hit_count) or_return
		}
	}
	return true
}

@(private = "file")
string_is_empty :: proc "c" (user: rawptr) -> c.bool {
	for strings in pointer_elements((^String_Search)(user).strings, util.Pointer_Vector) {
		if strings.v.len != 0 {
			return false
		}
	}
	return true
}

@(private = "file")
string_free :: proc "c" (user: rawptr) {
	if user == nil {
		return
	}
	search := (^String_Search)(user)
	util.rz_pvector_free(search.strings)
	util.rz_th_queue_free(search.available)
	util.free(search)
}

// Creates the strings of each thread. Returns false if there is not enough
// memory.
@(private = "file")
init_string_search :: proc "contextless" (search: ^String_Search, thread_count: c.size_t) -> bool {
	search.strings = util.rz_pvector_new(util.Pointer_Free(util.rz_pvector_free))
	search.available = util.rz_th_queue_new(util.Thread_Queue_Size(thread_count), nil)
	if search.strings == nil || search.available == nil {
		return false
	}
	for _ in 0 ..< thread_count {
		strings := util.rz_pvector_new(util.Pointer_Free(util.rz_detected_string_free))
		if strings == nil {
			return false
		}
		if util.rz_vector_push(&search.strings.v, &strings) == nil {
			util.rz_pvector_free(strings)
			return false
		}
		if !util.rz_th_queue_push(search.available, strings, true) {
			return false
		}
	}
	return true
}

// Returns a collection to search for strings with up to thread_count threads, or
// nil on failure. The options are only required for the encodings for which
// rz_search_str_enc_needs_scanning() returns true.
@(export)
rz_search_collection_strings :: proc "c" (options: ^util.Scan_Options, thread_count: c.size_t) -> ^Collection {
	if !util.precondition(thread_count != 0) {
		return nil
	}
	search := (^String_Search)(util.calloc(1, size_of(String_Search)))
	if search == nil {
		log_error("search: failed to allocate StringSearch\n")
		return nil
	}
	if !init_string_search(search, thread_count) {
		log_error("search: failed to initialize string collection\n")
		string_free(search)
		return nil
	}
	if options != nil {
		search.options = options^
	}
	return rz_search_collection_new_bytes_space(string_find, string_is_empty, string_free, search)
}

// Returns the string to search, or nil on failure.
@(private = "file")
compile_string :: proc "contextless" (
	pattern: cstring,
	flags: u32,
	alignment: c.size_t,
	encoding: util.String_Encoding,
) -> ^util.Detected_String {
	text := util.rz_str_dup(pattern)
	if text == nil {
		log_error("Failed to clone regex pattern\n")
		return nil
	}
	regex_encoding := util.Regex_Encoding.Utf8
	#partial switch encoding {
	case .Utf16_LE, .Utf16_BE:
		regex_encoding = .Utf16
	case .Utf32_LE, .Utf32_BE:
		regex_encoding = .Utf32
	}
	regex := util.rz_regex_new_multi(pattern, flags, 0, regex_encoding)
	if regex == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to compile regex pattern: '%s'\n", pattern)
		util.free(rawptr(text))
		return nil
	}
	find := (^util.Detected_String)(util.calloc(1, size_of(util.Detected_String)))
	if find == nil {
		log_error("Failed allocate memory for RzDetectedString\n")
		util.free(rawptr(text))
		util.rz_regex_free_multi(regex)
		return nil
	}
	find^ = {
		text      = ([^]u8)(text),
		regex     = regex,
		length    = u32(util.strlen(text)),
		encoding  = encoding,
		alignment = alignment,
	}
	return find
}

// Adds a regex, whose matches must have the given alignment.
@(export)
rz_search_collection_string_add :: proc "c" (
	collection: ^Collection,
	pattern: cstring,
	flags: u32,
	alignment: c.size_t,
	encoding: util.String_Encoding,
) -> c.bool {
	if !util.precondition(collection != nil && pattern != nil) {
		return false
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(string_find)) {
		log_error("search: cannot add string to non-string collection\n")
		return false
	}
	search := (^String_Search)(collection.user)
	if rz_search_str_enc_needs_scanning(encoding) && search.options.max_str_length == 0 {
		log_error(
			"Cannot add pattern to collection: RzUtilStrScanOptions::max_str_length == 0.This is not allowed if the searched encoding requires string scanning.\n",
		)
		return false
	}
	if ([^]u8)(pattern)[0] == 0 {
		log_error("search: cannot add an empty string to a string collection\n")
		return false
	}
	for strings in pointer_elements(search.strings, util.Pointer_Vector) {
		find := compile_string(pattern, flags, alignment, encoding)
		if find == nil {
			return false
		}
		if util.rz_vector_push(&strings.v, &find) == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "search: cannot add the string '%s'.\n", pattern)
			util.rz_detected_string_free(find)
			return false
		}
	}
	return true
}

// Checks if the options allow a fast search, and logs suggestions if they do not.
// Returns true for collections of another kind.
@(export)
rz_search_collection_strings_check_config_improvements :: proc "c" (
	collection: ^Collection,
	boundaries: ^util.List,
	search_options: ^Options,
	scan_options: ^util.Scan_Options,
	log_suggestions: c.bool,
) -> c.bool {
	if search_options == nil ||
	   search_options.find_options == nil ||
	   collection == nil ||
	   collection.find != rawptr(string_find) {
		return true
	}
	alignment := search_options.find_options.alignment
	for strings in pointer_elements((^String_Search)(collection.user).strings, util.Pointer_Vector) {
		for find in pointer_elements(strings, util.Detected_String) {
			if find.encoding == .Guess {
				if log_suggestions {
					util.rz_log_str(
						#procedure,
						#file,
						#line,
						.Warn,
						nil,
						"The string encoding for the search is set to \"guess\".\n" +
						"The search will consume vastly more resources and the guessing is unreliable.\n" +
						"You can set a specific encoding with 'e str.encoding=<encoding>'.\n",
					)
				}
				return false
			}
			if !code_points_align(find.encoding, alignment) {
				if log_suggestions {
					util.rz_log_str(
						#procedure,
						#file,
						#line,
						.Info,
						nil,
						"The string encoding has code points of more than 1 byte. But search.align is set to 1.\n" +
						"The search will consume more resources, because alignment is not a multiple of the code point size.\n" +
						"For larger binaries consider to change the encoding to a multiple of 2 (UTF-16) or 4 (UTF-32).\n",
					)
				}
				return false
			}
		}
	}
	return true
}
