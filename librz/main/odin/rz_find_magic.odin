// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-find: file types, found with magic signatures.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import search "rz:search/odin"
import util "rz:util/odin"

// Mirrors RZ_SDB_MAGIC, the directory of the signatures below a prefix.
@(private = "file")
SIGNATURES :: #config(RZ_SDB, "share/rizin") + "/magic"

// Mirrors RZ_MAGIC_BUF_SIZE: the bytes which are looked at, and the longest value behind
// each of them.
@(private = "file")
CHUNK_SIZE :: 256 * 1024 * (1 + 32)

// The range of the options -f and -t. It is nil for all of the file.
@(private = "file")
selected_ranges :: proc "contextless" (options: ^Find_Options, size: u64) -> (ranges: ^util.List, ok: bool) {
	to := min(options.to, size) if options.to != 0 else size
	if options.from == 0 && to == size {
		return nil, true
	}
	if options.from >= to {
		return nil, false
	}
	ranges = util.rz_list_newf(util.free)
	range := (^search.Address_Range)(libc.malloc(size_of(search.Address_Range)))
	if ranges == nil || range == nil {
		util.rz_list_free(ranges)
		util.free(range)
		return nil, false
	}
	range^ = {options.from, to - options.from}
	util.rz_list_append(ranges, range)
	return ranges, true
}

@(private = "file")
search_options :: proc "contextless" (alignment: c.int) -> ^search.Options {
	options := search.rz_search_opt_new()
	find_options := search.rz_search_find_opt_new()
	if options == nil || find_options == nil {
		search.rz_search_opt_free(options)
		search.rz_search_find_opt_free(find_options)
		return nil
	}
	search.rz_search_opt_set_max_threads(options, 1)
	search.rz_search_opt_set_show_progress_from_str(options, "no")
	search.rz_search_opt_set_chunk_size(options, CHUNK_SIZE)
	search.rz_search_find_opt_set_alignment(find_options, c.size_t(max(alignment, 1)))
	search.rz_search_find_opt_set_overlap_match(find_options, false)
	search.rz_search_opt_set_find_options(options, find_options)
	return options
}

// Returns false if the search did not start, after an error message. The hits are nil if
// the search failed or the range is empty.
@(private = "file")
search_signatures :: proc "contextless" (
	options: ^Find_Options,
	input: Find_Input,
	max_hits: Maybe(c.size_t),
) -> (
	hits: ^util.List,
	ok: bool,
) {
	buffer: ^util.Buffer
	if input.is_stdin {
		buffer = util.rz_buf_new_with_bytes(raw_data(input.stdin), u64(len(input.stdin)))
	} else {
		buffer = util.rz_buf_new_file(input.path, c.int(posix.O_RDONLY), 0)
	}
	if buffer == nil {
		libc.fprintf(libc.stderr, "Cannot open file as buffer: '%s'\n", input.path)
		return
	}
	defer util.rz_buf_free(buffer)

	directory := util.rz_path_system(nil, SIGNATURES)
	defer util.free(directory)
	collection := search.rz_search_collection_magic(cstring(directory)) if directory != nil else nil
	if collection == nil {
		libc.fprintf(libc.stderr, "Cannot initialize magic search\n")
		return
	}
	defer search.rz_search_collection_free(collection)

	settings := search_options(options.alignment)
	if settings == nil {
		libc.fprintf(libc.stderr, "Cannot create search options\n")
		return
	}
	defer search.rz_search_opt_free(settings)
	if limit, is_limited := max_hits.?; is_limited {
		search.rz_search_opt_set_max_hits(settings, limit)
	}

	if ranges, has_bytes := selected_ranges(options, util.rz_buf_size(buffer)); has_bytes {
		hits = search.rz_search_on_buffer(settings, collection, buffer, ranges)
		util.rz_list_free(ranges)
	}
	return hits, true
}

// Allocated.
@(private = "file")
json_escape :: proc "contextless" (text: cstring) -> [^]u8 {
	return util.rz_str_escape_utf8_for_json(text if text != nil else "", -1)
}

identify_input :: proc "contextless" (options: ^Find_Options, input: Find_Input) -> bool {
	hits := search_signatures(options, input, 1) or_return
	if hits == nil {
		libc.fprintf(libc.stderr, "Cannot identify file '%s'\n", input.path)
		return false
	}
	defer util.rz_list_free(hits)
	if hits.head == nil {
		return false
	}
	hit := (^search.Hit)(hits.head.val)
	detail := search.rz_search_hit_detail_as_string(hit)
	defer util.free(rawptr(detail))
	if options.is_json {
		text := json_escape(detail)
		defer util.free(text)
		print_find_separator(options)
		libc.printf("{\"address\":%llu,\"magic\":\"%s\"}", hit.address, text)
	} else {
		libc.printf("0x%08llx %s\n", hit.address, detail if detail != nil else "")
	}
	return true
}

// Prints all file types which are found inside of the file.
search_magic :: proc "contextless" (options: ^Find_Options, input: Find_Input) -> bool {
	hits := search_signatures(options, input, nil) or_return
	if hits == nil {
		return true
	}
	defer util.rz_list_free(hits)
	index: c.size_t
	for node := hits.head; node != nil; node = node.next {
		hit := (^search.Hit)(node.val)
		is_command := options.print_commands && !options.is_json
		flag := search.rz_search_hit_flag_name(hit, c.size_t(options.flag_count) if is_command else index, "hit")
		defer util.free(rawptr(flag))
		detail := search.rz_search_hit_detail_as_string(hit)
		defer util.free(rawptr(detail))
		index += 1
		if is_command {
			options.flag_count += 1
			print_hit_command(input.path, flag, u64(hit.size), hit.address, detail if detail != nil else "")
		} else if options.is_json {
			json_flag := json_escape(flag)
			defer util.free(json_flag)
			json_detail := json_escape(detail)
			defer util.free(json_detail)
			print_find_separator(options)
			libc.printf(
				"{\"offset\":%llu,\"size\":%zu,\"flag\":\"%s\",\"detail\":\"%s\"}",
				hit.address,
				hit.size,
				json_flag,
				json_detail,
			)
		} else {
			libc.printf(
				"0x%08llx %zu %s %s\n",
				hit.address,
				hit.size,
				flag if flag != nil else "",
				detail if detail != nil else "",
			)
		}
	}
	return true
}
