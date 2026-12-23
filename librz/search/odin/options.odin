// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import util "rz:util/odin"

@(export)
rz_search_opt_new :: proc "c" () -> ^Options {
	options := (^Options)(util.calloc(1, size_of(Options)))
	if options != nil {
		options.max_threads = util.ALL_AVAILABLE_CORES
		options.chunk_size = DEFAULT_CHUNK_SIZE
	}
	return options
}

@(export)
rz_search_opt_free :: proc "c" (options: ^Options) {
	if options != nil {
		rz_search_find_opt_free(options.find_options)
		util.free(options)
	}
}

@(export)
rz_search_opt_set_max_hits :: proc "c" (options: ^Options, max_hits: c.size_t) -> c.bool {
	if !util.precondition(options != nil) {
		return false
	}
	options.max_hits = max_hits
	return true
}

// Set the size of the elements to search for, by which the chunks overlap, and
// make the chunks large enough for it. A smaller size than the current one is
// ignored. Returns false if the elements are too large.
@(export)
rz_search_opt_set_chunk_size :: proc "c" (options: ^Options, element_size: u64) -> c.bool {
	if !util.precondition(options != nil && element_size != 0) {
		return false
	}
	if element_size <= options.element_size {
		return true
	}
	if element_size >= options.chunk_size || options.chunk_size / element_size < MIN_ELEMENTS_PER_CHUNK {
		// Is never less than MIN_CHUNK_SIZE.
		if element_size > MAX_CHUNK_SIZE / MIN_ELEMENTS_PER_CHUNK {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"search: Chunk size is not in range of %#llx-%#llx bytes.\n",
				u64(MIN_CHUNK_SIZE),
				u64(MAX_CHUNK_SIZE),
			)
			log_error("search: Element to search is too big.\n")
			return false
		}
		options.chunk_size = element_size * MIN_ELEMENTS_PER_CHUNK
	}
	options.element_size = element_size
	return true
}

@(export)
rz_search_opt_set_max_threads :: proc "c" (options: ^Options, max_threads: util.Thread_Count) -> c.bool {
	if !util.precondition(options != nil) {
		return false
	}
	options.max_threads = max_threads
	return true
}

@(export)
rz_search_opt_get_max_threads :: proc "c" (options: ^Options) -> c.size_t {
	return c.size_t(options.max_threads) if util.precondition(options != nil) else 0
}

// Set the progress to a word for false, "intervals", or anything else for the
// number of hits.
@(export)
rz_search_opt_set_show_progress_from_str :: proc "c" (options: ^Options, progress: cstring) -> c.bool {
	if !util.precondition(options != nil) {
		return false
	}
	switch {
	case bool(util.rz_str_is_false(progress)):
		options.progress = .Disabled
	case progress != nil && util.strcmp(progress, "intervals") == 0:
		options.progress = .Intervals
	case:
		options.progress = .Hit_Count
	}
	return true
}

@(export)
rz_search_opt_set_show_progress :: proc "c" (options: ^Options, progress: Progress) -> c.bool {
	if !util.precondition(options != nil) {
		return false
	}
	options.progress = progress
	return true
}

@(export)
rz_search_opt_get_show_progress :: proc "c" (options: ^Options) -> Progress {
	return options.progress if util.precondition(options != nil) else .Disabled
}

// Set the interrupt which cancels the search, or nil. It is borrowed.
@(export)
rz_search_opt_set_interrupt :: proc "c" (options: ^Options, interrupt: ^util.Interrupt) -> c.bool {
	if !util.precondition(options != nil) {
		return false
	}
	options.interrupt = interrupt
	return true
}

// Takes ownership of find_options, also on failure.
@(export)
rz_search_opt_set_find_options :: proc "c" (options: ^Options, find_options: ^Find_Options) -> c.bool {
	if options == nil {
		rz_search_find_opt_free(find_options)
		util.warn_if_reached()
		return false
	}
	rz_search_find_opt_free(options.find_options)
	options.find_options = find_options
	return true
}

@(export)
rz_search_opt_get_find_options :: proc "c" (options: ^Options) -> ^Find_Options {
	return options.find_options if util.precondition(options != nil) else nil
}

@(export)
rz_search_find_opt_new :: proc "c" () -> ^Find_Options {
	options := (^Find_Options)(util.calloc(1, size_of(Find_Options)))
	if options != nil {
		options.alignment = 1
	}
	return options
}

@(export)
rz_search_find_opt_free :: proc "c" (options: ^Find_Options) {
	util.free(options)
}

@(export)
rz_search_find_opt_set_overlap_match :: proc "c" (options: ^Find_Options, match_overlap: c.bool) -> c.bool {
	if !util.precondition(options != nil) {
		return false
	}
	options.match_overlap = match_overlap
	return true
}

@(export)
rz_search_find_opt_get_overlap_match :: proc "c" (options: ^Find_Options) -> c.bool {
	return options.match_overlap if util.precondition(options != nil) else false
}

@(export)
rz_search_find_opt_set_alignment :: proc "c" (options: ^Find_Options, alignment: c.size_t) -> c.bool {
	if !util.precondition(options != nil) {
		return false
	}
	options.alignment = alignment
	return true
}

// Returns only the lower 16 bits, as declared in rz_search.h.
@(export)
rz_search_find_opt_get_alignment :: proc "c" (options: ^Find_Options) -> u16 {
	return u16(options.alignment) if util.precondition(options != nil) else 0
}
