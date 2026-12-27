// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2024-2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Searches in the memory of the core with the options search.* of its configuration.
// All of them return a list of hits, or nil if they fail. Options which are nil stand
// for the default ones.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import search "rz:search/odin"
import util "rz:util/odin"

// Mirrors RZ_MAGIC_BUF_SIZE.
@(private = "file")
MAGIC_BUFFER_SIZE :: 256 * 1024 * (1 + 32)

// Mirrors RZ_SEARCH_VALUE_SEARCH_MAX_WIDTH.
@(private = "file")
VALUE_MAX_WIDTH :: 8

@(export)
rz_core_setup_default_search_find_opts :: proc "c" (core: ^Core) -> ^search.Find_Options {
	if !util.precondition(core != nil) {
		return nil
	}
	options := search.rz_search_find_opt_new()
	if options == nil {
		report_error("Failed allocating find options.\n")
		return nil
	}
	overlap := config.rz_config_get_b(core.config, "search.overlap")
	alignment := config.rz_config_get_i(core.config, "search.align")
	if !search.rz_search_find_opt_set_overlap_match(options, overlap) ||
	   !search.rz_search_find_opt_set_alignment(options, c.size_t(alignment)) {
		report_error("Failed set find options.\n")
		search.rz_search_find_opt_free(options)
		return nil
	}
	return options
}

// Whether searches print the number of hits while they run. It is redrawn in place, so
// this needs a terminal.
@(export)
rz_core_search_shows_hit_count :: proc "c" (core: ^Core) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	if !cons.rz_cons_is_interactive(core.cons) {
		return false
	}
	progress := config.rz_config_get(core.config, "search.show_progress")
	return !util.rz_str_is_false(progress) && util.rz_str_cmp(progress, "intervals", -1) != 0
}

@(private = "file")
report_boundaries :: proc "contextless" (core: ^Core, format: cstring) {
	from := config.rz_config_get_i(core.config, "search.from")
	to := config.rz_config_get_i(core.config, "search.to")
	util.rz_log(#procedure, #file, #line, .Error, nil, format, from, to)
}

@(private = "file")
apply_configuration :: proc "contextless" (core: ^Core, options: ^search.Options) -> bool {
	max_threads := util.Thread_Count(config.rz_config_get_i(core.config, "search.max_threads"))
	max_hits := u32(config.rz_config_get_i(core.config, "search.maxhits"))
	progress := config.rz_config_get(core.config, "search.show_progress")
	if !search.rz_search_opt_set_max_threads(options, util.rz_th_max_threads(max_threads)) ||
	   !search.rz_search_opt_set_max_hits(options, c.size_t(max_hits)) ||
	   !search.rz_search_opt_set_show_progress_from_str(options, progress) {
		report_error("core: Failed to setup search options.\n")
		return false
	}
	if search.rz_search_opt_get_show_progress(options) == .Hit_Count && !rz_core_search_shows_hit_count(core) {
		search.rz_search_opt_set_show_progress(options, .Disabled)
	}
	find_options := rz_core_setup_default_search_find_opts(core)
	if find_options == nil {
		report_error("Failed setup find options.\n")
		return false
	}
	search.rz_search_opt_set_find_options(options, find_options)
	return true
}

// Returns the ^io.Map to search in, or nil if there are none. The options can be nil.
@(export)
rz_core_setup_io_search_parameters :: proc "c" (core: ^Core, options: ^search.Options) -> ^util.List {
	if !util.precondition(core != nil && core.io != nil && core.config != nil) {
		return nil
	}
	boundaries := rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in")
	if boundaries == nil {
		report_boundaries(core, "Failed to initialize boundaries within [0x%llx, 0x%llx].\n")
		return nil
	}
	if boundaries.length == 0 {
		report_boundaries(
			core,
			"The range [0x%llx, 0x%llx] doesn't overlap with a mapped memory region or\n" +
			"the region is not included in search.in.\n",
		)
	} else if options == nil || apply_configuration(core, options) {
		return boundaries
	}
	util.rz_list_free(boundaries)
	return nil
}

@(private = "file")
new_default_options :: proc "contextless" (core: ^Core) -> ^search.Options {
	options := search.rz_search_opt_new()
	if options == nil {
		report_error("search: Failed to allocate search options.\n")
		return nil
	}
	if !search.rz_search_opt_set_interrupt(options, core.intr) {
		report_error("search: Failed to setup interrupt for search options.\n")
		search.rz_search_opt_free(options)
		return nil
	}
	return options
}

@(private = "file")
set_element_size :: proc "contextless" (options: ^search.Options, size: u64) -> bool {
	if !search.rz_search_opt_set_chunk_size(options, size) {
		report_error("search: Failed to update chunk size in the search options.\n")
		return false
	}
	return true
}

@(private = "file")
find_boundaries :: proc "contextless" (core: ^Core, options: ^search.Options) -> ^util.List {
	boundaries := rz_core_setup_io_search_parameters(core, options)
	if boundaries == nil {
		report_error("core: Setting up search from core failed.\n")
	}
	return boundaries
}

@(private = "file")
search_boundaries :: proc "contextless" (
	core: ^Core,
	options: ^search.Options,
	collection: ^search.Collection,
	boundaries: ^util.List,
) -> ^util.List {
	hits := search.rz_search_on_io(options, collection, (^util.Io)(core.io), boundaries)
	if hits == nil {
		report_boundaries(core, "core: Failed to search within [0x%llx, 0x%llx].\n")
	}
	return hits
}

// Searches for the elements of the collection, whose largest has the given size.
@(private = "file")
search_collection :: proc "contextless" (
	core: ^Core,
	user_options: ^search.Options,
	collection: ^search.Collection,
	element_size: u64,
) -> ^util.List {
	options := user_options
	if options == nil {
		options = new_default_options(core)
		if options == nil {
			return nil
		}
	}
	defer if user_options == nil {
		search.rz_search_opt_free(options)
	}
	if !set_element_size(options, element_size) {
		return nil
	}
	boundaries := find_boundaries(core, options)
	if boundaries == nil {
		return nil
	}
	defer util.rz_list_free(boundaries)
	return search_boundaries(core, options, collection, boundaries)
}

// Takes the ownership of the pattern.
@(export)
rz_core_search_bytes :: proc "c" (
	core: ^Core,
	options: ^search.Options,
	pattern: ^search.Bytes_Pattern,
) -> ^util.List {
	if !util.precondition(core != nil && core.config != nil && pattern != nil) {
		return nil
	}
	length := search.rz_search_bytes_pattern_len(pattern)
	if length == 0 {
		report_error("core: Cannot search for byte pattern if 'length' == 0.\n")
		search.rz_search_bytes_pattern_free(pattern)
		return nil
	}
	collection := search.rz_search_collection_bytes()
	if collection == nil {
		search.rz_search_bytes_pattern_free(pattern)
	}
	defer search.rz_search_collection_free(collection)
	// The collection owns the pattern even if this fails
	if collection == nil || !search.rz_search_collection_bytes_add_pattern(collection, pattern) {
		report_error("core: Failed to initialize search collection.\n")
		return nil
	}
	return search_collection(core, options, collection, u64(length))
}

// Takes the ownership of the ranges, a vector of RzSearchValueRange.
@(export)
rz_core_search_values :: proc "c" (core: ^Core, options: ^search.Options, ranges: ^util.Vector) -> ^util.List {
	if !util.precondition(core != nil && core.config != nil && ranges != nil) {
		return nil
	}
	if ranges.len == 0 {
		report_error("core: No value ranges to search.\n")
		util.rz_vector_free(ranges)
		return nil
	}
	collection := search.rz_search_collection_values()
	if collection == nil {
		util.rz_vector_free(ranges)
	}
	defer search.rz_search_collection_free(collection)
	// The collection owns the ranges even if this fails
	if collection == nil || !search.rz_search_collection_values_add(collection, ranges) {
		report_error("core: Failed to initialize search collection.\n")
		return nil
	}
	return search_collection(core, options, collection, VALUE_MAX_WIDTH)
}

// Searches for a regular expression, or for literal text whose length is given.
@(export)
rz_core_search_string :: proc "c" (
	core: ^Core,
	options: ^search.Options,
	pattern: cstring,
	literal_length: c.size_t,
	flags: u32,
	encoding: util.String_Encoding,
) -> ^util.List {
	if !util.precondition(core != nil && options != nil && pattern != nil) {
		return nil
	}
	if util.str_is_empty(pattern) {
		report_error("core: invalid string: empty string.\n")
		return nil
	}
	settings := &core.bin.str_search_cfg
	if util.strlen(pattern) >= settings.max_length {
		report_error("core: String to search is larger then search.str.max_length.\n")
		return nil
	}
	scan_options := util.Scan_Options {
		max_str_length    = settings.max_length,
		min_str_length    = max(literal_length, settings.min_length),
		prefer_big_endian = arch.rz_asm_is_big_endian_set(core.rasm),
		check_ascii_freq  = settings.check_ascii_freq,
		user_unprintable  = settings.user_unprintable,
	}
	boundaries := find_boundaries(core, options)
	if boundaries == nil {
		return nil
	}
	defer util.rz_list_free(boundaries)
	if !set_element_size(options, u64(scan_options.max_str_length)) {
		return nil
	}
	alignment := search.rz_search_find_opt_get_alignment(search.rz_search_opt_get_find_options(options))
	collection := search.rz_search_collection_strings(&scan_options, search.rz_search_opt_get_max_threads(options))
	defer search.rz_search_collection_free(collection)
	if collection == nil ||
	   !search.rz_search_collection_string_add(collection, pattern, flags, c.size_t(alignment), encoding) {
		report_error("core: Failed to initialize search collection.\n")
		return nil
	}
	search.rz_search_collection_strings_check_config_improvements(collection, boundaries, options, &scan_options, true)
	return search_boundaries(core, options, collection, boundaries)
}

// Searches for keys, certificates and constants of algorithms.
@(export)
rz_core_search_cryptographic_material :: proc "c" (
	core: ^Core,
	options: ^search.Options,
	type: search.Cryptographic_Type,
) -> ^util.List {
	if !util.precondition(core != nil && core.config != nil) {
		return nil
	}
	collection := search.rz_search_collection_cryptographic()
	defer search.rz_search_collection_free(collection)
	if collection == nil || !search.rz_search_collection_cryptographic_add(collection, type) {
		return nil
	}
	return search_collection(core, options, collection, search.rz_search_cryptographic_get_element_size(collection))
}

// Searches for blocks with the given hash.
@(export)
rz_core_search_hash :: proc "c" (
	core: ^Core,
	options: ^search.Options,
	algorithm, expected_digits: cstring,
	block_size: u64,
) -> ^util.List {
	if !util.precondition(core != nil && core.config != nil && core.hash != nil) {
		return nil
	}
	collection := search.rz_search_collection_hash()
	defer search.rz_search_collection_free(collection)
	if collection == nil ||
	   !search.rz_search_collection_hash_add(collection, core.hash, algorithm, expected_digits, block_size) {
		return nil
	}
	return search_collection(core, options, collection, search.rz_search_hash_get_element_size(collection))
}

// Searches for blocks whose entropy is between the limits.
@(export)
rz_core_search_entropy :: proc "c" (
	core: ^Core,
	options: ^search.Options,
	is_fractional: c.bool,
	min_entropy, max_entropy: f64,
	block_size: u64,
) -> ^util.List {
	if !util.precondition(core != nil && core.config != nil && core.hash != nil) {
		return nil
	}
	collection := search.rz_search_collection_entropy(core.hash)
	defer search.rz_search_collection_free(collection)
	if collection == nil ||
	   !search.rz_search_collection_entropy_add(collection, is_fractional, min_entropy, max_entropy, block_size) {
		return nil
	}
	return search_collection(core, options, collection, block_size)
}

// Searches for the magics in a file or directory, by default in that of dir.magic.
@(export)
rz_core_search_magic :: proc "c" (core: ^Core, options: ^search.Options, path: cstring) -> ^util.List {
	if !util.precondition(core != nil && core.config != nil) {
		return nil
	}
	magics := path if path != nil else config.rz_config_get(core.config, "dir.magic")
	collection := search.rz_search_collection_magic(magics)
	if collection == nil {
		return nil
	}
	defer search.rz_search_collection_free(collection)
	return search_collection(core, options, collection, MAGIC_BUFFER_SIZE)
}
