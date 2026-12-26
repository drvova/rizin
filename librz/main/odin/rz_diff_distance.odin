// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-diff: the distance between the bytes of two files.
package rz_main

import "core:c/libc"
import diff "rz:diff/odin"
import hash "rz:hash/odin"
import util "rz:util/odin"

// The algorithms with quadratic time only look at this many bytes of each file.
@(private = "file")
MAX_SIZE :: 1024 * 1024

// Mirrors RZ_DIFF_LCS_ROLL_DEFAULT_BLOCK_SIZE.
@(private = "file")
DEFAULT_CHUNK_SIZE :: 128

// The algorithms which count the edits.
@(private = "file")
EDIT_DISTANCES :: bit_set[Diff_Distance]{.Myers, .Levenshtein, .LCS_Rolling}

@(private = "file")
Result :: struct {
	// Number of bits for the mutual information.
	similarity: f64,
	distance:   u32,
	chunk_size: i32,
	// Compared bytes, and their part of the larger file in percent.
	overlap:    u32,
	coverage:   f64,
}

@(private = "file")
limit_size :: proc "contextless" (contents: []u8, algorithm, name: cstring) -> []u8 {
	if len(contents) <= MAX_SIZE {
		return contents
	}
	util.rz_log(
		"rz_main",
		#file,
		#line,
		.Warn,
		nil,
		"diff: length of buffer %s exceeds the limit size for %s distance (size: %u > max: %u); buffer length has been changed.\n",
		name,
		algorithm,
		u32(len(contents)),
		u32(MAX_SIZE),
	)
	return contents[:MAX_SIZE]
}

@(private = "file")
compare_quadratic :: proc "contextless" (algorithm: Diff_Distance, contents: [2][]u8) -> (result: Result, ok: bool) {
	name: cstring = "myers" if algorithm == .Myers else "levenshtein"
	compare := diff.rz_diff_myers_distance if algorithm == .Myers else diff.rz_diff_levenshtein_distance
	a := limit_size(contents[0], name, "file0")
	b := limit_size(contents[1], name, "file1")
	if !compare(
		raw_data(a),
		u32(len(a)),
		raw_data(b),
		u32(len(b)),
		&result.distance,
		&result.similarity,
	) {
		log_tool_error("rz-diff: error, failed to calculate distance with %s algorithm\n", name)
		return
	}
	return result, true
}

// chunk_size is the text of the option -0, or nil.
@(private = "file")
compare_chunks :: proc "contextless" (chunk_size: cstring, a, b: []u8) -> (result: Result, ok: bool) {
	result.chunk_size = libc.atoi(chunk_size) if chunk_size != nil else DEFAULT_CHUNK_SIZE
	if result.chunk_size < 1 {
		log_tool_error("rz-diff: error, invalid to chunk size (%d)\n", result.chunk_size)
		return
	}
	if !diff.rz_diff_lcs_rolling_distance(
		raw_data(a),
		u32(len(a)),
		raw_data(b),
		u32(len(b)),
		u32(result.chunk_size),
		&result.distance,
		&result.similarity,
	) {
		log_tool_error(
			"rz-diff: error, failed to calculate distance with lcs rolling algorithm with chunk size %d\n",
			result.chunk_size,
		)
		return
	}
	return result, true
}

@(private = "file")
mutual_information :: proc "contextless" (a, b: []u8) -> (result: Result, ok: bool) {
	info := (^util.Mutual_Info)(libc.malloc(size_of(util.Mutual_Info)))
	if info == nil {
		log_tool_error("rz-diff: error, cannot allocate buffer\n")
		return
	}
	defer util.free(info)
	util.rz_mutual_info_init(info)
	overlap := min(len(a), len(b))
	util.rz_mutual_info_update(info, raw_data(a), raw_data(b), uint(overlap))
	result.similarity = util.rz_mutual_info_final(info)
	result.overlap = u32(overlap)
	if longest := max(len(a), len(b)); longest > 0 {
		result.coverage = 100.0 * f64(overlap) / f64(longest)
	}
	return result, true
}

@(private = "file")
compare :: proc "contextless" (options: ^Diff_Options, a, b: []u8) -> (result: Result, ok: bool) {
	switch options.distance {
	case .Myers, .Levenshtein:
		return compare_quadratic(options.distance, {a, b})
	case .LCS_Rolling:
		return compare_chunks(options.inputs[0], a, b)
	case .SSDeep:
		// The contents are texts with hashes.
		result.similarity = hash.rz_hash_ssdeep_compare(cstring(raw_data(a)), cstring(raw_data(b)))
		if result.similarity < 0 {
			log_tool_error("rz-diff: error, failed to calculate distance with ssdeep compare algorithm\n")
			return
		}
		return result, true
	case .Mutual_Information:
		return mutual_information(a, b)
	}
	return
}

@(private = "file")
print_json :: proc "contextless" (distance: Diff_Distance, result: Result) -> bool {
	json := util.pj_new()
	if json == nil {
		log_tool_error("rz-diff: error, failed to allocate json\n")
		return false
	}
	defer util.pj_free(json)
	util.pj_o(json)
	if distance == .Mutual_Information {
		util.pj_kd(json, "bits", result.similarity)
		util.pj_kd(json, "coverage", result.coverage)
		util.pj_kn(json, "overlap", u64(result.overlap))
	} else {
		util.pj_kd(json, "similarity", result.similarity)
	}
	if distance in EDIT_DISTANCES {
		util.pj_kn(json, "distance", u64(result.distance))
	}
	if distance == .LCS_Rolling {
		util.pj_kn(json, "chunk_size", u64(result.chunk_size))
	}
	util.pj_end(json)
	libc.printf("%s\n", util.pj_string(json))
	return true
}

@(private = "file")
print_quiet :: proc "contextless" (distance: Diff_Distance, result: Result) {
	libc.printf("%.3f\n", result.similarity)
	if distance == .Mutual_Information {
		libc.printf("%.3f\n%u\n", result.coverage, result.overlap)
	}
	if distance in EDIT_DISTANCES {
		libc.printf("%d\n", result.distance)
	}
}

@(private = "file")
print_text :: proc "contextless" (distance: Diff_Distance, result: Result) {
	if distance == .Mutual_Information {
		libc.printf("mutual information: %.3f bits\n", result.similarity)
		libc.printf("coverage: %.3f%%\n", result.coverage)
		libc.printf("overlap: %u\n", result.overlap)
	} else {
		libc.printf("similarity: %.3f\n", result.similarity)
	}
	if distance in EDIT_DISTANCES {
		libc.printf("distance: %u\n", result.distance)
	}
	if distance == .LCS_Rolling {
		libc.printf("chunksize: %d\n", result.chunk_size)
	}
}

diff_distance :: proc "contextless" (options: ^Diff_Options) -> bool {
	contents: [2][]u8
	defer if !options.is_command_line {
		util.free(raw_data(contents[0]))
		util.free(raw_data(contents[1]))
	}
	for path, i in options.files {
		if options.is_command_line {
			contents[i] = transmute([]u8)string(path)
		} else {
			contents[i] = read_whole_file(path) or_return
		}
	}

	result := compare(options, contents[0], contents[1]) or_return
	switch options.mode {
	case .JSON:
		return print_json(options.distance, result)
	case .Quiet:
		print_quiet(options.distance, result)
	case .Standard:
		print_text(options.distance, result)
	}
	return true
}
