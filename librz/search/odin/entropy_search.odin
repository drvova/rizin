// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "base:intrinsics"
import "core:c"
import hash "rz:hash/odin"
import util "rz:util/odin"

// Blocks of data with an entropy from min_entropy to max_entropy.
@(private = "file")
Entropy_Range :: struct {
	is_fractional: bool,
	min_entropy:   f64,
	max_entropy:   f64,
	block_size:    u64,
}

@(private = "file")
Entropy_Search :: struct {
	// Entropy_Range
	ranges: util.Vector,
	hash:   ^hash.Hash,
}

// The hash which calculates an entropy. It has to be finished before each use.
@(private = "file")
Entropy_Hash :: struct {
	algorithm:     cstring,
	configuration: ^hash.Hash_Cfg,
}

// Returns a hit if the entropy of data is in the range. Performance critical.
@(private = "file")
find_entropy :: proc "contextless" (
	entropy_hash: Entropy_Hash,
	range: ^Entropy_Range,
	address: u64,
	data: []u8,
) -> ^Hit {
	configuration := entropy_hash.configuration
	if !hash.rz_hash_cfg_init(configuration) {
		log_error("search: entropy init failed.\n")
		return nil
	}
	if !hash.rz_hash_cfg_update(configuration, raw_data(data), u64(len(data))) {
		log_error("search: entropy update failed.\n")
		return nil
	}
	if !hash.rz_hash_cfg_final(configuration) {
		log_error("search: entropy final failed.\n")
		return nil
	}
	size: u32
	result := hash.rz_hash_cfg_get_result(configuration, entropy_hash.algorithm, &size)
	if size != size_of(f64) {
		util.warn_if_reached()
		return nil
	}
	entropy := f64(intrinsics.unaligned_load((^f64be)(result)))
	if entropy < range.min_entropy || entropy > range.max_entropy {
		return nil
	}
	detail := rz_search_hit_detail_double_new(entropy)
	if detail == nil {
		log_error("search: failed to allocate entropy hit detail.\n")
		return nil
	}
	return rz_search_hit_new(entropy_hash.algorithm, address, c.size_t(len(data)), detail)
}

@(private = "file")
entropy_find :: proc "c" (
	options: ^Find_Options,
	user: rawptr,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> c.bool {
	if options == nil {
		log_error("entropy_find requires valid find options.\n")
		return false
	}
	search := (^Entropy_Search)(user)
	// The second one is for fractional ranges.
	hashes := [2]Entropy_Hash{{algorithm = "entropy"}, {algorithm = "entropy_fract"}}
	defer for entropy_hash in hashes {
		if entropy_hash.configuration != nil {
			hash.rz_hash_cfg_free(entropy_hash.configuration)
		}
	}
	for &entropy_hash in hashes {
		entropy_hash.configuration = hash.rz_hash_cfg_new_with_algo(search.hash, entropy_hash.algorithm, nil, 0)
		if entropy_hash.configuration == nil {
			return false
		}
		hash.rz_hash_cfg_final(entropy_hash.configuration)
	}

	data := buffer_bytes(buffer)
	hit_count^ = 0
	for offset := 0; offset < len(data); {
		if padding := alignment_padding(address + u64(offset), options.alignment); padding != 0 {
			offset += padding
			continue
		}
		step := 1
		for &range in vector_elements(&search.ranges, Entropy_Range) {
			size := min(u64(len(data) - offset), range.block_size)
			hit := find_entropy(hashes[int(range.is_fractional)], &range, address + u64(offset), data[offset:][:size])
			if hit == nil {
				continue
			}
			push_hit(hits, hit_count, hit) or_return
			if !options.match_overlap {
				step = hit_step(int(size), len(data))
				break
			}
		}
		offset += step
	}
	return true
}

@(private = "file")
entropy_is_empty :: proc "c" (user: rawptr) -> c.bool {
	return (^Entropy_Search)(user).ranges.len == 0
}

@(private = "file")
entropy_free :: proc "c" (user: rawptr) {
	if user == nil {
		return
	}
	util.rz_vector_fini(&(^Entropy_Search)(user).ranges)
	util.free(user)
}

// Adds a range of the entropy, both limits are included. The entropy is from 0 to
// 1 if it is fractional, otherwise from 0 to 8.
@(export)
rz_search_collection_entropy_add :: proc "c" (
	collection: ^Collection,
	is_fractional: c.bool,
	min_entropy, max_entropy: f64,
	block_size: u64,
) -> c.bool {
	if !util.precondition(collection != nil) {
		return false
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(entropy_find)) {
		log_error("search: cannot add entropy range to non-entropy search collection\n")
		return false
	}
	if min_entropy < 0 {
		log_error("search: cannot add entropy range when min value is less than 0\n")
		return false
	}
	if max_entropy < min_entropy {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: cannot add entropy range when max value is less than min (max %.4f < %.4f min)\n",
			max_entropy,
			min_entropy,
		)
		return false
	}
	if is_fractional && max_entropy > 1 {
		log_error("search: cannot add fractional entropy range when max value is greater than 1\n")
		return false
	}
	if !is_fractional && max_entropy > 8 {
		log_error("search: cannot add fractional entropy range when max value is greater than 8\n")
		return false
	}
	added := Entropy_Range{bool(is_fractional), min_entropy, max_entropy, block_size}
	ranges := &(^Entropy_Search)(collection.user).ranges
	for range in vector_elements(ranges, Entropy_Range) {
		if range == added {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"search: [%f,%f] range is already in the entropy search collection\n",
				min_entropy,
				max_entropy,
			)
			return false
		}
	}
	if util.rz_vector_push(ranges, &added) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: failed to add [%f,%f] range to entropy search collection\n",
			min_entropy,
			max_entropy,
		)
		return false
	}
	return true
}

// Returns a collection to search for blocks by their entropy, or nil on failure.
// The hash must outlive the collection.
@(export)
rz_search_collection_entropy :: proc "c" (registry: ^hash.Hash) -> ^Collection {
	if !util.precondition(registry != nil) {
		return nil
	}
	search := (^Entropy_Search)(util.calloc(1, size_of(Entropy_Search)))
	if search == nil {
		log_error("search: cannot allocate internal data for entropy search collection\n")
		return nil
	}
	search.hash = registry
	util.rz_vector_init(&search.ranges, size_of(Entropy_Range), nil, nil)
	return rz_search_collection_new_bytes_space(entropy_find, entropy_is_empty, entropy_free, search)
}
