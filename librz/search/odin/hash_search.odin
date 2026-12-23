// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import "core:c/libc"
import hash "rz:hash/odin"
import util "rz:util/odin"

// A digest to search. It owns algorithm and digest.
@(private = "file")
Expected_Digest :: struct {
	algorithm:  cstring,
	digest:     [^]u8,
	size:       u32,
	// Number of hashed bytes.
	block_size: u64,
	hash:       ^hash.Hash,
}

@(private = "file")
free_expected :: proc "c" (expected: ^Expected_Digest) {
	if expected == nil {
		return
	}
	util.free(rawptr(expected.algorithm))
	util.free(expected.digest)
	util.free(expected)
}

// Returns size bytes to release with free(), or nil if text is not a digest of
// this size.
@(private = "file")
parse_digest :: proc "contextless" (algorithm, text: cstring, size: u32) -> [^]u8 {
	digest := ([^]u8)(util.calloc(c.size_t(size), 1))
	if digest == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "search: failed to allocate %u bytes for digest.\n", size)
		return nil
	}
	length := util.strlen(text)
	if libc.strcmp(algorithm, "ssdeep") == 0 {
		util.rz_mem_copy(digest, c.size_t(size), rawptr(text), length)
		return digest
	}
	if util.rz_regex_contains("[^a-fA-F0-9]+", text, util.REGEX_ZERO_TERMINATED, util.REGEX_EXTENDED, 0) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: digest must be a hexadecimal string without spaces nor '0x' prefix. Got: '%s'\n",
			text,
		)
		util.free(digest)
		return nil
	}
	if length != 2 * c.size_t(size) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: invalid digest size. Expected: %u, got: %zu.\n",
			size,
			length / 2 + length % 2,
		)
		util.free(digest)
		return nil
	}
	util.rz_hex_str2bin(([^]u8)(text), digest)
	return digest
}

@(private = "file")
new_expected :: proc "contextless" (
	registry: ^hash.Hash,
	algorithm, text: cstring,
	block_size: u64,
) -> ^Expected_Digest {
	if block_size % 2 != 0 || block_size == 0 {
		log_error("search: odd or zero block sizes are not allowed.\n")
		return nil
	}
	if libc.strcmp(algorithm, "entropy") == 0 || libc.strcmp(algorithm, "entropy_fract") == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: cannot use hash collection for '%s'. use the entropy search collection.\n",
			algorithm,
		)
		return nil
	}
	configuration := hash.rz_hash_cfg_new_with_algo(registry, algorithm, nil, 0)
	if configuration == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "search: invalid hash algorithm '%s'.\n", algorithm)
		return nil
	}
	size := hash.rz_hash_cfg_size(configuration, algorithm)
	hash.rz_hash_cfg_free(configuration)
	if size < 1 {
		util.warn_if_reached()
		return nil
	}
	digest := parse_digest(algorithm, text, size)
	if digest == nil {
		return nil
	}
	expected := (^Expected_Digest)(util.malloc(size_of(Expected_Digest)))
	if expected == nil {
		log_error("search: failed to allocate SearchHashContext.\n")
		util.free(digest)
		return nil
	}
	expected^ = {
		algorithm  = util.rz_str_dup(algorithm),
		digest     = digest,
		size       = size,
		block_size = block_size,
		hash       = registry,
	}
	return expected
}

// Checks if data has the expected digest. The configuration can be nil, it is
// created on demand and reused for the next block. Performance critical.
@(private = "file")
has_digest :: proc "contextless" (
	expected: ^Expected_Digest,
	configuration: ^^hash.Hash_Cfg,
	data: []u8,
) -> (
	matches: bool,
) {
	is_reused := configuration^ != nil
	if !is_reused {
		configuration^ = hash.rz_hash_cfg_new_with_algo(expected.hash, expected.algorithm, nil, 0)
		if configuration^ == nil {
			return false
		}
	}
	cfg := configuration^
	ok := false
	// Only a finished configuration can be used again.
	defer if !ok {
		hash.rz_hash_cfg_free(cfg)
		configuration^ = nil
	}
	if is_reused && !hash.rz_hash_cfg_init(cfg) {
		return false
	}
	if !hash.rz_hash_cfg_update(cfg, raw_data(data), u64(len(data))) {
		log_error("search: hash config update failed.\n")
		return false
	}
	if !hash.rz_hash_cfg_final(cfg) {
		log_error("search: hash config final failed.\n")
		return false
	}
	ok = true
	size: u32
	digest := hash.rz_hash_cfg_get_result(cfg, expected.algorithm, &size)
	if size != expected.size {
		util.warn_if_reached()
		return false
	}
	return libc.memcmp(digest, expected.digest, c.size_t(size)) == 0
}

@(private = "file")
hash_find :: proc "c" (
	options: ^Find_Options,
	user: rawptr,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> c.bool {
	if options == nil {
		log_error("hash_find requires valid find options.\n")
		return false
	}
	digests := pointer_elements((^util.Pointer_Vector)(user), Expected_Digest)
	data := buffer_bytes(buffer)
	hit_count^ = 0
	configurations := ([^]^hash.Hash_Cfg)(util.calloc(c.size_t(len(digests)), size_of(^hash.Hash_Cfg)))
	if configurations == nil && len(digests) != 0 {
		return false
	}
	defer {
		for configuration in configurations[:len(digests)] {
			if configuration != nil {
				hash.rz_hash_cfg_free(configuration)
			}
		}
		util.free(configurations)
	}

	for offset := 0; offset < len(data); {
		if padding := alignment_padding(address + u64(offset), options.alignment); padding != 0 {
			offset += padding
			continue
		}
		step := 1
		for expected, i in digests {
			size := min(u64(len(data) - offset), expected.block_size)
			if !has_digest(expected, &configurations[i], data[offset:][:size]) {
				continue
			}
			hit := rz_search_hit_new(expected.algorithm, address + u64(offset), c.size_t(size), nil)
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
hash_is_empty :: proc "c" (user: rawptr) -> c.bool {
	return (^util.Pointer_Vector)(user).v.len == 0
}

@(private = "file")
free_digests :: proc "c" (user: rawptr) {
	util.rz_pvector_free((^util.Pointer_Vector)(user))
}

// Adds a digest of blocks with block_size bytes. The text is hexadecimal, except
// for ssdeep. A digest which was already added with this block_size is ignored.
@(export)
rz_search_collection_hash_add :: proc "c" (
	collection: ^Collection,
	registry: ^hash.Hash,
	algorithm, text: cstring,
	block_size: u64,
) -> c.bool {
	if !util.precondition(collection != nil && registry != nil && algorithm != nil && text != nil) {
		return false
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(hash_find)) {
		log_error("search: cannot add hash method to non-hash search collection\n")
		return false
	}
	expected := new_expected(registry, algorithm, text, block_size)
	if expected == nil {
		return false
	}
	digests := (^util.Pointer_Vector)(collection.user)
	for other in pointer_elements(digests, Expected_Digest) {
		if other.size == expected.size &&
		   other.block_size == expected.block_size &&
		   other.algorithm == expected.algorithm &&
		   libc.memcmp(other.digest, expected.digest, c.size_t(other.size)) == 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"search: %s already in hash search collection!\n",
				algorithm,
			)
			free_expected(expected)
			return true
		}
	}
	if util.rz_vector_push(&digests.v, &expected) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: failed to add %s to hash search collection\n",
			algorithm,
		)
		free_expected(expected)
		return false
	}
	return true
}

// Returns a collection to search for blocks by their digest, or nil on failure.
@(export)
rz_search_collection_hash :: proc "c" () -> ^Collection {
	digests := util.rz_pvector_new(util.Pointer_Free(free_expected))
	if digests == nil {
		log_error("search: cannot allocate internal data for hash search collection\n")
		return nil
	}
	return rz_search_collection_new_bytes_space(hash_find, hash_is_empty, free_digests, digests)
}

// Returns the size of the largest block, or 0 on failure.
@(export)
rz_search_hash_get_element_size :: proc "c" (collection: ^Collection) -> u64 {
	if !util.precondition(collection != nil) {
		return 0
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(hash_find)) {
		log_error("search: requires a hash search collection. But the given collection isn't one.\n")
		return 0
	}
	digests := pointer_elements((^util.Pointer_Vector)(collection.user), Expected_Digest)
	if len(digests) == 0 {
		log_error("search: no hash algorithms added to search colleciton.\n")
		return 0
	}
	size: u64
	for expected in digests {
		size = max(size, expected.block_size)
	}
	return size
}
