// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2022 Sylvain Pelissier
// SPDX-License-Identifier: LGPL-3.0-only

// Finds expanded SM4 keys in memory.
package rz_search

import "base:intrinsics"
import crypto "rz:crypto/odin"

SM4_KEY_SIZE :: 16
SM4_CHECKED_WORDS :: 6

// The constants of the key expansion for the round keys 4 and 5.
@(private = "file")
SM4_CONSTANT_4 :: 0x70777e85

@(private = "file")
SM4_CONSTANT_5 :: 0x8c939aa1

// Returns a hit if data starts with six round keys, which are words of type T.
// Its detail is the master key. Performance critical.
find_sm4_key :: proc "contextless" ($T: typeid, name: cstring, address: u64, data: []u8) -> ^Hit {
	if len(data) < SM4_CHECKED_WORDS * size_of(T) {
		return nil
	}
	loaded := intrinsics.unaligned_load((^[SM4_CHECKED_WORDS]T)(raw_data(data)))
	words: [SM4_CHECKED_WORDS]u32
	for word, i in loaded {
		words[i] = u32(word)
	}
	if words[4] != words[0] ~ crypto.rz_sm4_round_key(words[1] ~ words[2] ~ words[3] ~ SM4_CONSTANT_4) ||
	   words[5] != words[1] ~ crypto.rz_sm4_round_key(words[2] ~ words[3] ~ words[4] ~ SM4_CONSTANT_5) {
		return nil
	}
	round_keys := [4]u32{words[0], words[1], words[2], words[3]}
	master_key: [SM4_KEY_SIZE]u8
	crypto.rz_sm4_extract_master_key(&round_keys, &master_key)
	detail := rz_search_hit_detail_bytes_new(raw_data(&master_key), len(master_key))
	if detail == nil {
		log_error("search: failed to allocate sm4 master key detail.\n")
		return nil
	}
	return rz_search_hit_new(name, address, SM4_KEY_SIZE, detail)
}
