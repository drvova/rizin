// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_search_hit_new :: proc(description: cstring, address: u64, size: c.size_t, detail: ^Hit_Detail) -> ^Hit ---
	rz_search_hit_free :: proc(hit: ^Hit) ---
	rz_search_hit_detail_string_new :: proc(text: cstring) -> ^Hit_Detail ---
	rz_search_hit_detail_unsigned_new :: proc(value: u64) -> ^Hit_Detail ---
	rz_search_hit_detail_double_new :: proc(value: f64) -> ^Hit_Detail ---
	rz_search_hit_detail_bytes_new :: proc(data: [^]u8, length: c.size_t) -> ^Hit_Detail ---
	rz_search_collection_new_bytes_space :: proc(find: Find_Bytes, is_empty: Is_Empty, free_user: Free_User, user: rawptr) -> ^Collection ---
	rz_search_collection_has_find_callback :: proc(collection: ^Collection, expected: rawptr) -> c.bool ---
}

// Returns the elements of a vector, which can be nil.
vector_elements :: #force_inline proc "contextless" (vector: ^util.Vector, $T: typeid) -> []T {
	if vector == nil {
		return nil
	}
	return ([^]T)(vector.a)[:vector.len]
}

// Returns the elements of a vector of ^T, which can be nil.
pointer_elements :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, $T: typeid) -> []^T {
	return vector_elements(&vector.v if vector != nil else nil, ^T)
}

// Returns the content of the buffer without copying it.
buffer_bytes :: #force_inline proc "contextless" (buffer: ^util.Buffer) -> []u8 {
	size: u64
	data := util.rz_buf_get_whole_hot_paths(buffer, &size)
	return data[:size]
}

// Returns the number of bytes to skip until address is aligned. It is so large
// that offsets behind it are after every buffer if alignment is not a power of 2.
alignment_padding :: #force_inline proc "contextless" (address: u64, alignment: c.size_t) -> int {
	if alignment <= 1 {
		return 0
	}
	return int(min(util.rz_mem_align_padding(address, u64(alignment)), u64(max(int) / 2)))
}

// Takes the ownership of the hit, which can be nil after a failed allocation.
// Returns false if it was not added to the hits.
push_hit :: proc "contextless" (hits: ^util.Thread_Queue, hit_count: ^c.size_t, hit: ^Hit) -> bool {
	if hit == nil || !util.rz_th_queue_push(hits, hit, true) {
		rz_search_hit_free(hit)
		return false
	}
	hit_count^ += 1
	return true
}

// Returns the distance to the next address to search after a hit of this size,
// if hits must not overlap.
hit_step :: #force_inline proc "contextless" (hit_size, data_size: int) -> int {
	return hit_size if 0 < hit_size && hit_size < data_size else 1
}
