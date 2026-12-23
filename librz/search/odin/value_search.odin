// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Finds the values of type T from low to low + span. Performance critical.
@(private = "file")
find_values :: proc "contextless" (
	$T: typeid,
	options: ^Find_Options,
	low, span: u64,
	address: u64,
	data: []u8,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> bool {
	last := len(data) - size_of(T)
	step := 1 if options.match_overlap else size_of(T)
	bytes := raw_data(data)
	for offset := alignment_padding(address, options.alignment); offset <= last; {
		value := u64(intrinsics.unaligned_load((^T)(bytes[offset:])))
		if value - low > span {
			offset += 1
		} else {
			hit := rz_search_hit_new("value", address + u64(offset), size_of(T), nil)
			push_hit(hits, hit_count, hit) or_return
			offset += step
		}
		offset += alignment_padding(address + u64(offset), options.alignment)
	}
	return true
}

// Returns the smallest value of the interval and its distance to the largest one.
// ok is false if the interval has no value.
@(private = "file")
inclusive_range :: proc "contextless" (interval: util.Bounded_Interval) -> (low, span: u64, ok: bool) {
	low, span = interval.a, interval.b
	if .Left_Open in interval.bound {
		if low == max(u64) {
			return
		}
		low += 1
	}
	if .Right_Open in interval.bound {
		if span == 0 {
			return
		}
		span -= 1
	}
	return low, span - low, low <= span
}

@(private = "file")
find_range :: proc "contextless" (
	options: ^Find_Options,
	range: ^Value_Range,
	address: u64,
	data: []u8,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> bool {
	if len(data) == 0 {
		return true
	}
	first := alignment_padding(address, options.alignment)
	if first >= len(data) || u64(range.width) > u64(len(data) - first) {
		return true
	}
	switch range.width {
	case 1, 2, 4, 8:
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unhandled width: %zu.\n", range.width)
		return false
	}
	if range.interval.bound - {.Left_Open, .Right_Open} != {} {
		return false
	}
	low, span, ok := inclusive_range(range.interval)
	if !ok {
		return true
	}
	switch range.width {
	case 1:
		return find_values(u8, options, low, span, address, data, hits, hit_count)
	case 2:
		if range.is_big_endian {
			return find_values(u16be, options, low, span, address, data, hits, hit_count)
		}
		return find_values(u16le, options, low, span, address, data, hits, hit_count)
	case 4:
		if range.is_big_endian {
			return find_values(u32be, options, low, span, address, data, hits, hit_count)
		}
		return find_values(u32le, options, low, span, address, data, hits, hit_count)
	}
	if range.is_big_endian {
		return find_values(u64be, options, low, span, address, data, hits, hit_count)
	}
	return find_values(u64le, options, low, span, address, data, hits, hit_count)
}

@(private = "file")
values_find :: proc "c" (
	options: ^Find_Options,
	user: rawptr,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> c.bool {
	if options == nil {
		log_error("values_find requires valid find options.\n")
		return false
	}
	data := buffer_bytes(buffer)
	hit_count^ = 0
	for &range in vector_elements((^util.Vector)(user), Value_Range) {
		find_range(options, &range, address, data, hits, hit_count) or_return
	}
	return true
}

@(private = "file")
values_are_empty :: proc "c" (user: rawptr) -> c.bool {
	return (^util.Vector)(user).len == 0
}

@(private = "file")
free_ranges :: proc "c" (user: rawptr) {
	util.rz_vector_free((^util.Vector)(user))
}

// Returns a collection to search for numbers, or nil on failure.
@(export)
rz_search_collection_values :: proc "c" () -> ^Collection {
	ranges := util.rz_vector_new(size_of(Value_Range), nil, nil)
	if ranges == nil {
		log_error("search: failed to initialize value search collection\n")
		return nil
	}
	return rz_search_collection_new_bytes_space(values_find, values_are_empty, free_ranges, ranges)
}

// Adds a vector of Value_Range, which this function releases.
@(export)
rz_search_collection_values_add :: proc "c" (collection: ^Collection, ranges: ^util.Vector) -> c.bool {
	if !util.precondition(collection != nil && ranges != nil) {
		return false
	}
	if !rz_search_collection_has_find_callback(collection, rawptr(values_find)) {
		log_error("search: cannot add values to a non-values collection\n")
		util.rz_vector_free(ranges)
		return false
	}
	if !util.precondition(collection.user != nil) {
		return false
	}
	for &range in vector_elements(ranges, Value_Range) {
		util.rz_vector_push((^util.Vector)(collection.user), &range)
	}
	util.rz_vector_free(ranges)
	return true
}
