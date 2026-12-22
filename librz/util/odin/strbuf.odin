// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

INLINE_SIZE :: 32

// Spare bytes which are allocated when appending.
APPEND_SPARE :: 128

Progress_Callback :: proc "c" (user: rawptr, percentage: c.int)

// Mirrors RzStrBuf in rz_strbuf.h. The content is followed by a NUL, which does
// not count towards length. It is in heap if that is set, otherwise in short.
String_Buffer :: struct {
	short:             [INLINE_SIZE]u8,
	length:            c.size_t,
	heap:              [^]u8,
	// Only valid if heap is set.
	capacity:          c.size_t,
	progress_callback: Progress_Callback,
	progress_user:     rawptr,
}

// test_rz_strbuf_layout checks the C side of the same layout.
#assert(offset_of(String_Buffer, length) == INLINE_SIZE)
#assert(offset_of(String_Buffer, heap) == INLINE_SIZE + size_of(rawptr))
#assert(offset_of(String_Buffer, capacity) == INLINE_SIZE + 2 * size_of(rawptr))
#assert(offset_of(String_Buffer, progress_callback) == INLINE_SIZE + 3 * size_of(rawptr))
#assert(offset_of(String_Buffer, progress_user) == INLINE_SIZE + 4 * size_of(rawptr))
#assert(size_of(String_Buffer) == INLINE_SIZE + 5 * size_of(rawptr))

@(private = "file")
content :: #force_inline proc "contextless" (buffer: ^String_Buffer) -> [^]u8 {
	return buffer.heap if buffer.heap != nil else raw_data(&buffer.short)
}

// Replace the content, of which data may be a part.
@(private = "file")
set_bytes :: proc "contextless" (buffer: ^String_Buffer, data: [^]u8, length: c.size_t) -> bool {
	switch {
	case length < INLINE_SIZE:
		intrinsics.mem_copy(&buffer.short, data, int(length))
		buffer.short[length] = 0
		free(buffer.heap)
		buffer.heap = nil
	case buffer.heap != nil && length < buffer.capacity:
		intrinsics.mem_copy(buffer.heap, data, int(length))
		buffer.heap[length] = 0
	case length == max(c.size_t):
		return false
	case:
		heap := ([^]u8)(malloc(length + 1))
		if heap == nil {
			return false
		}
		intrinsics.mem_copy_non_overlapping(heap, data, int(length))
		heap[length] = 0
		free(buffer.heap)
		buffer.heap = heap
		buffer.capacity = length + 1
	}
	buffer.length = length
	return true
}

// Append data, which may be a part of the content.
@(private = "file")
append_bytes :: proc "contextless" (buffer: ^String_Buffer, data: [^]u8, length: c.size_t) -> bool {
	if length == 0 {
		return true
	}
	if length > max(c.size_t) / 2 - APPEND_SPARE - buffer.length {
		return false
	}
	data := data
	total := buffer.length + length
	if buffer.heap == nil && total >= INLINE_SIZE {
		heap := ([^]u8)(malloc(total + APPEND_SPARE))
		if heap == nil {
			return false
		}
		intrinsics.mem_copy_non_overlapping(heap, &buffer.short, int(buffer.length))
		buffer.heap = heap
		buffer.capacity = total + APPEND_SPARE
	} else if buffer.heap != nil && total >= buffer.capacity {
		capacity := (total + APPEND_SPARE) * 2
		// data moves together with the content if it is a part of it.
		offset := uintptr(data) - uintptr(buffer.heap)
		is_own := offset < uintptr(buffer.capacity)
		heap := ([^]u8)(realloc(buffer.heap, capacity))
		if heap == nil {
			return false
		}
		if is_own {
			data = heap[offset:]
		}
		buffer.heap = heap
		buffer.capacity = capacity
	}
	bytes := content(buffer)
	intrinsics.mem_copy_non_overlapping(bytes[buffer.length:], data, int(length))
	bytes[total] = 0
	buffer.length = total
	return true
}

@(private = "file")
Store :: proc "contextless" (buffer: ^String_Buffer, data: [^]u8, length: c.size_t) -> bool

// Format the arguments and pass the result to store. Arguments may be a part of
// the content. The buffer is not changed on failure.
@(private = "file")
store_formatted :: proc "contextless" (
	buffer: ^String_Buffer,
	format: cstring,
	arguments: ^c.va_list,
	store: Store,
) -> bool {
	again: c.va_list
	intrinsics.c_va_copy(&again, arguments)
	defer intrinsics.c_va_end(&again)

	short: [1024]u8 = ---
	result := vsnprintf(raw_data(&short), size_of(short), format, va_list_argument(arguments))
	if result < 0 {
		return false
	}
	// The length is the one of the string, because "%c" can write a NUL.
	if result < size_of(short) {
		return store(buffer, raw_data(&short), strlen(cstring(raw_data(&short))))
	}
	long := ([^]u8)(malloc(c.size_t(result) + 1))
	if long == nil {
		return false
	}
	defer free(long)
	vsnprintf(long, c.size_t(result) + 1, format, va_list_argument(&again))
	return store(buffer, long, strlen(cstring(long)))
}

@(private = "file")
set_formatted :: proc "contextless" (buffer: ^String_Buffer, format: cstring, arguments: ^c.va_list) -> [^]u8 {
	return content(buffer) if store_formatted(buffer, format, arguments, set_bytes) else nil
}

// Returns a new buffer with a copy of source, or an empty one if source is nil.
@(export)
rz_strbuf_new :: proc "c" (source: cstring) -> ^String_Buffer {
	buffer := (^String_Buffer)(calloc(1, size_of(String_Buffer)))
	if source != nil {
		rz_strbuf_set(buffer, source)
	}
	return buffer
}

@(export)
rz_strbuf_init :: proc "c" (buffer: ^String_Buffer) {
	if precondition(buffer != nil) {
		buffer^ = {}
	}
}

@(export)
rz_strbuf_initf :: proc "c" (buffer: ^String_Buffer, format: cstring, #c_vararg args: ..any) -> [^]u8 {
	if !precondition(buffer != nil && format != nil) {
		return nil
	}
	rz_strbuf_init(buffer)
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	return set_formatted(buffer, format, &arguments)
}

@(export)
rz_strbuf_fini :: proc "c" (buffer: ^String_Buffer) {
	if buffer != nil {
		free(buffer.heap)
		buffer.heap = nil
		buffer.length = 0
		buffer.short[0] = 0
	}
}

@(export)
rz_strbuf_free :: proc "c" (buffer: ^String_Buffer) {
	if buffer != nil {
		rz_strbuf_fini(buffer)
		free(buffer)
	}
}

@(export)
rz_strbuf_equals :: proc "c" (a, b: ^String_Buffer) -> c.bool {
	if !precondition(a != nil && b != nil) {
		return false
	}
	return a.length == b.length && memcmp(content(a), content(b), a.length) == 0
}

@(export)
rz_strbuf_is_empty :: proc "c" (buffer: ^String_Buffer) -> c.bool {
	return buffer.length == 0
}

@(export)
rz_strbuf_length :: proc "c" (buffer: ^String_Buffer) -> c.size_t {
	if !precondition(buffer != nil) {
		return 0
	}
	return buffer.length
}

// Copy the content, but not the progress callback.
@(export)
rz_strbuf_copy :: proc "c" (destination, source: ^String_Buffer) -> c.bool {
	if !precondition(destination != nil && source != nil) {
		return false
	}
	if destination == source {
		return true
	}
	heap: [^]u8
	if source.heap != nil {
		heap = ([^]u8)(malloc(source.capacity))
		if heap == nil {
			return false
		}
		intrinsics.mem_copy_non_overlapping(heap, source.heap, int(source.capacity))
		destination.capacity = source.capacity
	} else {
		destination.short = source.short
	}
	free(destination.heap)
	destination.heap = heap
	destination.length = source.length
	return true
}

// Make room for length bytes and a NUL.
@(export)
rz_strbuf_reserve :: proc "c" (buffer: ^String_Buffer, length: c.size_t) -> c.bool {
	if !precondition(buffer != nil) {
		return false
	}
	if length < (buffer.capacity if buffer.heap != nil else INLINE_SIZE) {
		return true
	}
	if length == max(c.size_t) {
		return false
	}
	heap := ([^]u8)(realloc(buffer.heap, length + 1))
	if heap == nil {
		return false
	}
	if buffer.heap == nil {
		intrinsics.mem_copy_non_overlapping(heap, &buffer.short, INLINE_SIZE)
	}
	buffer.heap = heap
	buffer.capacity = length + 1
	return true
}

@(export)
rz_strbuf_setbin :: proc "c" (buffer: ^String_Buffer, data: [^]u8, length: c.size_t) -> c.bool {
	if !precondition(buffer != nil && data != nil) {
		return false
	}
	return set_bytes(buffer, data, length)
}

// Keep length bytes starting at from, or fewer if the string is shorter.
// Returns false if from is not inside the string, unless both are 0.
@(export)
rz_strbuf_slice :: proc "c" (buffer: ^String_Buffer, from, length: c.size_t) -> c.bool {
	if !precondition(buffer != nil) {
		return false
	}
	if from >= buffer.length {
		return buffer.length == 0 && from == 0
	}
	bytes := content(buffer)
	kept := min(buffer.length - from, length)
	if from != 0 {
		intrinsics.mem_copy(bytes, bytes[from:], int(kept))
	}
	bytes[kept] = 0
	buffer.length = kept
	buffer.capacity = kept + 1
	return true
}

// Returns the new content, which is empty if source is nil, or nil on failure.
@(export)
rz_strbuf_set :: proc "c" (buffer: ^String_Buffer, source: cstring) -> [^]u8 {
	if !precondition(buffer != nil) {
		return nil
	}
	if source == nil {
		rz_strbuf_fini(buffer)
	} else if !set_bytes(buffer, ([^]u8)(source), strlen(source)) {
		return nil
	}
	return content(buffer)
}

@(export)
rz_strbuf_setf :: proc "c" (buffer: ^String_Buffer, format: cstring, #c_vararg args: ..any) -> [^]u8 {
	if !precondition(buffer != nil && format != nil) {
		return nil
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	return set_formatted(buffer, format, &arguments)
}

@(export)
rz_strbuf_vsetf :: proc "c" (buffer: ^String_Buffer, format: cstring, arguments: Va_List_Argument) -> [^]u8 {
	if !precondition(buffer != nil && format != nil) {
		return nil
	}
	arguments := arguments
	return set_formatted(buffer, format, va_list_pointer(&arguments))
}

@(export)
rz_strbuf_prepend :: proc "c" (buffer: ^String_Buffer, source: cstring) -> c.bool {
	if !precondition(buffer != nil && source != nil) {
		return false
	}
	length := strlen(source)
	if length == 0 {
		return true
	}
	total := length + buffer.length
	joined := ([^]u8)(malloc(total + 1))
	if joined == nil {
		return false
	}
	defer free(joined)
	intrinsics.mem_copy_non_overlapping(joined, rawptr(source), int(length))
	intrinsics.mem_copy_non_overlapping(joined[length:], content(buffer), int(buffer.length))
	return set_bytes(buffer, joined, total)
}

@(export)
rz_strbuf_append :: proc "c" (buffer: ^String_Buffer, source: cstring) -> c.bool {
	if !precondition(buffer != nil && source != nil) {
		return false
	}
	return append_bytes(buffer, ([^]u8)(source), strlen(source))
}

@(export)
rz_strbuf_append_n :: proc "c" (buffer: ^String_Buffer, data: [^]u8, length: c.size_t) -> c.bool {
	if !precondition(buffer != nil && data != nil) {
		return false
	}
	return append_bytes(buffer, data, length)
}

// Append value in hexadecimal, with the sign in front of the prefix.
@(export)
rz_strbuf_append_signed_hex :: proc "c" (buffer: ^String_Buffer, value: i64) -> c.bool {
	if !precondition(buffer != nil) {
		return false
	}
	if value < 0 {
		return rz_strbuf_appendf(buffer, "-0x%llx", c.ulonglong(-u64(value)))
	}
	return rz_strbuf_appendf(buffer, "0x%llx", c.ulonglong(value))
}

@(export)
rz_strbuf_appendf :: proc "c" (buffer: ^String_Buffer, format: cstring, #c_vararg args: ..any) -> c.bool {
	if !precondition(buffer != nil && format != nil) {
		return false
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	return store_formatted(buffer, format, &arguments, append_bytes)
}

@(export)
rz_strbuf_vappendf :: proc "c" (buffer: ^String_Buffer, format: cstring, arguments: Va_List_Argument) -> c.bool {
	if !precondition(buffer != nil && format != nil) {
		return false
	}
	arguments := arguments
	return store_formatted(buffer, format, va_list_pointer(&arguments), append_bytes)
}

@(export)
rz_strbuf_get :: proc "c" (buffer: ^String_Buffer) -> [^]u8 {
	if !precondition(buffer != nil) {
		return nil
	}
	return content(buffer)
}

@(export)
rz_strbuf_getbin :: proc "c" (buffer: ^String_Buffer, length: ^c.size_t) -> [^]u8 {
	if !precondition(buffer != nil) {
		return nil
	}
	if length != nil {
		length^ = buffer.length
	}
	return content(buffer)
}

@(private = "file")
take_content :: proc "contextless" (buffer: ^String_Buffer) -> [^]u8 {
	if buffer.heap != nil {
		return buffer.heap
	}
	// Not rz_str_dup(), because the content may be binary.
	taken := ([^]u8)(malloc(buffer.length + 1))
	if taken != nil {
		intrinsics.mem_copy_non_overlapping(taken, &buffer.short, int(buffer.length) + 1)
	}
	return taken
}

// Free the buffer and return its content, which the caller releases with free().
@(export)
rz_strbuf_drain :: proc "c" (buffer: ^String_Buffer) -> [^]u8 {
	if !precondition(buffer != nil) {
		return nil
	}
	taken := take_content(buffer)
	free(buffer)
	return taken
}

// Same as rz_strbuf_drain(), but the buffer is only emptied.
@(export)
rz_strbuf_drain_nofree :: proc "c" (buffer: ^String_Buffer) -> [^]u8 {
	if !precondition(buffer != nil) {
		return nil
	}
	taken := take_content(buffer)
	buffer.heap = nil
	buffer.length = 0
	buffer.short[0] = 0
	return taken
}

@(export)
rz_strbuf_set_progress_cb :: proc "c" (buffer: ^String_Buffer, callback: Progress_Callback, user: rawptr) {
	if precondition(buffer != nil) {
		buffer.progress_callback = callback
		buffer.progress_user = user
	}
}
