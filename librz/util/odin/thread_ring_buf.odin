// SPDX-FileCopyrightText: 2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Mirrors RzThreadRingBufResult in rz_th.h.
Ring_Buffer_Result :: enum c.int {
	// No further operations are allowed.
	Closed,
	Ok,
	Fail,
}

// A queue of a fixed size which copies its elements, so that threads can exchange
// data without sharing pointers. It is opaque in C.
Thread_Ring_Buffer :: struct {
	writer_condition: ^Thread_Condition,
	writers_waiting:  c.size_t,
	reader_condition: ^Thread_Condition,
	readers_waiting:  c.size_t,
	// Protects all fields except those which are constant and users.
	lock:             ^Thread_Lock,
	// The number of threads which use the ring buffer. It may be freed when it
	// is closed and this is 0, so counter_lock is the last thing to be used.
	users:            c.size_t,
	counter_lock:     ^Thread_Lock,
	elements:         [^]u8,
	element_size:     c.size_t,
	capacity:         c.size_t,
	write_index:      c.size_t,
	read_index:       c.size_t,
	// The number of elements which were written but not yet read.
	length:           c.size_t,
	closed:           bool,
}

@(private = "file")
CLOSE_INTERVAL_MICROSECONDS :: 10000

@(private = "file", default_calling_convention = "c")
foreign {
	rz_sys_usleep :: proc(microseconds: c.int) -> c.int ---
}

@(private = "file")
enter :: proc "contextless" (buffer: ^Thread_Ring_Buffer) {
	rz_th_lock_enter(buffer.counter_lock)
	buffer.users += 1
	rz_th_lock_leave(buffer.counter_lock)
	rz_th_lock_enter(buffer.lock)
}

@(private = "file")
leave :: proc "contextless" (buffer: ^Thread_Ring_Buffer) {
	rz_th_lock_leave(buffer.lock)
	rz_th_lock_enter(buffer.counter_lock)
	buffer.users -= 1
	rz_th_lock_leave(buffer.counter_lock)
}

@(private = "file")
is_used :: proc "contextless" (buffer: ^Thread_Ring_Buffer) -> bool {
	rz_th_lock_enter(buffer.counter_lock)
	defer rz_th_lock_leave(buffer.counter_lock)
	return buffer.users > 0
}

@(private = "file")
reset :: proc "contextless" (buffer: ^Thread_Ring_Buffer) {
	buffer.write_index = 0
	buffer.read_index = 0
	buffer.length = 0
}

@(private = "file")
following_index :: #force_inline proc "contextless" (buffer: ^Thread_Ring_Buffer, index: c.size_t) -> c.size_t {
	return index + 1 if index + 1 < buffer.capacity else 0
}

// Copy the next element, which must exist, and remove it.
@(private = "file")
take_element :: proc "contextless" (buffer: ^Thread_Ring_Buffer, element: rawptr) {
	source := buffer.elements[buffer.read_index * buffer.element_size:]
	intrinsics.mem_copy_non_overlapping(element, source, int(buffer.element_size))
	buffer.read_index = following_index(buffer, buffer.read_index)
	buffer.length -= 1
	if buffer.writers_waiting > 0 {
		rz_th_cond_signal(buffer.writer_condition)
	}
}

@(private = "file")
destroy :: proc "contextless" (buffer: ^Thread_Ring_Buffer) {
	rz_th_cond_free(buffer.reader_condition)
	rz_th_cond_free(buffer.writer_condition)
	rz_th_lock_free(buffer.counter_lock)
	rz_th_lock_free(buffer.lock)
	free(buffer.elements)
	free(buffer)
}

// Create a ring buffer for the given number of elements.
@(export)
rz_th_ring_buf_new :: proc "c" (capacity, element_size: c.size_t) -> ^Thread_Ring_Buffer {
	if !precondition(capacity > 0 && element_size > 0) {
		return nil
	}
	buffer := (^Thread_Ring_Buffer)(calloc(1, size_of(Thread_Ring_Buffer)))
	if buffer == nil {
		warn_if_reached()
		return nil
	}
	if capacity <= max(c.size_t) / element_size {
		buffer.elements = ([^]u8)(malloc(capacity * element_size))
	}
	if buffer.elements != nil {
		buffer.capacity = capacity
		buffer.element_size = element_size
		buffer.lock = rz_th_lock_new(false)
		buffer.counter_lock = rz_th_lock_new(false)
		buffer.writer_condition = rz_th_cond_new()
		buffer.reader_condition = rz_th_cond_new()
	}
	if buffer.lock == nil ||
	   buffer.counter_lock == nil ||
	   buffer.writer_condition == nil ||
	   buffer.reader_condition == nil {
		warn_if_reached()
		destroy(buffer)
		return nil
	}
	return buffer
}

// Close the ring buffer, wait until the other threads have left it and free it.
@(export)
rz_th_ring_buf_free :: proc "c" (buffer: ^Thread_Ring_Buffer) {
	if buffer != nil {
		rz_th_ring_buf_close(buffer)
		destroy(buffer)
	}
}

// Let all current and future operations fail, and wait until the other threads
// have left the ring buffer. Returns .Closed without waiting if it is closed.
@(export)
rz_th_ring_buf_close :: proc "c" (buffer: ^Thread_Ring_Buffer) -> Ring_Buffer_Result {
	if !precondition(buffer != nil) {
		return .Closed
	}
	enter(buffer)
	was_closed := buffer.closed
	if !was_closed {
		buffer.closed = true
		rz_th_cond_signal_all(buffer.writer_condition)
		rz_th_cond_signal_all(buffer.reader_condition)
	}
	leave(buffer)
	if was_closed {
		return .Closed
	}
	for is_used(buffer) {
		rz_sys_usleep(CLOSE_INTERVAL_MICROSECONDS)
	}
	return .Ok
}

// Open a closed ring buffer without its elements. Returns .Fail if it is open.
@(export)
rz_th_ring_buf_open :: proc "c" (buffer: ^Thread_Ring_Buffer) -> Ring_Buffer_Result {
	if !precondition(buffer != nil) {
		return .Closed
	}
	enter(buffer)
	defer leave(buffer)
	if !buffer.closed {
		return .Fail
	}
	reset(buffer)
	buffer.closed = false
	return .Ok
}

// Remove all elements.
@(export)
rz_th_ring_buf_clear :: proc "c" (buffer: ^Thread_Ring_Buffer) -> Ring_Buffer_Result {
	if !precondition(buffer != nil) {
		return .Closed
	}
	enter(buffer)
	defer leave(buffer)
	if buffer.closed {
		return .Closed
	}
	reset(buffer)
	for _ in 0 ..< min(buffer.writers_waiting, buffer.capacity) {
		rz_th_cond_signal(buffer.writer_condition)
	}
	return .Ok
}

// Append a copy of the element, waiting for space if the ring buffer is full.
@(export)
rz_th_ring_buf_put :: proc "c" (buffer: ^Thread_Ring_Buffer, element: rawptr) -> Ring_Buffer_Result {
	if !precondition(buffer != nil && element != nil) {
		return .Closed
	}
	enter(buffer)
	defer leave(buffer)
	for !buffer.closed && buffer.length == buffer.capacity {
		buffer.writers_waiting += 1
		rz_th_cond_wait(buffer.writer_condition, buffer.lock)
		buffer.writers_waiting -= 1
	}
	if buffer.closed {
		return .Closed
	}
	destination := buffer.elements[buffer.write_index * buffer.element_size:]
	intrinsics.mem_copy_non_overlapping(destination, element, int(buffer.element_size))
	buffer.write_index = following_index(buffer, buffer.write_index)
	buffer.length += 1
	if buffer.readers_waiting > 0 {
		rz_th_cond_signal(buffer.reader_condition)
	}
	return .Ok
}

// Move the next element to the given location. Returns .Fail if there is none.
@(export)
rz_th_ring_buf_take :: proc "c" (buffer: ^Thread_Ring_Buffer, element: rawptr) -> Ring_Buffer_Result {
	if !precondition(buffer != nil && element != nil) {
		return .Closed
	}
	enter(buffer)
	defer leave(buffer)
	if buffer.closed {
		return .Closed
	}
	if buffer.length == 0 {
		return .Fail
	}
	take_element(buffer, element)
	return .Ok
}

// Same as rz_th_ring_buf_take(), but wait for an element if there is none.
@(export)
rz_th_ring_buf_take_blocking :: proc "c" (buffer: ^Thread_Ring_Buffer, element: rawptr) -> Ring_Buffer_Result {
	if !precondition(buffer != nil && element != nil) {
		return .Closed
	}
	enter(buffer)
	defer leave(buffer)
	for !buffer.closed && buffer.length == 0 {
		buffer.readers_waiting += 1
		rz_th_cond_wait(buffer.reader_condition, buffer.lock)
		buffer.readers_waiting -= 1
	}
	if buffer.closed {
		return .Closed
	}
	take_element(buffer, element)
	return .Ok
}

@(export)
rz_th_ring_buf_is_open :: proc "c" (buffer: ^Thread_Ring_Buffer) -> c.bool {
	if !precondition(buffer != nil) {
		return false
	}
	enter(buffer)
	defer leave(buffer)
	return !buffer.closed
}

// Returns .Ok if there is no element, .Fail otherwise.
@(export)
rz_th_ring_buf_is_empty :: proc "c" (buffer: ^Thread_Ring_Buffer) -> Ring_Buffer_Result {
	if !precondition(buffer != nil) {
		return .Closed
	}
	enter(buffer)
	defer leave(buffer)
	if buffer.closed {
		return .Closed
	}
	return .Ok if buffer.length == 0 else .Fail
}

// Returns .Ok if there is no space, .Fail otherwise.
@(export)
rz_th_ring_buf_is_full :: proc "c" (buffer: ^Thread_Ring_Buffer) -> Ring_Buffer_Result {
	if !precondition(buffer != nil) {
		return .Closed
	}
	enter(buffer)
	defer leave(buffer)
	if buffer.closed {
		return .Closed
	}
	return .Ok if buffer.length == buffer.capacity else .Fail
}

// Same as rz_th_ring_buf_is_empty(), but only allowed if no other thread uses the
// ring buffer.
@(export)
rz_th_ring_buf_is_empty_unsafe :: proc "c" (buffer: ^Thread_Ring_Buffer) -> c.bool {
	return !precondition(buffer != nil) || buffer.length == 0
}
