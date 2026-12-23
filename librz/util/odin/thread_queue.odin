// SPDX-FileCopyrightText: 2022-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzThreadQueueSize, which has only the value 0 in C and is thus unsigned.
Thread_Queue_Size :: distinct c.uint

UNLIMITED_QUEUE :: Thread_Queue_Size(0)

// A queue which several threads can fill and wait for. It is opaque in C.
Thread_Queue :: struct {
	// Held while waiting for an element, so that readers are served in turn.
	// Taken before data_lock.
	reader_lock:      ^Thread_Lock,
	// Signaled if an element was added or the queue was closed.
	reader_condition: ^Thread_Condition,
	readers_waiting:  c.size_t,
	// Signaled if the list became empty or the queue was closed by force.
	empty_condition:  ^Thread_Condition,
	// Protects all fields below and readers_waiting.
	data_lock:        ^Thread_Lock,
	max_size:         Thread_Queue_Size,
	list:             ^List,
	// Elements can neither be added nor popped anymore.
	closed:           bool,
}

// Takes ownership of the list and its elements, also on failure.
@(private = "file")
queue_new :: proc "contextless" (max_size: Thread_Queue_Size, list: ^List) -> ^Thread_Queue {
	queue := (^Thread_Queue)(calloc(1, size_of(Thread_Queue)))
	if queue == nil {
		rz_list_free(list)
		return nil
	}
	queue^ = {
		reader_lock      = rz_th_lock_new(false),
		reader_condition = rz_th_cond_new(),
		empty_condition  = rz_th_cond_new(),
		data_lock        = rz_th_lock_new(false),
		max_size         = max_size,
		list             = list,
	}
	if queue.reader_lock == nil ||
	   queue.reader_condition == nil ||
	   queue.empty_condition == nil ||
	   queue.data_lock == nil {
		queue_destroy(queue)
		return nil
	}
	return queue
}

@(private = "file")
queue_destroy :: proc "contextless" (queue: ^Thread_Queue) {
	rz_list_free(queue.list)
	rz_th_cond_free(queue.empty_condition)
	rz_th_lock_free(queue.reader_lock)
	rz_th_cond_free(queue.reader_condition)
	rz_th_lock_free(queue.data_lock)
	free(queue)
}

@(private = "file")
is_empty :: #force_inline proc "contextless" (queue: ^Thread_Queue) -> bool {
	return queue.list.length == 0
}

// free_element releases the elements which are left when the queue is freed.
@(export)
rz_th_queue_new :: proc "c" (max_size: Thread_Queue_Size, free_element: List_Free) -> ^Thread_Queue {
	list := rz_list_newf(free_element)
	return queue_new(max_size, list) if list != nil else nil
}

// Create a queue with the elements of the list, whose length is also the maximum
// size. It is unlimited if the list is empty.
@(export)
rz_th_queue_from_list :: proc "c" (list: ^List, free_element: List_Free) -> ^Thread_Queue {
	if !precondition(list != nil) {
		return nil
	}
	copy := rz_list_clone(list)
	if copy == nil {
		return nil
	}
	copy.free = free_element
	return queue_new(Thread_Queue_Size(list.length), copy)
}

// Same as rz_th_queue_from_list(). Elements which are nil only count for the
// maximum size.
@(export)
rz_th_queue_from_pvector :: proc "c" (vector: ^Pointer_Vector, free_element: List_Free) -> ^Thread_Queue {
	if !precondition(vector != nil) {
		return nil
	}
	list := rz_list_newf(free_element)
	if list == nil {
		return nil
	}
	for value in ([^]rawptr)(vector.v.a)[:vector.v.len] {
		if value != nil && rz_list_append(list, value) == nil {
			rz_list_free(list)
			return nil
		}
	}
	return queue_new(Thread_Queue_Size(vector.v.len), list)
}

// No other thread may use the queue anymore.
@(export)
rz_th_queue_free :: proc "c" (queue: ^Thread_Queue) {
	if queue != nil {
		rz_th_queue_close(queue)
		queue_destroy(queue)
	}
}

// Wait until the queue is empty and close it, or until it is closed by another
// thread, in which case elements may be left.
@(export)
rz_th_queue_close_when_empty :: proc "c" (queue: ^Thread_Queue) {
	if !precondition(queue != nil) {
		return
	}
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	for !queue.closed && !is_empty(queue) {
		rz_th_cond_wait(queue.empty_condition, queue.data_lock)
	}
	if !queue.closed {
		queue.closed = true
		rz_th_cond_signal_all(queue.reader_condition)
	}
}

@(export)
rz_th_queue_close :: proc "c" (queue: ^Thread_Queue) {
	if !precondition(queue != nil) {
		return
	}
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	if !queue.closed {
		queue.closed = true
		rz_th_cond_signal_all(queue.reader_condition)
		rz_th_cond_signal_all(queue.empty_condition)
	}
}

@(export)
rz_th_queue_is_closed :: proc "c" (queue: ^Thread_Queue) -> c.bool {
	if !precondition(queue != nil) {
		return false
	}
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	return queue.closed
}

// Add an element at one end. Returns false if the queue is closed or full.
@(export)
rz_th_queue_push :: proc "c" (queue: ^Thread_Queue, element: rawptr, tail: c.bool) -> c.bool {
	if !precondition(queue != nil && element != nil) {
		return false
	}
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	if queue.closed || is_full(queue) {
		return false
	}
	node := rz_list_append(queue.list, element) if tail else rz_list_prepend(queue.list, element)
	if node == nil {
		return false
	}
	if queue.readers_waiting > 0 {
		rz_th_cond_signal(queue.reader_condition)
	}
	return true
}

// Wait for an element and take it from one end. Returns false if the queue is or
// gets closed.
@(export)
rz_th_queue_pop :: proc "c" (queue: ^Thread_Queue, tail: c.bool, data: ^rawptr) -> c.bool {
	if !precondition(queue != nil && data != nil) {
		return false
	}
	rz_th_lock_enter(queue.reader_lock)
	defer rz_th_lock_leave(queue.reader_lock)
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	for !queue.closed && is_empty(queue) {
		queue.readers_waiting += 1
		rz_th_cond_wait(queue.reader_condition, queue.data_lock)
		queue.readers_waiting -= 1
	}
	if queue.closed {
		return false
	}
	data^ = rz_list_pop(queue.list) if tail else rz_list_pop_head(queue.list)
	if is_empty(queue) {
		rz_th_cond_signal_all(queue.empty_condition)
	}
	return true
}

// Take all elements without waiting, also from a closed queue. Returns nil if
// there is not enough memory.
@(export)
rz_th_queue_pop_all :: proc "c" (queue: ^Thread_Queue) -> ^List {
	if !precondition(queue != nil) {
		return nil
	}
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	list := queue.list
	replacement := rz_list_newf(list.free)
	if replacement == nil {
		return nil
	}
	queue.list = replacement
	rz_th_cond_signal_all(queue.empty_condition)
	return list
}

@(export)
rz_th_queue_is_empty :: proc "c" (queue: ^Thread_Queue) -> c.bool {
	if !precondition(queue != nil) {
		return false
	}
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	return is_empty(queue)
}

@(private = "file")
is_full :: #force_inline proc "contextless" (queue: ^Thread_Queue) -> bool {
	return queue.max_size != UNLIMITED_QUEUE && queue.list.length >= u32(queue.max_size)
}

@(export)
rz_th_queue_is_full :: proc "c" (queue: ^Thread_Queue) -> c.bool {
	if !precondition(queue != nil) {
		return false
	}
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	return is_full(queue)
}

@(export)
rz_th_queue_size :: proc "c" (queue: ^Thread_Queue) -> c.size_t {
	if !precondition(queue != nil) {
		return 0
	}
	rz_th_lock_enter(queue.data_lock)
	defer rz_th_lock_leave(queue.data_lock)
	return c.size_t(queue.list.length)
}
