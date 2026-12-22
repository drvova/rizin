// SPDX-FileCopyrightText: 2017-2020 maskray <i@maskray.me>
// SPDX-FileCopyrightText: 2017-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

Vector_Free :: proc "c" (element, user: rawptr)
Pointer_Free :: proc "c" (pointer: rawptr)
// Returns a negative, zero or positive number if a < b, a == b or a > b.
Vector_Compare :: proc "c" (a, b, user: rawptr) -> c.int
Vector_Copy :: proc "c" (destination, source: rawptr)

// Mirrors RzVector in rz_vector.h, whose macros and inline functions access the
// fields directly. test_vector_layout checks the C side of the same layout.
Vector :: struct {
	a:              [^]u8,
	len:            c.size_t,
	capacity:       c.size_t,
	elem_size:      c.size_t,
	reverse_sorted: c.bool,
	free:           Vector_Free,
	free_user:      rawptr,
}

#assert(offset_of(Vector, a) == 0)
#assert(offset_of(Vector, len) == size_of(rawptr))
#assert(offset_of(Vector, capacity) == 2 * size_of(rawptr))
#assert(offset_of(Vector, elem_size) == 3 * size_of(rawptr))
#assert(offset_of(Vector, reverse_sorted) == 4 * size_of(rawptr))
#assert(offset_of(Vector, free) == 5 * size_of(rawptr))
#assert(offset_of(Vector, free_user) == 6 * size_of(rawptr))
#assert(size_of(Vector) == 7 * size_of(rawptr))

// Mirrors RzPVector. The elements are pointers, and free_user is the Pointer_Free.
Pointer_Vector :: struct {
	v: Vector,
}

#assert(size_of(Pointer_Vector) == size_of(Vector))

NOT_FOUND :: max(c.size_t)

// Fills the smallest chunk of glibc which has space for more than one pointer.
VECTOR_INITIAL_CAPACITY :: 4 when size_of(rawptr) == 8 else 3

// Ranges up to this length are sorted by insertion, which has lower constant
// costs than quicksort.
VECTOR_SORT_CUTOFF :: 16

// Elements up to this size are moved through the stack instead of the heap.
VECTOR_STACK_ELEMENT :: 256

@(private = "file")
element :: #force_inline proc "contextless" (array: [^]u8, size, index: c.size_t) -> [^]u8 {
	return array[size * index:]
}

@(private = "file")
copy_bytes :: #force_inline proc "contextless" (destination, source: rawptr, size: c.size_t) {
	intrinsics.mem_copy_non_overlapping(destination, source, int(size))
}

@(private = "file")
move_bytes :: #force_inline proc "contextless" (destination, source: rawptr, size: c.size_t) {
	intrinsics.mem_copy(destination, source, int(size))
}

@(private = "file")
pointers :: #force_inline proc "contextless" (vector: ^Pointer_Vector) -> []rawptr {
	return ([^]rawptr)(vector.v.a)[:vector.v.len]
}

// Change the capacity, freeing the buffer if it is 0. Returns false and leaves
// vector unchanged if there is not enough memory or the size overflows.
@(private = "file")
vector_resize :: proc "contextless" (vector: ^Vector, capacity: c.size_t) -> bool {
	if capacity == 0 {
		free(vector.a)
		vector.a = nil
		vector.capacity = 0
		return true
	}
	if vector.elem_size > max(c.size_t) / capacity {
		return false
	}
	// realloc() may free the buffer and return nil for a size of 0.
	array := realloc(vector.a, max(vector.elem_size * capacity, 1))
	if array == nil {
		return false
	}
	vector.a = ([^]u8)(array)
	vector.capacity = capacity
	return true
}

// Make space for count more elements, growing the capacity geometrically.
@(private = "file")
vector_grow :: #force_inline proc "contextless" (vector: ^Vector, count: c.size_t) -> bool {
	if vector.len <= vector.capacity && count <= vector.capacity - vector.len {
		return true
	}
	return vector_grow_buffer(vector, count)
}

@(private = "file")
vector_grow_buffer :: #force_no_inline proc "contextless" (vector: ^Vector, count: c.size_t) -> bool {
	if count > max(c.size_t) - vector.len {
		return false
	}
	next := vector.capacity
	switch {
	case next < VECTOR_INITIAL_CAPACITY:
		next = VECTOR_INITIAL_CAPACITY
	case next <= 12:
		next *= 2
	case:
		next += next / 2
	}
	return vector_resize(vector, max(next, vector.len + count))
}

@(private = "file")
vector_free_elements :: proc "contextless" (vector: ^Vector) {
	if vector.free == nil {
		vector.len = 0
		return
	}
	for vector.len > 0 {
		vector.len -= 1
		vector.free(element(vector.a, vector.elem_size, vector.len), vector.free_user)
	}
}

@(export)
rz_vector_init :: proc "c" (vector: ^Vector, elem_size: c.size_t, free: Vector_Free, free_user: rawptr) {
	if !precondition(vector != nil) {
		return
	}
	vector^ = {
		elem_size = elem_size,
		free      = free,
		free_user = free_user,
	}
}

@(export)
rz_vector_new :: proc "c" (elem_size: c.size_t, free: Vector_Free, free_user: rawptr) -> ^Vector {
	vector := (^Vector)(malloc(size_of(Vector)))
	if vector != nil {
		rz_vector_init(vector, elem_size, free, free_user)
	}
	return vector
}

// Remove all elements, free the buffer and forget the free function.
@(export)
rz_vector_fini :: proc "c" (vector: ^Vector) {
	if !precondition(vector != nil) {
		return
	}
	rz_vector_clear(vector)
	vector.free = nil
	vector.free_user = nil
}

// Remove all elements and free the buffer.
@(export)
rz_vector_clear :: proc "c" (vector: ^Vector) {
	if !precondition(vector != nil) {
		return
	}
	vector_free_elements(vector)
	vector_resize(vector, 0)
}

// Remove all elements, but keep the buffer.
@(export)
rz_vector_purge :: proc "c" (vector: ^Vector) {
	vector_free_elements(vector)
}

@(export)
rz_vector_free :: proc "c" (vector: ^Vector) {
	if vector != nil {
		rz_vector_fini(vector)
		free(vector)
	}
}

// Copy value to index, which must be below the capacity. Does not change the
// length.
@(export)
rz_vector_set :: proc "c" (vector: ^Vector, index: c.size_t, value: rawptr) {
	if !precondition(vector != nil && index < vector.capacity && value != nil) {
		return
	}
	copy_bytes(element(vector.a, vector.elem_size, index), value, vector.elem_size)
}

// Copy value to index, which must be below the capacity. If index is not below
// the length, the vector is extended up to it with zeroed elements. value may be
// nil to do only that. Returns the element at index.
@(export)
rz_vector_assign_at :: proc "c" (vector: ^Vector, index: c.size_t, value: rawptr) -> rawptr {
	if !precondition(vector != nil && index < vector.capacity) {
		return nil
	}
	slot := element(vector.a, vector.elem_size, index)
	if value != nil {
		copy_bytes(slot, value, vector.elem_size)
	}
	if index >= vector.len {
		count := index - vector.len + (1 if value == nil else 0)
		intrinsics.mem_zero(element(vector.a, vector.elem_size, vector.len), int(vector.elem_size * count))
		vector.len = index + 1
	}
	return slot
}

// Initialize destination with the elements and the capacity of source. The
// elements are copied by copy_element, or bytewise if it is nil. In the latter
// case, destination only borrows them and has no free function.
@(export)
rz_vector_clone_intof :: proc "c" (destination, source: ^Vector, copy_element: Vector_Copy) -> c.bool {
	if !precondition(destination != nil && source != nil) {
		return false
	}
	array, size := source.a, source.elem_size
	destination^ = source^
	destination.a = nil
	if copy_element == nil {
		destination.free = nil
		destination.free_user = nil
	}
	if destination.capacity == 0 {
		return true
	}
	destination.a = ([^]u8)(malloc(size * destination.capacity))
	if destination.a == nil {
		return false
	}
	if copy_element == nil {
		copy_bytes(destination.a, array, size * destination.capacity)
		return true
	}
	for i in 0 ..< destination.len {
		copy_element(element(destination.a, size, i), element(array, size, i))
	}
	return true
}

@(export)
rz_vector_clone_into :: proc "c" (destination, source: ^Vector) -> c.bool {
	return rz_vector_clone_intof(destination, source, nil)
}

@(export)
rz_vector_clonef :: proc "c" (source: ^Vector, copy_element: Vector_Copy) -> ^Vector {
	if !precondition(source != nil) {
		return nil
	}
	destination := (^Vector)(malloc(size_of(Vector)))
	if destination != nil && !rz_vector_clone_intof(destination, source, copy_element) {
		free(destination)
		return nil
	}
	return destination
}

@(export)
rz_vector_clone :: proc "c" (source: ^Vector) -> ^Vector {
	return rz_vector_clonef(source, nil)
}

// Remove the element at index by moving the last one to its place. The removed
// element is not freed, but copied to into unless that is nil.
@(export)
rz_vector_remove_at_unsorted :: proc "c" (vector: ^Vector, index: c.size_t, into: rawptr) {
	if !precondition(vector != nil) || vector.len == 0 || !precondition(index < vector.len) {
		return
	}
	last := vector.len - 1
	if index < last {
		rz_vector_swap(vector, index, last)
	}
	rz_vector_pop(vector, into)
}

// Remove the element at index and keep the order of the others. The removed
// element is not freed, but copied to into unless that is nil.
@(export)
rz_vector_remove_at :: proc "c" (vector: ^Vector, index: c.size_t, into: rawptr) {
	if vector == nil || vector.len == 0 || !precondition(index < vector.len) {
		return
	}
	rz_vector_remove_range(vector, index, 1, into)
}

// Same as rz_vector_remove_at() for count elements.
@(export)
rz_vector_remove_range :: proc "c" (vector: ^Vector, index, count: c.size_t, into: rawptr) {
	if !precondition(vector != nil && index <= vector.len && count <= vector.len - index) || count == 0 {
		return
	}
	size := vector.elem_size
	removed := element(vector.a, size, index)
	if into != nil {
		copy_bytes(into, removed, size * count)
	}
	vector.len -= count
	move_bytes(removed, element(removed, size, count), size * (vector.len - index))
}

// Insert the value at index, which may be the length. The new element is not
// initialized if value is nil. Returns the element, or nil on failure. value must
// not point into the vector, because the buffer may move.
@(export)
rz_vector_insert :: proc "c" (vector: ^Vector, index: c.size_t, value: rawptr) -> rawptr {
	return rz_vector_insert_range(vector, index, value, 1)
}

// Same as rz_vector_insert() for count values.
@(export)
rz_vector_insert_range :: proc "c" (vector: ^Vector, index: c.size_t, values: rawptr, count: c.size_t) -> rawptr {
	if !precondition(vector != nil && index <= vector.len) {
		return nil
	}
	size := vector.elem_size
	if count == 0 {
		return element(vector.a, size, index)
	}
	if !vector_grow(vector, count) {
		return nil
	}
	inserted := element(vector.a, size, index)
	if index < vector.len {
		move_bytes(element(inserted, size, count), inserted, size * (vector.len - index))
	}
	vector.len += count
	if values != nil {
		copy_bytes(inserted, values, size * count)
	}
	return inserted
}

// Find a value in a sorted vector. Returns its index, or the index where it has
// to be inserted to keep the order. If is_pointer is set, the elements are
// pointers, and these are compared instead of their addresses in the vector.
@(private = "file")
vector_search :: proc "contextless" (
	vector: ^Vector,
	value: rawptr,
	compare: Vector_Compare,
	user: rawptr,
	is_pointer: bool,
) -> (
	index: c.size_t,
	found: bool,
) {
	low, high: c.size_t = 0, vector.len
	for low < high {
		middle := low + (high - low) / 2
		candidate := rawptr(element(vector.a, vector.elem_size, middle))
		if is_pointer {
			candidate = (^rawptr)(candidate)^
		}
		order := compare(value, candidate, user)
		if order == 0 {
			return middle, true
		}
		if (order > 0) != bool(vector.reverse_sorted) {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low, false
}

// Insert a value in a sorted vector and keep the order. Returns the element, or
// nil on failure.
@(export)
rz_vector_insert_sorted :: proc "c" (vector: ^Vector, value: rawptr, compare: Vector_Compare, user: rawptr) -> rawptr {
	if !precondition(vector != nil && value != nil) {
		return nil
	}
	index, _ := vector_search(vector, value, compare, user, false)
	return rz_vector_insert(vector, index, value)
}

// Returns the index of a value in a sorted vector, or NOT_FOUND.
@(export)
rz_vector_find_sorted :: proc "c" (
	vector: ^Vector,
	value: rawptr,
	compare: Vector_Compare,
	user: rawptr,
) -> c.size_t {
	if !precondition(vector != nil && value != nil) {
		return NOT_FOUND
	}
	index, found := vector_search(vector, value, compare, user, false)
	return index if found else NOT_FOUND
}

@(export)
rz_vector_pop :: proc "c" (vector: ^Vector, into: rawptr) {
	if vector == nil || vector.len == 0 {
		return
	}
	vector.len -= 1
	if into != nil {
		copy_bytes(into, element(vector.a, vector.elem_size, vector.len), vector.elem_size)
	}
}

@(export)
rz_vector_pop_front :: proc "c" (vector: ^Vector, into: rawptr) {
	rz_vector_remove_at(vector, 0, into)
}

// Same as rz_vector_insert() at the end.
@(export)
rz_vector_push :: proc "c" (vector: ^Vector, value: rawptr) -> rawptr {
	if !precondition(vector != nil) || !vector_grow(vector, 1) {
		return nil
	}
	pushed := element(vector.a, vector.elem_size, vector.len)
	vector.len += 1
	if value != nil {
		copy_bytes(pushed, value, vector.elem_size)
	}
	return pushed
}

@(export)
rz_vector_push_front :: proc "c" (vector: ^Vector, value: rawptr) -> rawptr {
	return rz_vector_insert(vector, 0, value)
}

// Returns whether there is an element with the same bytes as value.
@(export)
rz_vector_contains :: proc "c" (vector: ^Vector, value: rawptr) -> c.bool {
	if !precondition(vector != nil && value != nil) {
		return false
	}
	size := vector.elem_size
	for i in 0 ..< vector.len {
		if memcmp(element(vector.a, size, i), value, size) == 0 {
			return true
		}
	}
	return false
}

@(private = "file")
swap_elements :: #force_inline proc "contextless" (a, b, scratch: rawptr, size: c.size_t) {
	if a == b {
		return
	}
	copy_bytes(scratch, a, size)
	copy_bytes(a, b, size)
	copy_bytes(b, scratch, size)
}

// Swap two elements. Returns false on failure.
@(export)
rz_vector_swap :: proc "c" (vector: ^Vector, index_a, index_b: c.size_t) -> c.bool {
	if !precondition(vector != nil && index_a < vector.len && index_b < vector.len) {
		return false
	}
	size := vector.elem_size
	buffer: [VECTOR_STACK_ELEMENT]u8 = ---
	scratch := raw_data(buffer[:])
	if size > len(buffer) {
		scratch = ([^]u8)(malloc(size))
		if scratch == nil {
			return false
		}
	}
	swap_elements(element(vector.a, size, index_a), element(vector.a, size, index_b), scratch, size)
	if size > len(buffer) {
		free(scratch)
	}
	return true
}

// Make sure that the capacity is at least capacity. Returns the buffer, or nil on
// failure.
@(export)
rz_vector_reserve :: proc "c" (vector: ^Vector, capacity: c.size_t) -> rawptr {
	if !precondition(vector != nil) || (vector.capacity < capacity && !vector_resize(vector, capacity)) {
		return nil
	}
	return vector.a
}

// Reduce the capacity to the length. Returns the buffer, which is nil if the
// vector is empty, or nil on failure.
@(export)
rz_vector_shrink :: proc "c" (vector: ^Vector) -> rawptr {
	if !precondition(vector != nil) || (vector.len < vector.capacity && !vector_resize(vector, vector.len)) {
		return nil
	}
	return vector.a
}

// Move the elements to an array, which the caller releases with free(). The
// vector is empty afterwards.
@(export)
rz_vector_take_array :: proc "c" (vector: ^Vector) -> rawptr {
	if !precondition(vector != nil) {
		return nil
	}
	rz_vector_shrink(vector)
	array := vector.a
	vector.a = nil
	vector.len = 0
	vector.capacity = 0
	return array
}

// The state shared by all ranges of one sort. scratch and pivot have space for
// one element each.
@(private = "file")
Sort :: struct {
	size:           c.size_t,
	compare:        Vector_Compare,
	user:           rawptr,
	reverse:        bool,
	scratch, pivot: rawptr,
}

@(private = "file")
is_less :: #force_inline proc "contextless" (sort: ^Sort, a, b: rawptr) -> bool {
	order := sort.compare(a, b, sort.user)
	return order > 0 if sort.reverse else order < 0
}

@(private = "file")
insertion_sort :: proc "contextless" (sort: ^Sort, array: [^]u8, length: c.size_t) {
	size := sort.size
	for i in 1 ..< length {
		current := element(array, size, i)
		j := i
		for j > 0 && is_less(sort, current, element(array, size, j - 1)) {
			j -= 1
		}
		if j != i {
			target := element(array, size, j)
			copy_bytes(sort.scratch, current, size)
			move_bytes(element(target, size, 1), target, size * (i - j))
			copy_bytes(target, sort.scratch, size)
		}
	}
}

@(private = "file")
quick_sort :: proc "contextless" (sort: ^Sort, elements: [^]u8, count: c.size_t) {
	array, length, size := elements, count, sort.size
	for length > VECTOR_SORT_CUTOFF {
		// The median of three as the pivot avoids the quadratic worst case for
		// sorted and reversed input.
		first := element(array, size, 0)
		middle := element(array, size, length / 2)
		last := element(array, size, length - 1)
		if is_less(sort, middle, first) {
			swap_elements(middle, first, sort.scratch, size)
		}
		if is_less(sort, last, middle) {
			swap_elements(last, middle, sort.scratch, size)
			if is_less(sort, middle, first) {
				swap_elements(middle, first, sort.scratch, size)
			}
		}
		copy_bytes(sort.pivot, middle, size)
		// The last element is not less than the pivot, so it can wait in the
		// place of the pivot.
		copy_bytes(middle, last, size)
		split: c.size_t
		for i in 0 ..< length - 1 {
			current := element(array, size, i)
			if is_less(sort, current, sort.pivot) {
				swap_elements(current, element(array, size, split), sort.scratch, size)
				split += 1
			}
		}
		// Both are the same element if all others are less than the pivot.
		move_bytes(last, element(array, size, split), size)
		copy_bytes(element(array, size, split), sort.pivot, size)

		// Recurse into the smaller part to limit the depth to O(log n).
		right := element(array, size, split + 1)
		right_length := length - split - 1
		if split < right_length {
			quick_sort(sort, array, split)
			array, length = right, right_length
		} else {
			quick_sort(sort, right, right_length)
			length = split
		}
	}
	insertion_sort(sort, array, length)
}

// Sort the vector, in descending order if reverse is set. Equal elements may
// change their order.
@(export)
rz_vector_sort :: proc "c" (vector: ^Vector, compare: Vector_Compare, reverse: c.bool, user: rawptr) {
	if !precondition(vector != nil && compare != nil) {
		return
	}
	vector.reverse_sorted = reverse
	if vector.len <= 1 {
		return
	}
	size := vector.elem_size
	buffer: [2 * VECTOR_STACK_ELEMENT]u8 = ---
	scratch := raw_data(buffer[:])
	is_large := size > VECTOR_STACK_ELEMENT
	if is_large {
		scratch = ([^]u8)(calloc(2, size))
		if scratch == nil {
			rz_log(#procedure, #file, #line, .Error, nil, "Failed to allocate memory\n")
			return
		}
	}
	sort := Sort{size, compare, user, bool(reverse), scratch, scratch[size:]}
	quick_sort(&sort, vector.a, vector.len)
	if is_large {
		free(scratch)
	}
}

@(private = "file")
free_pointer_element :: proc "c" (element, user: rawptr) {
	Pointer_Free(user)((^rawptr)(element)^)
}

@(export)
rz_pvector_init :: proc "c" (vector: ^Pointer_Vector, free: Pointer_Free) {
	rz_vector_init(&vector.v, size_of(rawptr), free_pointer_element if free != nil else nil, rawptr(free))
}

@(export)
rz_pvector_new :: proc "c" (free: Pointer_Free) -> ^Pointer_Vector {
	vector := (^Pointer_Vector)(malloc(size_of(Pointer_Vector)))
	if vector != nil {
		rz_pvector_init(vector, free)
	}
	return vector
}

// Returns a vector with length nil pointers.
@(export)
rz_pvector_new_with_len :: proc "c" (free: Pointer_Free, length: c.size_t) -> ^Pointer_Vector {
	vector := rz_pvector_new(free)
	if vector == nil || length == 0 {
		return vector
	}
	if rz_vector_reserve(&vector.v, length) == nil {
		rz_pvector_free(vector)
		return nil
	}
	rz_vector_assign_at(&vector.v, length - 1, nil)
	return vector
}

@(export)
rz_pvector_clear :: proc "c" (vector: ^Pointer_Vector) {
	rz_vector_clear(&vector.v)
}

@(export)
rz_pvector_fini :: proc "c" (vector: ^Pointer_Vector) {
	rz_vector_fini(&vector.v)
}

@(export)
rz_pvector_free :: proc "c" (vector: ^Pointer_Vector) {
	rz_vector_free(&vector.v)
}

// Returns the address of pointer in the vector, or nil.
@(export)
rz_pvector_contains :: proc "c" (vector: ^Pointer_Vector, pointer: rawptr) -> ^rawptr {
	if !precondition(vector != nil) {
		return nil
	}
	for &candidate in pointers(vector) {
		if candidate == pointer {
			return &candidate
		}
	}
	return nil
}

// Returns the address of the first pointer which compares equal to value, or nil.
@(export)
rz_pvector_find :: proc "c" (
	vector: ^Pointer_Vector,
	value: rawptr,
	compare: Vector_Compare,
	user: rawptr,
) -> ^rawptr {
	index := rz_pvector_find_index(vector, value, compare, user)
	return nil if index == NOT_FOUND else &pointers(vector)[index]
}

// Returns the index of the first pointer which compares equal to value, or
// NOT_FOUND.
@(export)
rz_pvector_find_index :: proc "c" (
	vector: ^Pointer_Vector,
	value: rawptr,
	compare: Vector_Compare,
	user: rawptr,
) -> c.size_t {
	if !precondition(vector != nil) {
		return NOT_FOUND
	}
	for candidate, i in pointers(vector) {
		if compare(value, candidate, user) == 0 {
			return c.size_t(i)
		}
	}
	return NOT_FOUND
}

// Find the first pointer which compares equal to value in a vector in ascending
// order. output may be nil, and is set to nil if there is none.
@(export)
rz_pvector_bin_search :: proc "c" (
	vector: ^Pointer_Vector,
	value: rawptr,
	compare: Vector_Compare,
	user: rawptr,
	output: ^rawptr,
) -> c.bool {
	if !precondition(vector != nil && value != nil && compare != nil) {
		return false
	}
	array := pointers(vector)
	low, high := 0, len(array)
	for low < high {
		middle := low + (high - low) / 2
		if compare(value, array[middle], user) > 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	found := low < len(array) && compare(value, array[low], user) == 0
	if output != nil {
		output^ = array[low] if found else nil
	}
	return c.bool(found)
}

// Insert pointer in a sorted vector and keep the order. Returns its address in
// the vector, or nil on failure.
@(export)
rz_pvector_insert_sorted :: proc "c" (
	vector: ^Pointer_Vector,
	pointer: rawptr,
	compare: Vector_Compare,
	user: rawptr,
) -> ^rawptr {
	if !precondition(vector != nil && pointer != nil && compare != nil) {
		return nil
	}
	value := pointer
	index, _ := vector_search(&vector.v, value, compare, user, true)
	return (^rawptr)(rz_vector_insert(&vector.v, index, &value))
}

// Returns the index of a pointer which compares equal to value in a sorted
// vector, or NOT_FOUND.
@(export)
rz_pvector_find_sorted :: proc "c" (
	vector: ^Pointer_Vector,
	value: rawptr,
	compare: Vector_Compare,
	user: rawptr,
) -> c.size_t {
	if !precondition(vector != nil && value != nil && compare != nil) {
		return NOT_FOUND
	}
	index, found := vector_search(&vector.v, value, compare, user, true)
	return index if found else NOT_FOUND
}

// Move the pointers of source, which must be a different vector, to the end of
// vector. Returns false if there are none or on failure.
@(export)
rz_pvector_join :: proc "c" (vector, source: ^Pointer_Vector) -> c.bool {
	if !precondition(vector != nil && source != nil) || source.v.len == 0 {
		return false
	}
	if rz_vector_insert_range(&vector.v, vector.v.len, source.v.a, source.v.len) == nil {
		return false
	}
	source.v.len = 0
	return true
}

// Same as rz_vector_assign_at(), but returns the pointer which was at index
// before. If index is not below the capacity, pointer is freed.
@(export)
rz_pvector_assign_at :: proc "c" (vector: ^Pointer_Vector, index: c.size_t, pointer: rawptr) -> rawptr {
	if !precondition(vector != nil) {
		return nil
	}
	if index >= vector.v.capacity {
		if vector.v.free_user != nil && pointer != nil {
			Pointer_Free(vector.v.free_user)(pointer)
		}
		return nil
	}
	previous := pointer_at(vector, index)
	value := pointer
	rz_vector_assign_at(&vector.v, index, &value)
	return previous
}

@(private = "file")
pointer_at :: proc "contextless" (vector: ^Pointer_Vector, index: c.size_t) -> rawptr {
	return ([^]rawptr)(vector.v.a)[index] if index < vector.v.len else nil
}

// Same as rz_vector_remove_at_unsorted(), but returns the pointer.
@(export)
rz_pvector_remove_at_unsorted :: proc "c" (vector: ^Pointer_Vector, index: c.size_t) -> rawptr {
	if !precondition(vector != nil) {
		return nil
	}
	pointer := pointer_at(vector, index)
	rz_vector_remove_at_unsorted(&vector.v, index, nil)
	return pointer
}

// Same as rz_vector_remove_at(), but returns the pointer.
@(export)
rz_pvector_remove_at :: proc "c" (vector: ^Pointer_Vector, index: c.size_t) -> rawptr {
	if !precondition(vector != nil) {
		return nil
	}
	pointer := pointer_at(vector, index)
	rz_vector_remove_at(&vector.v, index, nil)
	return pointer
}

// Remove the first occurrence of pointer, if any, without freeing it.
@(export)
rz_pvector_remove_data :: proc "c" (vector: ^Pointer_Vector, pointer: rawptr) {
	if !precondition(vector != nil) {
		return
	}
	for candidate, i in pointers(vector) {
		if candidate == pointer {
			rz_vector_remove_at(&vector.v, c.size_t(i), nil)
			return
		}
	}
}

@(export)
rz_pvector_pop :: proc "c" (vector: ^Pointer_Vector) -> rawptr {
	if !precondition(vector != nil) {
		return nil
	}
	// The index wraps around if the vector is empty, and is out of range then.
	pointer := pointer_at(vector, vector.v.len - 1)
	rz_vector_pop(&vector.v, nil)
	return pointer
}

@(export)
rz_pvector_pop_front :: proc "c" (vector: ^Pointer_Vector) -> rawptr {
	if !precondition(vector != nil) {
		return nil
	}
	pointer := pointer_at(vector, 0)
	rz_vector_pop_front(&vector.v, nil)
	return pointer
}

@(private = "file")
insertion_sort_pointers :: proc "contextless" (array: []rawptr, compare: Vector_Compare, user: rawptr) {
	for i in 1 ..< len(array) {
		value := array[i]
		j := i
		for j > 0 && compare(array[j - 1], value, user) > 0 {
			array[j] = array[j - 1]
			j -= 1
		}
		array[j] = value
	}
}

// Same algorithm as quick_sort(), without the costs of a variable element size.
@(private = "file")
quick_sort_pointers :: proc "contextless" (elements: []rawptr, compare: Vector_Compare, user: rawptr) {
	array := elements
	for len(array) > VECTOR_SORT_CUTOFF {
		first, middle, last := &array[0], &array[len(array) / 2], &array[len(array) - 1]
		if compare(middle^, first^, user) < 0 {
			middle^, first^ = first^, middle^
		}
		if compare(last^, middle^, user) < 0 {
			last^, middle^ = middle^, last^
			if compare(middle^, first^, user) < 0 {
				middle^, first^ = first^, middle^
			}
		}
		pivot := middle^
		middle^ = last^
		split := 0
		for i in 0 ..< len(array) - 1 {
			if compare(array[i], pivot, user) < 0 {
				array[i], array[split] = array[split], array[i]
				split += 1
			}
		}
		last^ = array[split]
		array[split] = pivot

		left, right := array[:split], array[split + 1:]
		if len(left) < len(right) {
			quick_sort_pointers(left, compare, user)
			array = right
		} else {
			quick_sort_pointers(right, compare, user)
			array = left
		}
	}
	insertion_sort_pointers(array, compare, user)
}

// Sort the pointers in ascending order. Equal ones may change their order.
@(export)
rz_pvector_sort :: proc "c" (vector: ^Pointer_Vector, compare: Vector_Compare, user: rawptr) {
	if !precondition(vector != nil && compare != nil) {
		return
	}
	quick_sort_pointers(pointers(vector), compare, user)
}

// Returns a new vector with the first of each group of pointers which compare
// equal. It only borrows them.
@(export)
rz_pvector_uniq :: proc "c" (vector: ^Pointer_Vector, compare: Vector_Compare, user: rawptr) -> ^Pointer_Vector {
	if !precondition(vector != nil && compare != nil) {
		return nil
	}
	unique := rz_pvector_new(nil)
	if unique == nil {
		return nil
	}
	for candidate in pointers(vector) {
		if rz_pvector_find_index(unique, candidate, compare, user) == NOT_FOUND {
			value := candidate
			rz_vector_push(&unique.v, &value)
		}
	}
	return unique
}
