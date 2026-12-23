// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzStack in rz_stack.h.
Pointer_Stack :: struct {
	elements: [^]rawptr,
	capacity: c.uint,
	// Index of the last element, or -1 if the stack is empty.
	top:      c.int,
	free:     proc "c" (rawptr),
}

// test_rz_stack_layout checks the C side of the same layout.
#assert(offset_of(Pointer_Stack, elements) == 0)
#assert(offset_of(Pointer_Stack, capacity) == size_of(rawptr))
#assert(offset_of(Pointer_Stack, top) == size_of(rawptr) + 4)
#assert(offset_of(Pointer_Stack, free) == size_of(rawptr) + 8)
#assert(size_of(Pointer_Stack) == 2 * size_of(rawptr) + 8)

@(private = "file")
MAX_CAPACITY :: c.uint(max(c.int))

@(private = "file")
grow :: #force_no_inline proc "contextless" (stack: ^Pointer_Stack) -> bool {
	if stack.capacity >= MAX_CAPACITY {
		return false
	}
	capacity := MAX_CAPACITY if stack.capacity > MAX_CAPACITY / 2 else max(stack.capacity * 2, 1)
	elements := ([^]rawptr)(realloc(stack.elements, c.size_t(capacity) * size_of(rawptr)))
	if elements == nil {
		return false
	}
	stack.elements = elements
	stack.capacity = capacity
	return true
}

// Returns a stack with space for capacity elements.
@(export)
rz_stack_new :: proc "c" (capacity: u32) -> ^Pointer_Stack {
	stack := (^Pointer_Stack)(calloc(1, size_of(Pointer_Stack)))
	if stack == nil {
		return nil
	}
	stack.elements = ([^]rawptr)(calloc(c.size_t(capacity), size_of(rawptr)))
	if stack.elements == nil {
		free(stack)
		return nil
	}
	stack.capacity = capacity
	stack.top = -1
	return stack
}

// Same as rz_stack_new(), but the elements which are left are passed to free
// together with the stack.
@(export)
rz_stack_newf :: proc "c" (capacity: u32, free: proc "c" (rawptr)) -> ^Pointer_Stack {
	stack := rz_stack_new(capacity)
	if stack != nil {
		stack.free = free
	}
	return stack
}

@(export)
rz_stack_free :: proc "c" (stack: ^Pointer_Stack) {
	if stack == nil {
		return
	}
	if stack.free != nil {
		for index in 0 ..= stack.top {
			stack.free(stack.elements[index])
		}
	}
	free(stack.elements)
	free(stack)
}

// Returns false if the stack is full and can not grow. It is not changed in
// this case and does not own element.
@(export)
rz_stack_push :: proc "c" (stack: ^Pointer_Stack, element: rawptr) -> c.bool {
	if c.uint(stack.top) == stack.capacity - 1 && !grow(stack) {
		return false
	}
	stack.top += 1
	stack.elements[stack.top] = element
	return true
}

// Returns nil if the stack is empty. The caller owns the element.
@(export)
rz_stack_pop :: proc "c" (stack: ^Pointer_Stack) -> rawptr {
	if stack.top == -1 {
		return nil
	}
	element := stack.elements[stack.top]
	stack.top -= 1
	return element
}

@(export)
rz_stack_is_empty :: proc "c" (stack: ^Pointer_Stack) -> c.bool {
	return stack.top == -1
}

@(export)
rz_stack_size :: proc "c" (stack: ^Pointer_Stack) -> c.size_t {
	return c.size_t(stack.top + 1)
}

// Returns nil if the stack is empty. The stack still owns the element.
@(export)
rz_stack_peek :: proc "c" (stack: ^Pointer_Stack) -> rawptr {
	return stack.elements[stack.top] if stack.top != -1 else nil
}
