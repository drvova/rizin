// SPDX-FileCopyrightText: 2007-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2019 alvarofe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

List_Free :: proc "c" (value: rawptr)
// Returns a negative, zero or positive number if value < other, value == other
// or value > other.
List_Compare :: proc "c" (value, other, user: rawptr) -> c.int

// Mirrors RzListIter in rz_list.h, whose macros and inline functions access the
// fields directly. test_rz_list_layout checks the C side of the same layout.
List_Node :: struct {
	val:  rawptr,
	next: ^List_Node,
	prev: ^List_Node,
}

#assert(offset_of(List_Node, val) == 0)
#assert(offset_of(List_Node, next) == size_of(rawptr))
#assert(offset_of(List_Node, prev) == 2 * size_of(rawptr))
#assert(size_of(List_Node) == 3 * size_of(rawptr))

// Mirrors RzList.
List :: struct {
	head:   ^List_Node,
	tail:   ^List_Node,
	free:   List_Free,
	length: u32,
	// The last change kept the list in the order of some comparator. It is
	// unknown which one, so sorting must not rely on it.
	sorted: c.bool,
}

#assert(offset_of(List, head) == 0)
#assert(offset_of(List, tail) == size_of(rawptr))
#assert(offset_of(List, free) == 2 * size_of(rawptr))
#assert(offset_of(List, length) == 3 * size_of(rawptr))
#assert(offset_of(List, sorted) == 3 * size_of(rawptr) + 4)
#assert(size_of(List) == 3 * size_of(rawptr) + 8)

// Lists up to this length are sorted by insertion, which has lower constant
// costs than merge sort.
LIST_SORT_CUTOFF :: 43

@(private = "file")
node_new :: #force_inline proc "contextless" (value: rawptr, next, prev: ^List_Node) -> ^List_Node {
	node := (^List_Node)(malloc(size_of(List_Node)))
	if node != nil {
		node^ = {value, next, prev}
	}
	return node
}

// Returns nil if there is no n-th node. Walks from the nearest end.
@(private = "file")
node_at :: proc "contextless" (list: ^List, n: u32) -> ^List_Node {
	if n >= list.length {
		return nil
	}
	node: ^List_Node
	if n >= list.length / 2 {
		node = list.tail
		for i := list.length - 1; node != nil && i > n; i -= 1 {
			node = node.prev
		}
	} else {
		node = list.head
		for i: u32 = 0; node != nil && i < n; i += 1 {
			node = node.next
		}
	}
	return node
}

// Link a new node with the value in front of next, which must be in the list.
@(private = "file")
insert_before :: proc "contextless" (list: ^List, next: ^List_Node, value: rawptr) -> ^List_Node {
	node := node_new(value, next, next.prev)
	if node == nil {
		return nil
	}
	if next.prev != nil {
		next.prev.next = node
	} else {
		list.head = node
	}
	next.prev = node
	list.length += 1
	return node
}

@(export)
rz_list_iter_swap_data :: proc "c" (a, b: ^List_Node) -> c.bool {
	if !precondition(a != nil && b != nil) {
		return false
	}
	a.val, b.val = b.val, a.val
	return true
}

@(export)
rz_list_push :: proc "c" (list: ^List, item: rawptr) -> ^List_Node {
	return rz_list_append(list, item)
}

@(export)
rz_list_init :: proc "c" (list: ^List) {
	if !precondition(list != nil) {
		return
	}
	list.head = nil
	list.tail = nil
	list.free = nil
	list.length = 0
	list.sorted = false
}

@(export)
rz_list_purge :: proc "c" (list: ^List) {
	if !precondition(list != nil) {
		return
	}
	free_value := list.free
	for node := list.head; node != nil; {
		next := node.next
		if free_value != nil {
			free_value(node.val)
		}
		free(node)
		node = next
	}
	list.head = nil
	list.tail = nil
	list.length = 0
}

@(export)
rz_list_free :: proc "c" (list: ^List) {
	if list == nil {
		return
	}
	rz_list_purge(list)
	free(list)
}

@(export)
rz_list_delete_val :: proc "c" (list: ^List, value: rawptr) -> c.bool {
	if !precondition(list != nil) {
		return false
	}
	node := rz_list_find_val(list, value)
	if node == nil {
		return false
	}
	rz_list_delete(list, node)
	return true
}

@(export)
rz_list_delete :: proc "c" (list: ^List, node: ^List_Node) {
	if !precondition(list != nil && node != nil) {
		return
	}
	if list.head == node {
		list.head = node.next
	}
	if list.tail == node {
		list.tail = node.prev
	}
	if node.prev != nil {
		node.prev.next = node.next
	}
	if node.next != nil {
		node.next.prev = node.prev
	}
	list.length -= 1
	if list.free != nil && node.val != nil {
		list.free(node.val)
	}
	free(node)
}

@(export)
rz_list_join :: proc "c" (destination, source: ^List) -> c.bool {
	if !precondition(destination != nil && source != nil) {
		return false
	}
	if source.length == 0 {
		return false
	}
	if destination.length == 0 {
		destination.head = source.head
		destination.sorted = source.sorted
	} else {
		destination.tail.next = source.head
		source.head.prev = destination.tail
		destination.sorted = false
	}
	destination.tail = source.tail
	destination.length += source.length
	source.length = 0
	source.head = nil
	source.tail = nil
	return true
}

@(export)
rz_list_new :: proc "c" () -> ^List {
	return (^List)(calloc(1, size_of(List)))
}

@(export)
rz_list_newf :: proc "c" (free: List_Free) -> ^List {
	list := rz_list_new()
	if list != nil {
		list.free = free
	}
	return list
}

@(export)
rz_list_new_from_array :: proc "c" (array: [^]rawptr, length: c.size_t) -> ^List {
	list := rz_list_new()
	if list == nil || array == nil {
		return list
	}
	for value in array[:length] {
		rz_list_append(list, value)
	}
	return list
}

@(export)
rz_list_new_from_iterator :: proc "c" (iterator: ^Iterator) -> ^List {
	if !precondition(iterator != nil) {
		return nil
	}
	list := rz_list_new()
	if list == nil {
		return nil
	}
	for {
		value := (^rawptr)(rz_iterator_next(iterator))
		if value == nil {
			return list
		}
		rz_list_append(list, value^)
	}
}

@(export)
rz_list_item_new :: proc "c" (data: rawptr) -> ^List_Node {
	return node_new(data, nil, nil)
}

@(export)
rz_list_append :: proc "c" (list: ^List, data: rawptr) -> ^List_Node {
	if !precondition(list != nil) {
		return nil
	}
	node := node_new(data, nil, list.tail)
	if node == nil {
		return nil
	}
	if list.tail != nil {
		list.tail.next = node
	}
	list.tail = node
	if list.head == nil {
		list.head = node
	}
	list.length += 1
	list.sorted = false
	return node
}

@(export)
rz_list_prepend :: proc "c" (list: ^List, data: rawptr) -> ^List_Node {
	if !precondition(list != nil) {
		return nil
	}
	node := node_new(data, list.head, nil)
	if node == nil {
		return nil
	}
	if list.head != nil {
		list.head.prev = node
	}
	list.head = node
	if list.tail == nil {
		list.tail = node
	}
	list.length += 1
	list.sorted = false
	return node
}

@(export)
rz_list_insert :: proc "c" (list: ^List, n: u32, data: rawptr) -> ^List_Node {
	if !precondition(list != nil) {
		return nil
	}
	if list.head == nil || n == 0 {
		return rz_list_prepend(list, data)
	}
	next := node_at(list, n)
	if next == nil {
		return rz_list_append(list, data)
	}
	node := insert_before(list, next, data)
	if node != nil {
		list.sorted = false
	}
	return node
}

@(export)
rz_list_pop :: proc "c" (list: ^List) -> rawptr {
	if !precondition(list != nil) {
		return nil
	}
	node := list.tail
	if node == nil {
		return nil
	}
	list.tail = node.prev
	if list.tail != nil {
		list.tail.next = nil
	} else {
		list.head = nil
	}
	list.length -= 1
	data := node.val
	free(node)
	return data
}

@(export)
rz_list_pop_head :: proc "c" (list: ^List) -> rawptr {
	if !precondition(list != nil) {
		return nil
	}
	node := list.head
	if node == nil {
		return nil
	}
	list.head = node.next
	if list.head != nil {
		list.head.prev = nil
	} else {
		list.tail = nil
	}
	list.length -= 1
	data := node.val
	free(node)
	return data
}

@(export)
rz_list_del_n :: proc "c" (list: ^List, n: u32) -> u32 {
	if !precondition(list != nil) {
		return 0
	}
	node := node_at(list, n)
	if node == nil {
		return 0
	}
	rz_list_delete(list, node)
	return 1
}

@(export)
rz_list_reverse :: proc "c" (list: ^List) {
	if !precondition(list != nil) {
		return
	}
	for node := list.head; node != nil; {
		next := node.next
		node.next, node.prev = node.prev, next
		node = next
	}
	list.head, list.tail = list.tail, list.head
	list.sorted = false
}

@(export)
rz_list_clone :: proc "c" (list: ^List) -> ^List {
	if !precondition(list != nil) {
		return nil
	}
	clone := rz_list_new()
	if clone == nil {
		return nil
	}
	for node := list.head; node != nil; node = node.next {
		rz_list_append(clone, node.val)
	}
	clone.sorted = list.sorted
	return clone
}

@(export)
rz_list_add_sorted :: proc "c" (list: ^List, data: rawptr, compare: List_Compare, user: rawptr) -> ^List_Node {
	if !precondition(list != nil && data != nil && compare != nil) {
		return nil
	}
	sorted := list.sorted || list.head == nil
	next := list.head
	for next != nil && next.val != nil && compare(data, next.val, user) > 0 {
		next = next.next
	}
	node := insert_before(list, next, data) if next != nil else rz_list_append(list, data)
	if node != nil {
		list.sorted = sorted
	}
	return node
}

@(export)
rz_list_set_n :: proc "c" (list: ^List, n: u32, data: rawptr) -> u32 {
	if !precondition(list != nil) {
		return 0
	}
	node := node_at(list, n)
	if node == nil {
		return 0
	}
	if list.free != nil {
		list.free(node.val)
	}
	node.val = data
	list.sorted = false
	return 1
}

@(export)
rz_list_get_n :: proc "c" (list: ^List, n: u32) -> rawptr {
	if !precondition(list != nil) {
		return nil
	}
	node := node_at(list, n)
	return node.val if node != nil else nil
}

@(export)
rz_list_contains :: proc "c" (list: ^List, value: rawptr) -> c.bool {
	return rz_list_find_val(list, value) != nil
}

@(export)
rz_list_find_val :: proc "c" (list: ^List, value: rawptr) -> ^List_Node {
	if !precondition(list != nil) {
		return nil
	}
	for node := list.head; node != nil; node = node.next {
		if node.val == value {
			return node
		}
	}
	return nil
}

@(export)
rz_list_find :: proc "c" (list: ^List, value: rawptr, compare: List_Compare, user: rawptr) -> ^List_Node {
	if !precondition(list != nil && compare != nil) {
		return nil
	}
	for node := list.head; node != nil; node = node.next {
		if compare(value, node.val, user) == 0 {
			return node
		}
	}
	return nil
}

@(private = "file")
is_sorted :: proc "contextless" (list: ^List, compare: List_Compare, user: rawptr) -> bool {
	for node := list.head; node != nil && node.next != nil; node = node.next {
		if compare(node.val, node.next.val, user) > 0 {
			return false
		}
	}
	return true
}

// A chain of linked nodes which is not empty.
@(private = "file")
Chain :: struct {
	head: ^List_Node,
	tail: ^List_Node,
}

// Equal elements of a stay in front of those of b.
@(private = "file")
merge :: proc "contextless" (a, b: Chain, compare: List_Compare, user: rawptr) -> Chain {
	a, b := a, b
	head, last: ^List_Node
	for {
		source := &a if compare(a.head.val, b.head.val, user) <= 0 else &b
		node := source.head
		node.prev = last
		if last != nil {
			last.next = node
		} else {
			head = node
		}
		last = node
		if node == source.tail {
			// The rest of the other chain is already linked.
			rest := b if source == &a else a
			rest.head.prev = last
			last.next = rest.head
			return {head, rest.tail}
		}
		source.head = node.next
	}
}

@(private = "file")
merge_sort :: proc "contextless" (head: ^List_Node, compare: List_Compare, user: rawptr) -> Chain {
	if head.next == nil {
		return {head, head}
	}
	middle, end := head, head
	for end.next != nil && end.next.next != nil {
		end = end.next.next
		middle = middle.next
	}
	second := middle.next
	middle.next = nil
	a := merge_sort(head, compare, user)
	b := merge_sort(second, compare, user)
	return merge(a, b, compare, user)
}

@(export)
rz_list_merge_sort :: proc "c" (list: ^List, compare: List_Compare, user: rawptr) {
	if !precondition(list != nil && compare != nil) {
		return
	}
	if !is_sorted(list, compare, user) {
		sorted := merge_sort(list.head, compare, user)
		list.head = sorted.head
		list.tail = sorted.tail
	}
	list.sorted = true
}

// Relinks the nodes instead of swapping their values, so that pointers to a
// node keep referring to the same value. Takes O(n) time for sorted lists.
@(export)
rz_list_insertion_sort :: proc "c" (list: ^List, compare: List_Compare, user: rawptr) {
	if !precondition(list != nil && compare != nil) {
		return
	}
	sorted_tail := list.head
	for sorted_tail != nil && sorted_tail.next != nil {
		node := sorted_tail.next
		if compare(sorted_tail.val, node.val, user) <= 0 {
			sorted_tail = node
			continue
		}
		sorted_tail.next = node.next
		if node.next != nil {
			node.next.prev = sorted_tail
		} else {
			list.tail = sorted_tail
		}
		// Ends at sorted_tail at the latest, which comes after the node.
		position := list.head
		for compare(position.val, node.val, user) <= 0 {
			position = position.next
		}
		node.next = position
		node.prev = position.prev
		if position.prev != nil {
			position.prev.next = node
		} else {
			list.head = node
		}
		position.prev = node
	}
	list.sorted = true
}

@(export)
rz_list_sort :: proc "c" (list: ^List, compare: List_Compare, user: rawptr) {
	if !precondition(list != nil && compare != nil) {
		return
	}
	if list.length > LIST_SORT_CUTOFF {
		rz_list_merge_sort(list, compare, user)
	} else {
		rz_list_insertion_sort(list, compare, user)
	}
}

@(export)
rz_list_uniq :: proc "c" (list: ^List, compare: List_Compare, user: rawptr) -> ^List {
	if !precondition(list != nil && compare != nil) {
		return nil
	}
	unique := rz_list_new()
	if unique == nil {
		return nil
	}
	for node := list.head; node != nil; node = node.next {
		if rz_list_find(unique, node.val, compare, user) == nil {
			rz_list_append(unique, node.val)
		}
	}
	return unique
}

@(export)
rz_list_sorted_uniq :: proc "c" (list: ^List, compare: List_Compare, user: rawptr) {
	if !precondition(list != nil && compare != nil) {
		return
	}
	previous: rawptr
	for node := list.head; node != nil; {
		next := node.next
		if previous != nil && compare(previous, node.val, user) == 0 {
			rz_list_delete(list, node)
		} else {
			previous = node.val
		}
		node = next
	}
}

@(export)
rz_list_to_str :: proc "c" (list: ^List, separator: i8, append_last: c.bool) -> cstring {
	if !precondition(list != nil && separator > 0) {
		return nil
	}
	buffer := rz_strbuf_new("")
	if buffer == nil {
		return nil
	}
	separator_string := [2]u8{u8(separator), 0}
	for node := list.head; node != nil; node = node.next {
		if rz_strbuf_length(buffer) > 0 {
			rz_strbuf_append(buffer, cstring(&separator_string[0]))
		}
		rz_strbuf_append(buffer, cstring(node.val))
	}
	if append_last {
		rz_strbuf_append(buffer, cstring(&separator_string[0]))
	}
	return cstring(rz_strbuf_drain(buffer))
}
