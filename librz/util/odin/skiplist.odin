// SPDX-FileCopyrightText: 2016 Jeffrey Crowell
// SPDX-FileCopyrightText: 2016 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rand :: proc() -> c.int ---
}

// The value of RAND_MAX in glibc and musl.
@(private = "file")
RAND_MAX :: max(c.int)

@(private = "file")
MAX_LEVEL :: 31

// Mirrors RzSkipListNode in rz_skiplist.h, whose macros access the fields
// directly. test_skiplist_layout checks the C side of all layouts in this file.
Skip_Node :: struct {
	data:    rawptr,
	// The next node in each level which contains this node.
	forward: [^]^Skip_Node,
}

#assert(offset_of(Skip_Node, data) == 0)
#assert(offset_of(Skip_Node, forward) == size_of(rawptr))
#assert(size_of(Skip_Node) == 2 * size_of(rawptr))

// Mirrors RzSkipList. The nodes are in ascending order without duplicates. Each
// level is a circular list through head, which has no data.
Skip_List :: struct {
	head:    ^Skip_Node,
	// The highest level which contains a node, or 0.
	level:   c.int,
	size:    c.int,
	free:    List_Free,
	compare: List_Compare,
}

#assert(offset_of(Skip_List, head) == 0)
#assert(offset_of(Skip_List, level) == size_of(rawptr))
#assert(offset_of(Skip_List, size) == size_of(rawptr) + 4)
#assert(offset_of(Skip_List, free) == size_of(rawptr) + 8)
#assert(offset_of(Skip_List, compare) == 2 * size_of(rawptr) + 8)
#assert(size_of(Skip_List) == 3 * size_of(rawptr) + 8)

// The last node before a position in each level up to the one of the list.
@(private = "file")
Path :: [MAX_LEVEL + 1]^Skip_Node

@(private = "file")
node_new :: proc "contextless" (data: rawptr, level: c.int) -> ^Skip_Node {
	node := (^Skip_Node)(malloc(size_of(Skip_Node)))
	if node == nil {
		return nil
	}
	forward := ([^]^Skip_Node)(malloc(c.size_t(level + 1) * size_of(^Skip_Node)))
	if forward == nil {
		free(node)
		return nil
	}
	node^ = {data, forward}
	return node
}

@(private = "file")
node_free :: proc "contextless" (list: ^Skip_List, node: ^Skip_Node) {
	if list.free != nil && node.data != nil {
		list.free(node.data)
	}
	free(node.forward)
	free(node)
}

@(private = "file")
reset :: proc "contextless" (list: ^Skip_List) {
	for level in 0 ..= MAX_LEVEL {
		list.head.forward[level] = list.head
	}
	list.level = 0
	list.size = 0
}

// Returns the first node whose data is not less than data, or head. If path is
// not nil, it is set to the nodes before it.
@(private = "file")
lower_bound :: #force_inline proc "contextless" (list: ^Skip_List, data: rawptr, path: ^Path) -> ^Skip_Node {
	node := list.head
	for level := list.level; level >= 0; level -= 1 {
		for {
			next := node.forward[level]
			if next == list.head || list.compare(next.data, data, nil) >= 0 {
				break
			}
			node = next
		}
		if path != nil {
			path[level] = node
		}
	}
	return node.forward[0]
}

// Same as lower_bound(), but returns nil if the data of the node is not equal.
@(private = "file")
find :: #force_inline proc "contextless" (list: ^Skip_List, data: rawptr, path: ^Path) -> ^Skip_Node {
	node := lower_bound(list, data, path)
	if node == list.head || list.compare(node.data, data, nil) != 0 {
		return nil
	}
	return node
}

@(private = "file")
delete_node :: proc "contextless" (list: ^Skip_List, node: ^Skip_Node, path: ^Path) {
	for level in 0 ..= list.level {
		if path[level].forward[level] != node {
			break
		}
		path[level].forward[level] = node.forward[level]
	}
	node_free(list, node)
	for list.level > 0 && list.head.forward[list.level] == list.head {
		list.level -= 1
	}
	list.size -= 1
}

// Returns a new list. free_data may be nil. Data for which compare returns 0 is
// treated as equal.
@(export)
rz_skiplist_new :: proc "c" (free_data: List_Free, compare: List_Compare) -> ^Skip_List {
	list := (^Skip_List)(malloc(size_of(Skip_List)))
	if list == nil {
		return nil
	}
	head := node_new(nil, MAX_LEVEL)
	if head == nil {
		free(list)
		return nil
	}
	list^ = {
		head    = head,
		free    = free_data,
		compare = compare,
	}
	reset(list)
	return list
}

// Remove all elements.
@(export)
rz_skiplist_purge :: proc "c" (list: ^Skip_List) {
	if list == nil {
		return
	}
	node := list.head.forward[0]
	for node != list.head {
		next := node.forward[0]
		node_free(list, node)
		node = next
	}
	reset(list)
}

@(export)
rz_skiplist_free :: proc "c" (list: ^Skip_List) {
	if list != nil {
		rz_skiplist_purge(list)
		node_free(list, list.head)
		free(list)
	}
}

// Insert data, which is owned by the list then. Returns its node. If there is
// already an equal element, its node is returned and nothing is inserted.
@(export)
rz_skiplist_insert :: proc "c" (list: ^Skip_List, data: rawptr) -> ^Skip_Node {
	path: Path = ---
	if existing := find(list, data, &path); existing != nil {
		return existing
	}
	level: c.int
	for rand() < RAND_MAX / 2 && level < MAX_LEVEL {
		level += 1
	}
	node := node_new(data, level)
	if node == nil {
		return nil
	}
	for new_level in list.level + 1 ..= level {
		path[new_level] = list.head
	}
	for i in 0 ..= level {
		node.forward[i] = path[i].forward[i]
		path[i].forward[i] = node
	}
	list.level = max(list.level, level)
	list.size += 1
	return node
}

// Delete the element which is equal to data. Returns false if there is none.
@(export)
rz_skiplist_delete :: proc "c" (list: ^Skip_List, data: rawptr) -> c.bool {
	path: Path = ---
	node := find(list, data, &path)
	if node == nil {
		return false
	}
	delete_node(list, node, &path)
	return true
}

// Delete a node. Returns false if it does not belong to the list, or if it is nil
// or the head.
@(export)
rz_skiplist_delete_node :: proc "c" (list: ^Skip_List, node: ^Skip_Node) -> c.bool {
	path: Path = ---
	if node == nil || node == list.head || lower_bound(list, node.data, &path) != node {
		return false
	}
	delete_node(list, node, &path)
	return true
}

// Returns the node which is equal to data, or nil.
@(export)
rz_skiplist_find :: proc "c" (list: ^Skip_List, data: rawptr) -> ^Skip_Node {
	return find(list, data, nil)
}

// Returns the first node which is not less than data, or nil.
@(export)
rz_skiplist_find_geq :: proc "c" (list: ^Skip_List, data: rawptr) -> ^Skip_Node {
	node := lower_bound(list, data, nil)
	return node if node != list.head else nil
}

// Returns the last node which is not greater than data, or nil.
@(export)
rz_skiplist_find_leq :: proc "c" (list: ^Skip_List, data: rawptr) -> ^Skip_Node {
	node := list.head
	for level := list.level; level >= 0; level -= 1 {
		for {
			next := node.forward[level]
			if next == list.head || list.compare(next.data, data, nil) > 0 {
				break
			}
			node = next
		}
	}
	return node if node != list.head else nil
}

// Move all elements of source to destination, which owns them then. Elements
// which are already in destination are freed. Does nothing if both are the same.
@(export)
rz_skiplist_join :: proc "c" (destination, source: ^Skip_List) {
	if destination == source || source == nil {
		return
	}
	for node := source.head.forward[0]; node != source.head; node = node.forward[0] {
		joined := rz_skiplist_insert(destination, node.data)
		if joined != nil && joined.data == node.data {
			node.data = nil
		}
	}
	rz_skiplist_purge(source)
}

// Returns the first data, or nil if the list is empty.
@(export)
rz_skiplist_get_first :: proc "c" (list: ^Skip_List) -> rawptr {
	if list == nil {
		return nil
	}
	// The head has no data.
	return list.head.forward[0].data
}

// Returns the data at the index n, or nil if there is none.
@(export)
rz_skiplist_get_n :: proc "c" (list: ^Skip_List, n: c.int) -> rawptr {
	if list == nil || n < 0 {
		return nil
	}
	node := list.head.forward[0]
	for index: c.int = 0; index < n && node != list.head; index += 1 {
		node = node.forward[0]
	}
	return node.data
}

// Same as rz_skiplist_find_geq(), but returns the data.
@(export)
rz_skiplist_get_geq :: proc "c" (list: ^Skip_List, data: rawptr) -> rawptr {
	return lower_bound(list, data, nil).data
}

// Same as rz_skiplist_find_leq(), but returns the data.
@(export)
rz_skiplist_get_leq :: proc "c" (list: ^Skip_List, data: rawptr) -> rawptr {
	node := rz_skiplist_find_leq(list, data)
	return node.data if node != nil else nil
}

@(export)
rz_skiplist_empty :: proc "c" (list: ^Skip_List) -> c.bool {
	return list.size == 0
}

// Returns a new list with the same data in ascending order. It has no free
// function, so the data is still owned by the skip list.
@(export)
rz_skiplist_to_list :: proc "c" (list: ^Skip_List) -> ^List {
	result := rz_list_new()
	if list != nil {
		for node := list.head.forward[0]; node != list.head; node = node.forward[0] {
			rz_list_append(result, node.data)
		}
	}
	return result
}
