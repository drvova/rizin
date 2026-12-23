// SPDX-FileCopyrightText: 2019 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzIntervalNode in rz_intervaltree.h. The nodes are ordered by start.
// test_rz_interval_tree_layout checks the C side of the layouts in this file.
Interval_Node :: struct {
	using node: RB_Node,
	start:      u64,
	// Inclusive or exclusive, which only depends on the query.
	end:        u64,
	// The maximum end of this node and all its descendants.
	max_end:    u64,
	data:       rawptr,
}

// The alignment of u64 in a structure depends on the platform.
@(private = "file")
NODE_SIZE :: (size_of(RB_Node) + align_of(u64) - 1) / align_of(u64) * align_of(u64)

#assert(offset_of(Interval_Node, node) == 0)
#assert(offset_of(Interval_Node, start) == NODE_SIZE)
#assert(offset_of(Interval_Node, end) == NODE_SIZE + 8)
#assert(offset_of(Interval_Node, max_end) == NODE_SIZE + 16)
#assert(offset_of(Interval_Node, data) == NODE_SIZE + 24)

Interval_Free :: proc "c" (data: rawptr)
// Returns false to stop the iteration.
Interval_Callback :: proc "c" (node: ^Interval_Node, user: rawptr) -> c.bool

// Mirrors RzIntervalTree.
Interval_Tree :: struct {
	root: ^Interval_Node,
	free: Interval_Free,
}

#assert(offset_of(Interval_Tree, root) == 0)
#assert(offset_of(Interval_Tree, free) == size_of(rawptr))
#assert(size_of(Interval_Tree) == 2 * size_of(rawptr))

@(private = "file")
left :: #force_inline proc "contextless" (node: ^Interval_Node) -> ^Interval_Node {
	return (^Interval_Node)(node.child[0])
}

@(private = "file")
right :: #force_inline proc "contextless" (node: ^Interval_Node) -> ^Interval_Node {
	return (^Interval_Node)(node.child[1])
}

@(private = "file")
current :: #force_inline proc "contextless" (iterator: ^RB_Iterator) -> ^Interval_Node {
	return (^Interval_Node)(iterator.path[iterator.length - 1])
}

@(private = "file")
update_max_end :: proc "c" (rb_node: ^RB_Node) {
	node := (^Interval_Node)(rb_node)
	node.max_end = node.end
	if child := left(node); child != nil {
		node.max_end = max(node.max_end, child.max_end)
	}
	if child := right(node); child != nil {
		node.max_end = max(node.max_end, child.max_end)
	}
}

// incoming is the start as ^u64.
@(private = "file")
compare_start :: proc "c" (incoming: rawptr, in_tree: ^RB_Node, user: rawptr) -> c.int {
	start := (^u64)(incoming)^
	other := (^Interval_Node)(in_tree).start
	return c.int(start > other) - c.int(start < other)
}

// Set path to the way from top down to target, a node with the same start. If
// target is not below top, the path is unspecified and may be empty.
@(private = "file")
find_path :: proc "contextless" (path: ^RB_Iterator, top, target: ^Interval_Node) {
	for node := top; node != nil; {
		rb_iterator_push(path, node)
		node = left(node) if target.start <= node.start else right(node)
	}
	for path.length > 0 {
		node := current(path)
		if node == target || node.start > target.start {
			return
		}
		if right(node) != nil {
			for next := right(node); next != nil; next = left(next) {
				rb_iterator_push(path, next)
			}
			continue
		}
		for {
			done := path.path[path.length - 1]
			path.length -= 1
			if path.length == 0 || path.path[path.length - 1].child[1] != done {
				break
			}
		}
	}
}

// Compares like compare_start, but only the node incoming itself is equal.
// user is an empty RB_Iterator, which caches the way to the node if there are
// others with the same start.
@(private = "file")
compare_node :: proc "c" (incoming: rawptr, in_tree: ^RB_Node, user: rawptr) -> c.int {
	target := (^Interval_Node)(incoming)
	node := (^Interval_Node)(in_tree)
	if node == target {
		return 0
	}
	if target.start != node.start {
		return -1 if target.start < node.start else 1
	}
	path := (^RB_Iterator)(user)
	if path.length == 0 {
		find_path(path, node, target)
	}
	// An empty path means that the target is not in the tree. Its first two
	// elements are still from the search, and any direction is fine.
	steps := path.length - 1 if path.length > 0 else 1
	for i in 0 ..< steps {
		if path.path[i] == node {
			next := path.path[i + 1]
			return -1 if next != nil && node.child[0] == next else 1
		}
	}
	return 1
}

@(export)
rz_interval_tree_init :: proc "c" (tree: ^Interval_Tree, free_data: Interval_Free) {
	tree.root = nil
	tree.free = free_data
}

// user is the Interval_Free of the tree, or nil to keep the data.
@(private = "file")
free_interval_node :: proc "c" (node: ^RB_Node, user: rawptr) {
	if free_data := (Interval_Free)(user); free_data != nil {
		free_data((^Interval_Node)(node).data)
	}
	free(node)
}

@(export)
rz_interval_tree_fini :: proc "c" (tree: ^Interval_Tree) {
	if tree != nil {
		rz_rbtree_free(tree.root, free_interval_node, rawptr(tree.free))
	}
}

// Whether end is inclusive or exclusive is only determined by later queries.
// Returns the new node, or nil on failure.
@(export)
rz_interval_tree_insert :: proc "c" (tree: ^Interval_Tree, start, end: u64, data: rawptr) -> ^Interval_Node {
	if !precondition(tree != nil && end >= start) {
		return nil
	}
	node := (^Interval_Node)(calloc(1, size_of(Interval_Node)))
	if node == nil {
		return nil
	}
	node.start = start
	node.end = end
	node.data = data
	if !rz_rbtree_aug_insert((^^RB_Node)(&tree.root), &node.start, node, compare_start, nil, update_max_end) {
		free(node)
		return nil
	}
	return node
}

// Delete and free the node, and its data as well if with_data is set.
// Returns false if the node is not in the tree.
@(export)
rz_interval_tree_delete :: proc "c" (tree: ^Interval_Tree, node: ^Interval_Node, with_data: c.bool) -> c.bool {
	path: RB_Iterator
	return rz_rbtree_aug_delete(
		(^^RB_Node)(&tree.root),
		node,
		compare_node,
		&path,
		free_interval_node,
		rawptr(tree.free) if with_data else nil,
		update_max_end,
	)
}

// Change the interval of the node. The node is invalid afterwards.
@(export)
rz_interval_tree_resize :: proc "c" (
	tree: ^Interval_Tree,
	node: ^Interval_Node,
	new_start, new_end: u64,
) -> c.bool {
	if !precondition(new_end >= new_start) {
		return false
	}
	if node.start != new_start {
		data := node.data
		return(
			rz_interval_tree_delete(tree, node, false) &&
			rz_interval_tree_insert(tree, new_start, new_end, data) != nil \
		)
	}
	if node.end != new_end {
		node.end = new_end
		path: RB_Iterator
		return rz_rbtree_aug_update_sum(tree.root, node, node, compare_node, &path, update_max_end)
	}
	return true
}

// Returns the topmost node with the start, or nil.
@(export)
rz_interval_tree_node_at :: proc "c" (tree: ^Interval_Tree, start: u64) -> ^Interval_Node {
	node := tree.root
	for node != nil && start != node.start {
		node = left(node) if start < node.start else right(node)
	}
	return node
}

// Returns an iterator which starts at the first node with the start, or an
// empty one if there is none. It goes on to nodes with a higher start.
@(export)
rz_interval_tree_first_at :: proc "c" (tree: ^Interval_Tree, start: u64) -> RB_Iterator {
	iterator: RB_Iterator = ---
	iterator.length = 0
	for node := tree.root; node != nil; {
		if start <= node.start {
			rb_iterator_push(&iterator, node)
			node = left(node)
		} else {
			node = right(node)
		}
	}
	if iterator.length > 0 && current(&iterator).start != start {
		iterator.length = 0
	}
	return iterator
}

@(export)
rz_interval_tree_node_at_data :: proc "c" (tree: ^Interval_Tree, start: u64, data: rawptr) -> ^Interval_Node {
	iterator := rz_interval_tree_first_at(tree, start)
	for iterator.length > 0 {
		node := current(&iterator)
		if node.start != start {
			break
		}
		if node.data == data {
			return node
		}
		rz_rbtree_iter_next(&iterator)
	}
	return nil
}

// The functions below return false if the callback stopped the iteration.

@(export)
rz_interval_tree_all_at :: proc "c" (
	tree: ^Interval_Tree,
	start: u64,
	callback: Interval_Callback,
	user: rawptr,
) -> c.bool {
	iterator := rz_interval_tree_first_at(tree, start)
	for iterator.length > 0 {
		node := current(&iterator)
		if node.start != start {
			break
		}
		if !callback(node, user) {
			return false
		}
		rz_rbtree_iter_next(&iterator)
	}
	return true
}

// Call back for all nodes from node downwards which contain value.
@(export)
rz_interval_node_all_in :: proc "c" (
	node: ^Interval_Node,
	value: u64,
	end_inclusive: c.bool,
	callback: Interval_Callback,
	user: rawptr,
) -> c.bool {
	for node := node; node != nil; {
		if value < node.start {
			node = left(node)
			continue
		}
		if value > node.max_end || (value == node.max_end && !end_inclusive) {
			break
		}
		if (value < node.end || (value == node.end && end_inclusive)) && !callback(node, user) {
			return false
		}
		if !rz_interval_node_all_in(left(node), value, end_inclusive, callback, user) {
			return false
		}
		node = right(node)
	}
	return true
}

@(export)
rz_interval_tree_all_in :: proc "c" (
	tree: ^Interval_Tree,
	value: u64,
	end_inclusive: c.bool,
	callback: Interval_Callback,
	user: rawptr,
) -> c.bool {
	return rz_interval_node_all_in(tree.root, value, end_inclusive, callback, user)
}

@(private = "file")
all_intersect :: proc "contextless" (
	node: ^Interval_Node,
	start, end: u64,
	end_inclusive: bool,
	callback: Interval_Callback,
	user: rawptr,
) -> bool {
	for node := node; node != nil; {
		if end < node.start || (end == node.start && !end_inclusive) {
			node = left(node)
			continue
		}
		if start > node.max_end || (start == node.max_end && !end_inclusive) {
			break
		}
		if (start < node.end || (start == node.end && end_inclusive)) && !callback(node, user) {
			return false
		}
		if !all_intersect(left(node), start, end, end_inclusive, callback, user) {
			return false
		}
		node = right(node)
	}
	return true
}

@(export)
rz_interval_tree_all_intersect :: proc "c" (
	tree: ^Interval_Tree,
	start, end: u64,
	end_inclusive: c.bool,
	callback: Interval_Callback,
	user: rawptr,
) -> c.bool {
	if !precondition(end >= start) {
		return true
	}
	return c.bool(all_intersect(tree.root, start, end, bool(end_inclusive), callback, user))
}
