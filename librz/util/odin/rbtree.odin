// SPDX-FileCopyrightText: 2017 MaskRay
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

// Mirrors RZ_RBTREE_MAX_HEIGHT in rz_rbtree.h, the height of the highest
// red-black tree with max(i32) nodes. Longer paths trap or are reported.
RB_MAX_HEIGHT :: 62

// Mirrors RBNode, which is embedded into the elements of a tree. The macros in
// rz_rbtree.h access the fields directly. test_rz_rbtree_layout checks the C
// side of the layouts in this file.
RB_Node :: struct {
	child: [2]^RB_Node,
	red:   c.bool,
}

#assert(offset_of(RB_Node, child) == 0)
#assert(offset_of(RB_Node, red) == 2 * size_of(rawptr))
#assert(size_of(RB_Node) == 3 * size_of(rawptr))

// Mirrors RBIter. The last of the length nodes in path is the current one, the
// others are the ancestors which follow it in the order of the iteration.
RB_Iterator :: struct {
	length: c.int,
	path:   [RB_MAX_HEIGHT]^RB_Node,
}

#assert(offset_of(RB_Iterator, length) == 0)
#assert(offset_of(RB_Iterator, path) == size_of(rawptr))
#assert(size_of(RB_Iterator) == (RB_MAX_HEIGHT + 1) * size_of(rawptr))

// Returns a negative, zero or positive number if incoming is less than, equal
// to or greater than the node in the tree.
RB_Compare :: proc "c" (incoming: rawptr, in_tree: ^RB_Node, user: rawptr) -> c.int
RB_Free :: proc "c" (node: ^RB_Node, user: rawptr)
// Updates the data of a node which is derived from the node and its children.
RB_Sum :: proc "c" (node: ^RB_Node)

// Directions, which index RB_Node.child.
@(private = "file")
LEFT :: 0
@(private = "file")
RIGHT :: 1

// The nodes from the root to the current one, whose sums must be updated.
@(private = "file")
Path :: struct {
	length: int,
	nodes:  [RB_MAX_HEIGHT]^RB_Node,
}

@(private = "file")
path_push :: #force_inline proc "contextless" (path: ^Path, node: ^RB_Node) -> bool {
	if path.length >= RB_MAX_HEIGHT {
		rz_log(#procedure, #file, #line, .Error, nil, "Red-black tree depth is too big\n")
		return false
	}
	path.nodes[path.length] = node
	path.length += 1
	return true
}

@(private = "file")
is_red :: #force_inline proc "contextless" (node: ^RB_Node) -> bool {
	return node != nil && node.red
}

@(private = "file")
direction :: #force_inline proc "contextless" (parent, child: ^RB_Node) -> int {
	return LEFT if parent.child[LEFT] == child else RIGHT
}

// Rotate the child in the direction above node. Returns the child.
@(private = "file")
rotate :: #force_inline proc "contextless" (node: ^RB_Node, dir: int, sum: RB_Sum) -> ^RB_Node {
	#no_bounds_check {
		child := node.child[dir]
		node.child[dir] = child.child[1 - dir]
		child.child[1 - dir] = node
		node.red = true
		child.red = false
		if sum != nil {
			sum(node)
		}
		return child
	}
}

// Rotate the inner grandchild in the direction above node and its child.
// Returns the grandchild.
@(private = "file")
rotate_twice :: #force_inline proc "contextless" (node: ^RB_Node, dir: int, sum: RB_Sum) -> ^RB_Node {
	#no_bounds_check {
		child := node.child[dir]
		grandchild := child.child[1 - dir]
		child.child[1 - dir] = grandchild.child[dir]
		grandchild.child[dir] = child
		node.child[dir] = grandchild.child[1 - dir]
		grandchild.child[1 - dir] = node
		node.red = true
		child.red = true
		grandchild.red = false
		if sum != nil {
			sum(node)
			sum(child)
		}
		return grandchild
	}
}

// Delete the topmost node which is equal to data and pass it to free_node.
// Returns false if there is none, or if the tree is too deep. sum may be nil.
//
// The search goes on to the predecessor of the node, which takes its place.
// On the way down, colors are changed so that the current node or a child of it
// is red. The predecessor can then be unlinked without rebalancing upwards.
@(export)
rz_rbtree_aug_delete :: proc "c" (
	root: ^^RB_Node,
	data: rawptr,
	compare: RB_Compare,
	compare_user: rawptr,
	free_node: RB_Free,
	free_user: rawptr,
	sum: RB_Sum,
) -> c.bool {
	path: Path = ---
	path.length = 0
	// A parent of the root, which is its right child. It has no left child and is
	// thus never rotated below another node, which would keep its address.
	head_node := RB_Node {
		child = {RIGHT = root^},
	}
	head := (^RB_Node)(rawptr(&head_node))
	node := head
	parent, grandparent: ^RB_Node
	dir := RIGHT
	// The link to the node which will be deleted.
	found: ^^RB_Node

	#no_bounds_check for node.child[dir] != nil {
		last := dir
		grandparent = parent
		parent = node
		if found != nil {
			dir = RIGHT
		} else {
			order := compare(data, node.child[last], compare_user)
			dir = RIGHT if order > 0 else LEFT
			if order == 0 {
				found = &node.child[last]
			}
		}
		if node != head && !path_push(&path, node) {
			found = nil
			break
		}
		node = node.child[last]
		if node.red || is_red(node.child[dir]) {
			continue
		}
		if is_red(node.child[1 - dir]) {
			if found != nil && found^ == node {
				found = &node.child[1 - dir].child[dir]
			}
			top := rotate(node, 1 - dir, sum)
			parent.child[last] = top
			parent = top
			if !path_push(&path, top) {
				found = nil
				break
			}
			continue
		}
		sibling := parent.child[1 - last]
		if sibling == nil {
			continue
		}
		if !is_red(sibling.child[LEFT]) && !is_red(sibling.child[RIGHT]) {
			parent.red = false
			node.red = true
			sibling.red = true
			continue
		}
		link := &grandparent.child[direction(grandparent, parent)]
		is_twice := is_red(sibling.child[last])
		if found != nil && found^ == parent {
			found = &sibling.child[last].child[last] if is_twice else &sibling.child[last]
		}
		top := rotate_twice(parent, 1 - last, sum) if is_twice else rotate(parent, 1 - last, sum)
		top.red = true
		node.red = true
		top.child[LEFT].red = false
		top.child[RIGHT].red = false
		link^ = top
		path.nodes[path.length - 1] = top
		if !path_push(&path, parent) {
			found = nil
			break
		}
	}

	deleted: ^RB_Node
	if found != nil {
		deleted = found^
		child := node.child[RIGHT] if node.child[LEFT] == nil else node.child[LEFT]
		parent.child[LEFT if parent.child[LEFT] == node else RIGHT] = child
		if deleted != node {
			node^ = deleted^
			found^ = node
		}
		if free_node != nil {
			free_node(deleted, free_user)
		}
	}
	if sum != nil {
		#reverse for changed in path.nodes[:path.length] {
			sum(node if changed == deleted else changed)
		}
	}
	root^ = head.child[RIGHT]
	if root^ != nil {
		root^.red = false
	}
	return deleted != nil
}

// Insert node behind all nodes which are equal to data. sum may be nil.
// Returns false if the tree is too deep.
//
// Nodes with two red children are split on the way down, so that adding a red
// node causes at most one rotation.
@(export)
rz_rbtree_aug_insert :: proc "c" (
	root: ^^RB_Node,
	data: rawptr,
	node: ^RB_Node,
	compare: RB_Compare,
	compare_user: rawptr,
	sum: RB_Sum,
) -> c.bool {
	node.child = {}
	if root^ == nil {
		root^ = node
		node.red = false
		if sum != nil {
			sum(node)
		}
		return true
	}
	path: Path = ---
	path.length = 0
	current := root^
	parent, grandparent, great_grandparent: ^RB_Node
	dir := LEFT
	inserted := false

	#no_bounds_check for {
		if current == nil {
			current = node
			current.red = true
			parent.child[dir] = current
			inserted = true
		} else if is_red(current.child[LEFT]) && is_red(current.child[RIGHT]) {
			current.child[LEFT].red = false
			current.child[RIGHT].red = false
			if current != root^ {
				current.red = true
			}
		}
		if current.red && is_red(parent) {
			link := root
			if great_grandparent != nil {
				link = &great_grandparent.child[direction(great_grandparent, grandparent)]
			}
			side := direction(grandparent, parent)
			if parent.child[side] == current {
				grandparent = rotate(grandparent, side, sum)
				path.length -= 1
				path.nodes[path.length - 1] = grandparent
			} else {
				grandparent = rotate_twice(grandparent, side, sum)
				path.length -= 2
			}
			link^ = grandparent
		}
		if inserted {
			break
		}
		order := compare(data, current, compare_user)
		great_grandparent = grandparent
		grandparent = parent
		parent = current
		if !path_push(&path, current) {
			break
		}
		dir = LEFT if order < 0 else RIGHT
		current = current.child[dir]
	}

	if sum != nil {
		sum(current)
		#reverse for changed in path.nodes[:path.length] {
			sum(changed)
		}
	}
	return c.bool(inserted)
}

// Update the sums of node and all its ancestors after a change of node which
// does not affect the order. Returns false if node is not in the tree.
@(export)
rz_rbtree_aug_update_sum :: proc "c" (
	root: ^RB_Node,
	data: rawptr,
	node: ^RB_Node,
	compare: RB_Compare,
	compare_user: rawptr,
	sum: RB_Sum,
) -> c.bool {
	path: Path = ---
	path.length = 0
	current := root
	for {
		if current == nil || !path_push(&path, current) {
			return false
		}
		if current == node {
			break
		}
		current = current.child[LEFT if compare(data, current, compare_user) < 0 else RIGHT]
	}
	#reverse for changed in path.nodes[:path.length] {
		sum(changed)
	}
	return true
}

@(export)
rz_rbtree_delete :: proc "c" (
	root: ^^RB_Node,
	data: rawptr,
	compare: RB_Compare,
	compare_user: rawptr,
	free_node: RB_Free,
	free_user: rawptr,
) -> c.bool {
	return rz_rbtree_aug_delete(root, data, compare, compare_user, free_node, free_user, nil)
}

@(export)
rz_rbtree_insert :: proc "c" (
	root: ^^RB_Node,
	data: rawptr,
	node: ^RB_Node,
	compare: RB_Compare,
	user: rawptr,
) -> c.bool {
	return rz_rbtree_aug_insert(root, data, node, compare, user, nil)
}

// Returns the topmost node which is equal to data.
@(export)
rz_rbtree_find :: proc "c" (root: ^RB_Node, data: rawptr, compare: RB_Compare, user: rawptr) -> ^RB_Node {
	node := root
	for node != nil {
		order := compare(data, node, user)
		if order == 0 {
			break
		}
		node = node.child[LEFT] if order < 0 else node.child[RIGHT]
	}
	return node
}

// Pass all nodes to free_node, children first.
@(export)
rz_rbtree_free :: proc "c" (root: ^RB_Node, free_node: RB_Free, user: rawptr) {
	if root == nil {
		return
	}
	rz_rbtree_free(root.child[LEFT], free_node, user)
	rz_rbtree_free(root.child[RIGHT], free_node, user)
	free_node(root, user)
}

// Returns the first node which is not less than data.
@(export)
rz_rbtree_lower_bound :: proc "c" (
	root: ^RB_Node,
	data: rawptr,
	compare: RB_Compare,
	user: rawptr,
) -> (
	bound: ^RB_Node,
) {
	for node := root; node != nil; {
		if compare(data, node, user) <= 0 {
			bound = node
			node = node.child[LEFT]
		} else {
			node = node.child[RIGHT]
		}
	}
	return
}

// Returns the last node which is not greater than data.
@(export)
rz_rbtree_upper_bound :: proc "c" (
	root: ^RB_Node,
	data: rawptr,
	compare: RB_Compare,
	user: rawptr,
) -> (
	bound: ^RB_Node,
) {
	for node := root; node != nil; {
		if compare(data, node, user) >= 0 {
			bound = node
			node = node.child[RIGHT]
		} else {
			node = node.child[LEFT]
		}
	}
	return
}

rb_iterator_push :: #force_inline proc "contextless" (iterator: ^RB_Iterator, node: ^RB_Node) {
	iterator.path[iterator.length] = node
	iterator.length += 1
}

// Returns a forward iterator which starts at rz_rbtree_lower_bound().
@(export)
rz_rbtree_lower_bound_forward :: proc "c" (
	root: ^RB_Node,
	data: rawptr,
	compare: RB_Compare,
	user: rawptr,
) -> RB_Iterator {
	iterator: RB_Iterator = ---
	iterator.length = 0
	for node := root; node != nil; {
		if compare(data, node, user) <= 0 {
			rb_iterator_push(&iterator, node)
			node = node.child[LEFT]
		} else {
			node = node.child[RIGHT]
		}
	}
	return iterator
}

// Returns a backward iterator which starts at rz_rbtree_upper_bound().
@(export)
rz_rbtree_upper_bound_backward :: proc "c" (
	root: ^RB_Node,
	data: rawptr,
	compare: RB_Compare,
	user: rawptr,
) -> RB_Iterator {
	iterator: RB_Iterator = ---
	iterator.length = 0
	for node := root; node != nil; {
		if compare(data, node, user) >= 0 {
			rb_iterator_push(&iterator, node)
			node = node.child[RIGHT]
		} else {
			node = node.child[LEFT]
		}
	}
	return iterator
}

// Push node and all its descendants which are reached in only one direction.
@(private = "file")
push_edge :: #force_inline proc "contextless" (iterator: ^RB_Iterator, node: ^RB_Node, $dir: int) {
	for node := node; node != nil; node = node.child[dir] {
		rb_iterator_push(iterator, node)
	}
}

@(export)
rz_rbtree_first :: proc "c" (root: ^RB_Node) -> RB_Iterator {
	iterator: RB_Iterator = ---
	iterator.length = 0
	push_edge(&iterator, root, LEFT)
	return iterator
}

@(export)
rz_rbtree_last :: proc "c" (root: ^RB_Node) -> RB_Iterator {
	iterator: RB_Iterator = ---
	iterator.length = 0
	push_edge(&iterator, root, RIGHT)
	return iterator
}

// The iterator must not be at the end.
@(export)
rz_rbtree_iter_next :: proc "c" (iterator: ^RB_Iterator) {
	iterator.length -= 1
	push_edge(iterator, iterator.path[iterator.length].child[RIGHT], LEFT)
}

// The iterator must not be at the end.
@(export)
rz_rbtree_iter_prev :: proc "c" (iterator: ^RB_Iterator) {
	iterator.length -= 1
	push_edge(iterator, iterator.path[iterator.length].child[LEFT], RIGHT)
}
