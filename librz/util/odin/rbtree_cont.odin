// SPDX-FileCopyrightText: 2017 MaskRay
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

RB_Value_Compare :: proc "c" (incoming, in_tree, user: rawptr) -> c.int
RB_Value_Free :: proc "c" (value: rawptr)

// Mirrors RContRBNode in rz_rbtree.h, a node which refers to its element
// instead of being a part of it. test_rz_rbtree_layout checks the C side of the
// layouts in this file.
RB_Value_Node :: struct {
	using node: RB_Node,
	data:       rawptr,
}

#assert(offset_of(RB_Value_Node, node) == 0)
#assert(offset_of(RB_Value_Node, data) == size_of(RB_Node))
#assert(size_of(RB_Value_Node) == size_of(RB_Node) + size_of(rawptr))

// Mirrors RContRBTree.
RB_Value_Tree :: struct {
	root: ^RB_Value_Node,
	free: RB_Value_Free,
}

#assert(offset_of(RB_Value_Tree, root) == 0)
#assert(offset_of(RB_Value_Tree, free) == size_of(rawptr))
#assert(size_of(RB_Value_Tree) == 2 * size_of(rawptr))

// The user data of compare_value.
@(private = "file")
Value_Comparator :: struct {
	compare: RB_Value_Compare,
	user:    rawptr,
}

@(private = "file")
compare_value :: proc "c" (incoming: rawptr, in_tree: ^RB_Node, user: rawptr) -> c.int {
	comparator := (^Value_Comparator)(user)
	return comparator.compare(incoming, (^RB_Value_Node)(in_tree).data, comparator.user)
}

// user is the RB_Value_Free of the tree or nil.
@(private = "file")
free_value_node :: proc "c" (node: ^RB_Node, user: rawptr) {
	if free_value := (RB_Value_Free)(user); free_value != nil {
		free_value((^RB_Value_Node)(node).data)
	}
	free(node)
}

@(export)
rz_rbtree_cont_new :: proc "c" () -> ^RB_Value_Tree {
	return (^RB_Value_Tree)(calloc(1, size_of(RB_Value_Tree)))
}

@(export)
rz_rbtree_cont_newf :: proc "c" (free_value: RB_Value_Free) -> ^RB_Value_Tree {
	tree := rz_rbtree_cont_new()
	if tree != nil {
		tree.free = free_value
	}
	return tree
}

// The tree takes ownership of data unless this fails.
@(export)
rz_rbtree_cont_insert :: proc "c" (
	tree: ^RB_Value_Tree,
	data: rawptr,
	compare: RB_Value_Compare,
	user: rawptr,
) -> c.bool {
	if !precondition(tree != nil && compare != nil) {
		return false
	}
	node := (^RB_Value_Node)(calloc(1, size_of(RB_Value_Node)))
	if node == nil {
		format: cstring = "Failed to allocate new red-black tree node\n"
		if tree.root == nil {
			format = "Failed to allocate new red-black tree root\n"
		}
		rz_log(#procedure, #file, #line, .Error, nil, format)
		return false
	}
	node.data = data
	comparator := Value_Comparator{compare, user}
	if !rz_rbtree_aug_insert((^^RB_Node)(&tree.root), data, node, compare_value, &comparator, nil) {
		rz_log(#procedure, #file, #line, .Error, nil, "Failed to insert new red-black tree node\n")
		free(node)
		return false
	}
	return true
}

// Delete the topmost node which is equal to data and free its element.
@(export)
rz_rbtree_cont_delete :: proc "c" (
	tree: ^RB_Value_Tree,
	data: rawptr,
	compare: RB_Value_Compare,
	user: rawptr,
) -> c.bool {
	if tree == nil || compare == nil || tree.root == nil {
		return false
	}
	comparator := Value_Comparator{compare, user}
	return rz_rbtree_aug_delete(
		(^^RB_Node)(&tree.root),
		data,
		compare_value,
		&comparator,
		free_value_node,
		rawptr(tree.free),
		nil,
	)
}

// Returns the element of the topmost node which is equal to data, or nil.
@(export)
rz_rbtree_cont_find :: proc "c" (
	tree: ^RB_Value_Tree,
	data: rawptr,
	compare: RB_Value_Compare,
	user: rawptr,
) -> rawptr {
	if !precondition(tree != nil && compare != nil) {
		return nil
	}
	comparator := Value_Comparator{compare, user}
	node := (^RB_Value_Node)(rz_rbtree_find(tree.root, data, compare_value, &comparator))
	return node.data if node != nil else nil
}

@(export)
rz_rbtree_cont_free :: proc "c" (tree: ^RB_Value_Tree) {
	if tree != nil {
		rz_rbtree_free(tree.root, free_value_node, rawptr(tree.free))
		free(tree)
	}
}
