// SPDX-FileCopyrightText: 2007-2015 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RTreeNode in rz_tree.h. test_rz_tree_layout checks the C side of all
// layouts in this file.
Tree_Node :: struct {
	parent:         ^Tree_Node,
	tree:           ^Tree,
	children:       ^List,
	children_count: c.uint,
	depth:          c.int,
	// Set by the user of the tree, never by the functions here.
	free:           List_Free,
	data:           rawptr,
}

#assert(offset_of(Tree_Node, parent) == 0)
#assert(offset_of(Tree_Node, tree) == size_of(rawptr))
#assert(offset_of(Tree_Node, children) == 2 * size_of(rawptr))
#assert(offset_of(Tree_Node, children_count) == 3 * size_of(rawptr))
#assert(offset_of(Tree_Node, depth) == 3 * size_of(rawptr) + 4)
#assert(offset_of(Tree_Node, free) == 3 * size_of(rawptr) + 8)
#assert(offset_of(Tree_Node, data) == 4 * size_of(rawptr) + 8)
#assert(size_of(Tree_Node) == 5 * size_of(rawptr) + 8)

// Mirrors RTree.
Tree :: struct {
	root: ^Tree_Node,
}

#assert(size_of(Tree) == size_of(rawptr))

Tree_Visit :: proc "c" (node: ^Tree_Node, visitor: ^Tree_Visitor)

// Mirrors RTreeVisitor. Any callback may be nil. For each node, pre_visit is
// called first, then discover_child for its children and then post_visit, which
// may free the node. In both kinds of traversal, that is before any child is
// visited.
Tree_Visitor :: struct {
	pre_visit:      Tree_Visit,
	post_visit:     Tree_Visit,
	discover_child: Tree_Visit,
	data:           rawptr,
}

#assert(offset_of(Tree_Visitor, pre_visit) == 0)
#assert(offset_of(Tree_Visitor, post_visit) == size_of(rawptr))
#assert(offset_of(Tree_Visitor, discover_child) == 2 * size_of(rawptr))
#assert(offset_of(Tree_Visitor, data) == 3 * size_of(rawptr))
#assert(size_of(Tree_Visitor) == 4 * size_of(rawptr))

@(private = "file")
call_visit :: #force_inline proc "contextless" (visit: Tree_Visit, node: ^Tree_Node, visitor: ^Tree_Visitor) {
	if visit != nil {
		visit(node, visitor)
	}
}

@(private = "file")
push_node :: #force_inline proc "contextless" (nodes: ^Pointer_Vector, node: ^Tree_Node) {
	pushed := rawptr(node)
	rz_vector_push(&nodes.v, &pushed)
}

@(private = "file")
free_node :: proc "c" (node: ^Tree_Node, visitor: ^Tree_Visitor) {
	rz_list_free(node.children)
	if node.free != nil {
		node.free(node.data)
	}
	free(node)
}

@(private = "file")
free_nodes :: proc "contextless" (tree: ^Tree) {
	visitor := Tree_Visitor {
		post_visit = free_node,
	}
	rz_tree_bfs(tree, &visitor)
}

@(export)
rz_tree_new :: proc "c" () -> ^Tree {
	return (^Tree)(calloc(1, size_of(Tree)))
}

@(export)
rz_tree_free :: proc "c" (tree: ^Tree) {
	if tree != nil {
		free_nodes(tree)
		free(tree)
	}
}

// Remove all nodes.
@(export)
rz_tree_reset :: proc "c" (tree: ^Tree) {
	if tree != nil {
		free_nodes(tree)
		tree.root = nil
	}
}

// Add a node as the last child of parent, or as the root if parent is nil.
// Returns nil if parent is not in the tree or there is already a root.
@(export)
rz_tree_add_node :: proc "c" (tree: ^Tree, parent: ^Tree_Node, data: rawptr) -> ^Tree_Node {
	if tree == nil {
		return nil
	}
	if parent.tree != tree if parent != nil else tree.root != nil {
		return nil
	}
	node := (^Tree_Node)(malloc(size_of(Tree_Node)))
	if node == nil {
		return nil
	}
	node^ = {
		parent   = parent,
		tree     = tree,
		children = rz_list_new(),
		data     = data,
	}
	if parent == nil {
		tree.root = node
	} else {
		rz_list_append(parent.children, node)
		parent.children_count += 1
		node.depth = parent.depth + 1
	}
	return node
}

// Visit all nodes in depth-first order.
@(export)
rz_tree_dfs :: proc "c" (tree: ^Tree, visitor: ^Tree_Visitor) {
	if tree == nil || tree.root == nil {
		return
	}
	stack: Pointer_Vector
	rz_pvector_init(&stack, nil)
	push_node(&stack, tree.root)
	for stack.v.len != 0 {
		node := (^Tree_Node)(rz_pvector_pop(&stack))
		call_visit(visitor.pre_visit, node, visitor)
		if node.children != nil {
			// The first child is on top of the stack then.
			for child := node.children.tail; child != nil; child = child.prev {
				call_visit(visitor.discover_child, (^Tree_Node)(child.val), visitor)
				push_node(&stack, (^Tree_Node)(child.val))
			}
		}
		call_visit(visitor.post_visit, node, visitor)
	}
	rz_pvector_fini(&stack)
}

// Visit all nodes in breadth-first order.
@(export)
rz_tree_bfs :: proc "c" (tree: ^Tree, visitor: ^Tree_Visitor) {
	if tree == nil || tree.root == nil {
		return
	}
	// Nodes stay in the queue after their visit, because removing the first one
	// would move all others.
	queue: Pointer_Vector
	rz_pvector_init(&queue, nil)
	push_node(&queue, tree.root)
	for visited: c.size_t = 0; visited < queue.v.len; visited += 1 {
		node := ([^]^Tree_Node)(queue.v.a)[visited]
		call_visit(visitor.pre_visit, node, visitor)
		if node.children != nil {
			for child := node.children.head; child != nil; child = child.next {
				call_visit(visitor.discover_child, (^Tree_Node)(child.val), visitor)
				push_node(&queue, (^Tree_Node)(child.val))
			}
		}
		call_visit(visitor.post_visit, node, visitor)
	}
	rz_pvector_fini(&queue)
}
