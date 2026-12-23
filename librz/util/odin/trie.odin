// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzTrieNode in rz_trie.h. test_trie_layout checks the C side of all
// layouts in this file.
Trie_Node :: struct {
	children: Pointer_Vector,
	data:     rawptr,
	// The path from the root to this node is a complete key.
	is_end:   c.bool,
}

#assert(offset_of(Trie_Node, children) == 0)
#assert(offset_of(Trie_Node, data) == size_of(Pointer_Vector))
#assert(offset_of(Trie_Node, is_end) == size_of(Pointer_Vector) + size_of(rawptr))
#assert(size_of(Trie_Node) == size_of(Pointer_Vector) + 2 * size_of(rawptr))

Trie_Match :: proc "c" (node: ^Trie_Node, key: rawptr, index: c.size_t) -> c.bool
Trie_Init :: proc "c" (node: ^Trie_Node, key: rawptr, index: c.size_t)
// Frees the data of a node, but not the node.
Trie_Free :: proc "c" (node: ^Trie_Node)
Trie_Visit :: proc "c" (node: ^Trie_Node, user: rawptr)
Trie_Visit_Edge :: proc "c" (parent, child: ^Trie_Node, user: rawptr)

// Mirrors RzTrie.
Trie :: struct {
	root:  ^Trie_Node,
	match: Trie_Match,
	init:  Trie_Init,
	free:  Trie_Free,
}

#assert(offset_of(Trie, root) == 0)
#assert(offset_of(Trie, match) == size_of(rawptr))
#assert(offset_of(Trie, init) == 2 * size_of(rawptr))
#assert(offset_of(Trie, free) == 3 * size_of(rawptr))
#assert(size_of(Trie) == 4 * size_of(rawptr))

@(private = "file")
Frame :: struct {
	node:       ^Trie_Node,
	next_child: c.size_t,
}

@(private = "file")
child_at :: #force_inline proc "contextless" (node: ^Trie_Node, index: c.size_t) -> ^Trie_Node {
	return ([^]^Trie_Node)(node.children.v.a)[index]
}

@(private = "file")
find_child :: #force_inline proc "contextless" (
	trie: ^Trie,
	parent: ^Trie_Node,
	key: rawptr,
	index: c.size_t,
) -> ^Trie_Node {
	for i: c.size_t = 0; i < parent.children.v.len; i += 1 {
		child := child_at(parent, i)
		if trie.match(child, key, index) {
			return child
		}
	}
	return nil
}

@(private = "file")
trie_node_new :: proc "contextless" () -> ^Trie_Node {
	node := (^Trie_Node)(calloc(1, size_of(Trie_Node)))
	if node != nil {
		rz_pvector_init(&node.children, nil)
	}
	return node
}

// Free a node, but not its children. user is the Trie_Free of the trie.
@(private = "file")
trie_node_free :: proc "c" (node: ^Trie_Node, user: rawptr) {
	if user != nil {
		Trie_Free(user)(node)
	}
	rz_pvector_fini(&node.children)
	free(node)
}

@(private = "file")
free_subtree :: proc "contextless" (trie: ^Trie, node: ^Trie_Node) {
	rz_trie_dfs(node, nil, nil, trie_node_free, rawptr(trie.free))
}

// Leaves the freed children in the vector of the root.
@(private = "file")
free_children_of_root :: proc "contextless" (trie: ^Trie) {
	for i in 0 ..< trie.root.children.v.len {
		free_subtree(trie, child_at(trie.root, i))
	}
}

// Insert a key with length elements, which must not be 0. on_hit may be nil, and
// is called for the nodes on the path which exist already. Returns the last node
// of the key, or nil on failure.
@(export)
rz_trie_insert :: proc "c" (
	trie: ^Trie,
	key: rawptr,
	length: c.size_t,
	on_hit: Trie_Visit,
	user: rawptr,
) -> ^Trie_Node {
	if !precondition(trie != nil && trie.root != nil && key != nil && length > 0) {
		return nil
	}
	node := trie.root
	for i in 0 ..< length {
		child := find_child(trie, node, key, i)
		if child != nil {
			if on_hit != nil {
				on_hit(child, user)
			}
		} else {
			child = trie_node_new()
			if child == nil {
				rz_log(#procedure, #file, #line, .Error, nil, "calloc failed for new trie node\n")
				return nil
			}
			trie.init(child, key, i)
			pushed := rawptr(child)
			rz_vector_push(&node.children.v, &pushed)
		}
		node = child
	}
	node.is_end = true
	return node
}

// Returns a new trie with an empty root. free_data may be nil.
@(export)
rz_trie_new :: proc "c" (match: Trie_Match, init: Trie_Init, free_data: Trie_Free) -> ^Trie {
	if match == nil || init == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "match and init callbacks must not be NULL\n")
		return nil
	}
	root := trie_node_new()
	if root == nil {
		return nil
	}
	trie := (^Trie)(malloc(size_of(Trie)))
	if trie == nil {
		trie_node_free(root, nil)
		return nil
	}
	trie^ = {root, match, init, free_data}
	return trie
}

// Traverse the subtree of root in depth-first order. All callbacks may be nil.
// visit_edge is called before the visit of a child. post_visit may free the node.
@(export)
rz_trie_dfs :: proc "c" (
	root: ^Trie_Node,
	pre_visit: Trie_Visit,
	visit_edge: Trie_Visit_Edge,
	post_visit: Trie_Visit,
	user: rawptr,
) {
	if !precondition(root != nil) {
		return
	}
	// Recursion would overflow the stack for a deep trie.
	stack: Vector
	rz_vector_init(&stack, size_of(Frame), nil, nil)
	defer rz_vector_fini(&stack)

	entered := root
	for {
		if entered != nil {
			frame := Frame {
				node = entered,
			}
			if rz_vector_push(&stack, &frame) == nil {
				rz_log(#procedure, #file, #line, .Error, nil, "trie: cannot allocate the traversal stack\n")
				return
			}
			if pre_visit != nil {
				pre_visit(entered, user)
			}
		}
		if stack.len == 0 {
			return
		}
		top := &([^]Frame)(stack.a)[stack.len - 1]
		node := top.node
		if top.next_child >= node.children.v.len {
			entered = nil
			stack.len -= 1
			if post_visit != nil {
				post_visit(node, user)
			}
			continue
		}
		entered = child_at(node, top.next_child)
		top.next_child += 1
		if visit_edge != nil {
			visit_edge(node, entered, user)
		}
	}
}

@(export)
rz_trie_free :: proc "c" (trie: ^Trie) {
	if trie == nil {
		return
	}
	if trie.root != nil {
		free_children_of_root(trie)
		trie_node_free(trie.root, rawptr(trie.free))
	}
	free(trie)
}

// Remove all nodes but the root, and the data of the root.
@(export)
rz_trie_clear :: proc "c" (trie: ^Trie) {
	if trie == nil || trie.root == nil {
		return
	}
	free_children_of_root(trie)
	rz_pvector_clear(&trie.root.children)
	if trie.free != nil {
		trie.free(trie.root)
	}
	trie.root.data = nil
	trie.root.is_end = false
}

// Returns the last node of a key, or nil. If partial_key is set, the key may be
// the prefix of another key.
@(export)
rz_trie_find_prefix :: proc "c" (
	trie: ^Trie,
	key: rawptr,
	length: c.size_t,
	partial_key: c.bool,
) -> ^Trie_Node {
	if !precondition(trie != nil && trie.root != nil && key != nil && length > 0) {
		return nil
	}
	node := trie.root
	for i in 0 ..< length {
		node = find_child(trie, node, key, i)
		if node == nil {
			return nil
		}
	}
	return node if node.is_end || partial_key else nil
}

// Delete a key and the nodes which are not part of another key, starting with the
// last one. Returns false if there is no such key.
@(export)
rz_trie_delete :: proc "c" (trie: ^Trie, key: rawptr, length: c.size_t) -> c.bool {
	if !precondition(trie != nil && trie.root != nil && key != nil && length > 0) {
		return false
	}
	// The nodes from leftover to the end of the key belong to no other key.
	parent, leftover: ^Trie_Node
	node := trie.root
	for i in 0 ..< length {
		child := find_child(trie, node, key, i)
		if child == nil {
			return false
		}
		if node == trie.root || node.is_end || node.children.v.len > 1 {
			parent, leftover = node, child
		}
		node = child
	}
	if !node.is_end {
		return false
	}
	node.is_end = false
	if node.children.v.len == 0 {
		rz_pvector_remove_data(&parent.children, leftover)
		free_subtree(trie, leftover)
	}
	return true
}

@(export)
rz_trie_contains :: proc "c" (trie: ^Trie, key: rawptr, length: c.size_t) -> c.bool {
	return rz_trie_find_prefix(trie, key, length, false) != nil
}

@(private = "file")
count_key :: proc "c" (node: ^Trie_Node, user: rawptr) {
	if node.is_end {
		(^c.size_t)(user)^ += 1
	}
}

// Returns the number of complete keys.
@(export)
rz_trie_size :: proc "c" (trie: ^Trie) -> c.size_t {
	if !precondition(trie != nil && trie.root != nil) {
		return 0
	}
	count: c.size_t
	rz_trie_dfs(trie.root, count_key, nil, nil, &count)
	return count
}

// Find the longest prefix of key which is a complete key. Returns its last node
// and stores its length, or returns nil and stores 0.
@(export)
rz_trie_longest_prefix_match :: proc "c" (
	trie: ^Trie,
	key: rawptr,
	length: c.size_t,
	match_length: ^c.size_t,
) -> ^Trie_Node {
	if !precondition(trie != nil && trie.root != nil && key != nil && length > 0 && match_length != nil) {
		return nil
	}
	match_length^ = 0
	node := trie.root
	longest: ^Trie_Node
	for i in 0 ..< length {
		node = find_child(trie, node, key, i)
		if node == nil {
			break
		}
		if node.is_end {
			longest = node
			match_length^ = i + 1
		}
	}
	return longest
}
