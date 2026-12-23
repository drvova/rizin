// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2019 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzSpace in rz_spaces.h.
Space :: struct {
	name: cstring,
	rb:   RB_Node,
}

// Mirrors RzSpaces.
Spaces :: struct {
	name:    cstring,
	// Element of the tree, or nil if all spaces are selected.
	current: ^Space,
	// Sorted by name.
	spaces:  ^RB_Node,
	// Previously selected spaces, whose names it borrows, or ALL_SPACES.
	stack:   ^List,
	event:   ^Event,
}

// Mirrors RzSpaceEvent, whose union only differs in the unused members.
Space_Event :: struct {
	space:  ^Space,
	// Only for renaming.
	old:    cstring,
	new:    cstring,
	result: c.int,
}

// Mirrors RzSpaceEventType.
Space_Event_Type :: enum c.int {
	Count = 1,
	Rename,
	Unset,
}

// test_spaces_layout checks the C side of the same layouts.
#assert(offset_of(Space, name) == 0)
#assert(offset_of(Space, rb) == size_of(rawptr))
#assert(size_of(Space) == 4 * size_of(rawptr))
#assert(offset_of(Spaces, name) == 0)
#assert(offset_of(Spaces, current) == size_of(rawptr))
#assert(offset_of(Spaces, spaces) == 2 * size_of(rawptr))
#assert(offset_of(Spaces, stack) == 3 * size_of(rawptr))
#assert(offset_of(Spaces, event) == 4 * size_of(rawptr))
#assert(size_of(Spaces) == 5 * size_of(rawptr))
#assert(offset_of(Space_Event, space) == 0)
#assert(offset_of(Space_Event, old) == size_of(rawptr))
#assert(offset_of(Space_Event, new) == 2 * size_of(rawptr))
#assert(offset_of(Space_Event, result) == 3 * size_of(rawptr))
#assert(size_of(Space_Event) == 4 * size_of(rawptr))

// The name which stands for no particular space.
ALL_SPACES :: cstring("*")

// Mirrors RBNode in rz_rbtree.h.
@(private = "file")
RB_Node :: struct {
	child: [2]^RB_Node,
	red:   c.bool,
}

// Mirrors RBIter in rz_rbtree.h.
@(private = "file")
RB_Iterator :: struct {
	length: c.int,
	path:   [62]^RB_Node,
}

@(private = "file")
RB_Compare :: proc "c" (incoming: rawptr, in_tree: ^RB_Node, user: rawptr) -> c.int
@(private = "file")
RB_Free :: proc "c" (node: ^RB_Node, user: rawptr)

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_rbtree_delete :: proc(
		root: ^^RB_Node,
		data: rawptr,
		compare: RB_Compare,
		compare_user: rawptr,
		free_node: RB_Free,
		free_user: rawptr,
	) -> c.bool ---
	rz_rbtree_insert :: proc(
		root: ^^RB_Node,
		data: rawptr,
		node: ^RB_Node,
		compare: RB_Compare,
		user: rawptr,
	) -> c.bool ---
	rz_rbtree_find :: proc(root: ^RB_Node, data: rawptr, compare: RB_Compare, user: rawptr) -> ^RB_Node ---
	rz_rbtree_free :: proc(root: ^RB_Node, free_node: RB_Free, user: rawptr) ---
	rz_rbtree_first :: proc(root: ^RB_Node) -> RB_Iterator ---
	rz_rbtree_iter_next :: proc(iterator: ^RB_Iterator) ---
}

@(private = "file")
space_of :: #force_inline proc "contextless" (node: ^RB_Node) -> ^Space {
	return container_of(node, Space, "rb")
}

@(private = "file")
compare_name :: proc "c" (name: rawptr, node: ^RB_Node, user: rawptr) -> c.int {
	return strcmp(cstring(name), space_of(node).name)
}

@(private = "file")
free_node :: proc "c" (node: ^RB_Node, user: rawptr) {
	space := space_of(node)
	free(rawptr(space.name))
	free(space)
}

@(private = "file")
insert_space :: proc "contextless" (spaces: ^Spaces, space: ^Space) {
	rz_rbtree_insert(&spaces.spaces, rawptr(space.name), &space.rb, compare_name, nil)
}

@(private = "file")
is_reserved_name :: proc "contextless" (name: cstring) -> bool {
	return name == nil || ([^]u8)(name)[0] == 0 || ([^]u8)(name)[0] == '*'
}

// Replace a borrowed name on the stack before it is freed.
@(private = "file")
replace_on_stack :: proc "contextless" (spaces: ^Spaces, name, replacement: cstring) {
	for node := spaces.stack.head; node != nil; node = node.next {
		if node.val == rawptr(name) {
			node.val = rawptr(replacement)
		}
	}
}

// Call visit for all spaces in the order of their names. It must not change the tree.
spaces_foreach :: proc "contextless" (
	spaces: ^Spaces,
	visit: proc "contextless" (space: ^Space, user: rawptr),
	user: rawptr,
) {
	iterator := rz_rbtree_first(spaces.spaces)
	for iterator.length != 0 {
		visit(space_of(iterator.path[iterator.length - 1]), user)
		rz_rbtree_iter_next(&iterator)
	}
}

@(export)
rz_spaces_new :: proc "c" (name: cstring) -> ^Spaces {
	spaces := (^Spaces)(calloc(1, size_of(Spaces)))
	if spaces == nil || !rz_spaces_init(spaces, name) {
		free(spaces)
		return nil
	}
	return spaces
}

@(export)
rz_spaces_init :: proc "c" (spaces: ^Spaces, name: cstring) -> c.bool {
	if !precondition(spaces != nil && name != nil) {
		return false
	}
	spaces^ = {}
	spaces.name = rz_str_dup(name)
	if spaces.name != nil {
		spaces.stack = rz_list_new()
		spaces.event = rz_event_new(spaces)
		if spaces.stack != nil && spaces.event != nil {
			return true
		}
	}
	rz_spaces_fini(spaces)
	return false
}

@(export)
rz_spaces_free :: proc "c" (spaces: ^Spaces) {
	rz_spaces_fini(spaces)
	free(spaces)
}

@(export)
rz_spaces_fini :: proc "c" (spaces: ^Spaces) {
	rz_list_free(spaces.stack)
	rz_rbtree_free(spaces.spaces, free_node, nil)
	rz_event_free(spaces.event)
	free(rawptr(spaces.name))
	spaces^ = {}
}

// Delete all spaces without an event.
@(export)
rz_spaces_purge :: proc "c" (spaces: ^Spaces) {
	spaces.current = nil
	rz_list_purge(spaces.stack)
	rz_rbtree_free(spaces.spaces, free_node, nil)
	spaces.spaces = nil
}

@(export)
rz_spaces_get :: proc "c" (spaces: ^Spaces, name: cstring) -> ^Space {
	if name == nil {
		return nil
	}
	node := rz_rbtree_find(spaces.spaces, rawptr(name), compare_name, nil)
	return space_of(node) if node != nil else nil
}

// Returns the space with the name, which is created if necessary, or nil if the
// name is reserved.
@(export)
rz_spaces_add :: proc "c" (spaces: ^Spaces, name: cstring) -> ^Space {
	if !precondition(spaces != nil) || is_reserved_name(name) {
		return nil
	}
	if space := rz_spaces_get(spaces, name); space != nil {
		return space
	}
	space := (^Space)(calloc(1, size_of(Space)))
	if space == nil {
		return nil
	}
	space.name = rz_str_dup(name)
	if space.name == nil {
		free(space)
		return nil
	}
	insert_space(spaces, space)
	return space
}

// Select a space, which is created if necessary. A reserved name selects all.
@(export)
rz_spaces_set :: proc "c" (spaces: ^Spaces, name: cstring) -> ^Space {
	spaces.current = rz_spaces_add(spaces, name)
	return spaces.current
}

@(private = "file")
unset_single :: proc "contextless" (spaces: ^Spaces, name: cstring) -> bool {
	space := rz_spaces_get(spaces, name)
	if space == nil {
		return false
	}
	space_name := space.name
	event := Space_Event {
		space = space,
	}
	rz_event_send(spaces.event, c.int(Space_Event_Type.Unset), &event)
	replace_on_stack(spaces, space_name, ALL_SPACES)
	if spaces.current == space {
		spaces.current = nil
	}
	return bool(rz_rbtree_delete(&spaces.spaces, rawptr(name), compare_name, nil, free_node, nil))
}

// Delete the space with the name, or all spaces if it is nil. Returns whether a
// space was deleted. Deleted spaces on the stack are replaced by ALL_SPACES.
@(export)
rz_spaces_unset :: proc "c" (spaces: ^Spaces, name: cstring) -> c.bool {
	if name != nil {
		return c.bool(unset_single(spaces, name))
	}
	// Callbacks may change the tree, so iterate over a copy of the names.
	names := rz_list_newf(free)
	if names == nil {
		return false
	}
	spaces_foreach(spaces, proc "contextless" (space: ^Space, names: rawptr) {
			rz_list_append((^List)(names), rawptr(rz_str_dup(space.name)))
		}, names)
	deleted := false
	for node := names.head; node != nil; node = node.next {
		if unset_single(spaces, cstring(node.val)) {
			deleted = true
		}
	}
	rz_list_free(names)
	return c.bool(deleted)
}

// Returns the number of elements in the space, which the event callback counts.
@(export)
rz_spaces_count :: proc "c" (spaces: ^Spaces, name: cstring) -> c.int {
	space := rz_spaces_get(spaces, name)
	if space == nil {
		return 0
	}
	event := Space_Event {
		space = space,
	}
	rz_event_send(spaces.event, c.int(Space_Event_Type.Count), &event)
	return event.result
}

// Select a space and put the previous one on the stack.
@(export)
rz_spaces_push :: proc "c" (spaces: ^Spaces, name: cstring) -> c.bool {
	if !precondition(spaces != nil) {
		return false
	}
	rz_list_push(spaces.stack, rawptr(selected_name(spaces)))
	rz_spaces_set(spaces, name)
	return true
}

@(export)
rz_spaces_pop :: proc "c" (spaces: ^Spaces) -> c.bool {
	name := cstring(rz_list_pop(spaces.stack))
	if name == nil {
		return false
	}
	spaces.current = rz_spaces_get(spaces, name)
	return true
}

selected_name :: #force_inline proc "contextless" (spaces: ^Spaces) -> cstring {
	return spaces.current.name if spaces.current != nil else ALL_SPACES
}

// Rename a space, also where it is on the stack. old may be nil for the current
// one. Returns false if new is reserved or in use.
@(export)
rz_spaces_rename :: proc "c" (spaces: ^Spaces, old, new: cstring) -> c.bool {
	if is_reserved_name(new) {
		return false
	}
	space := rz_spaces_get(spaces, old) if old != nil else spaces.current
	if space == nil || rz_spaces_get(spaces, new) != nil {
		return false
	}
	// new may be a part of the old name.
	name := rz_str_dup(new)
	if name == nil {
		return false
	}
	event := Space_Event {
		space = space,
		old   = space.name,
		new   = new,
	}
	rz_event_send(spaces.event, c.int(Space_Event_Type.Rename), &event)
	if rz_spaces_get(spaces, name) != nil {
		// A callback has added a space with this name.
		free(rawptr(name))
		return false
	}
	rz_rbtree_delete(&spaces.spaces, rawptr(space.name), compare_name, nil, nil, nil)
	replace_on_stack(spaces, space.name, name)
	free(rawptr(space.name))
	space.name = name
	insert_space(spaces, space)
	return true
}
