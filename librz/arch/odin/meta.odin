// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Meta information about ranges of addresses, such as comments and data types.
// The items may overlap. All functions which set, delete or find some only work on
// the currently selected meta space.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The subtype of strings is their encoding.
@(private = "file")
ENCODING_ASCII :: c.int(util.String_Encoding.Ascii)
@(private = "file")
ENCODING_UTF8 :: c.int(util.String_Encoding.Utf8)

@(private = "file")
Filter :: struct {
	type:  Analysis_Meta_Type,
	// nil for all spaces
	space: ^util.Space,
}

@(private = "file")
current_filter :: #force_inline proc "contextless" (analysis: ^Analysis, type: Analysis_Meta_Type) -> Filter {
	return {type, analysis.meta_spaces.current}
}

@(private = "file")
matches :: #force_inline proc "contextless" (item: ^Analysis_Meta_Item, filter: Filter) -> bool {
	return(
		(filter.type == .Any || item.type == filter.type) &&
		(filter.space == nil || item.space == filter.space) \
	)
}

@(private = "file")
Search :: struct {
	using filter: Filter,
	found:        ^util.Interval_Node,
}

@(private = "file")
find_first :: proc "c" (node: ^util.Interval_Node, user: rawptr) -> c.bool {
	search := (^Search)(user)
	if !matches((^Analysis_Meta_Item)(node.data), search.filter) {
		return true
	}
	search.found = node
	return false
}

@(private = "file")
find_at :: proc "contextless" (analysis: ^Analysis, type: Analysis_Meta_Type, addr: u64) -> ^util.Interval_Node {
	search := Search {
		filter = current_filter(analysis, type),
	}
	util.rz_interval_tree_all_at(&analysis.meta, addr, find_first, &search)
	return search.found
}

@(private = "file")
Collection :: struct {
	using filter: Filter,
	// Of ^util.Interval_Node
	nodes:        ^util.Pointer_Vector,
}

@(private = "file")
collect :: proc "c" (node: ^util.Interval_Node, user: rawptr) -> c.bool {
	collection := (^Collection)(user)
	if matches((^Analysis_Meta_Item)(node.data), collection.filter) {
		pointer := node
		util.rz_vector_push(&collection.nodes.v, &pointer)
	}
	return true
}

@(private = "file")
collect_intersecting :: proc "contextless" (
	analysis: ^Analysis,
	filter: Filter,
	start, end: u64,
) -> ^util.Pointer_Vector {
	collection := Collection{filter, util.rz_pvector_new(nil)}
	if collection.nodes != nil {
		util.rz_interval_tree_all_intersect(&analysis.meta, start, end, true, collect, &collection)
	}
	return collection.nodes
}

// The last one of size addresses, or of the address space.
meta_last_address :: #force_inline proc "contextless" (addr, size: u64) -> u64 {
	return addr + min(size - 1, max(u64) - addr)
}

@(private = "file")
set :: proc "contextless" (
	analysis: ^Analysis,
	type: Analysis_Meta_Type,
	subtype: c.int,
	start, end: u64,
	text: cstring,
) -> bool {
	if end < start {
		return false
	}
	node := find_at(analysis, type, start)
	item := (^Analysis_Meta_Item)(node.data if node != nil else util.calloc(1, size_of(Analysis_Meta_Item)))
	if item == nil {
		return false
	}
	size := meta_item_size(start, end)
	item.type = type
	item.subtype = subtype
	item.space = analysis.meta_spaces.current
	item.size = c.size_t(size)

	// The text may be the borrowed one of this item
	has_zeroes := type == .String && subtype != ENCODING_ASCII && subtype != ENCODING_UTF8
	copy := util.rz_str_ndup(([^]u8)(text), int(size)) if has_zeroes else util.rz_str_dup(text)
	util.free(rawptr(item.str))
	item.str = copy
	if text != nil && copy == nil {
		if node == nil {
			util.free(item)
		}
		return false
	}

	if node == nil {
		util.rz_interval_tree_insert(&analysis.meta, start, end, item)
	} else if node.end != end {
		util.rz_interval_tree_resize(&analysis.meta, node, start, end)
	}
	return true
}

@(export)
rz_meta_set_string :: proc "c" (
	analysis: ^Analysis,
	type: Analysis_Meta_Type,
	addr: u64,
	text: cstring,
) -> c.bool {
	if !util.precondition(analysis != nil) {
		return false
	}
	return c.bool(set(analysis, type, ENCODING_UTF8, addr, addr, text))
}

@(export)
rz_meta_get_string :: proc "c" (analysis: ^Analysis, type: Analysis_Meta_Type, addr: u64) -> cstring {
	node := find_at(analysis, type, addr)
	return (^Analysis_Meta_Item)(node.data).str if node != nil else nil
}

Meta_Iterator :: struct {
	path: util.RB_Iterator,
}

meta_iterate :: proc "contextless" (tree: ^util.Interval_Tree) -> Meta_Iterator {
	return {util.rz_rbtree_first((^util.RB_Node)(tree.root))} if tree.root != nil else {}
}

// The items by their start address.
meta_next :: proc "contextless" (
	iterator: ^Meta_Iterator,
) -> (
	item: ^Analysis_Meta_Item,
	node: ^util.Interval_Node,
	ok: bool,
) {
	if iterator.path.length <= 0 {
		return
	}
	node = (^util.Interval_Node)(iterator.path.path[iterator.path.length - 1])
	util.rz_rbtree_iter_next(&iterator.path)
	return (^Analysis_Meta_Item)(node.data), node, true
}

// Collects by the start address, while collect_intersecting() uses the order of the tree. The
// order of the deletions decides about the shape of the remaining tree, thus which one of several
// items at an address is found.
@(private = "file")
collect_all :: proc "contextless" (analysis: ^Analysis, filter: Filter) -> ^util.Pointer_Vector {
	collection := Collection{filter, util.rz_pvector_new(nil)}
	if collection.nodes != nil {
		iterator := meta_iterate(&analysis.meta)
		for _, node in meta_next(&iterator) {
			collect(node, &collection)
		}
	}
	return collection.nodes
}

// Delete the items which intersect with the range, or all if size is max(u64).
@(private = "file")
delete_items :: proc "contextless" (analysis: ^Analysis, filter: Filter, addr, size: u64) {
	victims: ^util.Pointer_Vector
	if size == max(u64) {
		victims = collect_all(analysis, filter)
	} else {
		victims = collect_intersecting(analysis, filter, addr, meta_last_address(addr, max(size, 1)))
	}
	if victims == nil {
		return
	}
	for node in util.pointers(victims) {
		util.rz_interval_tree_delete(&analysis.meta, (^util.Interval_Node)(node), true)
	}
	util.rz_pvector_free(victims)
}

@(export)
rz_meta_del :: proc "c" (analysis: ^Analysis, type: Analysis_Meta_Type, addr, size: u64) {
	delete_items(analysis, current_filter(analysis, type), addr, size)
}

@(export)
rz_meta_set :: proc "c" (
	analysis: ^Analysis,
	type: Analysis_Meta_Type,
	addr, size: u64,
	text: cstring,
) -> c.bool {
	return rz_meta_set_with_subtype(analysis, type, ENCODING_UTF8 if type == .String else 0, addr, size, text)
}

@(export)
rz_meta_type_as_char :: proc "c" (type: Analysis_Meta_Type) -> i8 {
	#partial switch type {
	case .Data:
		return 'd'
	case .Code:
		return 'c'
	case .String:
		return 's'
	case .Format:
		return 'f'
	case .Magic:
		return 'm'
	case .Hide:
		return 'h'
	case .Comment:
		return 'C'
	case .Highlight:
		return 'H'
	case .Vartype:
		return 't'
	}
	util.warn_if_reached()
	return 0
}

@(export)
rz_meta_set_with_subtype :: proc "c" (
	analysis: ^Analysis,
	type: Analysis_Meta_Type,
	subtype: c.int,
	addr, size: u64,
	text: cstring,
) -> c.bool {
	if !util.precondition(analysis != nil) || size == 0 {
		return false
	}
	return c.bool(set(analysis, type, subtype, addr, meta_last_address(addr, size), text))
}

// Returns the borrowed item which starts at addr. size may be nil.
@(export)
rz_meta_get_at :: proc "c" (
	analysis: ^Analysis,
	addr: u64,
	type: Analysis_Meta_Type,
	size: ^u64,
) -> ^Analysis_Meta_Item {
	node := find_at(analysis, type, addr)
	if node == nil {
		return nil
	}
	if size != nil {
		size^ = meta_item_size(node.start, node.end)
	}
	return (^Analysis_Meta_Item)(node.data)
}

// Returns a node which contains addr.
@(export)
rz_meta_get_in :: proc "c" (analysis: ^Analysis, addr: u64, type: Analysis_Meta_Type) -> ^util.Interval_Node {
	search := Search {
		filter = current_filter(analysis, type),
	}
	util.rz_interval_tree_all_in(&analysis.meta, addr, true, find_first, &search)
	return search.found
}

// The vectors have borrowed nodes, and belong to the caller.
@(export)
rz_meta_get_all_at :: proc "c" (analysis: ^Analysis, addr: u64) -> ^util.Pointer_Vector {
	collection := Collection{current_filter(analysis, .Any), util.rz_pvector_new(nil)}
	if collection.nodes != nil {
		util.rz_interval_tree_all_at(&analysis.meta, addr, collect, &collection)
	}
	return collection.nodes
}

@(export)
rz_meta_get_all_in :: proc "c" (
	analysis: ^Analysis,
	addr: u64,
	type: Analysis_Meta_Type,
) -> ^util.Pointer_Vector {
	collection := Collection{current_filter(analysis, type), util.rz_pvector_new(nil)}
	if collection.nodes != nil {
		util.rz_interval_tree_all_in(&analysis.meta, addr, true, collect, &collection)
	}
	return collection.nodes
}

@(export)
rz_meta_get_all_intersect :: proc "c" (
	analysis: ^Analysis,
	start, size: u64,
	type: Analysis_Meta_Type,
) -> ^util.Pointer_Vector {
	if !util.precondition(size != 0) {
		return nil
	}
	return collect_intersecting(analysis, current_filter(analysis, type), start, meta_last_address(start, size))
}

// The commands of the types.
@(export)
rz_meta_type_to_string :: proc "c" (type: Analysis_Meta_Type) -> cstring {
	#partial switch type {
	case .Data:
		return "Cd"
	case .Code:
		return "Cc"
	case .String:
		return "Cs"
	case .Format:
		return "Cf"
	case .Magic:
		return "Cm"
	case .Hide:
		return "Ch"
	case .Comment:
		return "CCu"
	case .Highlight:
		return "ecHi"
	case .Vartype:
		return "Ct"
	}
	return "# unknown meta # "
}

// Move all items by diff, except for those which would wrap around.
@(export)
rz_meta_rebase :: proc "c" (analysis: ^Analysis, diff: u64) {
	if diff == 0 {
		return
	}
	old := analysis.meta
	util.rz_interval_tree_init(&analysis.meta, old.free)
	iterator := meta_iterate(&old)
	for item, node in meta_next(&iterator) {
		start, end := node.start + diff, node.end + diff
		if end < start {
			start, end = node.start, node.end
		}
		util.rz_interval_tree_insert(&analysis.meta, start, end, item)
	}
	// The items were moved to the new tree
	old.free = nil
	util.rz_interval_tree_fini(&old)
}

@(export)
rz_meta_space_unset_for :: proc "c" (analysis: ^Analysis, space: ^util.Space) {
	delete_items(analysis, {.Any, space}, 0, max(u64))
}

// Returns the number of bytes which are covered by at least one item of the type.
@(export)
rz_meta_get_size :: proc "c" (analysis: ^Analysis, type: Analysis_Meta_Type) -> (sum: u64) {
	// Everything before is counted already
	uncounted: u64
	iterator := meta_iterate(&analysis.meta)
	for item, node in meta_next(&iterator) {
		if !matches(item, {type, nil}) || node.end < uncounted {
			continue
		}
		sum += meta_item_size(max(uncounted, node.start), node.end)
		if node.end == max(u64) {
			break
		}
		uncounted = node.end + 1
	}
	return
}

@(export)
rz_meta_space_count_for :: proc "c" (analysis: ^Analysis, space: ^util.Space) -> (count: c.int) {
	iterator := meta_iterate(&analysis.meta)
	for item in meta_next(&iterator) {
		count += c.int(item.space == space)
	}
	return
}

@(export)
rz_meta_set_data_at :: proc "c" (analysis: ^Analysis, addr, word_size: u64) {
	if util.precondition(word_size != 0) {
		rz_meta_set(analysis, .Data, addr, word_size, nil)
	}
}
