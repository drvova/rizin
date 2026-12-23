// SPDX-FileCopyrightText: 2025 PremadeS <emadsohail001@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_mark, exported through the C ABI declared in
// librz/include/rz_mark.h. See doc/odin.md for the porting rules.
package rz_mark

import "core:c"
import util "rz:util/odin"

// Mirrors RzMarkItem. test_rz_mark_layout checks the C side of all layouts in
// this file. The offsets are inclusive.
Mark_Item :: struct {
	from:      u64,
	to:        u64,
	// Unique, without characters that have a meaning in the shell.
	name:      cstring,
	// Unfiltered. The same pointer as name if there is no other one, or nil.
	real_name: cstring,
	comment:   cstring,
	color:     cstring,
}

#assert(offset_of(Mark_Item, to) == size_of(u64))
#assert(offset_of(Mark_Item, name) == 2 * size_of(u64))
#assert(offset_of(Mark_Item, real_name) == 2 * size_of(u64) + size_of(rawptr))
#assert(offset_of(Mark_Item, comment) == 2 * size_of(u64) + 2 * size_of(rawptr))
#assert(offset_of(Mark_Item, color) == 2 * size_of(u64) + 3 * size_of(rawptr))
#assert(size_of(Mark_Item) == 2 * size_of(u64) + 4 * size_of(rawptr))

// Mirrors RzMarksAtOffset, the marks which start at an offset.
Marks_At_Offset :: struct {
	offset: u64,
	// Borrowed ^Mark_Item, never empty
	marks:  ^util.List,
}

#assert(offset_of(Marks_At_Offset, marks) == size_of(u64))

// Mirrors RzMark. Each mark is in both containers.
Mark :: struct {
	// Name to ^Mark_Item, which the table owns
	by_name:   ^util.HtSP,
	unused:    ^util.List,
	// ^Marks_At_Offset
	by_offset: ^util.Skip_List,
}

#assert(offset_of(Mark, by_offset) == 2 * size_of(rawptr))
#assert(size_of(Mark) == 3 * size_of(rawptr))

Mark_Item_Callback :: proc "c" (item: ^Mark_Item, user: rawptr) -> c.bool

@(private = "file")
Match :: enum {
	Contains,
	Start,
	End,
}

@(private = "file")
Item_Iterator :: struct {
	head: ^util.Skip_Node,
	node: ^util.Skip_Node,
	mark: ^util.List_Node,
}

@(private = "file")
iterate :: proc "contextless" (mark: ^Mark) -> Item_Iterator {
	if mark.by_offset == nil {
		return {}
	}
	head := mark.by_offset.head
	return {head, head.forward[0], nil}
}

// Returns the marks by ascending offset. The returned mark may be deleted, but
// no other one.
@(private = "file")
next_item :: proc "contextless" (iterator: ^Item_Iterator) -> (item: ^Mark_Item, ok: bool) {
	for iterator.mark == nil {
		if iterator.node == iterator.head {
			return nil, false
		}
		iterator.mark = (^Marks_At_Offset)(iterator.node.data).marks.head
		iterator.node = iterator.node.forward[0]
	}
	item = (^Mark_Item)(iterator.mark.val)
	iterator.mark = iterator.mark.next
	return item, true
}

@(private = "file")
release_marks_at_offset :: proc "c" (data: rawptr) {
	util.rz_list_free((^Marks_At_Offset)(data).marks)
	util.free(data)
}

@(private = "file")
compare_offsets :: proc "c" (a, b, user: rawptr) -> c.int {
	x := (^Marks_At_Offset)(a).offset
	y := (^Marks_At_Offset)(b).offset
	return c.int(x > y) - c.int(x < y)
}

@(private = "file")
release_item :: proc "c" (item: rawptr) {
	rz_mark_item_free((^Mark_Item)(item))
}

@(private = "file")
new_name_table :: proc "contextless" () -> ^util.HtSP {
	return util.ht_sp_new(.Duplicate, nil, release_item)
}

@(private = "file")
marks_starting_at :: proc "contextless" (mark: ^Mark, offset: u64) -> ^Marks_At_Offset {
	key := Marks_At_Offset{offset = offset}
	// The key is only passed to compare_offsets().
	marks := (^Marks_At_Offset)(util.rz_skiplist_get_geq(mark.by_offset, rawptr(&key)))
	return marks if marks != nil && marks.offset == offset else nil
}

// Returns the marks with the highest start that is not above the offset.
@(private = "file")
marks_starting_before :: proc "contextless" (mark: ^Mark, offset: u64) -> ^Marks_At_Offset {
	key := Marks_At_Offset{offset = offset}
	// The key is only passed to compare_offsets().
	return (^Marks_At_Offset)(util.rz_skiplist_get_leq(mark.by_offset, rawptr(&key)))
}

@(private = "file")
is_empty :: proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

@(private = "file")
duplicate_unless_empty :: proc "contextless" (text: cstring) -> cstring {
	return nil if is_empty(text) else util.rz_str_dup(text)
}

@(private = "file")
is_real_name_shared :: proc "contextless" (item: ^Mark_Item) -> bool {
	return rawptr(item.name) == rawptr(item.real_name)
}

// The value may be a part of the old one.
@(private = "file")
replace :: proc "contextless" (field: ^cstring, value: cstring) {
	old := field^
	field^ = duplicate_unless_empty(value)
	util.free(rawptr(old))
}

// Returns nil if nothing is left of the name.
@(private = "file")
filter_name :: proc "contextless" (name: cstring) -> cstring {
	filtered := util.rz_str_dup(name)
	if filtered == nil {
		return nil
	}
	util.rz_str_trim(([^]u8)(filtered))
	util.rz_name_filter(([^]u8)(filtered), 0, true)
	if is_empty(filtered) {
		util.free(rawptr(filtered))
		return nil
	}
	return filtered
}

@(private = "file")
remove_from_offset :: proc "contextless" (mark: ^Mark, item: ^Mark_Item) {
	marks := marks_starting_at(mark, item.from)
	if marks == nil {
		return
	}
	util.rz_list_delete_val(marks.marks, item)
	if marks.marks.length == 0 {
		util.rz_skiplist_delete(mark.by_offset, marks)
	}
}

@(private = "file")
add_to_offset :: proc "contextless" (mark: ^Mark, item: ^Mark_Item) {
	marks := marks_starting_at(mark, item.from)
	if marks == nil {
		marks = (^Marks_At_Offset)(util.malloc(size_of(Marks_At_Offset)))
		if marks == nil {
			return
		}
		marks^ = {item.from, util.rz_list_new()}
		if marks.marks == nil {
			util.free(marks)
			return
		}
		util.rz_skiplist_insert(mark.by_offset, marks)
	}
	util.rz_list_append(marks.marks, item)
}

// Also resets the real name. Fails if another mark, or this one, has the name.
@(private = "file")
set_name :: proc "contextless" (mark: ^Mark, item: ^Mark_Item, name: cstring) -> bool {
	filtered := filter_name(name)
	if filtered == nil {
		return false
	}
	stored: c.bool
	if item.name != nil {
		stored = util.ht_sp_update_key(mark.by_name, item.name, filtered)
	} else {
		stored = util.ht_sp_insert(mark.by_name, filtered, item)
	}
	if !stored {
		util.free(rawptr(filtered))
		return false
	}
	if !is_real_name_shared(item) {
		util.free(rawptr(item.real_name))
	}
	util.free(rawptr(item.name))
	item.name = filtered
	item.real_name = filtered
	return true
}

@(private = "file")
is_between :: proc "contextless" (low, value, high: u64) -> bool {
	return low <= value && value <= high
}

@(private = "file")
is_match :: proc "contextless" (item: ^Mark_Item, offset: u64, match: Match) -> bool {
	switch match {
	case .Contains:
		return is_between(item.from, offset, item.to)
	case .Start:
		return item.from == offset
	case .End:
		return item.to == offset
	}
	return false
}

// Visits the matching marks by descending start. Appends them to all, or returns
// the first one if that is nil.
@(private = "file")
find_matches :: proc "contextless" (mark: ^Mark, offset: u64, match: Match, all: ^util.List) -> ^Mark_Item {
	marks := marks_starting_before(mark, offset)
	for marks != nil {
		for node := marks.marks.head; node != nil; node = node.next {
			item := (^Mark_Item)(node.val)
			if !is_match(item, offset, match) {
				continue
			}
			if all == nil {
				return item
			}
			util.rz_list_append(all, item)
		}
		if marks.offset == 0 || match == .Start {
			break
		}
		marks = marks_starting_before(mark, marks.offset - 1)
	}
	return nil
}

@(export)
rz_mark_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_mark_new :: proc "c" () -> ^Mark {
	mark := (^Mark)(util.calloc(1, size_of(Mark)))
	if mark == nil {
		return nil
	}
	mark.by_name = new_name_table()
	mark.by_offset = util.rz_skiplist_new(release_marks_at_offset, compare_offsets)
	return mark
}

@(export)
rz_mark_free :: proc "c" (mark: ^Mark) {
	if mark == nil {
		return
	}
	util.rz_skiplist_free(mark.by_offset)
	util.ht_sp_free(mark.by_name)
	util.free(mark)
}

@(export)
rz_mark_item_free :: proc "c" (item: ^Mark_Item) {
	if item == nil {
		return
	}
	util.free(rawptr(item.color))
	util.free(rawptr(item.comment))
	if !is_real_name_shared(item) {
		util.free(rawptr(item.name))
	}
	util.free(rawptr(item.real_name))
	util.free(item)
}

// Returns a new list which borrows all marks.
@(export)
rz_mark_all_list :: proc "c" (mark: ^Mark) -> ^util.List {
	list := util.rz_list_new()
	if mark == nil || list == nil {
		return list
	}
	iterator := iterate(mark)
	for item in next_item(&iterator) {
		util.rz_list_append(list, item)
	}
	return list
}

@(export)
rz_mark_starts_or_ends :: proc "c" (mark: ^Mark, from, to: u64) -> c.bool {
	if mark == nil || from > to {
		return false
	}
	iterator := iterate(mark)
	for item in next_item(&iterator) {
		if is_between(from, item.from, to) || is_between(from, item.to, to) {
			return true
		}
	}
	return false
}

// Returns a new list which borrows the marks that contain the offset. It is
// empty if there are none.
@(export)
rz_mark_get_all_off :: proc "c" (mark: ^Mark, offset: u64) -> ^util.List {
	if !util.precondition(mark != nil) {
		return nil
	}
	list := util.rz_list_new()
	if list != nil {
		find_matches(mark, offset, .Contains, list)
	}
	return list
}

// Returns the mark with the highest start that contains the offset, or nil.
@(export)
rz_mark_get_at :: proc "c" (mark: ^Mark, offset: u64) -> ^Mark_Item {
	if !util.precondition(mark != nil) {
		return nil
	}
	return find_matches(mark, offset, .Contains, nil)
}

@(export)
rz_mark_get_start :: proc "c" (mark: ^Mark, offset: u64) -> ^Mark_Item {
	if !util.precondition(mark != nil) {
		return nil
	}
	return find_matches(mark, offset, .Start, nil)
}

@(export)
rz_mark_get_end :: proc "c" (mark: ^Mark, offset: u64) -> ^Mark_Item {
	if !util.precondition(mark != nil) {
		return nil
	}
	return find_matches(mark, offset, .End, nil)
}

@(export)
rz_mark_get :: proc "c" (mark: ^Mark, name: cstring) -> ^Mark_Item {
	if !util.precondition(mark != nil) {
		return nil
	}
	return (^Mark_Item)(util.ht_sp_find(mark.by_name, name, nil))
}

// Returns the borrowed list of the marks which start at the offset, or nil.
@(export)
rz_mark_get_list :: proc "c" (mark: ^Mark, offset: u64) -> ^util.List {
	marks := marks_starting_at(mark, offset)
	return marks.marks if marks != nil else nil
}

// Moves the mark with this name after filtering it, or creates one. Returns the
// mark, which is still owned by the container, or nil if nothing is left of the
// name.
@(export)
rz_mark_set :: proc "c" (mark: ^Mark, name: cstring, from, to: u64) -> ^Mark_Item {
	if !util.precondition(mark != nil && !is_empty(name)) {
		return nil
	}
	filtered := filter_name(name)
	if filtered == nil {
		return nil
	}
	item := rz_mark_get(mark, filtered)
	util.free(rawptr(filtered))
	if item == nil {
		item = (^Mark_Item)(util.calloc(1, size_of(Mark_Item)))
		if item == nil {
			return nil
		}
	} else if item.from == from && item.to == to {
		return item
	} else {
		remove_from_offset(mark, item)
	}
	item.from = from
	item.to = to
	add_to_offset(mark, item)
	// A known mark keeps its names, because this fails. It can still enlarge the
	// table, on which the order of its marks depends.
	set_name(mark, item, name)
	return item
}

// The callback may unset the mark which it gets, but no other one. It returns
// false to stop.
@(export)
rz_mark_foreach :: proc "c" (mark: ^Mark, callback: Mark_Item_Callback, user: rawptr) {
	iterator := iterate(mark)
	for item in next_item(&iterator) {
		if !callback(item, user) {
			return
		}
	}
}

// Same as rz_mark_foreach() for the names that match the glob, which may be nil
// for all.
@(export)
rz_mark_foreach_regex :: proc "c" (mark: ^Mark, glob: cstring, callback: Mark_Item_Callback, user: rawptr) {
	iterator := iterate(mark)
	for item in next_item(&iterator) {
		if (glob == nil || util.rz_str_glob(item.name, glob)) && !callback(item, user) {
			return
		}
	}
}

// Frees the item.
@(export)
rz_mark_unset :: proc "c" (mark: ^Mark, item: ^Mark_Item) -> c.bool {
	if !util.precondition(mark != nil && item != nil) {
		return false
	}
	remove_from_offset(mark, item)
	util.ht_sp_delete(mark.by_name, item.name)
	return true
}

@(private = "file")
Unset_Request :: struct {
	mark:     ^Mark,
	offset:   u64,
	is_unset: bool,
}

@(private = "file")
unset_if_contained :: proc "c" (user: rawptr, name: cstring, value: rawptr) -> c.bool {
	request := (^Unset_Request)(user)
	item := (^Mark_Item)(value)
	if is_match(item, request.offset, .Contains) {
		rz_mark_unset(request.mark, item)
		request.is_unset = true
	}
	return true
}

// Unsets all marks which contain the offset. Returns false if there are none.
@(export)
rz_mark_unset_all_off :: proc "c" (mark: ^Mark, offset: u64) -> c.bool {
	if !util.precondition(mark != nil) {
		return false
	}
	request := Unset_Request {
		mark   = mark,
		offset = offset,
	}
	// The request is only used during the call.
	util.ht_sp_foreach(mark.by_name, unset_if_contained, rawptr(&request))
	return c.bool(request.is_unset)
}

// Returns the number of marks which were unset, or -1 on error. A glob of nil
// matches all.
@(export)
rz_mark_unset_glob :: proc "c" (mark: ^Mark, glob: cstring) -> c.int {
	if !util.precondition(mark != nil) {
		return -1
	}
	count: c.int
	iterator := iterate(mark)
	for item in next_item(&iterator) {
		if glob == nil || util.rz_str_glob(item.name, glob) {
			rz_mark_unset(mark, item)
			count += 1
		}
	}
	return count
}

@(export)
rz_mark_unset_all :: proc "c" (mark: ^Mark) {
	if !util.precondition(mark != nil) {
		return
	}
	util.ht_sp_free(mark.by_name)
	mark.by_name = new_name_table()
	util.rz_skiplist_purge(mark.by_offset)
}

// Returns the stored color. A color of nil or "" removes it.
@(export)
rz_mark_item_set_color :: proc "c" (item: ^Mark_Item, color: cstring) -> cstring {
	if !util.precondition(item != nil) {
		return nil
	}
	replace(&item.color, color)
	return item.color
}

// A comment of nil or "" removes it.
@(export)
rz_mark_item_set_comment :: proc "c" (item: ^Mark_Item, comment: cstring) {
	if !util.precondition(item != nil) {
		return
	}
	replace(&item.comment, comment)
}

// Also resets the real name. Returns 0 if the filtered name is used already or
// blank.
@(export)
rz_mark_rename :: proc "c" (mark: ^Mark, item: ^Mark_Item, name: cstring) -> c.int {
	if !util.precondition(mark != nil && item != nil && !is_empty(name)) {
		return 0
	}
	if item.name != nil && util.strcmp(item.name, name) == 0 {
		return 0
	}
	return c.int(set_name(mark, item, name))
}

// A real name of nil or "" removes it.
@(export)
rz_mark_item_set_realname :: proc "c" (item: ^Mark_Item, real_name: cstring) {
	if !util.precondition(item != nil) {
		return
	}
	if is_real_name_shared(item) {
		item.real_name = duplicate_unless_empty(real_name)
	} else {
		replace(&item.real_name, real_name)
	}
}

// Returns the number of marks whose name matches the glob, or -1 on error. A glob
// of nil matches all.
@(export)
rz_mark_count :: proc "c" (mark: ^Mark, glob: cstring) -> c.int {
	if !util.precondition(mark != nil) {
		return -1
	}
	count: c.int
	iterator := iterate(mark)
	for item in next_item(&iterator) {
		if glob == nil || util.rz_str_glob(item.name, glob) {
			count += 1
		}
	}
	return count
}
