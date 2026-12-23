// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_flag, exported through the C ABI declared in
// librz/include/rz_flag.h. See doc/odin.md for the porting rules.
package rz_flag

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Mirrors RzFlagItem. test_rz_flag_layout checks the C side of all layouts in
// this package.
Flag_Item :: struct {
	// Unique in the table of names, and filtered for the shell.
	name:      cstring,
	// May be the same pointer as name, or nil.
	realname:  cstring,
	demangled: c.bool,
	offset:    u64,
	size:      u64,
	space:     ^util.Space,
	color:     cstring,
	comment:   cstring,
	// An expression which gives the offset.
	alias:     cstring,
	refcount:  u8,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Flag_Item, demangled) == 16)
	#assert(offset_of(Flag_Item, offset) == 24)
	#assert(offset_of(Flag_Item, size) == 32)
	#assert(offset_of(Flag_Item, space) == 40)
	#assert(offset_of(Flag_Item, alias) == 64)
	#assert(offset_of(Flag_Item, refcount) == 72)
	#assert(size_of(Flag_Item) == 80)
}

// Mirrors RzFlagsAtOffset.
Flags_At_Offset :: struct {
	offset: u64,
	// Of ^Flag_Item, never empty while it is in the index.
	flags:  ^util.List,
}

#assert(offset_of(Flags_At_Offset, flags) == 8)

// Mirrors RzFlag.
Flag :: struct {
	spaces:    util.Spaces,
	realnames: c.bool,
	tags:      ^util.Sdb,
	num:       ^util.Num,
	// Index of Flags_At_Offset. The evaluation of an alias changes the offset of a
	// flag, but not its place in here.
	by_offset: ^util.Skip_List,
	// Flags by name and by real name. Each entry has a reference.
	by_name:   ^util.HtSP,
	// Of ^Zone, or nil if there was no zone yet.
	zones:     ^util.List,
}

#assert(offset_of(Flag, spaces) == 0)
#assert(offset_of(Flag, realnames) == 5 * size_of(rawptr))
#assert(offset_of(Flag, tags) == 6 * size_of(rawptr))
#assert(offset_of(Flag, by_offset) == 8 * size_of(rawptr))
#assert(offset_of(Flag, zones) == 10 * size_of(rawptr))
#assert(size_of(Flag) == 11 * size_of(rawptr))

// Returns false to stop the iteration.
Flag_Item_Callback :: proc "c" (item: ^Flag_Item, user: rawptr) -> c.bool

// Mirrors RzFlagBind.
Flag_Bind :: struct {
	init:             c.int,
	flag:             ^Flag,
	exist_at:         proc "c" (flag: ^Flag, prefix: cstring, prefix_length: u16, offset: u64) -> c.bool,
	get:              proc "c" (flag: ^Flag, name: cstring) -> ^Flag_Item,
	get_at:           proc "c" (flag: ^Flag, offset: u64, closest: c.bool) -> ^Flag_Item,
	get_at_by_spaces: proc "c" (flag: ^Flag, offset: u64, #c_vararg args: ..any) -> ^Flag_Item,
	get_list:         proc "c" (flag: ^Flag, offset: u64) -> ^util.List,
	set:              proc "c" (flag: ^Flag, name: cstring, offset: u64, size: u32) -> ^Flag_Item,
	unset:            proc "c" (flag: ^Flag, item: ^Flag_Item) -> c.bool,
	unset_name:       proc "c" (flag: ^Flag, name: cstring) -> c.bool,
	unset_offset:     proc "c" (flag: ^Flag, offset: u64) -> c.bool,
	set_space:        proc "c" (flag: ^Flag, name: cstring) -> ^util.Space,
	push_space:       proc "c" (flag: ^Flag, name: cstring) -> c.bool,
	pop_space:        proc "c" (flag: ^Flag) -> c.bool,
	rename:           proc "c" (flag: ^Flag, item: ^Flag_Item, name: cstring) -> c.int,
}

#assert(offset_of(Flag_Bind, flag) == size_of(rawptr))
#assert(offset_of(Flag_Bind, get_at_by_spaces) == 5 * size_of(rawptr))
#assert(offset_of(Flag_Bind, set_space) == 11 * size_of(rawptr))
#assert(size_of(Flag_Bind) == 15 * size_of(rawptr))

is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

@(export)
rz_flag_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(private = "file")
name_of_offset :: proc "c" (user: rawptr, offset: u64, ok: ^c.int) -> cstring {
	if ok != nil {
		ok^ = 0
	}
	flag := (^Flag)(user)
	if flag == nil {
		return nil
	}
	item := last_item(rz_flag_get_list(flag, offset))
	if item == nil {
		return nil
	}
	if ok != nil {
		ok^ = 1
	}
	return item.name
}

@(private = "file")
offset_of_name :: proc "c" (user: rawptr, name: cstring, ok: ^c.int) -> u64 {
	if ok != nil {
		ok^ = 0
	}
	item := (^Flag_Item)(util.ht_sp_find((^Flag)(user).by_name, name, nil))
	// An alias is not evaluated here, because it could refer to itself.
	if item == nil || item.alias != nil {
		return 0
	}
	if ok != nil {
		ok^ = 1
	}
	return item.offset
}

@(private = "file")
release_item :: proc "c" (item: rawptr) {
	rz_flag_item_free((^Flag_Item)(item))
}

@(private = "file")
release_offset :: proc "c" (entry: rawptr) {
	util.rz_list_free((^Flags_At_Offset)(entry).flags)
	util.free(entry)
}

@(private = "file")
compare_offsets :: proc "c" (a, b, user: rawptr) -> c.int {
	a, b := (^Flags_At_Offset)(a).offset, (^Flags_At_Offset)(b).offset
	return c.int(a > b) - c.int(a < b)
}

@(private = "file")
count_item :: proc "c" (item: ^Flag_Item, count: rawptr) -> c.bool {
	(^c.int)(count)^ += 1
	return true
}

@(private = "file")
clear_space :: proc "c" (item: ^Flag_Item, user: rawptr) -> c.bool {
	item.space = nil
	return true
}

@(private = "file")
on_count_space :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	flag := container_of((^util.Spaces)(event.user), Flag, "spaces")
	space_event := (^util.Space_Event)(data)
	rz_flag_foreach_space(flag, space_event.space, count_item, &space_event.result)
}

@(private = "file")
on_unset_space :: proc "c" (event: ^util.Event, type: c.int, user, data: rawptr) {
	flag := container_of((^util.Spaces)(event.user), Flag, "spaces")
	rz_flag_foreach_space(flag, (^util.Space_Event)(data).space, clear_space, nil)
}

init_names :: proc "contextless" (flag: ^Flag) {
	flag.by_name = util.ht_sp_new(.Duplicate, nil, release_item)
}

init_spaces :: proc "contextless" (flag: ^Flag) {
	util.rz_spaces_init(&flag.spaces, "fs")
	util.rz_event_hook(flag.spaces.event, c.int(util.Space_Event_Type.Count), on_count_space, nil)
	util.rz_event_hook(flag.spaces.event, c.int(util.Space_Event_Type.Unset), on_unset_space, nil)
}

@(export)
rz_flag_new :: proc "c" () -> ^Flag {
	flag := (^Flag)(util.calloc(1, size_of(Flag)))
	if flag == nil {
		return nil
	}
	flag.num = util.rz_num_new(offset_of_name, name_of_offset, flag)
	if flag.num == nil {
		util.free(flag)
		return nil
	}
	flag.tags = util.sdb_new0()
	init_names(flag)
	flag.by_offset = util.rz_skiplist_new(release_offset, compare_offsets)
	init_spaces(flag)
	return flag
}

@(export)
rz_flag_free :: proc "c" (flag: ^Flag) {
	if flag == nil {
		return
	}
	util.rz_skiplist_free(flag.by_offset)
	util.ht_sp_free(flag.by_name)
	util.sdb_free(flag.tags)
	util.rz_spaces_fini(&flag.spaces)
	util.rz_num_free(flag.num)
	util.rz_list_free(flag.zones)
	util.free(flag)
}

@(private = "file")
set_space :: proc "c" (flag: ^Flag, name: cstring) -> ^util.Space {
	return util.rz_spaces_set(&flag.spaces, name)
}

@(private = "file")
push_space :: proc "c" (flag: ^Flag, name: cstring) -> c.bool {
	return util.rz_spaces_push(&flag.spaces, name)
}

@(private = "file")
pop_space :: proc "c" (flag: ^Flag) -> c.bool {
	return util.rz_spaces_pop(&flag.spaces)
}

@(export)
rz_flag_bind :: proc "c" (flag: ^Flag, bind: ^Flag_Bind) {
	if !util.precondition(flag != nil && bind != nil) {
		return
	}
	bind^ = {
		init             = bind.init,
		flag             = flag,
		exist_at         = rz_flag_exist_at,
		get              = rz_flag_get,
		get_at           = rz_flag_get_at,
		get_at_by_spaces = rz_flag_get_by_spaces,
		get_list         = rz_flag_get_list,
		set              = rz_flag_set,
		unset            = rz_flag_unset,
		unset_name       = rz_flag_unset_name,
		unset_offset     = rz_flag_unset_off,
		set_space        = set_space,
		push_space       = push_space,
		pop_space        = pop_space,
		rename           = rz_flag_rename,
	}
}

// Iterates over the flags in the order of the index. The current flag may be
// removed or moved to another offset, but no other one.
Flag_Iterator :: struct {
	head:      ^util.Skip_Node,
	next_node: ^util.Skip_Node,
	next_item: ^util.List_Node,
}

iterate_flags :: #force_inline proc "contextless" (flag: ^Flag) -> Flag_Iterator {
	if flag.by_offset == nil {
		return {}
	}
	head := flag.by_offset.head
	return {head = head, next_node = head.forward[0]}
}

next_flag :: #force_inline proc "contextless" (iterator: ^Flag_Iterator) -> (item: ^Flag_Item, ok: bool) {
	for iterator.next_item == nil {
		node := iterator.next_node
		if node == iterator.head {
			return nil, false
		}
		iterator.next_node = node.forward[0]
		if entry := (^Flags_At_Offset)(node.data); entry != nil && entry.flags != nil {
			iterator.next_item = entry.flags.head
		}
	}
	node := iterator.next_item
	iterator.next_item = node.next
	return (^Flag_Item)(node.val), true
}

is_in_space :: #force_inline proc "contextless" (item: ^Flag_Item, space: ^util.Space) -> bool {
	return space == nil || item.space == space
}

@(export)
rz_flag_foreach :: proc "c" (flag: ^Flag, callback: Flag_Item_Callback, user: rawptr) {
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		if !callback(item, user) {
			return
		}
	}
}

// A negative length means that prefix ends with a NUL.
@(export)
rz_flag_foreach_prefix :: proc "c" (
	flag: ^Flag,
	prefix: cstring,
	prefix_length: c.int,
	callback: Flag_Item_Callback,
	user: rawptr,
) {
	length := util.strlen(prefix) if prefix_length < 0 else c.size_t(prefix_length)
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		if libc.strncmp(item.name, prefix, length) == 0 && !callback(item, user) {
			return
		}
	}
}

// Both from and to are included.
@(export)
rz_flag_foreach_range :: proc "c" (flag: ^Flag, from, to: u64, callback: Flag_Item_Callback, user: rawptr) {
	if !util.precondition(flag != nil) {
		return
	}
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		if item.offset >= from && item.offset <= to && !callback(item, user) {
			return
		}
	}
}

// All flags match if glob is nil.
@(export)
rz_flag_foreach_glob :: proc "c" (flag: ^Flag, glob: cstring, callback: Flag_Item_Callback, user: rawptr) {
	rz_flag_foreach_space_glob(flag, glob, nil, callback, user)
}

// All flags match if glob and space are nil.
@(export)
rz_flag_foreach_space_glob :: proc "c" (
	flag: ^Flag,
	glob: cstring,
	space: ^util.Space,
	callback: Flag_Item_Callback,
	user: rawptr,
) {
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		if is_in_space(item, space) && (glob == nil || util.rz_str_glob(item.name, glob)) && !callback(item, user) {
			return
		}
	}
}

@(export)
rz_flag_foreach_space :: proc "c" (flag: ^Flag, space: ^util.Space, callback: Flag_Item_Callback, user: rawptr) {
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		if is_in_space(item, space) && !callback(item, user) {
			return
		}
	}
}

@(export)
rz_flag_count :: proc "c" (flag: ^Flag, glob: cstring) -> c.int {
	if !util.precondition(flag != nil) {
		return -1
	}
	count: c.int
	rz_flag_foreach_glob(flag, glob, count_item, &count)
	return count
}
