// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_flag

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Returns the entry with the highest offset which is not above this one, or nil.
// Same as rz_skiplist_get_leq(), but without calls for the comparison, because
// lookups by offset are frequent.
@(private = "file")
offset_at_or_below :: #force_inline proc "contextless" (flag: ^Flag, offset: u64) -> ^Flags_At_Offset {
	list := flag.by_offset
	node := list.head
	for level := list.level; level >= 0; level -= 1 {
		for {
			next := node.forward[level]
			if next == list.head || (^Flags_At_Offset)(next.data).offset > offset {
				break
			}
			node = next
		}
	}
	// The head has no data.
	return (^Flags_At_Offset)(node.data)
}

find_offset :: #force_inline proc "contextless" (flag: ^Flag, offset: u64) -> ^Flags_At_Offset {
	entry := offset_at_or_below(flag, offset)
	return entry if entry != nil && entry.offset == offset else nil
}

last_item :: #force_inline proc "contextless" (list: ^util.List) -> ^Flag_Item {
	return (^Flag_Item)(list.tail.val) if list != nil && list.tail != nil else nil
}

// Returns the item after updating its offset if it is an alias.
@(private = "file")
evaluate :: #force_inline proc "contextless" (flag: ^Flag, item: ^Flag_Item) -> ^Flag_Item {
	if item.alias != nil {
		item.offset = util.rz_num_math_ut64(flag.num, item.alias)
	}
	return item
}

// Returns the list which the index owns, or nil if there is no flag.
@(export)
rz_flag_get_list :: proc "c" (flag: ^Flag, offset: u64) -> ^util.List {
	if !util.precondition(flag != nil) {
		return nil
	}
	entry := find_offset(flag, offset)
	return entry.flags if entry != nil else nil
}

// Whether a flag at the offset has a name with the prefix.
@(export)
rz_flag_exist_at :: proc "c" (flag: ^Flag, prefix: cstring, prefix_length: u16, offset: u64) -> c.bool {
	if !util.precondition(flag != nil && prefix != nil) {
		return false
	}
	entry := find_offset(flag, offset)
	if entry == nil {
		return false
	}
	for node := entry.flags.head; node != nil; node = node.next {
		name := (^Flag_Item)(node.val).name
		if name != nil && libc.strncmp(name, prefix, c.size_t(prefix_length)) == 0 {
			return true
		}
	}
	return false
}

// Finds a flag by its name or its real name.
@(export)
rz_flag_get :: proc "c" (flag: ^Flag, name: cstring) -> ^Flag_Item {
	if !util.precondition(flag != nil) {
		return nil
	}
	item := (^Flag_Item)(util.ht_sp_find(flag.by_name, name, nil))
	return evaluate(flag, item) if item != nil else nil
}

// Returns the last flag which was set at the offset.
@(export)
rz_flag_get_i :: proc "c" (flag: ^Flag, offset: u64) -> ^Flag_Item {
	if !util.precondition(flag != nil) {
		return nil
	}
	item := last_item(rz_flag_get_list(flag, offset))
	return evaluate(flag, item) if item != nil else nil
}

// Returns the first flag in the space which comes first in spaces, or the first
// one of the list if there is none.
@(private = "file")
best_by_spaces :: proc "contextless" (list: ^util.List, spaces: []^util.Space) -> ^Flag_Item {
	best: ^Flag_Item
	left := spaces
	for node := list.head; node != nil; node = node.next {
		item := (^Flag_Item)(node.val)
		if best == nil {
			best = item
		}
		for space, priority in left {
			if item.space == space {
				best = item
				left = left[:priority]
				break
			}
		}
		if len(left) == 0 {
			break
		}
	}
	return best
}

// The spaces are names in the order of their priority, followed by nil. A single
// flag at the offset is returned in any case.
@(export)
rz_flag_get_by_spaces :: proc "c" (flag: ^Flag, offset: u64, #c_vararg args: ..any) -> ^Flag_Item {
	if !util.precondition(flag != nil) {
		return nil
	}
	list := rz_flag_get_list(flag, offset)
	if list == nil || list.length == 0 {
		return nil
	}
	if list.length == 1 {
		return evaluate(flag, last_item(list))
	}

	names: c.va_list
	intrinsics.c_va_start(&names, args)
	defer intrinsics.c_va_end(&names)
	copied: c.va_list
	intrinsics.c_va_copy(&copied, &names)
	count := 0
	for intrinsics.c_va_arg(&copied, cstring) != nil {
		count += 1
	}
	intrinsics.c_va_end(&copied)

	short: [16]^util.Space = ---
	spaces := short[:]
	heap: [^]^util.Space
	if count > len(short) {
		heap = ([^]^util.Space)(util.calloc(c.size_t(count), size_of(^util.Space)))
		if heap == nil {
			return nil
		}
		spaces = heap[:count]
	}
	defer util.free(heap)
	known := 0
	for _ in 0 ..< count {
		if space := util.rz_spaces_get(&flag.spaces, intrinsics.c_va_arg(&names, cstring)); space != nil {
			spaces[known] = space
			known += 1
		}
	}
	return evaluate(flag, best_by_spaces(list, spaces[:known]))
}

@(private = "file")
has_prefix :: #force_inline proc "contextless" (text: cstring, prefix: string) -> bool {
	// No NUL is needed, because the length is limited.
	return libc.strncmp(text, cstring(raw_data(prefix)), len(prefix)) == 0
}

@(private = "file")
is_generated :: proc "contextless" (item: ^Flag_Item) -> bool {
	return !is_empty(item.name) && has_prefix(item.name, "aav.")
}

// Returns the flag in the most descriptive space. Flags which are generated for
// values that look like an address are avoided if the last flag is another one.
@(export)
rz_flag_get_preferred_item :: proc "c" (flag: ^Flag, offset: u64) -> ^Flag_Item {
	if !util.precondition(flag != nil) {
		return nil
	}
	preferred := rz_flag_get_by_spaces(
		flag,
		offset,
		cstring("symbols"),
		cstring("imports"),
		cstring("relocs"),
		cstring("symbols.sections"),
		cstring("functions"),
		cstring("globals"),
		cstring("strings"),
		cstring("resources"),
		cstring("sections"),
		cstring("segments"),
		cstring(nil),
	)
	if preferred == nil || !is_generated(preferred) {
		return preferred
	}
	last := rz_flag_get_i(flag, offset)
	return last if last != nil && !is_generated(last) else preferred
}

@(private = "file")
is_function_name :: proc "contextless" (name: cstring) -> bool {
	return(
		has_prefix(name, "sym.") ||
		has_prefix(name, "method.") ||
		has_prefix(name, "func.") ||
		has_prefix(name, "fcn.0") \
	)
}

@(private = "file")
Space_Filter :: struct {
	// Any space if it is nil.
	single:   ^util.Space,
	// Of ^util.Space. Replaces single if it is not nil.
	multiple: ^util.List,
}

@(private = "file")
accepts :: #force_inline proc "contextless" (filter: Space_Filter, item: ^Flag_Item) -> bool {
	if filter.multiple == nil {
		return is_in_space(item, filter.single)
	}
	for node := filter.multiple.head; node != nil; node = node.next {
		if node.val == item.space {
			return true
		}
	}
	return false
}

// Returns the flag at the offset, where the ones of functions are avoided, or
// optionally the first one at the closest offset below which has any.
@(private = "file")
find_at :: #force_inline proc "contextless" (flag: ^Flag, offset: u64, closest: bool, filter: Space_Filter) -> ^Flag_Item {
	entry := offset_at_or_below(flag, offset)
	if entry == nil {
		return nil
	}
	if entry.offset == offset {
		found: ^Flag_Item
		for node := entry.flags.head; node != nil; node = node.next {
			item := (^Flag_Item)(node.val)
			if accepts(filter, item) && (found == nil || is_function_name(found.name)) {
				found = item
			}
		}
		if found != nil {
			return evaluate(flag, found)
		}
	}
	for closest && entry != nil {
		for node := entry.flags.head; node != nil; node = node.next {
			item := (^Flag_Item)(node.val)
			if accepts(filter, item) {
				return evaluate(flag, item)
			}
		}
		if entry.offset == 0 {
			break
		}
		entry = offset_at_or_below(flag, entry.offset - 1)
	}
	return nil
}

// Only finds flags in the current space.
@(export)
rz_flag_get_at :: proc "c" (flag: ^Flag, offset: u64, closest: c.bool) -> ^Flag_Item {
	if !util.precondition(flag != nil) {
		return nil
	}
	return find_at(flag, offset, bool(closest), {single = flag.spaces.current})
}

// Same as rz_flag_get_at(), but for spaces whose names are the last arguments,
// followed by nil.
@(export)
rz_flag_get_at_by_spaces :: proc "c" (flag: ^Flag, closest: c.bool, offset: u64, #c_vararg args: ..any) -> ^Flag_Item {
	if !util.precondition(flag != nil) {
		return nil
	}
	spaces := util.rz_list_new()
	if spaces == nil {
		return nil
	}
	defer util.rz_list_free(spaces)
	names: c.va_list
	intrinsics.c_va_start(&names, args)
	defer intrinsics.c_va_end(&names)
	for {
		name := intrinsics.c_va_arg(&names, cstring)
		if name == nil {
			break
		}
		if space := util.rz_spaces_get(&flag.spaces, name); space != nil {
			util.rz_list_append(spaces, space)
		}
	}
	return find_at(flag, offset, bool(closest), {multiple = spaces})
}

// Returns a new list which borrows the flags, optionally only of the current space.
@(export)
rz_flag_all_list :: proc "c" (flag: ^Flag, by_space: c.bool) -> ^util.List {
	if !util.precondition(flag != nil) {
		return nil
	}
	list := util.rz_list_new()
	if list == nil {
		return nil
	}
	space := flag.spaces.current if by_space else nil
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		if is_in_space(item, space) {
			util.rz_list_append(list, item)
		}
	}
	return list
}

// Returns the real names of the flags at the offset, separated by commas. The
// caller releases them with free().
@(export)
rz_flag_get_liststr :: proc "c" (flag: ^Flag, offset: u64) -> [^]u8 {
	if !util.precondition(flag != nil) {
		return nil
	}
	list := rz_flag_get_list(flag, offset)
	if list == nil {
		return nil
	}
	names: [^]u8
	for node := list.head; node != nil; node = node.next {
		item := (^Flag_Item)(node.val)
		if node != list.head {
			names = util.rz_str_append(names, ",")
		}
		names = util.rz_str_append(names, item.realname if item.realname != nil else item.name)
	}
	return names
}
