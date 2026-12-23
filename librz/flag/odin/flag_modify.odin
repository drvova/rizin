// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_flag

import "core:c"
import util "rz:util/odin"

// Returns a filtered copy, which the caller releases with free().
@(private = "file")
filter_name :: proc "contextless" (name: cstring) -> cstring {
	filtered := ([^]u8)(util.rz_str_dup(name))
	if filtered != nil {
		util.rz_str_trim(filtered)
		util.rz_name_filter(filtered, 0, true)
	}
	return cstring(filtered)
}

@(private = "file")
remove_from_index :: proc "contextless" (flag: ^Flag, item: ^Flag_Item) {
	entry := find_offset(flag, item.offset)
	if entry == nil || !util.rz_list_delete_val(entry.flags, item) {
		// The offset of an alias may have changed.
		entry = nil
		head := flag.by_offset.head
		for node := head.forward[0]; node != head; node = node.forward[0] {
			candidate := (^Flags_At_Offset)(node.data)
			if util.rz_list_delete_val(candidate.flags, item) {
				entry = candidate
				break
			}
		}
	}
	if entry != nil && entry.flags.length == 0 {
		util.rz_skiplist_delete(flag.by_offset, entry)
	}
}

// Set the offset of an item which is not in the index and add it.
@(private = "file")
add_to_index :: proc "contextless" (flag: ^Flag, item: ^Flag_Item, offset: u64) {
	item.offset = offset
	entry := find_offset(flag, offset)
	if entry == nil {
		entry = (^Flags_At_Offset)(util.malloc(size_of(Flags_At_Offset)))
		if entry == nil {
			return
		}
		entry^ = {offset, util.rz_list_new()}
		if entry.flags == nil {
			util.free(entry)
			return
		}
		util.rz_skiplist_insert(flag.by_offset, entry)
	}
	util.rz_list_append(entry.flags, item)
}

// Returns false if there is already a flag with the filtered name.
@(private = "file")
change_name :: proc "contextless" (flag: ^Flag, item: ^Flag_Item, name: cstring) -> bool {
	filtered := filter_name(name)
	if filtered == nil {
		return false
	}
	changed: c.bool
	if item.name != nil {
		changed = util.ht_sp_update_key(flag.by_name, item.name, filtered)
	} else {
		changed = util.ht_sp_insert(flag.by_name, filtered, item)
	}
	if changed {
		take_name(flag, item, filtered)
	} else {
		util.free(rawptr(filtered))
	}
	return bool(changed)
}

// Create a flag in the current space, or move the one with this name there.
@(export)
rz_flag_set :: proc "c" (flag: ^Flag, name: cstring, offset: u64, size: u32) -> ^Flag_Item {
	if !util.precondition(flag != nil && !is_empty(name)) {
		return nil
	}
	filtered := filter_name(name)
	if filtered == nil {
		return nil
	}
	item := rz_flag_get(flag, filtered)
	util.free(rawptr(filtered))
	if item != nil && item.offset == offset {
		item.size = u64(size)
		return item
	}
	if item != nil {
		remove_from_index(flag, item)
	} else {
		item = (^Flag_Item)(util.calloc(1, size_of(Flag_Item)))
		if item == nil {
			return nil
		}
		item.refcount = 1
	}
	item.space = flag.spaces.current
	item.size = u64(size)
	add_to_index(flag, item, offset)
	change_name(flag, item, name)
	return item
}

// Same as rz_flag_set(), but does not move a flag. The result is nil on failure.
// Returns false if the name belongs to a flag with another offset or size.
@(private = "file")
try_set :: proc "contextless" (flag: ^Flag, name: cstring, offset: u64, size: u32) -> (item: ^Flag_Item, ok: bool) {
	filtered := filter_name(name)
	defer util.free(rawptr(filtered))
	if is_empty(filtered) {
		return nil, true
	}
	if existing := rz_flag_get(flag, filtered); existing != nil {
		if existing.offset != offset || existing.size != u64(size) {
			return nil, false
		}
		return existing, true
	}
	return rz_flag_set(flag, filtered, offset, size), true
}

// Suffixes which are tried after the one with the offset.
@(private = "file")
MAX_SUFFIX :: 1024

// Create a flag. If there is one with this name, but with another offset or size,
// a suffix with the offset or a number is added.
@(export)
rz_flag_set_next :: proc "c" (flag: ^Flag, name: cstring, offset: u64, size: u32) -> ^Flag_Item {
	if !util.precondition(flag != nil && name != nil) {
		return nil
	}
	filtered := filter_name(name)
	defer util.free(rawptr(filtered))
	if is_empty(filtered) {
		return nil
	}
	if item, ok := try_set(flag, filtered, offset, size); ok {
		return item
	}
	// A dot, 16 digits and a NUL.
	SUFFIX_SIZE :: 18
	length := util.strlen(filtered)
	buffer := ([^]u8)(util.malloc(length + SUFFIX_SIZE))
	if buffer == nil {
		return nil
	}
	defer util.free(buffer)
	copy(buffer[:length], string(filtered))
	util.snprintf(buffer[length:], SUFFIX_SIZE, ".%llx", c.ulonglong(offset))
	if item, ok := try_set(flag, cstring(buffer), offset, size); ok {
		return item
	}
	for i in c.int(0) ..< MAX_SUFFIX {
		util.snprintf(buffer[length:], SUFFIX_SIZE, ".%d", i)
		if item, ok := try_set(flag, cstring(buffer), offset, size); ok {
			return item
		}
	}
	return nil
}

// Same as rz_flag_set(), but returns nil if there is a flag of the current space
// at the offset.
@(export)
rz_flag_set_if_free :: proc "c" (flag: ^Flag, name: cstring, offset: u64, size: u32) -> ^Flag_Item {
	if !util.precondition(flag != nil && !is_empty(name)) {
		return nil
	}
	if rz_flag_get_at(flag, offset, false) != nil {
		return nil
	}
	return rz_flag_set(flag, name, offset, size)
}

// Returns whether the name was changed. It must not be used by another flag.
@(export)
rz_flag_rename :: proc "c" (flag: ^Flag, item: ^Flag_Item, name: cstring) -> c.int {
	if !util.precondition(flag != nil && item != nil && !is_empty(name)) {
		return 0
	}
	if item.name != nil && util.strcmp(item.name, name) == 0 {
		return 0
	}
	return c.int(change_name(flag, item, name))
}

@(private = "file")
remove_names :: proc "contextless" (flag: ^Flag, item: ^Flag_Item) {
	unregister_realname(flag, item)
	util.ht_sp_delete(flag.by_name, item.name)
}

// Remove and release the item.
@(export)
rz_flag_unset :: proc "c" (flag: ^Flag, item: ^Flag_Item) -> c.bool {
	if !util.precondition(flag != nil && item != nil) {
		return false
	}
	remove_from_index(flag, item)
	remove_names(flag, item)
	return true
}

// Remove the last flag which was set at the offset.
@(export)
rz_flag_unset_off :: proc "c" (flag: ^Flag, offset: u64) -> c.bool {
	if !util.precondition(flag != nil) {
		return false
	}
	item := rz_flag_get_i(flag, offset)
	return item != nil && rz_flag_unset(flag, item)
}

@(export)
rz_flag_unset_all_off :: proc "c" (flag: ^Flag, offset: u64) -> c.bool {
	if !util.precondition(flag != nil) {
		return false
	}
	entry := find_offset(flag, offset)
	if entry == nil {
		return false
	}
	is_unset := entry.flags.length != 0
	for entry.flags.length != 0 {
		remove_names(flag, (^Flag_Item)(util.rz_list_pop_head(entry.flags)))
	}
	util.rz_skiplist_delete(flag.by_offset, entry)
	return c.bool(is_unset)
}

// Remove the flags of the current space whose name matches. Returns their number,
// or -1 on failure.
@(export)
rz_flag_unset_glob :: proc "c" (flag: ^Flag, glob: cstring) -> c.int {
	if !util.precondition(flag != nil) {
		return -1
	}
	count: c.int
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		if util.rz_str_glob(item.name, glob) && is_in_space(item, flag.spaces.current) {
			rz_flag_unset(flag, item)
			count += 1
		}
	}
	return count
}

@(export)
rz_flag_unset_name :: proc "c" (flag: ^Flag, name: cstring) -> c.bool {
	if !util.precondition(flag != nil) {
		return false
	}
	item := (^Flag_Item)(util.ht_sp_find(flag.by_name, name, nil))
	return item != nil && rz_flag_unset(flag, item)
}

// Remove all flags and spaces. Tags and zones are kept.
@(export)
rz_flag_unset_all :: proc "c" (flag: ^Flag) {
	if !util.precondition(flag != nil) {
		return
	}
	util.ht_sp_free(flag.by_name)
	init_names(flag)
	util.rz_skiplist_purge(flag.by_offset)
	util.rz_spaces_fini(&flag.spaces)
	init_spaces(flag)
}

// Create the space if necessary and remove its flags. A reserved name stands for
// all spaces.
@(export)
rz_flag_unset_all_in_space :: proc "c" (flag: ^Flag, name: cstring) {
	util.rz_spaces_push(&flag.spaces, name)
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		if is_in_space(item, flag.spaces.current) {
			rz_flag_unset(flag, item)
		}
	}
	util.rz_spaces_pop(&flag.spaces)
}

@(private = "file")
save_backup :: proc "contextless" (flag: ^Flag, path: cstring) -> (saved: bool, ok: bool) {
	backup := util.sdb_new0()
	if backup == nil {
		return false, false
	}
	defer util.sdb_free(backup)
	rz_serialize_flag_save(backup, flag)
	return bool(util.sdb_text_save(backup, path, false)), true
}

// The spaces for the contents of object files.
@(private = "file", rodata)
object_spaces := [?]cstring {
	"classes",
	"imports",
	"relocs",
	"sections",
	"segments",
	"strings",
	"symbols",
	"globals",
	"maps",
}

// Remove the flags in object_spaces. If path is not nil, all flags are saved to this
// file before.
@(export)
rz_flag_reset_obj_flags :: proc "c" (flag: ^Flag, path: cstring) -> c.bool {
	if !util.precondition(flag != nil) {
		return false
	}
	if path != nil {
		saved, ok := save_backup(flag, path)
		if !ok {
			return false
		}
		if !saved {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Could not backup RzFlag before resetting flag space. Abort flag space reset.\n",
			)
			return false
		}
	}
	for name in object_spaces {
		rz_flag_unset_all_in_space(flag, name)
	}
	return true
}

// Move the flags in the range at from to the range at to, plus the offset of to in
// its range. The mask has the bits of an offset in its range. Returns the number
// of flags in the range, or -1 on failure.
@(export)
rz_flag_relocate :: proc "c" (flag: ^Flag, from, mask, to: u64) -> c.int {
	if !util.precondition(flag != nil) {
		return -1
	}
	// The iterator would visit flags again which are moved ahead.
	items := rz_flag_all_list(flag, false)
	if items == nil {
		return -1
	}
	defer util.rz_list_free(items)
	count: c.int
	for node := items.head; node != nil; node = node.next {
		item := (^Flag_Item)(node.val)
		if item.offset & ~mask != from & ~mask {
			continue
		}
		offset := (to & ~mask) + (item.offset & mask) + (to & mask)
		if offset != item.offset {
			remove_from_index(flag, item)
			add_to_index(flag, item, offset)
		}
		count += 1
	}
	return count
}

// Move the last flag which was set at the offset. Returns false if there is none.
@(export)
rz_flag_move :: proc "c" (flag: ^Flag, from, to: u64) -> c.bool {
	if !util.precondition(flag != nil) {
		return false
	}
	item := rz_flag_get_i(flag, from)
	if item == nil {
		return false
	}
	// rz_flag_set() only takes 32 bits of the size.
	size := item.size
	if moved := rz_flag_set(flag, item.name, to, u32(size)); moved != nil {
		moved.size = size
	}
	return true
}
