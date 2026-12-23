// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_flag

import util "rz:util/odin"

@(private = "file")
duplicate_or_nil :: proc "contextless" (text: cstring) -> cstring {
	return nil if is_empty(text) else util.rz_str_dup(text)
}

// Replace the string with a copy of value, which may be the current one, or with
// nil if it is empty.
@(private = "file")
replace :: proc "contextless" (field: ^cstring, value: cstring) {
	duplicate := duplicate_or_nil(value)
	util.free(rawptr(field^))
	field^ = duplicate
}

// Whether both names are the same pointer, and have to be released once.
@(private = "file")
shares_name :: #force_inline proc "contextless" (item: ^Flag_Item) -> bool {
	return rawptr(item.name) == rawptr(item.realname)
}

// Returns an independent item, except that it borrows the space.
@(export)
rz_flag_item_clone :: proc "c" (item: ^Flag_Item) -> ^Flag_Item {
	if !util.precondition(item != nil) {
		return nil
	}
	clone := (^Flag_Item)(util.calloc(1, size_of(Flag_Item)))
	if clone == nil {
		return nil
	}
	clone^ = {
		name      = duplicate_or_nil(item.name),
		realname  = duplicate_or_nil(item.realname),
		demangled = item.demangled,
		offset    = item.offset,
		size      = item.size,
		space     = item.space,
		color     = duplicate_or_nil(item.color),
		comment   = duplicate_or_nil(item.comment),
		alias     = duplicate_or_nil(item.alias),
		refcount  = 1,
	}
	return clone
}

// Returns the item, whose new reference is released with rz_flag_item_free().
@(export)
rz_flag_item_add_ref :: proc "c" (item: ^Flag_Item) -> ^Flag_Item {
	if !util.precondition(item != nil && item.refcount < max(u8)) {
		return nil
	}
	item.refcount += 1
	return item
}

@(export)
rz_flag_item_free :: proc "c" (item: ^Flag_Item) {
	if item == nil || !util.precondition(item.refcount > 0) {
		return
	}
	item.refcount -= 1
	if item.refcount > 0 {
		return
	}
	util.free(rawptr(item.color))
	util.free(rawptr(item.comment))
	util.free(rawptr(item.alias))
	if !shares_name(item) {
		util.free(rawptr(item.name))
	}
	util.free(rawptr(item.realname))
	util.free(item)
}

@(export)
rz_flag_item_set_alias :: proc "c" (item: ^Flag_Item, alias: cstring) {
	if util.precondition(item != nil) {
		replace(&item.alias, alias)
	}
}

@(export)
rz_flag_item_set_comment :: proc "c" (item: ^Flag_Item, comment: cstring) {
	if util.precondition(item != nil) {
		replace(&item.comment, comment)
	}
}

@(export)
rz_flag_item_set_color :: proc "c" (item: ^Flag_Item, color: cstring) -> cstring {
	if !util.precondition(item != nil) {
		return nil
	}
	replace(&item.color, color)
	return item.color
}

// Remove the real name from the table of names, unless it is the name of the item
// or the entry belongs to another flag. flag may be nil.
unregister_realname :: proc "contextless" (flag: ^Flag, item: ^Flag_Item) {
	if flag == nil || item.realname == nil || util.strcmp(item.name, item.realname) == 0 {
		return
	}
	if util.ht_sp_find(flag.by_name, item.realname, nil) == item {
		util.ht_sp_delete(flag.by_name, item.realname)
	}
}

// flag may be nil if realname is empty.
@(export)
rz_flag_item_set_realname :: proc "c" (flag: ^Flag, item: ^Flag_Item, realname: cstring) {
	if !util.precondition(item != nil) {
		return
	}
	duplicate := duplicate_or_nil(realname)
	if item.realname != nil {
		unregister_realname(flag, item)
		if !shares_name(item) {
			util.free(rawptr(item.realname))
		}
	}
	item.realname = duplicate
	if duplicate == nil || util.strcmp(item.name, duplicate) == 0 {
		return
	}
	reference := rz_flag_item_add_ref(item)
	if !util.ht_sp_insert(flag.by_name, duplicate, reference) {
		rz_flag_item_free(reference)
	}
}

// Set the name to a string which the item owns then. It becomes the real name, too.
take_name :: proc "contextless" (flag: ^Flag, item: ^Flag_Item, name: cstring) {
	if shares_name(item) {
		util.free(rawptr(item.name))
	} else {
		util.free(rawptr(item.name))
		item.name = name
		unregister_realname(flag, item)
		util.free(rawptr(item.realname))
	}
	item.name = name
	item.realname = name
}
