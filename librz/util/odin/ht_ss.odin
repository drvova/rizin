// SPDX-FileCopyrightText: 2024 pelijah
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

// Hash table with C-string as key and C-string as value. See ht.odin.
HtSS :: Hash_Table(cstring, cstring, Both_Lengths)
HtSSKv :: Hash_Pair(cstring, cstring, Both_Lengths)
HtSSOptions :: Hash_Options(cstring, cstring, Both_Lengths)

@(private = "file")
State :: Hash_Iterator(cstring, cstring, Both_Lengths)

@(private = "file")
finalize_value :: proc "c" (pair: ^HtSSKv, user: rawptr) {
	if user != nil {
		(proc "c" (cstring))(user)(pair.value)
	}
}

@(private = "file")
finalize_both :: proc "c" (pair: ^HtSSKv, user: rawptr) {
	free(rawptr(pair.key))
	finalize_value(pair, user)
}

@(export)
ht_ss_new :: proc "c" (key_ownership, value_ownership: String_Ownership) -> ^HtSS {
	options := HtSSOptions {
		compare         = strcmp,
		key_length      = string_length,
		value_length    = string_length,
		duplicate_key   = rz_str_dup if key_ownership == .Duplicate else nil,
		duplicate_value = rz_str_dup if value_ownership == .Duplicate else nil,
		finalize        = finalize_value if key_ownership == .Constant else finalize_both,
		finalize_user   = nil if value_ownership == .Constant else rawptr(free),
	}
	return table_new(0, &options)
}

@(export)
ht_ss_new_opt :: proc "c" (options: ^HtSSOptions) -> ^HtSS {
	return table_new(0, options)
}

@(export)
ht_ss_new_opt_size :: proc "c" (options: ^HtSSOptions, size: u32) -> ^HtSS {
	return table_new(size, options)
}

@(export)
ht_ss_free :: proc "c" (table: ^HtSS) {
	table_free(table)
}

@(export)
ht_ss_clear :: proc "c" (table: ^HtSS) {
	table_clear(table)
}

@(export)
ht_ss_insert :: proc "c" (table: ^HtSS, key, value: cstring) -> c.bool {
	return table_insert(table, key, value, false, nil) > .Existing
}

@(export)
ht_ss_insert_ex :: proc "c" (table: ^HtSS, key, value: cstring, out: ^^HtSSKv) -> Hash_Result {
	return table_insert(table, key, value, false, out)
}

@(export)
ht_ss_update :: proc "c" (table: ^HtSS, key, value: cstring) -> c.bool {
	return table_insert(table, key, value, true, nil) > .Existing
}

@(export)
ht_ss_update_ex :: proc "c" (table: ^HtSS, key, value: cstring, out: ^^HtSSKv) -> Hash_Result {
	return table_insert(table, key, value, true, out)
}

@(export)
ht_ss_insert_kv :: proc "c" (table: ^HtSS, pair: ^HtSSKv, update: c.bool) -> c.bool {
	return table_insert_pair(table, pair, bool(update), nil) > .Existing
}

@(export)
ht_ss_insert_kv_ex :: proc "c" (table: ^HtSS, pair: ^HtSSKv, update: c.bool, out: ^^HtSSKv) -> Hash_Result {
	return table_insert_pair(table, pair, bool(update), out)
}

@(export)
ht_ss_update_key :: proc "c" (table: ^HtSS, old_key, new_key: cstring) -> c.bool {
	return table_update_key(table, old_key, new_key)
}

@(export)
ht_ss_delete :: proc "c" (table: ^HtSS, key: cstring) -> c.bool {
	return table_delete(table, key)
}

@(export)
ht_ss_find :: proc "c" (table: ^HtSS, key: cstring, found: ^c.bool) -> cstring {
	return table_find(table, key, found)
}

@(export)
ht_ss_find_kv :: proc "c" (table: ^HtSS, key: cstring, found: ^c.bool) -> ^HtSSKv {
	return table_find_pair(table, key, found)
}

@(export)
ht_ss_foreach :: proc "c" (table: ^HtSS, callback: proc "c" (user: rawptr, key: cstring, value: cstring) -> c.bool, user: rawptr) {
	table_foreach(table, callback, user)
}

@(export)
ht_ss_foreach_kv :: proc "c" (table: ^HtSS, callback: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool, user: rawptr) -> c.bool {
	return table_foreach_pair(table, callback, user)
}

@(export)
ht_ss_size :: proc "c" (table: ^HtSS) -> u32 {
	return table_size(table)
}

@(export)
ht_ss_new_iter_mut_state :: proc "c" (table: ^HtSS) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_ss_free_iter_mut_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_ss_new_iter_state :: proc "c" (table: ^HtSS) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_ss_free_iter_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_ss_iter_next_mut :: proc "c" (iterator: ^Iterator) -> ^cstring {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_ss_iter_next :: proc "c" (iterator: ^Iterator) -> ^cstring {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_ss_iter_next_key :: proc "c" (iterator: ^Iterator) -> ^cstring {
	pair := table_iterator_next(iterator, State)
	return &pair.key if pair != nil else nil
}

@(export)
ht_ss_iter_next_kv :: proc "c" (iterator: ^Iterator) -> ^HtSSKv {
	return table_iterator_next(iterator, State)
}

@(export)
ht_ss_as_iter_mut :: proc "c" (table: ^HtSS, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_ss_iter_next_mut), iterator)
}

@(export)
ht_ss_as_iter :: proc "c" (table: ^HtSS, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_ss_iter_next), iterator)
}

@(export)
ht_ss_as_iter_keys :: proc "c" (table: ^HtSS, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_ss_iter_next_key), iterator)
}

@(export)
ht_ss_as_iter_kv :: proc "c" (table: ^HtSS, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_ss_iter_next_kv), iterator)
}
