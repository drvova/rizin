// SPDX-FileCopyrightText: 2024 pelijah
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

// Hash table with C-string as key and ut64 as value. See ht.odin.
HtSU :: Hash_Table(cstring, u64, Key_Length)
HtSUKv :: Hash_Pair(cstring, u64, Key_Length)
HtSUOptions :: Hash_Options(cstring, u64, Key_Length)

@(private = "file")
State :: Hash_Iterator(cstring, u64, Key_Length)

@(private = "file")
finalize_key :: proc "c" (pair: ^HtSUKv, user: rawptr) {
	free(rawptr(pair.key))
}

@(export)
ht_su_new :: proc "c" (key_ownership: String_Ownership) -> ^HtSU {
	options := HtSUOptions {
		compare       = strcmp,
		key_length    = string_length,
		duplicate_key = rz_str_dup if key_ownership == .Duplicate else nil,
		finalize      = nil if key_ownership == .Constant else finalize_key,
	}
	return table_new(0, &options)
}

@(export)
ht_su_new_opt :: proc "c" (options: ^HtSUOptions) -> ^HtSU {
	return table_new(0, options)
}

@(export)
ht_su_new_opt_size :: proc "c" (options: ^HtSUOptions, size: u32) -> ^HtSU {
	return table_new(size, options)
}

@(export)
ht_su_free :: proc "c" (table: ^HtSU) {
	table_free(table)
}

@(export)
ht_su_clear :: proc "c" (table: ^HtSU) {
	table_clear(table)
}

@(export)
ht_su_insert :: proc "c" (table: ^HtSU, key: cstring, value: u64) -> c.bool {
	return table_insert(table, key, value, false, nil) > .Existing
}

@(export)
ht_su_insert_ex :: proc "c" (table: ^HtSU, key: cstring, value: u64, out: ^^HtSUKv) -> Hash_Result {
	return table_insert(table, key, value, false, out)
}

@(export)
ht_su_update :: proc "c" (table: ^HtSU, key: cstring, value: u64) -> c.bool {
	return table_insert(table, key, value, true, nil) > .Existing
}

@(export)
ht_su_update_ex :: proc "c" (table: ^HtSU, key: cstring, value: u64, out: ^^HtSUKv) -> Hash_Result {
	return table_insert(table, key, value, true, out)
}

@(export)
ht_su_insert_kv :: proc "c" (table: ^HtSU, pair: ^HtSUKv, update: c.bool) -> c.bool {
	return table_insert_pair(table, pair, bool(update), nil) > .Existing
}

@(export)
ht_su_insert_kv_ex :: proc "c" (table: ^HtSU, pair: ^HtSUKv, update: c.bool, out: ^^HtSUKv) -> Hash_Result {
	return table_insert_pair(table, pair, bool(update), out)
}

@(export)
ht_su_update_key :: proc "c" (table: ^HtSU, old_key, new_key: cstring) -> c.bool {
	return table_update_key(table, old_key, new_key)
}

@(export)
ht_su_delete :: proc "c" (table: ^HtSU, key: cstring) -> c.bool {
	return table_delete(table, key)
}

@(export)
ht_su_find :: proc "c" (table: ^HtSU, key: cstring, found: ^c.bool) -> u64 {
	return table_find(table, key, found)
}

@(export)
ht_su_find_kv :: proc "c" (table: ^HtSU, key: cstring, found: ^c.bool) -> ^HtSUKv {
	return table_find_pair(table, key, found)
}

@(export)
ht_su_foreach :: proc "c" (table: ^HtSU, callback: proc "c" (user: rawptr, key: cstring, value: u64) -> c.bool, user: rawptr) {
	table_foreach(table, callback, user)
}

@(export)
ht_su_foreach_kv :: proc "c" (table: ^HtSU, callback: proc "c" (user: rawptr, pair: ^HtSUKv) -> c.bool, user: rawptr) -> c.bool {
	return table_foreach_pair(table, callback, user)
}

@(export)
ht_su_size :: proc "c" (table: ^HtSU) -> u32 {
	return table_size(table)
}

@(export)
ht_su_new_iter_mut_state :: proc "c" (table: ^HtSU) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_su_free_iter_mut_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_su_new_iter_state :: proc "c" (table: ^HtSU) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_su_free_iter_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_su_iter_next_mut :: proc "c" (iterator: ^Iterator) -> ^u64 {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_su_iter_next :: proc "c" (iterator: ^Iterator) -> ^u64 {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_su_iter_next_key :: proc "c" (iterator: ^Iterator) -> ^cstring {
	pair := table_iterator_next(iterator, State)
	return &pair.key if pair != nil else nil
}

@(export)
ht_su_iter_next_kv :: proc "c" (iterator: ^Iterator) -> ^HtSUKv {
	return table_iterator_next(iterator, State)
}

@(export)
ht_su_as_iter_mut :: proc "c" (table: ^HtSU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_su_iter_next_mut), iterator)
}

@(export)
ht_su_as_iter :: proc "c" (table: ^HtSU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_su_iter_next), iterator)
}

@(export)
ht_su_as_iter_keys :: proc "c" (table: ^HtSU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_su_iter_next_key), iterator)
}

@(export)
ht_su_as_iter_kv :: proc "c" (table: ^HtSU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_su_iter_next_kv), iterator)
}
