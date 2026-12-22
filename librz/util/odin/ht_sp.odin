// SPDX-FileCopyrightText: 2024 pelijah
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

// Hash table with C-string as key and void* as value. See ht.odin.
HtSP :: Hash_Table(cstring, rawptr, Both_Lengths)
HtSPKv :: Hash_Pair(cstring, rawptr, Both_Lengths)
HtSPOptions :: Hash_Options(cstring, rawptr, Both_Lengths)

@(private = "file")
State :: Hash_Iterator(cstring, rawptr, Both_Lengths)

@(private = "file")
finalize_value :: proc "c" (pair: ^HtSPKv, user: rawptr) {
	if user != nil {
		(proc "c" (rawptr))(user)(pair.value)
	}
}

@(private = "file")
finalize_both :: proc "c" (pair: ^HtSPKv, user: rawptr) {
	free(rawptr(pair.key))
	finalize_value(pair, user)
}

@(export)
ht_sp_new :: proc "c" (
	key_ownership: String_Ownership,
	duplicate: proc "c" (rawptr) -> rawptr,
	release: proc "c" (rawptr),
) -> ^HtSP {
	options := HtSPOptions {
		compare         = strcmp,
		key_length      = string_length,
		duplicate_key   = rz_str_dup if key_ownership == .Duplicate else nil,
		duplicate_value = duplicate,
		finalize        = finalize_value if key_ownership == .Constant else finalize_both,
		finalize_user   = rawptr(release),
	}
	return table_new(0, &options)
}

@(export)
ht_sp_new_opt :: proc "c" (options: ^HtSPOptions) -> ^HtSP {
	return table_new(0, options)
}

@(export)
ht_sp_new_opt_size :: proc "c" (options: ^HtSPOptions, size: u32) -> ^HtSP {
	return table_new(size, options)
}

@(export)
ht_sp_free :: proc "c" (table: ^HtSP) {
	table_free(table)
}

@(export)
ht_sp_clear :: proc "c" (table: ^HtSP) {
	table_clear(table)
}

@(export)
ht_sp_insert :: proc "c" (table: ^HtSP, key: cstring, value: rawptr) -> c.bool {
	return table_insert(table, key, value, false, nil) > .Existing
}

@(export)
ht_sp_insert_ex :: proc "c" (table: ^HtSP, key: cstring, value: rawptr, out: ^^HtSPKv) -> Hash_Result {
	return table_insert(table, key, value, false, out)
}

@(export)
ht_sp_update :: proc "c" (table: ^HtSP, key: cstring, value: rawptr) -> c.bool {
	return table_insert(table, key, value, true, nil) > .Existing
}

@(export)
ht_sp_update_ex :: proc "c" (table: ^HtSP, key: cstring, value: rawptr, out: ^^HtSPKv) -> Hash_Result {
	return table_insert(table, key, value, true, out)
}

@(export)
ht_sp_insert_kv :: proc "c" (table: ^HtSP, pair: ^HtSPKv, update: c.bool) -> c.bool {
	return table_insert_pair(table, pair, bool(update), nil) > .Existing
}

@(export)
ht_sp_insert_kv_ex :: proc "c" (table: ^HtSP, pair: ^HtSPKv, update: c.bool, out: ^^HtSPKv) -> Hash_Result {
	return table_insert_pair(table, pair, bool(update), out)
}

@(export)
ht_sp_update_key :: proc "c" (table: ^HtSP, old_key, new_key: cstring) -> c.bool {
	return table_update_key(table, old_key, new_key)
}

@(export)
ht_sp_delete :: proc "c" (table: ^HtSP, key: cstring) -> c.bool {
	return table_delete(table, key)
}

@(export)
ht_sp_find :: proc "c" (table: ^HtSP, key: cstring, found: ^c.bool) -> rawptr {
	return table_find(table, key, found)
}

@(export)
ht_sp_find_kv :: proc "c" (table: ^HtSP, key: cstring, found: ^c.bool) -> ^HtSPKv {
	return table_find_pair(table, key, found)
}

@(export)
ht_sp_foreach :: proc "c" (table: ^HtSP, callback: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool, user: rawptr) {
	table_foreach(table, callback, user)
}

@(export)
ht_sp_foreach_kv :: proc "c" (table: ^HtSP, callback: proc "c" (user: rawptr, pair: ^HtSPKv) -> c.bool, user: rawptr) -> c.bool {
	return table_foreach_pair(table, callback, user)
}

@(export)
ht_sp_size :: proc "c" (table: ^HtSP) -> u32 {
	return table_size(table)
}

@(export)
ht_sp_new_iter_mut_state :: proc "c" (table: ^HtSP) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_sp_free_iter_mut_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_sp_new_iter_state :: proc "c" (table: ^HtSP) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_sp_free_iter_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_sp_iter_next_mut :: proc "c" (iterator: ^Iterator) -> ^rawptr {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_sp_iter_next :: proc "c" (iterator: ^Iterator) -> ^rawptr {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_sp_iter_next_key :: proc "c" (iterator: ^Iterator) -> ^cstring {
	pair := table_iterator_next(iterator, State)
	return &pair.key if pair != nil else nil
}

@(export)
ht_sp_iter_next_kv :: proc "c" (iterator: ^Iterator) -> ^HtSPKv {
	return table_iterator_next(iterator, State)
}

@(export)
ht_sp_as_iter_mut :: proc "c" (table: ^HtSP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_sp_iter_next_mut), iterator)
}

@(export)
ht_sp_as_iter :: proc "c" (table: ^HtSP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_sp_iter_next), iterator)
}

@(export)
ht_sp_as_iter_keys :: proc "c" (table: ^HtSP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_sp_iter_next_key), iterator)
}

@(export)
ht_sp_as_iter_kv :: proc "c" (table: ^HtSP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_sp_iter_next_kv), iterator)
}
