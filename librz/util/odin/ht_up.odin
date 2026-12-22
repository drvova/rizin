// SPDX-FileCopyrightText: 2016-2018 crowell
// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2016-2018 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2024 pelijah
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

// Hash table with ut64 as key and void* as value. See ht.odin.
HtUP :: Hash_Table(u64, rawptr, Value_Length)
HtUPKv :: Hash_Pair(u64, rawptr, Value_Length)
HtUPOptions :: Hash_Options(u64, rawptr, Value_Length)

@(private = "file")
State :: Hash_Iterator(u64, rawptr, Value_Length)

@(private = "file")
finalize_value :: proc "c" (pair: ^HtUPKv, user: rawptr) {
	if user != nil {
		(proc "c" (rawptr))(user)(pair.value)
	}
}

// Values are copied with duplicate and released with release if they are not nil.
@(export)
ht_up_new :: proc "c" (duplicate: proc "c" (rawptr) -> rawptr, release: proc "c" (rawptr)) -> ^HtUP {
	return ht_up_new_size(0, duplicate, release)
}

@(export)
ht_up_new_size :: proc "c" (size: u32, duplicate: proc "c" (rawptr) -> rawptr, release: proc "c" (rawptr)) -> ^HtUP {
	options := HtUPOptions {
		duplicate_value = duplicate,
		finalize        = finalize_value,
		finalize_user   = rawptr(release),
	}
	return table_new(size, &options)
}

@(export)
ht_up_new_opt :: proc "c" (options: ^HtUPOptions) -> ^HtUP {
	return table_new(0, options)
}

@(export)
ht_up_new_opt_size :: proc "c" (options: ^HtUPOptions, size: u32) -> ^HtUP {
	return table_new(size, options)
}

@(export)
ht_up_free :: proc "c" (table: ^HtUP) {
	table_free(table)
}

@(export)
ht_up_clear :: proc "c" (table: ^HtUP) {
	table_clear(table)
}

@(export)
ht_up_insert :: proc "c" (table: ^HtUP, key: u64, value: rawptr) -> c.bool {
	return table_insert(table, key, value, false, nil) > .Existing
}

@(export)
ht_up_insert_ex :: proc "c" (table: ^HtUP, key: u64, value: rawptr, out: ^^HtUPKv) -> Hash_Result {
	return table_insert(table, key, value, false, out)
}

@(export)
ht_up_update :: proc "c" (table: ^HtUP, key: u64, value: rawptr) -> c.bool {
	return table_insert(table, key, value, true, nil) > .Existing
}

@(export)
ht_up_update_ex :: proc "c" (table: ^HtUP, key: u64, value: rawptr, out: ^^HtUPKv) -> Hash_Result {
	return table_insert(table, key, value, true, out)
}

@(export)
ht_up_insert_kv :: proc "c" (table: ^HtUP, pair: ^HtUPKv, update: c.bool) -> c.bool {
	return table_insert_pair(table, pair, bool(update), nil) > .Existing
}

@(export)
ht_up_insert_kv_ex :: proc "c" (table: ^HtUP, pair: ^HtUPKv, update: c.bool, out: ^^HtUPKv) -> Hash_Result {
	return table_insert_pair(table, pair, bool(update), out)
}

@(export)
ht_up_update_key :: proc "c" (table: ^HtUP, old_key, new_key: u64) -> c.bool {
	return table_update_key(table, old_key, new_key)
}

@(export)
ht_up_delete :: proc "c" (table: ^HtUP, key: u64) -> c.bool {
	return table_delete(table, key)
}

@(export)
ht_up_find :: proc "c" (table: ^HtUP, key: u64, found: ^c.bool) -> rawptr {
	return table_find(table, key, found)
}

@(export)
ht_up_find_kv :: proc "c" (table: ^HtUP, key: u64, found: ^c.bool) -> ^HtUPKv {
	return table_find_pair(table, key, found)
}

@(export)
ht_up_foreach :: proc "c" (table: ^HtUP, callback: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool, user: rawptr) {
	table_foreach(table, callback, user)
}

@(export)
ht_up_foreach_kv :: proc "c" (table: ^HtUP, callback: proc "c" (user: rawptr, pair: ^HtUPKv) -> c.bool, user: rawptr) -> c.bool {
	return table_foreach_pair(table, callback, user)
}

@(export)
ht_up_size :: proc "c" (table: ^HtUP) -> u32 {
	return table_size(table)
}

@(export)
ht_up_new_iter_mut_state :: proc "c" (table: ^HtUP) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_up_free_iter_mut_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_up_new_iter_state :: proc "c" (table: ^HtUP) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_up_free_iter_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_up_iter_next_mut :: proc "c" (iterator: ^Iterator) -> ^rawptr {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_up_iter_next :: proc "c" (iterator: ^Iterator) -> ^rawptr {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_up_iter_next_key :: proc "c" (iterator: ^Iterator) -> ^u64 {
	pair := table_iterator_next(iterator, State)
	return &pair.key if pair != nil else nil
}

@(export)
ht_up_iter_next_kv :: proc "c" (iterator: ^Iterator) -> ^HtUPKv {
	return table_iterator_next(iterator, State)
}

@(export)
ht_up_as_iter_mut :: proc "c" (table: ^HtUP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_up_iter_next_mut), iterator)
}

@(export)
ht_up_as_iter :: proc "c" (table: ^HtUP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_up_iter_next), iterator)
}

@(export)
ht_up_as_iter_keys :: proc "c" (table: ^HtUP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_up_iter_next_key), iterator)
}

@(export)
ht_up_as_iter_kv :: proc "c" (table: ^HtUP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_up_iter_next_kv), iterator)
}
