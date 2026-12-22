// SPDX-FileCopyrightText: 2016-2018 crowell
// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2016-2018 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

// Hash table with void* as key and ut64 as value. See ht.odin.
HtPU :: Hash_Table(rawptr, u64, Key_Length)
HtPUKv :: Hash_Pair(rawptr, u64, Key_Length)
HtPUOptions :: Hash_Options(rawptr, u64, Key_Length)

@(private = "file")
State :: Hash_Iterator(rawptr, u64, Key_Length)

@(export)
ht_pu_new_opt :: proc "c" (options: ^HtPUOptions) -> ^HtPU {
	return table_new(0, options)
}

@(export)
ht_pu_new_opt_size :: proc "c" (options: ^HtPUOptions, size: u32) -> ^HtPU {
	return table_new(size, options)
}

@(export)
ht_pu_free :: proc "c" (table: ^HtPU) {
	table_free(table)
}

@(export)
ht_pu_clear :: proc "c" (table: ^HtPU) {
	table_clear(table)
}

@(export)
ht_pu_insert :: proc "c" (table: ^HtPU, key: rawptr, value: u64) -> c.bool {
	return table_insert(table, key, value, false, nil) > .Existing
}

@(export)
ht_pu_insert_ex :: proc "c" (table: ^HtPU, key: rawptr, value: u64, out: ^^HtPUKv) -> Hash_Result {
	return table_insert(table, key, value, false, out)
}

@(export)
ht_pu_update :: proc "c" (table: ^HtPU, key: rawptr, value: u64) -> c.bool {
	return table_insert(table, key, value, true, nil) > .Existing
}

@(export)
ht_pu_update_ex :: proc "c" (table: ^HtPU, key: rawptr, value: u64, out: ^^HtPUKv) -> Hash_Result {
	return table_insert(table, key, value, true, out)
}

@(export)
ht_pu_insert_kv :: proc "c" (table: ^HtPU, pair: ^HtPUKv, update: c.bool) -> c.bool {
	return table_insert_pair(table, pair, bool(update), nil) > .Existing
}

@(export)
ht_pu_insert_kv_ex :: proc "c" (table: ^HtPU, pair: ^HtPUKv, update: c.bool, out: ^^HtPUKv) -> Hash_Result {
	return table_insert_pair(table, pair, bool(update), out)
}

@(export)
ht_pu_update_key :: proc "c" (table: ^HtPU, old_key, new_key: rawptr) -> c.bool {
	return table_update_key(table, old_key, new_key)
}

@(export)
ht_pu_delete :: proc "c" (table: ^HtPU, key: rawptr) -> c.bool {
	return table_delete(table, key)
}

@(export)
ht_pu_find :: proc "c" (table: ^HtPU, key: rawptr, found: ^c.bool) -> u64 {
	return table_find(table, key, found)
}

@(export)
ht_pu_find_kv :: proc "c" (table: ^HtPU, key: rawptr, found: ^c.bool) -> ^HtPUKv {
	return table_find_pair(table, key, found)
}

@(export)
ht_pu_foreach :: proc "c" (table: ^HtPU, callback: proc "c" (user: rawptr, key: rawptr, value: u64) -> c.bool, user: rawptr) {
	table_foreach(table, callback, user)
}

@(export)
ht_pu_foreach_kv :: proc "c" (table: ^HtPU, callback: proc "c" (user: rawptr, pair: ^HtPUKv) -> c.bool, user: rawptr) -> c.bool {
	return table_foreach_pair(table, callback, user)
}

@(export)
ht_pu_size :: proc "c" (table: ^HtPU) -> u32 {
	return table_size(table)
}

@(export)
ht_pu_new_iter_mut_state :: proc "c" (table: ^HtPU) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_pu_free_iter_mut_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_pu_new_iter_state :: proc "c" (table: ^HtPU) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_pu_free_iter_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_pu_iter_next_mut :: proc "c" (iterator: ^Iterator) -> ^u64 {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_pu_iter_next :: proc "c" (iterator: ^Iterator) -> ^u64 {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_pu_iter_next_key :: proc "c" (iterator: ^Iterator) -> ^rawptr {
	pair := table_iterator_next(iterator, State)
	return &pair.key if pair != nil else nil
}

@(export)
ht_pu_iter_next_kv :: proc "c" (iterator: ^Iterator) -> ^HtPUKv {
	return table_iterator_next(iterator, State)
}

@(export)
ht_pu_as_iter_mut :: proc "c" (table: ^HtPU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_pu_iter_next_mut), iterator)
}

@(export)
ht_pu_as_iter :: proc "c" (table: ^HtPU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_pu_iter_next), iterator)
}

@(export)
ht_pu_as_iter_keys :: proc "c" (table: ^HtPU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_pu_iter_next_key), iterator)
}

@(export)
ht_pu_as_iter_kv :: proc "c" (table: ^HtPU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_pu_iter_next_kv), iterator)
}
