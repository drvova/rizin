// SPDX-FileCopyrightText: 2016-2018 crowell
// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2016-2018 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

// Hash table with ut64 as key and ut64 as value. See ht.odin.
HtUU :: Hash_Table(u64, u64, No_Lengths)
HtUUKv :: Hash_Pair(u64, u64, No_Lengths)
HtUUOptions :: Hash_Options(u64, u64, No_Lengths)

@(private = "file")
State :: Hash_Iterator(u64, u64, No_Lengths)

@(export)
ht_uu_new :: proc "c" () -> ^HtUU {
	options: HtUUOptions
	return table_new(0, &options)
}

@(export)
ht_uu_new_opt :: proc "c" (options: ^HtUUOptions) -> ^HtUU {
	return table_new(0, options)
}

@(export)
ht_uu_new_opt_size :: proc "c" (options: ^HtUUOptions, size: u32) -> ^HtUU {
	return table_new(size, options)
}

@(export)
ht_uu_free :: proc "c" (table: ^HtUU) {
	table_free(table)
}

@(export)
ht_uu_clear :: proc "c" (table: ^HtUU) {
	table_clear(table)
}

@(export)
ht_uu_insert :: proc "c" (table: ^HtUU, key, value: u64) -> c.bool {
	return table_insert(table, key, value, false, nil) > .Existing
}

@(export)
ht_uu_insert_ex :: proc "c" (table: ^HtUU, key, value: u64, out: ^^HtUUKv) -> Hash_Result {
	return table_insert(table, key, value, false, out)
}

@(export)
ht_uu_update :: proc "c" (table: ^HtUU, key, value: u64) -> c.bool {
	return table_insert(table, key, value, true, nil) > .Existing
}

@(export)
ht_uu_update_ex :: proc "c" (table: ^HtUU, key, value: u64, out: ^^HtUUKv) -> Hash_Result {
	return table_insert(table, key, value, true, out)
}

@(export)
ht_uu_insert_kv :: proc "c" (table: ^HtUU, pair: ^HtUUKv, update: c.bool) -> c.bool {
	return table_insert_pair(table, pair, bool(update), nil) > .Existing
}

@(export)
ht_uu_insert_kv_ex :: proc "c" (table: ^HtUU, pair: ^HtUUKv, update: c.bool, out: ^^HtUUKv) -> Hash_Result {
	return table_insert_pair(table, pair, bool(update), out)
}

@(export)
ht_uu_update_key :: proc "c" (table: ^HtUU, old_key, new_key: u64) -> c.bool {
	return table_update_key(table, old_key, new_key)
}

@(export)
ht_uu_delete :: proc "c" (table: ^HtUU, key: u64) -> c.bool {
	return table_delete(table, key)
}

@(export)
ht_uu_find :: proc "c" (table: ^HtUU, key: u64, found: ^c.bool) -> u64 {
	return table_find(table, key, found)
}

@(export)
ht_uu_find_kv :: proc "c" (table: ^HtUU, key: u64, found: ^c.bool) -> ^HtUUKv {
	return table_find_pair(table, key, found)
}

@(export)
ht_uu_foreach :: proc "c" (table: ^HtUU, callback: proc "c" (user: rawptr, key: u64, value: u64) -> c.bool, user: rawptr) {
	table_foreach(table, callback, user)
}

@(export)
ht_uu_foreach_kv :: proc "c" (table: ^HtUU, callback: proc "c" (user: rawptr, pair: ^HtUUKv) -> c.bool, user: rawptr) -> c.bool {
	return table_foreach_pair(table, callback, user)
}

@(export)
ht_uu_size :: proc "c" (table: ^HtUU) -> u32 {
	return table_size(table)
}

@(export)
ht_uu_new_iter_mut_state :: proc "c" (table: ^HtUU) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_uu_free_iter_mut_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_uu_new_iter_state :: proc "c" (table: ^HtUU) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_uu_free_iter_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_uu_iter_next_mut :: proc "c" (iterator: ^Iterator) -> ^u64 {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_uu_iter_next :: proc "c" (iterator: ^Iterator) -> ^u64 {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_uu_iter_next_key :: proc "c" (iterator: ^Iterator) -> ^u64 {
	pair := table_iterator_next(iterator, State)
	return &pair.key if pair != nil else nil
}

@(export)
ht_uu_iter_next_kv :: proc "c" (iterator: ^Iterator) -> ^HtUUKv {
	return table_iterator_next(iterator, State)
}

@(export)
ht_uu_as_iter_mut :: proc "c" (table: ^HtUU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_uu_iter_next_mut), iterator)
}

@(export)
ht_uu_as_iter :: proc "c" (table: ^HtUU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_uu_iter_next), iterator)
}

@(export)
ht_uu_as_iter_keys :: proc "c" (table: ^HtUU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_uu_iter_next_key), iterator)
}

@(export)
ht_uu_as_iter_kv :: proc "c" (table: ^HtUU, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_uu_iter_next_kv), iterator)
}
