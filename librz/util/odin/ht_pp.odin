// SPDX-FileCopyrightText: 2016-2018 crowell
// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2016-2018 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "core:c"

// Hash table with void* as key and void* as value. See ht.odin.
HtPP :: Hash_Table(rawptr, rawptr, Both_Lengths)
HtPPKv :: Hash_Pair(rawptr, rawptr, Both_Lengths)
HtPPOptions :: Hash_Options(rawptr, rawptr, Both_Lengths)

@(private = "file")
State :: Hash_Iterator(rawptr, rawptr, Both_Lengths)

@(export)
ht_pp_new_opt :: proc "c" (options: ^HtPPOptions) -> ^HtPP {
	return table_new(0, options)
}

@(export)
ht_pp_new_opt_size :: proc "c" (options: ^HtPPOptions, size: u32) -> ^HtPP {
	return table_new(size, options)
}

@(export)
ht_pp_free :: proc "c" (table: ^HtPP) {
	table_free(table)
}

@(export)
ht_pp_clear :: proc "c" (table: ^HtPP) {
	table_clear(table)
}

@(export)
ht_pp_insert :: proc "c" (table: ^HtPP, key, value: rawptr) -> c.bool {
	return table_insert(table, key, value, false, nil) > .Existing
}

@(export)
ht_pp_insert_ex :: proc "c" (table: ^HtPP, key, value: rawptr, out: ^^HtPPKv) -> Hash_Result {
	return table_insert(table, key, value, false, out)
}

@(export)
ht_pp_update :: proc "c" (table: ^HtPP, key, value: rawptr) -> c.bool {
	return table_insert(table, key, value, true, nil) > .Existing
}

@(export)
ht_pp_update_ex :: proc "c" (table: ^HtPP, key, value: rawptr, out: ^^HtPPKv) -> Hash_Result {
	return table_insert(table, key, value, true, out)
}

@(export)
ht_pp_insert_kv :: proc "c" (table: ^HtPP, pair: ^HtPPKv, update: c.bool) -> c.bool {
	return table_insert_pair(table, pair, bool(update), nil) > .Existing
}

@(export)
ht_pp_insert_kv_ex :: proc "c" (table: ^HtPP, pair: ^HtPPKv, update: c.bool, out: ^^HtPPKv) -> Hash_Result {
	return table_insert_pair(table, pair, bool(update), out)
}

@(export)
ht_pp_update_key :: proc "c" (table: ^HtPP, old_key, new_key: rawptr) -> c.bool {
	return table_update_key(table, old_key, new_key)
}

@(export)
ht_pp_delete :: proc "c" (table: ^HtPP, key: rawptr) -> c.bool {
	return table_delete(table, key)
}

@(export)
ht_pp_find :: proc "c" (table: ^HtPP, key: rawptr, found: ^c.bool) -> rawptr {
	return table_find(table, key, found)
}

@(export)
ht_pp_find_kv :: proc "c" (table: ^HtPP, key: rawptr, found: ^c.bool) -> ^HtPPKv {
	return table_find_pair(table, key, found)
}

@(export)
ht_pp_foreach :: proc "c" (table: ^HtPP, callback: proc "c" (user: rawptr, key: rawptr, value: rawptr) -> c.bool, user: rawptr) {
	table_foreach(table, callback, user)
}

@(export)
ht_pp_foreach_kv :: proc "c" (table: ^HtPP, callback: proc "c" (user: rawptr, pair: ^HtPPKv) -> c.bool, user: rawptr) -> c.bool {
	return table_foreach_pair(table, callback, user)
}

@(export)
ht_pp_size :: proc "c" (table: ^HtPP) -> u32 {
	return table_size(table)
}

@(export)
ht_pp_new_iter_mut_state :: proc "c" (table: ^HtPP) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_pp_free_iter_mut_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_pp_new_iter_state :: proc "c" (table: ^HtPP) -> ^State {
	return table_iterator_new(table)
}

@(export)
ht_pp_free_iter_state :: proc "c" (state: ^State) {
	free(state)
}

@(export)
ht_pp_iter_next_mut :: proc "c" (iterator: ^Iterator) -> ^rawptr {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_pp_iter_next :: proc "c" (iterator: ^Iterator) -> ^rawptr {
	pair := table_iterator_next(iterator, State)
	return &pair.value if pair != nil else nil
}

@(export)
ht_pp_iter_next_key :: proc "c" (iterator: ^Iterator) -> ^rawptr {
	pair := table_iterator_next(iterator, State)
	return &pair.key if pair != nil else nil
}

@(export)
ht_pp_iter_next_kv :: proc "c" (iterator: ^Iterator) -> ^HtPPKv {
	return table_iterator_next(iterator, State)
}

@(export)
ht_pp_as_iter_mut :: proc "c" (table: ^HtPP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_pp_iter_next_mut), iterator)
}

@(export)
ht_pp_as_iter :: proc "c" (table: ^HtPP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_pp_iter_next), iterator)
}

@(export)
ht_pp_as_iter_keys :: proc "c" (table: ^HtPP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_pp_iter_next_key), iterator)
}

@(export)
ht_pp_as_iter_kv :: proc "c" (table: ^HtPP, iterator: ^Iterator) -> c.bool {
	return table_iterator_init(table, Iterator_Next(ht_pp_iter_next_kv), iterator)
}
