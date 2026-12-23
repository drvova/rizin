// SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Hash tables which several threads can use. Each function is one operation of the
// table while holding its lock.
package rz_util

import "core:c"

// Owns the table, which is nil after it was moved. The operations of the table
// report that, because it must only be read while holding the lock. The lock is
// recursive, so callbacks can use the table. It is opaque in C.
Locked_Table :: struct($K, $V, $L: typeid) {
	table: ^Hash_Table(K, V, L),
	lock:  ^Thread_Lock,
}

Thread_HtPP :: Locked_Table(rawptr, rawptr, Both_Lengths)
Thread_HtUP :: Locked_Table(u64, rawptr, Value_Length)
Thread_HtUU :: Locked_Table(u64, u64, No_Lengths)
Thread_HtPU :: Locked_Table(rawptr, u64, Key_Length)
Thread_HtSP :: Locked_Table(cstring, rawptr, Both_Lengths)
Thread_HtSS :: Locked_Table(cstring, cstring, Both_Lengths)
Thread_HtSU :: Locked_Table(cstring, u64, Key_Length)

@(private = "file")
locked_new :: proc "contextless" (table: ^Hash_Table($K, $V, $L)) -> ^Locked_Table(K, V, L) {
	if !precondition(table != nil) {
		return nil
	}
	locked := (^Locked_Table(K, V, L))(malloc(size_of(Locked_Table(K, V, L))))
	if locked == nil {
		return nil
	}
	locked^ = {table, rz_th_lock_new(true)}
	if locked.lock == nil {
		free(locked)
		return nil
	}
	return locked
}

@(private = "file")
locked_free :: proc "contextless" (locked: ^Locked_Table($K, $V, $L)) {
	if locked != nil {
		table_free(locked.table)
		rz_th_lock_free(locked.lock)
		free(locked)
	}
}

@(private = "file")
locked_insert :: proc "contextless" (locked: ^Locked_Table($K, $V, $L), key: K, value: V, update: bool) -> bool {
	if !precondition(locked != nil) {
		return false
	}
	rz_th_lock_enter(locked.lock)
	defer rz_th_lock_leave(locked.lock)
	return table_insert(locked.table, key, value, update, nil) > .Existing
}

@(private = "file")
locked_delete :: proc "contextless" (locked: ^Locked_Table($K, $V, $L), key: K) -> bool {
	if !precondition(locked != nil) {
		return false
	}
	rz_th_lock_enter(locked.lock)
	defer rz_th_lock_leave(locked.lock)
	return table_delete(locked.table, key)
}

@(private = "file")
locked_find :: proc "contextless" (locked: ^Locked_Table($K, $V, $L), key: K, found: ^c.bool) -> V {
	// Not V{}, because cstring{} is an empty string instead of nil.
	value: V
	if !precondition(locked != nil) {
		return value
	}
	rz_th_lock_enter(locked.lock)
	value = table_find(locked.table, key, found)
	rz_th_lock_leave(locked.lock)
	return value
}

// The caller becomes the owner of the table. Returns nil if it was already moved.
@(private = "file")
locked_move :: proc "contextless" (locked: ^Locked_Table($K, $V, $L)) -> ^Hash_Table(K, V, L) {
	if !precondition(locked != nil) {
		return nil
	}
	rz_th_lock_enter(locked.lock)
	defer rz_th_lock_leave(locked.lock)
	table := locked.table
	locked.table = nil
	return table
}

@(private = "file")
locked_foreach :: proc "contextless" (
	locked: ^Locked_Table($K, $V, $L),
	callback: proc "c" (user: rawptr, key: K, value: V) -> c.bool,
	user: rawptr,
) {
	if !precondition(locked != nil && callback != nil) {
		return
	}
	rz_th_lock_enter(locked.lock)
	defer rz_th_lock_leave(locked.lock)
	table_foreach(locked.table, callback, user)
}

@(export)
rz_th_ht_pp_new :: proc "c" (table: ^HtPP) -> ^Thread_HtPP {
	return locked_new(table)
}

@(export)
rz_th_ht_pp_free :: proc "c" (locked: ^Thread_HtPP) {
	locked_free(locked)
}

@(export)
rz_th_ht_pp_insert :: proc "c" (locked: ^Thread_HtPP, key, value: rawptr) -> c.bool {
	return locked_insert(locked, key, value, false)
}

@(export)
rz_th_ht_pp_update :: proc "c" (locked: ^Thread_HtPP, key, value: rawptr) -> c.bool {
	return locked_insert(locked, key, value, true)
}

@(export)
rz_th_ht_pp_delete :: proc "c" (locked: ^Thread_HtPP, key: rawptr) -> c.bool {
	return locked_delete(locked, key)
}

@(export)
rz_th_ht_pp_find :: proc "c" (locked: ^Thread_HtPP, key: rawptr, found: ^c.bool) -> rawptr {
	return locked_find(locked, key, found)
}

@(export)
rz_th_ht_pp_move :: proc "c" (locked: ^Thread_HtPP) -> ^HtPP {
	return locked_move(locked)
}

@(export)
rz_th_ht_pp_foreach :: proc "c" (
	locked: ^Thread_HtPP,
	callback: proc "c" (user: rawptr, key: rawptr, value: rawptr) -> c.bool,
	user: rawptr,
) {
	locked_foreach(locked, callback, user)
}

@(export)
rz_th_ht_up_new :: proc "c" (table: ^HtUP) -> ^Thread_HtUP {
	return locked_new(table)
}

@(export)
rz_th_ht_up_free :: proc "c" (locked: ^Thread_HtUP) {
	locked_free(locked)
}

@(export)
rz_th_ht_up_insert :: proc "c" (locked: ^Thread_HtUP, key: u64, value: rawptr) -> c.bool {
	return locked_insert(locked, key, value, false)
}

@(export)
rz_th_ht_up_update :: proc "c" (locked: ^Thread_HtUP, key: u64, value: rawptr) -> c.bool {
	return locked_insert(locked, key, value, true)
}

@(export)
rz_th_ht_up_delete :: proc "c" (locked: ^Thread_HtUP, key: u64) -> c.bool {
	return locked_delete(locked, key)
}

@(export)
rz_th_ht_up_find :: proc "c" (locked: ^Thread_HtUP, key: u64, found: ^c.bool) -> rawptr {
	return locked_find(locked, key, found)
}

@(export)
rz_th_ht_up_move :: proc "c" (locked: ^Thread_HtUP) -> ^HtUP {
	return locked_move(locked)
}

@(export)
rz_th_ht_up_foreach :: proc "c" (
	locked: ^Thread_HtUP,
	callback: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool,
	user: rawptr,
) {
	locked_foreach(locked, callback, user)
}

@(export)
rz_th_ht_uu_new :: proc "c" (table: ^HtUU) -> ^Thread_HtUU {
	return locked_new(table)
}

@(export)
rz_th_ht_uu_free :: proc "c" (locked: ^Thread_HtUU) {
	locked_free(locked)
}

@(export)
rz_th_ht_uu_insert :: proc "c" (locked: ^Thread_HtUU, key, value: u64) -> c.bool {
	return locked_insert(locked, key, value, false)
}

@(export)
rz_th_ht_uu_update :: proc "c" (locked: ^Thread_HtUU, key, value: u64) -> c.bool {
	return locked_insert(locked, key, value, true)
}

@(export)
rz_th_ht_uu_delete :: proc "c" (locked: ^Thread_HtUU, key: u64) -> c.bool {
	return locked_delete(locked, key)
}

@(export)
rz_th_ht_uu_find :: proc "c" (locked: ^Thread_HtUU, key: u64, found: ^c.bool) -> u64 {
	return locked_find(locked, key, found)
}

@(export)
rz_th_ht_uu_move :: proc "c" (locked: ^Thread_HtUU) -> ^HtUU {
	return locked_move(locked)
}

@(export)
rz_th_ht_uu_foreach :: proc "c" (
	locked: ^Thread_HtUU,
	callback: proc "c" (user: rawptr, key: u64, value: u64) -> c.bool,
	user: rawptr,
) {
	locked_foreach(locked, callback, user)
}

@(export)
rz_th_ht_pu_new :: proc "c" (table: ^HtPU) -> ^Thread_HtPU {
	return locked_new(table)
}

@(export)
rz_th_ht_pu_free :: proc "c" (locked: ^Thread_HtPU) {
	locked_free(locked)
}

@(export)
rz_th_ht_pu_insert :: proc "c" (locked: ^Thread_HtPU, key: rawptr, value: u64) -> c.bool {
	return locked_insert(locked, key, value, false)
}

@(export)
rz_th_ht_pu_update :: proc "c" (locked: ^Thread_HtPU, key: rawptr, value: u64) -> c.bool {
	return locked_insert(locked, key, value, true)
}

@(export)
rz_th_ht_pu_delete :: proc "c" (locked: ^Thread_HtPU, key: rawptr) -> c.bool {
	return locked_delete(locked, key)
}

@(export)
rz_th_ht_pu_find :: proc "c" (locked: ^Thread_HtPU, key: rawptr, found: ^c.bool) -> u64 {
	return locked_find(locked, key, found)
}

@(export)
rz_th_ht_pu_move :: proc "c" (locked: ^Thread_HtPU) -> ^HtPU {
	return locked_move(locked)
}

@(export)
rz_th_ht_pu_foreach :: proc "c" (
	locked: ^Thread_HtPU,
	callback: proc "c" (user: rawptr, key: rawptr, value: u64) -> c.bool,
	user: rawptr,
) {
	locked_foreach(locked, callback, user)
}

@(export)
rz_th_ht_sp_new :: proc "c" (table: ^HtSP) -> ^Thread_HtSP {
	return locked_new(table)
}

@(export)
rz_th_ht_sp_free :: proc "c" (locked: ^Thread_HtSP) {
	locked_free(locked)
}

@(export)
rz_th_ht_sp_insert :: proc "c" (locked: ^Thread_HtSP, key: cstring, value: rawptr) -> c.bool {
	return locked_insert(locked, key, value, false)
}

@(export)
rz_th_ht_sp_update :: proc "c" (locked: ^Thread_HtSP, key: cstring, value: rawptr) -> c.bool {
	return locked_insert(locked, key, value, true)
}

@(export)
rz_th_ht_sp_delete :: proc "c" (locked: ^Thread_HtSP, key: cstring) -> c.bool {
	return locked_delete(locked, key)
}

@(export)
rz_th_ht_sp_find :: proc "c" (locked: ^Thread_HtSP, key: cstring, found: ^c.bool) -> rawptr {
	return locked_find(locked, key, found)
}

@(export)
rz_th_ht_sp_move :: proc "c" (locked: ^Thread_HtSP) -> ^HtSP {
	return locked_move(locked)
}

@(export)
rz_th_ht_sp_foreach :: proc "c" (
	locked: ^Thread_HtSP,
	callback: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool,
	user: rawptr,
) {
	locked_foreach(locked, callback, user)
}

@(export)
rz_th_ht_ss_new :: proc "c" (table: ^HtSS) -> ^Thread_HtSS {
	return locked_new(table)
}

@(export)
rz_th_ht_ss_free :: proc "c" (locked: ^Thread_HtSS) {
	locked_free(locked)
}

@(export)
rz_th_ht_ss_insert :: proc "c" (locked: ^Thread_HtSS, key, value: cstring) -> c.bool {
	return locked_insert(locked, key, value, false)
}

@(export)
rz_th_ht_ss_update :: proc "c" (locked: ^Thread_HtSS, key, value: cstring) -> c.bool {
	return locked_insert(locked, key, value, true)
}

@(export)
rz_th_ht_ss_delete :: proc "c" (locked: ^Thread_HtSS, key: cstring) -> c.bool {
	return locked_delete(locked, key)
}

@(export)
rz_th_ht_ss_find :: proc "c" (locked: ^Thread_HtSS, key: cstring, found: ^c.bool) -> cstring {
	return locked_find(locked, key, found)
}

@(export)
rz_th_ht_ss_move :: proc "c" (locked: ^Thread_HtSS) -> ^HtSS {
	return locked_move(locked)
}

@(export)
rz_th_ht_ss_foreach :: proc "c" (
	locked: ^Thread_HtSS,
	callback: proc "c" (user: rawptr, key: cstring, value: cstring) -> c.bool,
	user: rawptr,
) {
	locked_foreach(locked, callback, user)
}

@(export)
rz_th_ht_su_new :: proc "c" (table: ^HtSU) -> ^Thread_HtSU {
	return locked_new(table)
}

@(export)
rz_th_ht_su_free :: proc "c" (locked: ^Thread_HtSU) {
	locked_free(locked)
}

@(export)
rz_th_ht_su_insert :: proc "c" (locked: ^Thread_HtSU, key: cstring, value: u64) -> c.bool {
	return locked_insert(locked, key, value, false)
}

@(export)
rz_th_ht_su_update :: proc "c" (locked: ^Thread_HtSU, key: cstring, value: u64) -> c.bool {
	return locked_insert(locked, key, value, true)
}

@(export)
rz_th_ht_su_delete :: proc "c" (locked: ^Thread_HtSU, key: cstring) -> c.bool {
	return locked_delete(locked, key)
}

@(export)
rz_th_ht_su_find :: proc "c" (locked: ^Thread_HtSU, key: cstring, found: ^c.bool) -> u64 {
	return locked_find(locked, key, found)
}

@(export)
rz_th_ht_su_move :: proc "c" (locked: ^Thread_HtSU) -> ^HtSU {
	return locked_move(locked)
}

@(export)
rz_th_ht_su_foreach :: proc "c" (
	locked: ^Thread_HtSU,
	callback: proc "c" (user: rawptr, key: cstring, value: u64) -> c.bool,
	user: rawptr,
) {
	locked_foreach(locked, callback, user)
}
