// SPDX-FileCopyrightText: 2016-2018 crowell
// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2016-2018 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2024 pelijah
// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: BSD-3-Clause

package rz_util

import "base:intrinsics"
import "core:c"

// "SwissTable" hash table, see https://abseil.io/about/design/swisstables.
//
// This file has the generic implementation. The C ABI has no generics, so
// ht_pp.odin, ht_up.odin etc. export it for each combination of types.
//
// Every slot has a control byte: 7 bits of the hash if it is used, otherwise
// one of the values below. The first bytes are mirrored behind the last ones,
// so that a group of them can be loaded at any index.

CTRL_DELETED :: 0b1111_1110
CTRL_EMPTY :: 0b1111_1111

HASH_MIN_CAPACITY :: 16
// Largest power of two which fits into the index type.
HASH_MAX_CAPACITY :: u32(1 << 31)

NO_SLOT :: max(u32)

// The group width determines the probe sequence, and thus the order of
// iteration. It must be the same as in the C version, which also uses 16 bytes
// with SSE2 and 8 bytes otherwise.
HASH_SIMD :: #config(HAVE_SSE2, false)

// Lengths which a pair stores in addition to the key and the value. Like in C,
// only those of pointers and strings are stored.
Both_Lengths :: struct {
	key, value: u32,
}
Key_Length :: struct {
	key: u32,
}
Value_Length :: struct {
	value: u32,
}
No_Lengths :: struct {}

// Mirrors HtXXKv in ht_inc.h.
Hash_Pair :: struct($K, $V, $L: typeid) {
	key:     K,
	value:   V,
	lengths: L,
}

// Mirrors HtXXOptions.
Hash_Options :: struct($K, $V, $L: typeid) {
	elem_size:       c.size_t,
	compare:         proc "c" (a, b: K) -> c.int,
	hash:            proc "c" (key: K) -> u32,
	key_length:      proc "c" (key: K) -> u32,
	value_length:    proc "c" (value: V) -> u32,
	duplicate_key:   proc "c" (key: K) -> K,
	duplicate_value: proc "c" (value: V) -> V,
	finalize:        proc "c" (pair: ^Hash_Pair(K, V, L), user: rawptr),
	finalize_user:   rawptr,
}

// Mirrors HtXX.
Hash_Table :: struct($K, $V, $L: typeid) {
	capacity:      u32,
	capacity_mask: u32,
	size:          u32,
	// Number of empty slots which can be filled before the table has to grow.
	growth_left:   u32,
	ctrl:          [^]u8,
	slots:         [^]Hash_Pair(K, V, L),
	options:       Hash_Options(K, V, L),
	// The allocation which ctrl and slots point into.
	data:          [^]u8,
}

// Mirrors both HtXXIterMutState and HtXXIterState.
Hash_Iterator :: struct($K, $V, $L: typeid) {
	table:  ^Hash_Table(K, V, L),
	index:  u32,
	bucket: u32,
	pair:   ^Hash_Pair(K, V, L),
}

// Mirrors HtRetCode.
Hash_Result :: enum c.int {
	Error    = -1,
	Existing = 0,
	Inserted = 1,
	Updated  = 2,
}

// Mirrors HtStrOption.
String_Ownership :: enum c.int {
	Duplicate,
	Own,
	Constant,
}

// test_ht_layout checks the C side of the same layout.
#assert(size_of(Hash_Pair(rawptr, rawptr, Both_Lengths)) == 2 * size_of(rawptr) + 8)
#assert(size_of(Hash_Pair(u64, u64, No_Lengths)) == 16)
#assert(size_of(HtUUOptions) == 9 * size_of(rawptr))
#assert(offset_of(HtUU, ctrl) == 16)
#assert(offset_of(HtUU, slots) == 16 + size_of(rawptr))
#assert(offset_of(HtUU, options) == 16 + 2 * size_of(rawptr))
#assert(offset_of(HtUU, data) == 16 + 11 * size_of(rawptr))
#assert(offset_of(Hash_Iterator(u64, u64, No_Lengths), index) == size_of(rawptr))
#assert(offset_of(Hash_Iterator(u64, u64, No_Lengths), pair) == size_of(rawptr) + 8)

when HASH_SIMD {
	@(private = "file")
	Group :: #simd[16]u8
	@(private = "file")
	Group_Mask :: u16

	@(private = "file")
	match_byte :: #force_inline proc "contextless" (group: Group, byte: u8) -> Group_Mask {
		return transmute(u16)intrinsics.simd_extract_msbs(intrinsics.simd_lanes_eq(group, Group(byte)))
	}

	@(private = "file")
	match_empty :: #force_inline proc "contextless" (group: Group) -> Group_Mask {
		return match_byte(group, CTRL_EMPTY)
	}

	@(private = "file")
	match_deleted :: #force_inline proc "contextless" (group: Group) -> Group_Mask {
		return match_byte(group, CTRL_DELETED)
	}

	@(private = "file")
	first_match :: #force_inline proc "contextless" (mask: Group_Mask) -> u32 {
		return u32(intrinsics.count_trailing_zeros(mask))
	}
} else {
	@(private = "file")
	Group :: u64le
	@(private = "file")
	Group_Mask :: u64

	@(private = "file")
	EVERY_BYTE :: u64(0x0101010101010101)
	@(private = "file")
	EVERY_MSB :: 0x80 * EVERY_BYTE

	// A byte after the first match can be a false positive, but only if it
	// belongs to a used slot. So a match still needs a comparison of the keys.
	@(private = "file")
	match_byte :: #force_inline proc "contextless" (group: Group, byte: u8) -> Group_Mask {
		difference := u64(group) ~ (u64(byte) * EVERY_BYTE)
		return (difference - EVERY_BYTE) &~ difference & EVERY_MSB
	}

	@(private = "file")
	match_empty :: #force_inline proc "contextless" (group: Group) -> Group_Mask {
		return match_byte(group, CTRL_EMPTY)
	}

	// Only the lowest bit distinguishes a deleted from an empty slot.
	@(private = "file")
	match_deleted :: #force_inline proc "contextless" (group: Group) -> Group_Mask {
		return u64(group) &~ (u64(group) << 7) & EVERY_MSB
	}

	@(private = "file")
	first_match :: #force_inline proc "contextless" (mask: Group_Mask) -> u32 {
		return u32(intrinsics.count_trailing_zeros(mask)) / 8
	}
}

@(private = "file")
GROUP_WIDTH :: u32(size_of(Group))

@(private = "file")
load_group :: #force_inline proc "contextless" (ctrl: [^]u8, index: u32) -> Group {
	return intrinsics.unaligned_load((^Group)(ctrl[index:]))
}

// Same as ht_default_hash_ut64().
@(private = "file")
hash_u64 :: #force_inline proc "contextless" (key: u64) -> u32 {
	key := key
	key ~= key >> 33
	key *= 0xff51afd7ed558ccd
	key ~= key >> 33
	return u32(key ~ (key >> 32))
}

// Same as ht_default_hash_string().
@(private = "file")
hash_string :: proc "contextless" (key: cstring, length: u32) -> u32 {
	PRIME_1 :: 0xff51afd7ed558ccd
	PRIME_2 :: 0xc4ceb9fe1a85ec53
	data := ([^]u8)(key)
	left := length
	result: u64 = PRIME_1
	for left >= 8 {
		block := u64(intrinsics.unaligned_load((^u64le)(data)))
		result += (result << 5) ~ (block * PRIME_1)
		data = data[8:]
		left -= 8
	}
	if left >= 4 {
		block := u64(intrinsics.unaligned_load((^u32le)(data)))
		result += (result << 5) ~ (block * PRIME_1)
		data = data[4:]
		left -= 4
	}
	for char in data[:left] {
		// C sign-extends char.
		result += (result << 5) ~ (u64(i64(i8(char))) * PRIME_1)
	}
	result ~= result >> 33
	result *= PRIME_2
	return u32(result ~ (result >> 32))
}

@(private = "file")
hash_key :: #force_inline proc "contextless" (table: ^Hash_Table($K, $V, $L), key: K, length: u32) -> u32 {
	if table.options.hash != nil {
		return table.options.hash(key)
	}
	when K == cstring {
		return hash_string(key, length)
	} else when K == rawptr {
		return hash_u64(u64(uintptr(key)))
	} else {
		return hash_u64(key)
	}
}

@(private = "file")
key_length :: #force_inline proc "contextless" (table: ^Hash_Table($K, $V, $L), key: K) -> u32 {
	when intrinsics.type_has_field(L, "key") {
		if table.options.key_length != nil {
			return table.options.key_length(key)
		}
	}
	return 0
}

@(private = "file")
stored_key_length :: #force_inline proc "contextless" (pair: ^Hash_Pair($K, $V, $L)) -> u32 {
	when intrinsics.type_has_field(L, "key") {
		return pair.lengths.key
	} else {
		return 0
	}
}

@(private = "file")
has_key :: #force_inline proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	pair: ^Hash_Pair(K, V, L),
	key: K,
	length: u32,
) -> bool {
	if stored_key_length(pair) != length {
		return false
	}
	// cstring needs a cast, because == compares the content.
	when K == cstring {
		if rawptr(key) == rawptr(pair.key) {
			return true
		}
	} else {
		if key == pair.key {
			return true
		}
	}
	return table.options.compare != nil && table.options.compare(key, pair.key) == 0
}

@(private = "file")
finalize :: #force_inline proc "contextless" (table: ^Hash_Table($K, $V, $L), pair: ^Hash_Pair(K, V, L)) {
	if table.options.finalize != nil {
		table.options.finalize(pair, table.options.finalize_user)
	}
}

@(private = "file")
is_used :: #force_inline proc "contextless" (table: ^Hash_Table($K, $V, $L), index: u32) -> bool {
	return table.ctrl[index] & 0x80 == 0
}

@(private = "file")
set_ctrl :: #force_inline proc "contextless" (table: ^Hash_Table($K, $V, $L), index: u32, value: u8) {
	table.ctrl[index] = value
	if index < GROUP_WIDTH - 1 {
		table.ctrl[table.capacity + index] = value
	}
}

@(private = "file")
max_load :: #force_inline proc "contextless" (capacity: u32) -> u32 {
	return capacity / 8 * 7
}

@(private = "file")
reset :: proc "contextless" (table: ^Hash_Table($K, $V, $L)) {
	memset(table.ctrl, CTRL_EMPTY, c.size_t(table.capacity) + c.size_t(GROUP_WIDTH))
	table.growth_left = max_load(table.capacity)
	table.size = 0
}

// Returns a table with a copy of the options and at least the given capacity.
table_new :: proc "contextless" (capacity: u32, options: ^Hash_Options($K, $V, $L)) -> ^Hash_Table(K, V, L) {
	if !precondition(options != nil) {
		return nil
	}
	Pair :: Hash_Pair(K, V, L)
	supported := options.elem_size == 0 || options.elem_size == size_of(Pair)
	when !intrinsics.type_has_field(L, "key") {
		supported &&= options.key_length == nil
	}
	when !intrinsics.type_has_field(L, "value") {
		supported &&= options.value_length == nil
	}
	precondition(supported)
	if !supported {
		return nil
	}

	table := (^Hash_Table(K, V, L))(calloc(1, size_of(Hash_Table(K, V, L))))
	if table == nil {
		return nil
	}
	table.capacity = HASH_MAX_CAPACITY
	if precondition(capacity <= HASH_MAX_CAPACITY) && capacity <= HASH_MAX_CAPACITY {
		at_least := max(capacity, HASH_MIN_CAPACITY)
		table.capacity = 1 << (32 - intrinsics.count_leading_zeros(at_least - 1))
	}
	table.capacity_mask = table.capacity - 1
	table.options = options^
	table.options.elem_size = size_of(Pair)

	ctrl_size := c.size_t(table.capacity) + c.size_t(GROUP_WIDTH)
	if (max(c.size_t) - ctrl_size) / size_of(Pair) >= c.size_t(table.capacity) {
		table.data = ([^]u8)(malloc(ctrl_size + c.size_t(table.capacity) * size_of(Pair)))
	}
	if table.data == nil {
		free(table)
		return nil
	}
	table.ctrl = table.data
	table.slots = ([^]Pair)(table.data[ctrl_size:])
	reset(table)
	return table
}

@(private = "file")
finalize_all :: proc "contextless" (table: ^Hash_Table($K, $V, $L)) {
	if table.options.finalize == nil {
		return
	}
	for index in 0 ..< table.capacity {
		if is_used(table, index) {
			finalize(table, &table.slots[index])
		}
	}
}

table_free :: proc "contextless" (table: ^Hash_Table($K, $V, $L)) {
	if table == nil {
		return
	}
	finalize_all(table)
	free(table.data)
	free(table)
}

table_clear :: proc "contextless" (table: ^Hash_Table($K, $V, $L)) {
	if !precondition(table != nil) {
		return
	}
	finalize_all(table)
	reset(table)
}

// Move all pairs to new slots, dropping the deleted ones.
@(private = "file")
resize :: proc "contextless" (table: ^Hash_Table($K, $V, $L), capacity: u32) -> bool {
	resized := table_new(capacity, &table.options)
	if resized == nil {
		return false
	}
	for index in 0 ..< table.capacity {
		if is_used(table, index) {
			pair := &table.slots[index]
			slot, result := reserve(resized, pair.key, stored_key_length(pair), false)
			if result <= .Existing {
				free(resized.data)
				free(resized)
				return false
			}
			slot^ = pair^
		}
	}
	free(table.data)
	table^ = resized^
	free(resized)
	return true
}

@(private = "file")
make_space :: #force_no_inline proc "contextless" (table: ^Hash_Table($K, $V, $L)) -> bool {
	deleted := max_load(table.capacity) - table.size
	if deleted > table.capacity / 4 {
		return resize(table, table.capacity)
	}
	if table.capacity == HASH_MAX_CAPACITY {
		return false
	}
	return resize(table, table.capacity * 2)
}

@(private = "file")
lookup :: #force_inline proc "contextless" (table: ^Hash_Table($K, $V, $L), key: K, length: u32) -> u32 {
	hash := hash_key(table, key, length)
	fragment := u8(hash & 0x7f)
	index := (hash >> 7) & table.capacity_mask
	intrinsics.prefetch_read_data(&table.slots[index], 3)
	for step := GROUP_WIDTH;; step += GROUP_WIDTH {
		group := load_group(table.ctrl, index)
		for matches := match_byte(group, fragment); matches != 0; matches &= matches - 1 {
			slot := (index + first_match(matches)) & table.capacity_mask
			if has_key(table, &table.slots[slot], key, length) {
				return slot
			}
		}
		if match_empty(group) != 0 {
			return NO_SLOT
		}
		if step >= table.capacity {
			// The load factor guarantees an empty slot.
			precondition(false, "empty slot in hash table")
			return NO_SLOT
		}
		index = (index + step) & table.capacity_mask
	}
}

// Returns the slot with the key, or marks an unused one as used for it. A slot
// to be updated still has its old content, which the caller has to finalize.
@(private = "file")
reserve :: #force_inline proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	key: K,
	length: u32,
	update: bool,
) -> (
	^Hash_Pair(K, V, L),
	Hash_Result,
) {
	if table.growth_left == 0 && !make_space(table) {
		return nil, .Error
	}
	hash := hash_key(table, key, length)
	fragment := u8(hash & 0x7f)
	index := (hash >> 7) & table.capacity_mask
	unused: u32 = NO_SLOT
	for step := GROUP_WIDTH;; step += GROUP_WIDTH {
		group := load_group(table.ctrl, index)
		for matches := match_byte(group, fragment); matches != 0; matches &= matches - 1 {
			slot := &table.slots[(index + first_match(matches)) & table.capacity_mask]
			if has_key(table, slot, key, length) {
				return slot, .Updated if update else .Existing
			}
		}
		if unused == NO_SLOT {
			if deleted := match_deleted(group); deleted != 0 {
				unused = (index + first_match(deleted)) & table.capacity_mask
			}
		}
		if empty := match_empty(group); empty != 0 {
			if unused == NO_SLOT {
				unused = (index + first_match(empty)) & table.capacity_mask
				table.growth_left -= 1
			}
			break
		}
		if step >= table.capacity {
			precondition(false, "empty slot in hash table")
			return nil, .Error
		}
		index = (index + step) & table.capacity_mask
	}
	table.size += 1
	set_ctrl(table, unused, fragment)
	return &table.slots[unused], .Inserted
}

table_insert_pair :: proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	pair: ^Hash_Pair(K, V, L),
	update: bool,
	out: ^^Hash_Pair(K, V, L),
) -> Hash_Result {
	if !precondition(table != nil && pair != nil) {
		return .Error
	}
	slot, result := reserve(table, pair.key, stored_key_length(pair), update)
	if result == .Updated {
		finalize(table, slot)
	}
	if result > .Existing {
		slot^ = pair^
	}
	if out != nil {
		out^ = slot
	}
	return result
}

table_insert :: proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	key: K,
	value: V,
	update: bool,
	out: ^^Hash_Pair(K, V, L),
) -> Hash_Result {
	if !precondition(table != nil) {
		return .Error
	}
	length := key_length(table, key)
	slot, result := reserve(table, key, length, update)
	if out != nil {
		out^ = slot
	}
	if result <= .Existing {
		return result
	}
	// Copy before finalizing the old pair, because key and value may belong to it.
	pair := Hash_Pair(K, V, L){key, value, {}}
	if table.options.duplicate_key != nil {
		pair.key = table.options.duplicate_key(key)
	}
	if table.options.duplicate_value != nil {
		pair.value = table.options.duplicate_value(value)
	}
	when intrinsics.type_has_field(L, "key") {
		pair.lengths.key = length
	}
	when intrinsics.type_has_field(L, "value") {
		if table.options.value_length != nil {
			pair.lengths.value = table.options.value_length(value)
		}
	}
	if result == .Updated {
		finalize(table, slot)
	}
	slot^ = pair
	return result
}

// Free the slot. It can only be marked as empty if no probe sequence may have
// skipped it, which needs a whole group without an empty slot around it.
@(private = "file")
remove :: proc "contextless" (table: ^Hash_Table($K, $V, $L), index: u32) {
	before, after: u32
	for before < GROUP_WIDTH && table.ctrl[(index - before - 1) & table.capacity_mask] != CTRL_EMPTY {
		before += 1
	}
	for after < GROUP_WIDTH && table.ctrl[(index + after) & table.capacity_mask] != CTRL_EMPTY {
		after += 1
	}
	table.size -= 1
	if before + after < GROUP_WIDTH {
		table.growth_left += 1
		set_ctrl(table, index, CTRL_EMPTY)
	} else {
		set_ctrl(table, index, CTRL_DELETED)
	}
	finalize(table, &table.slots[index])
}

table_update_key :: proc "contextless" (table: ^Hash_Table($K, $V, $L), old_key, new_key: K) -> bool {
	if !precondition(table != nil) {
		return false
	}
	length := key_length(table, old_key)
	index := lookup(table, old_key, length)
	if index == NO_SLOT {
		return false
	}
	if table_insert(table, new_key, table.slots[index].value, false, nil) <= .Existing {
		return false
	}
	// The insertion may have moved the pair.
	index = lookup(table, old_key, length)
	if index == NO_SLOT {
		return false
	}
	// The value belongs to the new key now, unless it was duplicated.
	if table.options.duplicate_value == nil {
		none: V
		table.slots[index].value = none
		when intrinsics.type_has_field(L, "value") {
			table.slots[index].lengths.value = 0
		}
	}
	remove(table, index)
	return true
}

table_find_pair :: proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	key: K,
	found: ^c.bool,
) -> ^Hash_Pair(K, V, L) {
	if !precondition(table != nil) {
		return nil
	}
	index := lookup(table, key, key_length(table, key))
	if found != nil {
		found^ = index != NO_SLOT
	}
	return &table.slots[index] if index != NO_SLOT else nil
}

table_find :: proc "contextless" (table: ^Hash_Table($K, $V, $L), key: K, found: ^c.bool) -> V {
	// Not V{}, because cstring{} is an empty string instead of nil.
	value: V
	if pair := table_find_pair(table, key, found); pair != nil {
		value = pair.value
	}
	return value
}

table_delete :: proc "contextless" (table: ^Hash_Table($K, $V, $L), key: K) -> bool {
	if !precondition(table != nil) {
		return false
	}
	index := lookup(table, key, key_length(table, key))
	if index == NO_SLOT {
		return false
	}
	remove(table, index)
	return true
}

// The callback may delete pairs, but must not insert any.
table_foreach :: proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	callback: proc "c" (user: rawptr, key: K, value: V) -> c.bool,
	user: rawptr,
) {
	if !precondition(table != nil && callback != nil) {
		return
	}
	for index in 0 ..< table.capacity {
		if is_used(table, index) {
			pair := &table.slots[index]
			if !callback(user, pair.key, pair.value) {
				return
			}
		}
	}
}

// Same as table_foreach(). Returns false if the callback stopped the iteration.
table_foreach_pair :: proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	callback: proc "c" (user: rawptr, pair: ^Hash_Pair(K, V, L)) -> c.bool,
	user: rawptr,
) -> bool {
	if !precondition(table != nil && callback != nil) {
		return false
	}
	for index in 0 ..< table.capacity {
		if is_used(table, index) && !callback(user, &table.slots[index]) {
			return false
		}
	}
	return true
}

table_size :: proc "contextless" (table: ^Hash_Table($K, $V, $L)) -> u32 {
	if !precondition(table != nil) {
		return 0
	}
	return table.size
}

table_iterator_new :: proc "contextless" (table: ^Hash_Table($K, $V, $L)) -> ^Hash_Iterator(K, V, L) {
	if !precondition(table != nil) {
		return nil
	}
	state := (^Hash_Iterator(K, V, L))(calloc(1, size_of(Hash_Iterator(K, V, L))))
	if state != nil {
		state.table = table
	}
	return state
}

// Returns nil after the last pair.
table_iterator_next :: proc "contextless" (
	iterator: ^Iterator,
	$T: typeid/Hash_Iterator($K, $V, $L),
) -> ^Hash_Pair(K, V, L) {
	if !precondition(iterator != nil) {
		return nil
	}
	state := (^T)(iterator.user)
	for state.index < state.table.capacity {
		index := state.index
		state.index += 1
		if is_used(state.table, index) {
			state.pair = &state.table.slots[index]
			return state.pair
		}
	}
	return nil
}

table_iterator_init :: proc "contextless" (
	table: ^Hash_Table($K, $V, $L),
	next: Iterator_Next,
	iterator: ^Iterator,
) -> bool {
	state := table_iterator_new(table)
	if state == nil {
		return false
	}
	if !rz_iterator_init(next, nil, free, state, iterator) {
		free(state)
		return false
	}
	return true
}

string_length :: proc "c" (s: cstring) -> u32 {
	return u32(strlen(s))
}
