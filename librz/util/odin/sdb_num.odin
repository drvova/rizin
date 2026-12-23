// SPDX-FileCopyrightText: 2011-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_const_get :: proc(db: ^Sdb, key: cstring) -> cstring ---
	sdb_set :: proc(db: ^Sdb, key, value: cstring) -> c.bool ---
	sdb_add :: proc(db: ^Sdb, key, value: cstring) -> c.bool ---
	sdb_atoi :: proc(text: cstring) -> u64 ---
	sdb_itoa :: proc(n: u64, output: [^]u8, base: c.int) -> [^]u8 ---
	sdb_num_base :: proc(text: cstring) -> c.int ---
}

// Mirrors SDB_NUM_BUFSZ in sdb.h, which is what sdb_itoa() requires.
SDB_NUMBER_SIZE :: 64

// Format value in the base of the number which key has now. sdb_itoa() writes no
// prefix for octal numbers, without which they would be read as decimal ones.
@(private = "file")
format_like_value :: proc "contextless" (db: ^Sdb, key: cstring, value: u64, output: ^[SDB_NUMBER_SIZE]u8) -> cstring {
	base := sdb_num_base(sdb_const_get(db, key))
	if base != 8 || value == 0 {
		return cstring(sdb_itoa(value, raw_data(output), base))
	}
	start := len(output) - 1
	output[start] = 0
	for rest := value; rest != 0; rest >>= 3 {
		start -= 1
		output[start] = '0' + u8(rest & 7)
	}
	start -= 1
	output[start] = '0'
	return cstring(raw_data(output[start:]))
}

@(export)
sdb_num_exists :: proc "c" (db: ^Sdb, key: cstring) -> c.bool {
	text := ([^]u8)(sdb_const_get(db, key))
	return text != nil && text[0] >= '0' && text[0] <= '9'
}

// Returns 0 for missing and negative numbers.
@(export)
sdb_num_get :: proc "c" (db: ^Sdb, key: cstring) -> u64 {
	return sdb_atoi(sdb_const_get(db, key))
}

// Set the number if there is no value yet.
@(export)
sdb_num_add :: proc "c" (db: ^Sdb, key: cstring, value: u64) -> c.bool {
	output: [SDB_NUMBER_SIZE]u8 = ---
	return sdb_add(db, key, format_like_value(db, key, value, &output))
}

@(export)
sdb_num_set :: proc "c" (db: ^Sdb, key: cstring, value: u64) -> c.bool {
	output: [SDB_NUMBER_SIZE]u8 = ---
	return sdb_set(db, key, format_like_value(db, key, value, &output))
}

// Returns the new number, or 0 without a change if it would overflow.
@(export)
sdb_num_inc :: proc "c" (db: ^Sdb, key: cstring, amount: u64) -> u64 {
	old := sdb_num_get(db, key)
	sum := old + amount
	if sum < old {
		return 0
	}
	sdb_num_set(db, key, sum)
	return sum
}

// Returns the new number, which is not less than 0.
@(export)
sdb_num_dec :: proc "c" (db: ^Sdb, key: cstring, amount: u64) -> u64 {
	old := sdb_num_get(db, key)
	if amount > old {
		sdb_set(db, key, "0")
		return 0
	}
	sdb_num_set(db, key, old - amount)
	return old - amount
}

// Set the number if there is none or if it is larger than value.
@(export)
sdb_num_min :: proc "c" (db: ^Sdb, key: cstring, value: u64) -> c.int {
	old := sdb_const_get(db, key)
	return c.int((old == nil || value < sdb_atoi(old)) && sdb_num_set(db, key, value))
}

// Set the number if there is none or if it is smaller than value.
@(export)
sdb_num_max :: proc "c" (db: ^Sdb, key: cstring, value: u64) -> c.int {
	old := sdb_const_get(db, key)
	return c.int((old == nil || value > sdb_atoi(old)) && sdb_num_set(db, key, value))
}

@(export)
sdb_bool_set :: proc "c" (db: ^Sdb, key: cstring, value: c.bool) -> c.bool {
	return sdb_set(db, key, "true" if value else "false")
}

@(export)
sdb_bool_get :: proc "c" (db: ^Sdb, key: cstring) -> c.bool {
	text := sdb_const_get(db, key)
	return text != nil && (strcmp(text, "1") == 0 || strcmp(text, "true") == 0)
}
