// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "core:c"

// Mirrors SdbKv in sdbht.h.
SdbKv :: HtSSKv

SdbKv_Callback :: proc "c" (user: rawptr, pair: ^SdbKv) -> c.bool

@(export)
sdb_ht_new :: proc "c" () -> ^HtSS {
	return ht_ss_new(.Duplicate, .Duplicate)
}

@(export)
sdb_ht_free :: proc "c" (table: ^HtSS) {
	ht_ss_free(table)
}

@(private = "file")
insert :: proc "contextless" (table: ^HtSS, key, value: cstring, update: bool) -> bool {
	if table == nil || key == nil || value == nil {
		return false
	}
	pair := sdbkv_new(key, value)
	if pair == nil {
		return false
	}
	if !ht_ss_insert_kv(table, pair, update) {
		sdbkv_free(pair)
		return false
	}
	free(pair)
	return true
}

// Returns false if the key exists already.
@(export)
sdb_ht_insert :: proc "c" (table: ^HtSS, key, value: cstring) -> c.bool {
	return insert(table, key, value, false)
}

@(export)
sdb_ht_update :: proc "c" (table: ^HtSS, key, value: cstring) -> c.bool {
	return insert(table, key, value, true)
}

// The table takes the key and the value, but not the pair itself, if this
// succeeds.
@(export)
sdb_ht_insert_kvp :: proc "c" (table: ^HtSS, pair: ^SdbKv, update: c.bool) -> c.bool {
	return ht_ss_insert_kv(table, pair, update)
}

@(export)
sdb_ht_find_kvp :: proc "c" (table: ^HtSS, key: cstring, found: ^c.bool) -> ^SdbKv {
	return ht_ss_find_kv(table, key, found)
}

@(export)
sdb_ht_find :: proc "c" (table: ^HtSS, key: cstring, found: ^c.bool) -> cstring {
	return ht_ss_find(table, key, found)
}

@(export)
sdb_ht_delete :: proc "c" (table: ^HtSS, key: cstring) -> c.bool {
	return ht_ss_delete(table, key)
}

// Call the callback for every pair with a value which is not empty, until it
// returns false. It may delete pairs, but must not insert any.
@(export)
sdb_ht_foreach_kv :: proc "c" (table: ^HtSS, callback: SdbKv_Callback, user: rawptr) -> c.bool {
	Filter :: struct {
		callback: SdbKv_Callback,
		user:     rawptr,
	}
	filter := Filter{callback, user}
	return ht_ss_foreach_kv(table, proc "c" (user: rawptr, pair: ^SdbKv) -> c.bool {
			filter := (^Filter)(user)
			if pair.key == nil || pair.value == nil || ([^]u8)(pair.value)[0] == 0 {
				return true
			}
			return filter.callback(filter.user, pair)
		}, &filter)
}

// Create a pair with copies of the first key_length bytes of key and the first
// value_length bytes of value, which are always NUL-terminated. The value of
// the pair is nil only if value is nil.
@(export)
sdbkv_new2 :: proc "c" (key: cstring, key_length: c.int, value: cstring, value_length: c.int) -> ^SdbKv {
	if key == nil || key_length < 0 || (value != nil && value_length < 0) {
		return nil
	}
	pair := (^SdbKv)(calloc(1, size_of(SdbKv)))
	if pair == nil {
		return nil
	}
	pair.key = cstring(str_new(([^]u8)(key), c.size_t(key_length)))
	pair.lengths.key = u32(key_length)
	if value != nil {
		pair.value = cstring(str_new(([^]u8)(value), c.size_t(value_length)))
		pair.lengths.value = u32(value_length)
	}
	if pair.key == nil || (value != nil && pair.value == nil) {
		sdbkv_free(pair)
		return nil
	}
	return pair
}

@(export)
sdbkv_new :: proc "c" (key, value: cstring) -> ^SdbKv {
	return sdbkv_new2(key, c.int(strlen(key)), value, c.int(strlen(value)))
}

@(export)
sdbkv_free :: proc "c" (pair: ^SdbKv) {
	if pair != nil {
		free(rawptr(pair.key))
		free(rawptr(pair.value))
		free(pair)
	}
}

// Returns a copy of the value, or nil if the pair has none.
@(export)
sdbkv_dup_value :: proc "c" (pair: ^SdbKv) -> [^]u8 {
	if !precondition(pair != nil) || pair.value == nil {
		return nil
	}
	return str_new(([^]u8)(pair.value), c.size_t(pair.lengths.value))
}

// Patterns are "text", "^start", "end$" and "^whole$". The text in front of
// the end must not be empty.
@(private = "file")
match_pattern :: proc "contextless" (text, pattern: []u8) -> bool {
	starts := len(pattern) > 0 && pattern[0] == '^'
	ends := len(pattern) > 0 && pattern[len(pattern) - 1] == '$'
	switch {
	case starts && ends:
		return string(text) == string(pattern[1:len(pattern) - 1])
	case starts:
		start := pattern[1:]
		return len(text) >= len(start) && string(text[:len(start)]) == string(start)
	case ends:
		end := pattern[:len(pattern) - 1]
		return len(text) > len(end) && string(text[len(text) - len(end):]) == string(end)
	case len(pattern) == 0:
		return true
	}
	return rz_mem_mem(raw_data(text), c.int(len(text)), raw_data(pattern), c.int(len(pattern))) != nil
}

// Match the key, or both parts of key=value. An empty part matches everything.
@(export)
sdbkv_match :: proc "c" (pair: ^SdbKv, expression: cstring) -> c.bool {
	pattern := str_slice(expression)
	key := str_slice(pair.key)
	for char, i in pattern {
		if char == '=' {
			value := str_slice(pair.value) if pair.value != nil else nil
			key_pattern, value_pattern := pattern[:i], pattern[i + 1:]
			return(
				(len(key_pattern) == 0 || match_pattern(key, key_pattern)) &&
				(len(value_pattern) == 0 || match_pattern(value, value_pattern)) \
			)
		}
	}
	return match_pattern(key, pattern)
}
