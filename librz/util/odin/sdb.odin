// SPDX-FileCopyrightText: 2011-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

// The key-value store. The pairs in the hash table have precedence over those
// in the file. An empty value stands for a removed key, and is only necessary
// if the file contains the key.

@(private = "file")
LARGE_FILE_SUFFIX :: "64" when size_of(rawptr) == 4 else ""

@(private = "file", default_calling_convention = "c")
foreign _ {
	@(link_name = "open" + LARGE_FILE_SUFFIX)
	open :: proc(path: cstring, flags: c.int, #c_vararg mode: ..any) -> c.int ---
	close :: proc(fd: c.int) -> c.int ---
	sdb_ns :: proc(db: ^Sdb, name: cstring, create: c.int) -> ^Sdb ---
	sdb_ns_free_all :: proc(db: ^Sdb) ---
	sdb_match :: proc(text, pattern: cstring) -> c.bool ---
}

// Mirrors Sdb in sdb.h. test_sdb_layout checks the C side of the same layouts.
Sdb :: struct {
	// Path of the file.
	dir:          cstring,
	path:         cstring,
	name:         cstring,
	fd:           c.int,
	refs:         c.int,
	lock:         c.int,
	db:           Cdb,
	m:            Cdb_Make,
	ht:           ^HtSS,
	eod:          u32,
	// State of sdb_dump_next().
	pos:          u32,
	dump_end_pos: u32,
	// File descriptor and path of the file created by sdb_disk_create().
	fdump:        c.int,
	ndump:        cstring,
	options:      c.int,
	ns_lock:      c.int,
	// Elements are SdbNs.
	ns:           ^List,
	depth:        u32,
}

@(private = "file")
TABLE_OFFSET :: int(offset_of(Sdb, m)) + size_of(Cdb_Make)

#assert(offset_of(Sdb, fd) == 3 * size_of(rawptr))
#assert(offset_of(Sdb, lock) == 3 * size_of(rawptr) + 8)
#assert(offset_of(Sdb, db) == 4 * size_of(rawptr) + 8)
#assert(offset_of(Sdb, m) == offset_of(Sdb, db) + size_of(Cdb))
#assert(int(offset_of(Sdb, ht)) == TABLE_OFFSET)
#assert(int(offset_of(Sdb, eod)) == TABLE_OFFSET + size_of(rawptr))
#assert(int(offset_of(Sdb, pos)) == TABLE_OFFSET + size_of(rawptr) + 4)
#assert(int(offset_of(Sdb, fdump)) == TABLE_OFFSET + size_of(rawptr) + 12)
#assert(int(offset_of(Sdb, ndump)) == TABLE_OFFSET + size_of(rawptr) + 16)
#assert(int(offset_of(Sdb, options)) == TABLE_OFFSET + 2 * size_of(rawptr) + 16)
#assert(int(offset_of(Sdb, ns)) == TABLE_OFFSET + 2 * size_of(rawptr) + 24)
#assert(int(offset_of(Sdb, depth)) == TABLE_OFFSET + 3 * size_of(rawptr) + 24)
#assert(size_of(Sdb) == TABLE_OFFSET + 4 * size_of(rawptr) + 24)

// Mirrors SdbNs, a namespace of a database.
SdbNs :: struct {
	name: cstring,
	hash: u32,
	sdb:  ^Sdb,
}

#assert(offset_of(SdbNs, hash) == size_of(rawptr))
#assert(offset_of(SdbNs, sdb) == 2 * size_of(rawptr))
#assert(size_of(SdbNs) == 3 * size_of(rawptr))

@(private = "file")
is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

@(export)
sdb_new0 :: proc "c" () -> ^Sdb {
	return sdb_new(nil, nil, 0)
}

// Create a database with the pairs of the file name in the directory path, if
// it exists. It is only in memory if name is nil, empty or "-". With lock 1,
// this fails if the lock file exists, and with 2, it waits for it.
@(export)
sdb_new :: proc "c" (path, name: cstring, lock: c.int) -> ^Sdb {
	db := (^Sdb)(calloc(1, size_of(Sdb)))
	if db == nil {
		return nil
	}
	db.db.fd = -1
	db.fd = -1
	db.fdump = -1
	db.refs = 1
	if !is_empty(name) && name != "-" {
		if !is_empty(path) {
			db.dir = rz_str_newf("%s/%s", path, name)
			db.path = rz_str_dup(path)
		} else {
			db.dir = rz_str_dup(name)
		}
		db.name = rz_str_dup(name)
		if db.dir == nil || !acquire_lock(db.dir, lock) {
			free_fields(db)
			free(db)
			return nil
		}
		// The file is created later if it does not exist.
		sdb_open(db, db.dir)
	}
	db.lock = lock
	db.ns = rz_list_new()
	db.ht = sdb_ht_new()
	if db.ns == nil || db.ht == nil {
		release(db)
		free(db)
		return nil
	}
	return db
}

@(private = "file")
acquire_lock :: proc "contextless" (path: cstring, lock: c.int) -> bool {
	if lock != 1 && lock != 2 {
		return true
	}
	name := sdb_lock_file(path)
	defer free(rawptr(name))
	return bool(sdb_lock(name)) if lock == 1 else sdb_lock_wait(name) != 0
}

@(private = "file")
release_lock :: proc "contextless" (db: ^Sdb) {
	if db.lock != 0 {
		name := sdb_lock_file(db.dir)
		sdb_unlock(name)
		free(rawptr(name))
	}
}

// Replace the path of the file by an allocated one, and move the lock.
@(private = "file")
set_dir :: proc "contextless" (db: ^Sdb, dir: cstring) {
	release_lock(db)
	free(rawptr(db.dir))
	db.dir = dir
	if db.lock != 0 {
		name := sdb_lock_file(dir)
		sdb_lock(name)
		free(rawptr(name))
	}
}

@(private = "file")
free_fields :: proc "contextless" (db: ^Sdb) {
	free(rawptr(db.name))
	free(rawptr(db.path))
	free(rawptr(db.dir))
}

// Release everything but the structure itself, whose fields become invalid.
@(private = "file")
release :: proc "contextless" (db: ^Sdb) {
	cdb_free(&db.db)
	sdb_disk_abandon(db)
	release_lock(db)
	sdb_ns_free_all(db)
	db.refs = 0
	rz_list_free(db.ns)
	sdb_ht_free(db.ht)
	if db.fd != -1 {
		close(db.fd)
	}
	free_fields(db)
}

@(private = "file")
release_and_clear :: proc "contextless" (db: ^Sdb) {
	release(db)
	db^ = {}
	db.fd = -1
	db.db.fd = -1
	db.fdump = -1
}

@(export)
sdb_file :: proc "c" (db: ^Sdb, dir: cstring) {
	set_dir(db, rz_str_dup(dir) if !is_empty(dir) else nil)
}

@(export)
sdb_merge :: proc "c" (destination, source: ^Sdb) -> c.bool {
	return sdb_foreach(source, copy_pair, destination)
}

@(private = "file")
count_disk :: proc "contextless" (db: ^Sdb) -> (count: u32) {
	pair: SdbKv
	sdb_dump_begin(db)
	for sdb_dump_next(db, &pair) {
		count += 1
	}
	return
}

@(export)
sdb_isempty :: proc "c" (db: ^Sdb) -> c.bool {
	if db == nil {
		return true
	}
	if db.db.fd != -1 {
		pair: SdbKv
		sdb_dump_begin(db)
		if sdb_dump_next(db, &pair) {
			return false
		}
	}
	return db.ht == nil || ht_ss_size(db.ht) == 0
}

// Count the pairs in the file and in memory. A key which is in both is counted
// twice.
@(export)
sdb_count :: proc "c" (db: ^Sdb) -> c.int {
	if db == nil {
		return 0
	}
	count: u32
	if db.db.fd != -1 {
		count = count_disk(db)
	}
	if db.ht != nil {
		count += ht_ss_size(db.ht)
	}
	return c.int(count)
}

// Drop a reference. Returns true if it was the last one, so that the database
// was released.
@(export)
sdb_free :: proc "c" (db: ^Sdb) -> c.bool {
	if db == nil || db.refs == 0 {
		return false
	}
	db.refs -= 1
	if db.refs >= 1 {
		return false
	}
	release(db)
	free(db)
	return true
}

// Returns the value, which is valid until the database changes, or nil if the
// key is not set. The length does not include the NUL, and is 0 without value.
@(export)
sdb_const_get_len :: proc "c" (db: ^Sdb, key: cstring, length: ^c.int) -> cstring {
	if length != nil {
		length^ = 0
	}
	if db == nil || key == nil {
		return nil
	}
	value: cstring
	value_length: u32
	if pair := sdb_ht_find_kvp(db.ht, key, nil); pair != nil {
		if is_empty(pair.value) {
			return nil
		}
		value = pair.value
		value_length = pair.lengths.value
	} else {
		if db.fd == -1 || db.db.data == nil || cdb_find(&db.db, sdb_hash(key), str_slice(key)) != .Found {
			return nil
		}
		// The file may be malformed.
		size := db.db.value_size
		if size == 0 || size >= CDB_MAX_VALUE || u64(db.db.value) + u64(size) > u64(db.db.size) {
			return nil
		}
		bytes := db.db.data[db.db.value:][:size]
		if bytes[size - 1] != 0 {
			return nil
		}
		value = cstring(raw_data(bytes))
		value_length = size - 1
	}
	if length != nil {
		length^ = c.int(value_length)
	}
	return value
}

@(export)
sdb_const_get :: proc "c" (db: ^Sdb, key: cstring) -> cstring {
	return sdb_const_get_len(db, key, nil)
}

@(export)
sdb_get_len :: proc "c" (db: ^Sdb, key: cstring, length: ^c.int) -> cstring {
	return rz_str_dup(sdb_const_get_len(db, key, length))
}

@(export)
sdb_get :: proc "c" (db: ^Sdb, key: cstring) -> cstring {
	return sdb_get_len(db, key, nil)
}

@(export)
sdb_unset :: proc "c" (db: ^Sdb, key: cstring) -> c.int {
	return c.int(key != nil && sdb_set(db, key, ""))
}

// Remove the pair only from memory, so that the one in the file is visible.
@(export)
sdb_remove :: proc "c" (db: ^Sdb, key: cstring) -> c.bool {
	return sdb_ht_delete(db.ht, key)
}

// Remove all occurrences of text from the value. Always returns false.
@(export)
sdb_uncat :: proc "c" (db: ^Sdb, key, text: cstring) -> c.bool {
	value := sdb_get(db, key)
	if value == nil || is_empty(text) {
		free(rawptr(value))
		return false
	}
	length := strlen(text)
	is_changed := false
	// Start again each time, because the removal may join another occurrence.
	for found := strstr(value, text); found != nil; found = strstr(value, text) {
		rest := ([^]u8)(found)[length:]
		intrinsics.mem_copy(rawptr(found), rest, int(strlen(cstring(rest))) + 1)
		is_changed = true
	}
	if is_changed {
		sdb_set_owned(db, key, ([^]u8)(value))
	} else {
		free(rawptr(value))
	}
	return false
}

// Append text to the value.
@(export)
sdb_concat :: proc "c" (db: ^Sdb, key, text: cstring) -> c.bool {
	if db == nil || is_empty(key) || is_empty(text) {
		return false
	}
	length: c.int
	value := ([^]u8)(sdb_const_get_len(db, key, &length))
	if value == nil {
		return sdb_set(db, key, text)
	}
	text_size := strlen(text) + 1
	joined := ([^]u8)(malloc(c.size_t(length) + text_size))
	if joined == nil {
		return false
	}
	intrinsics.mem_copy_non_overlapping(joined, value, int(length))
	intrinsics.mem_copy_non_overlapping(joined[length:], rawptr(text), int(text_size))
	return sdb_set_owned(db, key, joined)
}

// Set the value if there is none.
@(export)
sdb_add :: proc "c" (db: ^Sdb, key, value: cstring) -> c.bool {
	return !sdb_exists(db, key) && sdb_set(db, key, value)
}

@(export)
sdb_exists :: proc "c" (db: ^Sdb, key: cstring) -> c.bool {
	return !is_empty(sdb_const_get(db, key))
}

// Use the pairs of another file in addition to those in memory, or read the
// current file again if it is nil. Returns the file descriptor, which belongs
// to the database, or -1. No file is open after a failure.
@(export)
sdb_open :: proc "c" (db: ^Sdb, file: cstring) -> c.int {
	if db == nil {
		return -1
	}
	if file != nil {
		if db.fd != -1 {
			close(db.fd)
			db.db.fd = -1
		}
		O_RDONLY :: 0
		db.fd = open(file, O_RDONLY)
		if rawptr(file) != rawptr(db.dir) {
			// file may be one of the strings which are released.
			dir := rz_str_dup(file)
			free(rawptr(db.path))
			db.path = nil
			set_dir(db, dir)
		}
	}
	if db.fd != -1 && !fd_is_regular_file(db.fd) {
		libc.fprintf(libc.stderr, "Database must be a file\n")
		close(db.fd)
		db.fd = -1
		db.db.fd = -1
	}
	cdb_init(&db.db, db.fd)
	return db.fd
}

// Close the file and forget its path. The pairs in memory stay.
@(export)
sdb_close :: proc "c" (db: ^Sdb) {
	if db == nil {
		return
	}
	if db.fd != -1 {
		if db.db.fd == db.fd {
			db.db.fd = -1
		}
		close(db.fd)
		db.fd = -1
	}
	if db.dir != nil {
		set_dir(db, nil)
	}
}

// Remove all pairs, but not those of the file, which is only closed.
@(export)
sdb_reset :: proc "c" (db: ^Sdb) {
	if db == nil {
		return
	}
	sdb_close(db)
	sdb_ht_free(db.ht)
	db.ht = sdb_ht_new()
}

// Set the value to a copy of value, or to owned if it is not nil, which has the
// same content. owned is always taken over, also on failure.
@(private = "file")
set_value :: proc "contextless" (db: ^Sdb, key, value: cstring, owned: [^]u8) -> bool {
	unused := owned
	defer free(unused)
	if db == nil || key == nil {
		return false
	}
	value_length := u32(strlen(value)) if value != nil else 0
	pair := sdb_ht_find_kvp(db.ht, key, nil)
	if pair != nil && pair.value != nil {
		if value_length == 0 && cdb_find(&db.db, sdb_hash(key), str_slice(key)) == .Missing {
			// An empty value is only needed to hide the one in the file.
			sdb_ht_delete(db.ht, key)
			return true
		}
		if value_length == pair.lengths.value &&
		   memcmp(rawptr(pair.value), rawptr(value), c.size_t(value_length)) == 0 {
			return true
		}
		if unused == nil && value_length <= pair.lengths.value {
			// The value may be a part of the current one.
			current := ([^]u8)(pair.value)
			intrinsics.mem_copy(current, rawptr(value), int(value_length))
			current[value_length] = 0
		} else {
			new_value := unused
			if new_value == nil {
				new_value = str_new(([^]u8)(value), c.size_t(value_length))
				if new_value == nil {
					return false
				}
			}
			free(rawptr(pair.value))
			pair.value = cstring(new_value)
			unused = nil
		}
		pair.lengths.value = value_length
		return true
	}

	new_pair: SdbKv
	key_length := strlen(key)
	new_pair.key = cstring(str_new(([^]u8)(key), key_length))
	new_pair.lengths.key = u32(key_length)
	new_pair.lengths.value = value_length
	if unused != nil {
		new_pair.value = cstring(unused)
	} else if value_length > 0 {
		new_pair.value = cstring(str_new(([^]u8)(value), c.size_t(value_length)))
	}
	if new_pair.key == nil ||
	   (new_pair.value == nil && value_length > 0) ||
	   !sdb_ht_insert_kvp(db.ht, &new_pair, true) {
		free(rawptr(new_pair.key))
		if unused == nil {
			free(rawptr(new_pair.value))
		}
		return false
	}
	unused = nil
	return true
}

// Same as sdb_set(), but without a copy of the value, which must be allocated.
// It is always released by the database, also on failure.
@(export)
sdb_set_owned :: proc "c" (db: ^Sdb, key: cstring, value: [^]u8) -> c.bool {
	// A pair without a value is replaced by the next sdb_set() instead of being
	// changed or removed, so nil must become an empty string.
	owned := value if value != nil else str_new(nil, 0)
	return owned != nil && set_value(db, key, cstring(owned), owned)
}

// Set the value, which may be a part of the current one. If it is nil or empty,
// the key is removed.
@(export)
sdb_set :: proc "c" (db: ^Sdb, key, value: cstring) -> c.bool {
	return set_value(db, key, value, nil)
}

@(private = "file")
Selection :: struct {
	items:      ^Pointer_Vector,
	// Only one of these is set.
	filter:     SdbKv_Callback,
	expression: cstring,
	user:       rawptr,
}

// Returns copies of the pairs which the selection accepts.
@(private = "file")
select_items :: proc "contextless" (db: ^Sdb, selection: Selection, sorted: bool) -> ^Pointer_Vector {
	selection := selection
	selection.items = rz_pvector_new(Pointer_Free(rawptr(sdbkv_free)))
	if selection.items == nil {
		return nil
	}
	sdb_foreach(db, proc "c" (user: rawptr, pair: ^SdbKv) -> c.bool {
			selection := (^Selection)(user)
			if selection.filter != nil && !selection.filter(selection.user, pair) {
				return true
			}
			if selection.expression != nil && !sdbkv_match(pair, selection.expression) {
				return true
			}
			item := sdbkv_new2(pair.key, c.int(pair.lengths.key), pair.value, c.int(pair.lengths.value))
			// The vector copies the pointer, not the local variable.
			if item == nil || rz_vector_push(&selection.items.v, rawptr(&item)) == nil {
				sdbkv_free(item)
				return false
			}
			return true
		}, &selection)
	if sorted {
		rz_pvector_sort(selection.items, proc "c" (a, b, _: rawptr) -> c.int {
				return strcmp((^SdbKv)(a).key, (^SdbKv)(b).key)
			}, nil)
	}
	return selection.items
}

// Returns copies of all pairs, optionally sorted by key.
@(export)
sdb_get_items :: proc "c" (db: ^Sdb, sorted: c.bool) -> ^Pointer_Vector {
	if !precondition(db != nil) {
		return nil
	}
	return select_items(db, {}, bool(sorted))
}

// Returns copies of the pairs for which filter returns true.
@(export)
sdb_get_items_filter :: proc "c" (
	db: ^Sdb,
	filter: SdbKv_Callback,
	user: rawptr,
	sorted: c.bool,
) -> ^Pointer_Vector {
	if !precondition(db != nil && filter != nil) {
		return nil
	}
	return select_items(db, {filter = filter, user = user}, bool(sorted))
}

// Returns copies of the pairs which match the expression, see sdbkv_match().
@(export)
sdb_get_items_match :: proc "c" (db: ^Sdb, expression: cstring, sorted: c.bool) -> ^Pointer_Vector {
	if !precondition(db != nil && expression != nil) {
		return nil
	}
	return select_items(db, {expression = expression}, bool(sorted))
}

// Call the callback for the pairs of the file which are not hidden by one in
// memory. The callback may start another iteration.
@(private = "file")
foreach_on_disk :: proc "contextless" (db: ^Sdb, callback: SdbKv_Callback, user: rawptr) -> bool {
	pair: SdbKv
	sdb_dump_begin(db)
	for sdb_dump_next(db, &pair) {
		if sdb_ht_find_kvp(db.ht, pair.key, nil) != nil {
			continue
		}
		position, end := db.pos, db.dump_end_pos
		proceed := callback(user, &pair)
		db.pos = position
		db.dump_end_pos = end
		if !proceed {
			return false
		}
	}
	return true
}

// Call the callback for all pairs until it returns false, those in the file
// first. Returns whether the iteration was complete.
@(export)
sdb_foreach :: proc "c" (db: ^Sdb, callback: SdbKv_Callback, user: rawptr) -> c.bool {
	if !precondition(db != nil && callback != nil) {
		return false
	}
	db.depth += 1
	completed := foreach_on_disk(db, callback, user) && bool(sdb_ht_foreach_kv(db.ht, callback, user))
	db.depth -= 1
	return c.bool(completed)
}

// Move the pairs in memory to the file, which is replaced. Those which are too
// large for the format stay in memory. Returns false if there is no file or if
// it cannot be written, which leaves both the pairs in memory and the file as
// they are.
@(export)
sdb_sync :: proc "c" (db: ^Sdb) -> c.bool {
	if db == nil || !sdb_disk_create(db) {
		return false
	}
	insert :: proc "c" (db: rawptr, pair: ^SdbKv) -> c.bool {
		sdb_disk_insert((^Sdb)(db), pair.key, pair.value)
		return true
	}
	foreach_on_disk(db, insert, db)
	sdb_ht_foreach_kv(db.ht, insert, db)
	if !sdb_disk_finish(db) {
		return false
	}
	sdb_ht_foreach_kv(db.ht, proc "c" (user: rawptr, pair: ^SdbKv) -> c.bool {
			db := (^Sdb)(user)
			if cdb_find(&db.db, sdb_hash(pair.key), str_slice(pair.key)) == .Found {
				sdb_remove(db, pair.key)
			}
			return true
		}, db)
	return true
}

// Start an iteration over the pairs in the file.
@(export)
sdb_dump_begin :: proc "c" (db: ^Sdb) {
	if !precondition(db != nil) {
		return
	}
	db.pos = 0
	db.dump_end_pos = 0
	if db.fd == -1 {
		return
	}
	buffer: [4]u8
	if bytes := cdb_read(&db.db, buffer[:], 0); bytes != nil {
		db.dump_end_pos = load_u32le(bytes)
		db.pos = CDB_HEADER_SIZE
	}
}

// Get the next pair of the file, whose strings must not be changed. Returns
// false after the last one, or if the file is malformed.
@(export)
sdb_dump_next :: proc "c" (db: ^Sdb, pair: ^SdbKv) -> c.bool {
	if !precondition(db != nil && pair != nil) {
		return false
	}
	// The end is read from the file, so it may be wrong.
	end := min(db.dump_end_pos, db.db.size)
	if db.db.data == nil || db.pos >= end {
		return false
	}
	key_size, value_size, ok := cdb_pair_sizes(&db.db, db.pos)
	total := CDB_LENGTHS_SIZE + key_size + value_size
	if !ok || key_size < 2 || value_size < 1 || total > end - db.pos {
		return false
	}
	bytes := db.db.data[db.pos:][CDB_LENGTHS_SIZE:total]
	if bytes[key_size - 1] != 0 || bytes[len(bytes) - 1] != 0 {
		return false
	}
	db.pos += total
	pair.key = cstring(raw_data(bytes))
	pair.lengths.key = key_size - 1
	pair.value = cstring(raw_data(bytes[key_size:]))
	pair.lengths.value = value_size - 1
	return true
}

// Get the number of pairs in the file and in memory. Returns false if db is nil
// or neither is requested.
@(export)
sdb_stats :: proc "c" (db: ^Sdb, disk, memory: ^u32) -> c.bool {
	if db == nil {
		return false
	}
	if disk != nil {
		disk^ = count_disk(db) if db.fd != -1 else 0
	}
	if memory != nil {
		memory^ = ht_ss_size(db.ht)
	}
	return disk != nil || memory != nil
}

@(export)
sdb_config :: proc "c" (db: ^Sdb, options: c.int) {
	db.options = options
}

// Delete the file and release everything. Only the empty structure is left,
// which must be released with free().
@(export)
sdb_unlink :: proc "c" (db: ^Sdb) -> c.bool {
	if db == nil {
		return false
	}
	ok := sdb_disk_unlink(db)
	release_and_clear(db)
	return ok
}

// Replace the content of a database by the one of source, which is released.
@(export)
sdb_drain :: proc "c" (destination, source: ^Sdb) {
	if destination != nil && source != nil {
		source.refs = destination.refs
		release_and_clear(destination)
		destination^ = source^
		// The copied pointer points into source.
		destination.m.buffer.data = raw_data(&destination.m.buffer_data)
		free(source)
	}
}

@(private = "file")
copy_pair :: proc "c" (destination: rawptr, pair: ^SdbKv) -> c.bool {
	sdb_set((^Sdb)(destination), pair.key, pair.value)
	return true
}

@(private = "file")
copy_namespace :: proc "contextless" (source, destination: ^Sdb, parent: ^Sdb_Ancestor) {
	sdb_foreach(source, copy_pair, destination)
	self := Sdb_Ancestor{source, parent}
	// The list of ancestors is only used during the recursion.
	ancestors := (^Sdb_Ancestor)(rawptr(&self))
	if source.ns == nil {
		return
	}
	for node := source.ns.head; node != nil; node = node.next {
		ns := (^SdbNs)(node.val)
		if !sdb_is_ancestor(ancestors, ns.sdb) {
			copy_namespace(ns.sdb, sdb_ns(destination, ns.name, 1), ancestors)
		}
	}
}

// Copy all pairs and namespaces, except for namespaces which contain
// themselves.
@(export)
sdb_copy :: proc "c" (source, destination: ^Sdb) {
	copy_namespace(source, destination, nil)
}

// Remove the keys which match the pattern, see sdb_match().
@(export)
sdb_unset_like :: proc "c" (db: ^Sdb, pattern: cstring) -> c.int {
	Unset :: struct {
		db:      ^Sdb,
		pattern: cstring,
	}
	unset := Unset{db, pattern}
	return c.int(sdb_foreach(db, proc "c" (user: rawptr, pair: ^SdbKv) -> c.bool {
				unset := (^Unset)(user)
				if sdb_match(pair.key, unset.pattern) {
					sdb_unset(unset.db, pair.key)
				}
				return true
			}, &unset))
}
