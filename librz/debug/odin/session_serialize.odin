// SPDX-FileCopyrightText: 2017 rkx1209 <rkx1209dev@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Format of the database:
//
// maxcnum=<u32>
// /registers
//   0x<offset | arena << 16>=[{cnum:<int>, data:<u64>}, ..]
// /memory
//   0x<addr>=[{cnum:<int>, data:<u8>}, ..]
// /checkpoints
//   0x<cnum>={
//     registers:[{arena:<int>, bytes:<base64>, size:<int>}, ..],
//     snaps:[{name:<str>, addr:<u64>, addr_end:<u64>, size:<u32>,
//             data:<base64>, perm:<int>, user:<int>, shared:<bool>}, ..]
//   }
//
// In a directory, each namespace has its own file. Elements with missing fields
// or fields of the wrong type are left out when a session is loaded.

// Enough for all numbers in a key
@(private = "file")
KEY_SIZE :: 32

@(private = "file")
set_json :: proc "contextless" (db: ^util.Sdb, key: u64, j: ^util.Pj) {
	name: [KEY_SIZE]u8
	util.snprintf(raw_data(&name), len(name), "0x%llx", c.ulonglong(key))
	util.sdb_set(db, cstring(raw_data(&name)), cstring(util.pj_string(j)))
	util.pj_free(j)
}

@(private = "file")
save_changes :: proc "contextless" (db: ^util.Sdb, key: u64, vector: ^util.Vector, $T: typeid) -> bool {
	j := util.pj_new()
	if j == nil {
		return false
	}
	util.pj_a(j)
	for change in ([^]T)(vector.a)[:vector.len] {
		util.pj_o(j)
		util.pj_kN(j, "cnum", i64(change.cnum))
		util.pj_kn(j, "data", u64(change.data))
		util.pj_end(j)
	}
	util.pj_end(j)
	set_json(db, key, j)
	return true
}

@(private = "file")
save_register :: proc "c" (db: rawptr, key: u64, value: rawptr) -> c.bool {
	return c.bool(save_changes((^util.Sdb)(db), key, (^util.Vector)(value), Register_Change))
}

@(private = "file")
save_memory :: proc "c" (db: rawptr, key: u64, value: rawptr) -> c.bool {
	return c.bool(save_changes((^util.Sdb)(db), key, (^util.Vector)(value), Memory_Change))
}

// Adds the bytes in base64. Returns false if there is not enough memory.
@(private = "file")
save_bytes :: proc "contextless" (j: ^util.Pj, key: cstring, data: [^]u8, size: c.int) -> bool {
	text := util.sdb_encode(data, size)
	if text == nil {
		return false
	}
	util.pj_ks(j, key, cstring(text))
	util.free(text)
	return true
}

@(private = "file")
save_checkpoint :: proc "contextless" (j: ^util.Pj, checkpoint: ^Debug_Checkpoint) -> bool {
	util.pj_o(j)
	util.pj_ka(j, "registers")
	for arena, i in checkpoint.arena {
		// A loaded checkpoint only has the arenas that were saved.
		if arena == nil || arena.bytes == nil {
			continue
		}
		util.pj_o(j)
		util.pj_kn(j, "arena", u64(i))
		save_bytes(j, "bytes", arena.bytes, arena.size) or_return
		util.pj_kn(j, "size", u64(arena.size))
		util.pj_end(j)
	}
	util.pj_end(j)

	util.pj_ka(j, "snaps")
	node := first_node(checkpoint.snaps)
	for snap in next_value(&node, ^Debug_Snap) {
		util.pj_o(j)
		util.pj_ks(j, "name", snap.name)
		util.pj_kn(j, "addr", snap.addr)
		util.pj_kn(j, "addr_end", snap.addr_end)
		util.pj_kn(j, "size", u64(snap.size))
		save_bytes(j, "data", snap.data, c.int(snap.size)) or_return
		util.pj_kn(j, "perm", u64(snap.perm))
		util.pj_kn(j, "user", u64(snap.user))
		util.pj_kb(j, "shared", snap.shared)
		util.pj_end(j)
	}
	util.pj_end(j)
	util.pj_end(j)
	return true
}

@(export)
rz_debug_session_serialize :: proc "c" (session: ^Debug_Session, db: ^util.Sdb) {
	util.sdb_num_set(db, "maxcnum", u64(session.maxcnum))
	util.ht_up_foreach(session.registers, save_register, util.sdb_ns(db, "registers", 1))
	util.ht_up_foreach(session.memory, save_memory, util.sdb_ns(db, "memory", 1))
	checkpoints := util.sdb_ns(db, "checkpoints", 1)
	vector := session.checkpoints
	for &checkpoint in ([^]Debug_Checkpoint)(vector.a)[:vector.len] {
		j := util.pj_new()
		if j == nil {
			return
		}
		if !save_checkpoint(j, &checkpoint) {
			util.pj_free(j)
			return
		}
		set_json(checkpoints, u64(u32(checkpoint.cnum)), j)
	}
}

@(private = "file")
file_path :: proc "contextless" (directory, name: cstring) -> cstring {
	return util.rz_str_newf("%s/%s.sdb", directory, name)
}

@(private = "file")
write_file :: proc "contextless" (db: ^util.Sdb, directory, name: cstring) -> bool {
	path := file_path(directory, name)
	defer util.free(rawptr(path))
	util.sdb_file(db, path)
	ok := util.sdb_sync(db)
	if !ok {
		libc.fprintf(libc.stderr, "Failed to sync %s to %s\n", name, path)
	}
	util.sdb_close(db)
	return bool(ok)
}

// Writes the files of the session to a directory, which must exist.
@(export)
rz_debug_session_save :: proc "c" (session: ^Debug_Session, path: cstring) -> c.bool {
	db := util.sdb_new0()
	if db == nil {
		return false
	}
	defer util.sdb_free(db)
	rz_debug_session_serialize(session, db)
	if !util.rz_file_is_directory(path) {
		libc.fprintf(libc.stderr, "Error: %s is not a directory\n", path)
		return false
	}
	if !write_file(db, path, "session") {
		return false
	}
	node := first_node(db.ns)
	for ns in next_value(&node, ^util.SdbNs) {
		if !write_file(ns.sdb, path, ns.name) {
			return false
		}
	}
	return true
}

// Returns the member with the name if it has the type.
@(private = "file")
member :: proc "contextless" (object: ^util.Json, name: cstring, type: util.Json_Type) -> (value: ^util.Json, ok: bool) {
	value = util.rz_json_get(object, name)
	return value, value != nil && value.type == type
}

// Parses the value of the pair. The caller releases the text and the document,
// also on failure.
@(private = "file")
parse_value :: proc "contextless" (pair: ^util.SdbKv, type: util.Json_Type) -> (text: [^]u8, json: ^util.Json, ok: bool) {
	text = util.sdbkv_dup_value(pair)
	if text == nil {
		return
	}
	json = util.rz_json_parse(text)
	return text, json, json != nil && json.type == type
}

@(private = "file")
load_changes :: proc "contextless" (table: ^util.HtUP, pair: ^util.SdbKv, $T: typeid) -> bool {
	text, json, ok := parse_value(pair, .Array)
	defer util.free(text)
	defer util.rz_json_free(json)
	if !ok {
		return true
	}
	changes := util.rz_vector_new(size_of(T), nil, nil)
	if changes == nil {
		libc.fprintf(libc.stderr, "Error: failed to allocate RzVector.\n")
		return false
	}
	if !util.ht_up_insert(table, util.sdb_atoi(pair.key), changes) {
		// Another spelling of the same key, the first one is kept.
		util.rz_vector_free(changes)
		return true
	}
	for child := json.children.first; child != nil; child = child.next {
		if child.type != .Object {
			continue
		}
		cnum := member(child, "cnum", .Integer) or_continue
		data := member(child, "data", .Integer) or_continue
		change := T {
			cnum = c.int(cnum.number.signed),
		}
		change.data = type_of(change.data)(data.number.unsigned)
		util.rz_vector_push(changes, &change)
	}
	return true
}

@(private = "file")
load_register :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	return c.bool(load_changes((^util.HtUP)(user), pair, Register_Change))
}

@(private = "file")
load_memory :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	return c.bool(load_changes((^util.HtUP)(user), pair, Memory_Change))
}

// Returns nil if a field is missing or invalid.
@(private = "file")
load_arena :: proc "contextless" (json: ^util.Json) -> (type: int, arena: ^reg.Arena) {
	index, ok := member(json, "arena", .Integer)
	if !ok {
		return
	}
	type = int(c.int(index.number.signed))
	if type < 0 || type >= reg.TYPE_COUNT {
		return
	}
	size_json, has_size := member(json, "size", .Integer)
	if !has_size {
		return
	}
	size := c.int(size_json.number.signed)
	if size < 0 {
		return
	}
	text, has_bytes := member(json, "bytes", .String)
	if !has_bytes {
		return
	}
	length: c.int
	data := util.sdb_decode(text.text, &length)
	defer util.free(data)
	if data == nil || length < 1 {
		return
	}
	arena = reg.rz_reg_arena_new(c.size_t(size))
	if arena != nil && arena.bytes != nil {
		copy(arena.bytes[:arena.size], data[:length])
	}
	return
}

// Returns nil if a field is missing or invalid, or if the data is too short.
@(private = "file")
load_snap :: proc "contextless" (json: ^util.Json) -> ^Debug_Snap {
	name, has_name := member(json, "name", .String)
	text, has_data := member(json, "data", .String)
	size, has_size := member(json, "size", .Integer)
	addr, has_addr := member(json, "addr", .Integer)
	addr_end, has_addr_end := member(json, "addr_end", .Integer)
	perm, has_perm := member(json, "perm", .Integer)
	user, has_user := member(json, "user", .Integer)
	shared, has_shared := member(json, "shared", .Boolean)
	if !has_name ||
	   !has_data ||
	   !has_size ||
	   !has_addr ||
	   !has_addr_end ||
	   !has_perm ||
	   !has_user ||
	   !has_shared {
		return nil
	}
	length: c.int
	data := util.sdb_decode(text.text, &length)
	if data == nil || length < 1 || u64(length) < u64(u32(size.number.unsigned)) {
		util.free(data)
		return nil
	}
	snap := (^Debug_Snap)(util.calloc(1, size_of(Debug_Snap)))
	if snap == nil {
		util.free(data)
		return nil
	}
	snap^ = {
		name     = util.rz_str_dup(name.text),
		addr     = addr.number.unsigned,
		addr_end = addr_end.number.unsigned,
		size     = u32(size.number.unsigned),
		data     = data,
		perm     = c.int(perm.number.signed),
		user     = c.int(user.number.signed),
		shared   = shared.number.unsigned != 0,
	}
	return snap
}

@(private = "file")
load_checkpoint :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	text, json, ok := parse_value(pair, .Object)
	defer util.free(text)
	defer util.rz_json_free(json)
	if !ok {
		return true
	}
	registers := member(json, "registers", .Array) or_else nil
	if registers == nil {
		return true
	}
	checkpoint := Debug_Checkpoint {
		cnum  = c.int(util.sdb_atoi(pair.key)),
		snaps = new_snap_list(),
	}
	for child := registers.children.first; child != nil; child = child.next {
		if type, arena := load_arena(child); arena != nil {
			reg.rz_reg_arena_free(checkpoint.arena[type])
			checkpoint.arena[type] = arena
		}
	}
	if snaps, has_snaps := member(json, "snaps", .Array); has_snaps {
		for child := snaps.children.first; child != nil; child = child.next {
			if snap := load_snap(child); snap != nil {
				util.rz_list_append(checkpoint.snaps, snap)
			}
		}
	}
	util.rz_vector_push((^util.Vector)(user), &checkpoint)
	return true
}

@(private = "file")
compare_checkpoints :: proc "c" (a, b, _: rawptr) -> c.int {
	// Unsigned like the position which the checkpoints are searched for
	x := u32((^Debug_Checkpoint)(a).cnum)
	y := u32((^Debug_Checkpoint)(b).cnum)
	return c.int(x > y) - c.int(x < y)
}

@(private = "file")
load_namespace :: proc "contextless" (
	db: ^util.Sdb,
	name: cstring,
	load: util.SdbKv_Callback,
	output: rawptr,
) -> bool {
	ns := util.sdb_ns(db, name, 0)
	if ns == nil {
		libc.fprintf(libc.stderr, "Error: missing %s namespace\n", name)
		return false
	}
	util.sdb_foreach(ns, load, output)
	return true
}

// Adds the content of the database to an empty session, up to the first missing
// namespace.
@(export)
rz_debug_session_deserialize :: proc "c" (session: ^Debug_Session, db: ^util.Sdb) {
	session.maxcnum = u32(util.sdb_num_get(db, "maxcnum"))
	if load_namespace(db, "memory", load_memory, session.memory) &&
	   load_namespace(db, "registers", load_register, session.registers) &&
	   load_namespace(db, "checkpoints", load_checkpoint, session.checkpoints) {
		// The database has no order.
		util.rz_vector_sort(session.checkpoints, compare_checkpoints, false, nil)
	}
}

// Copies a file into the namespace.
@(private = "file")
read_file :: proc "contextless" (db: ^util.Sdb, directory, name, ns: cstring) -> bool {
	path := file_path(directory, name)
	defer util.free(rawptr(path))
	source := util.sdb_new0()
	defer util.sdb_free(source)
	if util.sdb_open(source, path) == -1 {
		libc.fprintf(libc.stderr, "Error: failed to load %s into sdb\n", path)
		return false
	}
	util.sdb_copy(source, util.sdb_ns_path(db, ns, 1))
	return true
}

// Loads a directory of rz_debug_session_save() into debug.session, which must be
// empty, and moves the debuggee to its beginning.
@(export)
rz_debug_session_load :: proc "c" (debug: ^Debug, path: cstring) -> c.bool {
	db := util.sdb_new0()
	if db == nil {
		return false
	}
	defer util.sdb_free(db)
	if !read_file(db, path, "session", "") ||
	   !read_file(db, path, "registers", "registers") ||
	   !read_file(db, path, "memory", "memory") ||
	   !read_file(db, path, "checkpoints", "checkpoints") {
		return false
	}
	rz_debug_session_deserialize(debug.session, db)
	rz_debug_session_restore_reg_mem(debug, 0)
	return true
}
