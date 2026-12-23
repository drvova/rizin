// SPDX-FileCopyrightText: 2011-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_new0 :: proc() -> ^Sdb ---
	sdb_free :: proc(db: ^Sdb) -> c.bool ---
	sdb_sync :: proc(db: ^Sdb) -> c.bool ---
	sdb_hash :: proc(text: cstring) -> u32 ---
}

// Mirrors SDB_MAX_PATH in sdb.h.
@(private = "file")
MAX_PATH :: 256

// A database on the path from the root to the current namespace. sdb_ns_set() can
// create cycles, so code which visits all namespaces recursively has to skip the
// ones which it is already in.
Sdb_Ancestor :: struct {
	db:     ^Sdb,
	parent: ^Sdb_Ancestor,
}

sdb_is_ancestor :: proc "contextless" (ancestor: ^Sdb_Ancestor, db: ^Sdb) -> bool {
	for current := ancestor; current != nil; current = current.parent {
		if current.db == db {
			return true
		}
	}
	return false
}

@(private = "file")
lock_namespaces :: proc "contextless" (db: ^Sdb, lock, depth: c.int, parent: ^Sdb_Ancestor) {
	db.ns_lock = lock
	if depth == 0 || db.ns == nil {
		return
	}
	self := Sdb_Ancestor{db, parent}
	for node := db.ns.head; node != nil; node = node.next {
		child := (^SdbNs)(node.val).sdb
		// The pointer to self is only used during the call.
		if ancestors := (^Sdb_Ancestor)(rawptr(&self)); !sdb_is_ancestor(ancestors, child) {
			lock_namespaces(child, lock, depth - 1, ancestors)
		}
	}
}

// Refuse new namespaces in db unless lock is 0. depth is the number of levels below
// db to change as well, or -1 for all of them.
@(export)
sdb_ns_lock :: proc "c" (db: ^Sdb, lock, depth: c.int) {
	lock_namespaces(db, lock, depth, nil)
}

@(private = "file")
namespace_free :: proc "contextless" (ns: ^SdbNs) {
	sdb_free(ns.sdb)
	free(rawptr(ns.name))
	free(ns)
}

// Remove all namespaces of db and release their databases. This does not recurse
// for databases which are only used here, because the nesting depth comes from the
// input and can exceed the stack.
@(export)
sdb_ns_free_all :: proc "c" (db: ^Sdb) {
	if db == nil || db.ns == nil {
		return
	}
	pending := db.ns
	db.ns = nil
	for pending.length > 0 {
		ns := (^SdbNs)(rz_list_pop_head(pending))
		if child := ns.sdb; child != nil && child.refs == 1 && child.ns != nil {
			// sdb_free() below destroys it.
			rz_list_join(pending, child.ns)
		}
		namespace_free(ns)
	}
	rz_list_free(pending)
}

// Returns a namespace with a new database. Fails if the path which it gets from the
// one of db is too long.
@(private = "file")
namespace_new :: proc "contextless" (db: ^Sdb, name: cstring, hash: u32) -> ^SdbNs {
	directory := input_bytes(([^]u8)(db.dir), -1) if db.dir != nil else nil
	if len(directory) > 0 && len(directory) + int(strlen(name)) + 3 > MAX_PATH {
		return nil
	}
	ns := (^SdbNs)(calloc(1, size_of(SdbNs)))
	if ns == nil {
		return nil
	}
	ns.hash = hash
	ns.name = rz_str_dup(name)
	ns.sdb = sdb_new0()
	if ns.name == nil || ns.sdb == nil {
		namespace_free(ns)
		return nil
	}
	if len(directory) > 0 {
		ns.sdb.path = rz_str_newf("%s.%s", db.dir, name)
	}
	ns.sdb.name = rz_str_dup(name)
	return ns
}

@(private = "file")
find_namespace :: proc "contextless" (db: ^Sdb, name: cstring, hash: u32) -> ^SdbNs {
	if db.ns == nil {
		return nil
	}
	for node := db.ns.head; node != nil; node = node.next {
		ns := (^SdbNs)(node.val)
		if ns.hash == hash && strcmp(ns.name, name) == 0 {
			return ns
		}
	}
	return nil
}

// Takes the ownership of ns, also on failure.
@(private = "file")
append_namespace :: proc "contextless" (db: ^Sdb, ns: ^SdbNs) -> bool {
	if db.ns == nil {
		// After sdb_ns_free_all().
		db.ns = rz_list_new()
	}
	if db.ns == nil || rz_list_append(db.ns, ns) == nil {
		namespace_free(ns)
		return false
	}
	return true
}

// Remove the first namespace with this name or with this database. Both may be nil.
@(export)
sdb_ns_unset :: proc "c" (db: ^Sdb, name: cstring, other: ^Sdb) -> c.bool {
	if db == nil || db.ns == nil || (name == nil && other == nil) {
		return false
	}
	for node := db.ns.head; node != nil; node = node.next {
		ns := (^SdbNs)(node.val)
		if (name != nil && strcmp(name, ns.name) == 0) || (other != nil && ns.sdb == other) {
			namespace_free(ns)
			rz_list_delete(db.ns, node)
			return true
		}
	}
	return false
}

// Use an existing database as a namespace of db, which gets its own reference to
// it. Returns 0 if it is that namespace already or if it could not be added.
@(export)
sdb_ns_set :: proc "c" (db: ^Sdb, name: cstring, other: ^Sdb) -> c.int {
	if db == nil || other == nil || name == nil {
		return 0
	}
	hash := sdb_hash(name)
	if ns := find_namespace(db, name, hash); ns != nil {
		if ns.sdb == other {
			return 0
		}
		// First, because other can be a namespace of the old one.
		other.refs += 1
		sdb_free(ns.sdb)
		ns.sdb = other
		return 1
	}
	if db.ns_lock != 0 {
		return 0
	}
	ns := (^SdbNs)(malloc(size_of(SdbNs)))
	if ns == nil {
		return 0
	}
	ns^ = {rz_str_dup(name), hash, other}
	if ns.name == nil {
		free(ns)
		return 0
	}
	other.refs += 1
	return c.int(append_namespace(db, ns))
}

// Returns the namespace, which belongs to db, or nil. It is created if it does not
// exist unless create is 0.
@(export)
sdb_ns :: proc "c" (db: ^Sdb, name: cstring, create: c.int) -> ^Sdb {
	if db == nil || name == nil || ([^]u8)(name)[0] == 0 {
		return nil
	}
	hash := sdb_hash(name)
	if ns := find_namespace(db, name, hash); ns != nil {
		return ns.sdb
	}
	if create == 0 || db.ns_lock != 0 {
		return nil
	}
	ns := namespace_new(db, name, hash)
	return ns.sdb if ns != nil && append_namespace(db, ns) else nil
}

// Same as sdb_ns() for names of nested namespaces, separated by '/'. Returns db for
// an empty path.
@(export)
sdb_ns_path :: proc "c" (db: ^Sdb, path: cstring, create: c.int) -> ^Sdb {
	if db == nil || path == nil || ([^]u8)(path)[0] == 0 {
		return db
	}
	names := rz_str_dup(path)
	if names == nil {
		return nil
	}
	defer free(rawptr(names))
	current := db
	name := names
	for current != nil {
		slash := libc.strchr(name, '/')
		if slash == nil {
			return sdb_ns(current, name, create)
		}
		slash[0] = 0
		current = sdb_ns(current, name, create)
		name = cstring(([^]u8)(slash)[1:])
	}
	return nil
}

@(private = "file")
sync_namespaces :: proc "contextless" (db: ^Sdb, visited: ^List) {
	if db.ns != nil {
		for node := db.ns.head; node != nil; node = node.next {
			ns := (^SdbNs)(node.val)
			if rz_list_contains(visited, ns) {
				continue
			}
			rz_list_append(visited, ns)
			sync_namespaces(ns.sdb, visited)
			sdb_sync(ns.sdb)
		}
	}
	sdb_sync(db)
}

// Write db and all its namespaces to their files.
@(export)
sdb_ns_sync :: proc "c" (db: ^Sdb) {
	visited := rz_list_new()
	sync_namespaces(db, visited)
	rz_list_free(visited)
}
