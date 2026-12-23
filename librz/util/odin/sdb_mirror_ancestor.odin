// SPDX-FileCopyrightText: pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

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
