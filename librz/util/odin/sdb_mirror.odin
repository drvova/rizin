// SPDX-FileCopyrightText: pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "core:c"

// Mirrors Sdb in sdb.h.
Sdb :: struct {
	dir, path, name: cstring,
	fd, refs, lock:  c.int,
	db:              struct #align (align_of(rawptr)) {
		_: [48]u8,
	},
	m:               struct #align (align_of(rawptr)) {
		_: [11336]u8,
	},
	ht:              ^HtSS,
	eod, pos:        u32,
	dump_end_pos:    u32,
	fdump:           c.int,
	ndump:           cstring,
	options:         c.int,
	ns_lock:         c.int,
	ns:              ^List,
	depth:           u32,
}

#assert(size_of(rawptr) != 8 || offset_of(Sdb, ns) == 11464)
#assert(size_of(rawptr) != 8 || size_of(Sdb) == 11480)

// Mirrors SdbNs.
SdbNs :: struct {
	name: cstring,
	hash: u32,
	sdb:  ^Sdb,
}

#assert(size_of(rawptr) != 8 || size_of(SdbNs) == 24)

SdbKv :: HtSSKv
