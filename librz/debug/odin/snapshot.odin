// SPDX-FileCopyrightText: 2015-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2015-2020 rkx1209 <rkx1209dev@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import hash "rz:hash/odin"
import util "rz:util/odin"

@(export)
rz_debug_snap_free :: proc "c" (snap: ^Debug_Snap) {
	if snap != nil {
		util.free(rawptr(snap.name))
		util.free(snap.data)
		util.free(snap)
	}
}

// Copies the memory of the map.
@(export)
rz_debug_snap_map :: proc "c" (debug: ^Debug, area: ^Debug_Map) -> ^Debug_Snap {
	if !util.precondition(debug != nil && area != nil) {
		return nil
	}
	if area.size < 1 {
		libc.fprintf(libc.stderr, "Invalid map size\n")
		return nil
	}
	snap := (^Debug_Snap)(util.calloc(1, size_of(Debug_Snap)))
	if snap == nil {
		return nil
	}
	snap.name = util.rz_str_dup(area.name)
	snap.addr = area.addr
	snap.addr_end = area.addr_end
	snap.size = u32(area.size)
	snap.perm = area.perm
	snap.user = area.user
	snap.shared = area.shared
	snap.data = ([^]u8)(util.calloc(c.size_t(area.size), 1))
	if snap.data == nil {
		rz_debug_snap_free(snap)
		return nil
	}
	libc.fprintf(libc.stderr, "Reading %d byte(s) from 0x%08llx...\n", snap.size, c.ulonglong(snap.addr))
	debug.iob.read_at(debug.iob.io, snap.addr, snap.data, c.size_t(snap.size))
	return snap
}

@(export)
rz_debug_snap_contains :: proc "c" (snap: ^Debug_Snap, addr: u64) -> c.bool {
	return snap.addr <= addr && addr < snap.addr_end
}

// Returns the owned SHA-256 digest of the memory. size can be nil.
@(export)
rz_debug_snap_get_hash :: proc "c" (debug: ^Debug, snap: ^Debug_Snap, size: ^u32) -> [^]u8 {
	return hash.rz_hash_cfg_calculate_small_block(debug.hash, "sha256", snap.data, u64(snap.size), size)
}

@(export)
rz_debug_snap_is_equal :: proc "c" (debug: ^Debug, a, b: ^Debug_Snap) -> c.bool {
	size: u32
	digest := rz_debug_snap_get_hash(debug, a, &size)
	defer util.free(digest)
	other := rz_debug_snap_get_hash(debug, b, nil)
	defer util.free(other)
	return digest != nil && other != nil && string(digest[:size]) == string(other[:size])
}
