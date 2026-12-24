// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"

// Writes the bytes of the breakpoint to the memory, or the original ones if set
// is false.
@(export)
rz_bp_restore_one :: proc "c" (bp: ^Breakpoint, item: ^Breakpoint_Item, set: c.bool) {
	data := item.bbytes if set else item.obytes
	if item.hw != 0 || data == nil {
		libc.fprintf(libc.stderr, "hw breakpoints not yet supported\n")
		return
	}
	bp.iob.write_at(bp.iob.io, item.addr, data, c.size_t(item.size))
}

@(export)
rz_bp_restore :: proc "c" (bp: ^Breakpoint, set: c.bool) -> c.int {
	return c.int(rz_bp_restore_except(bp, set, max(u64)))
}

// Sets all enabled breakpoints in the process, or removes all if set is false.
// Those at addr are left out, unless it is 0. The debugger plugin comes first,
// software breakpoints which it does not handle are written to the memory.
@(export)
rz_bp_restore_except :: proc "c" (bp: ^Breakpoint, set: c.bool, addr: u64) -> c.bool {
	if set && bp.bpinmaps && bp.ctx.maps_sync != nil {
		bp.ctx.maps_sync(bp.ctx.user)
	}
	node := first_node(bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		if addr != 0 && item.addr == addr {
			continue
		}
		if set && (item.enabled == 0 || !rz_bp_is_valid(bp, item)) {
			continue
		}
		if bp.breakpoint != nil && bp.breakpoint(bp, item, set) != 0 {
			continue
		}
		if item.hw == 0 {
			rz_bp_restore_one(bp, item, set)
		}
	}
	return true
}
