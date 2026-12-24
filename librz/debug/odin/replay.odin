// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 jduck <github.jdrake@qoop.org>
// SPDX-FileCopyrightText: 2009-2018 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 saucec0de
// SPDX-License-Identifier: LGPL-3.0-only

// Moving within the record of a session. All procedures need debug.session.
package rz_debug

import "core:c"
import "core:c/libc"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_bp_get_in :: proc(bp: ^Breakpoint, addr: u64, perm: c.int) -> ^Breakpoint_Item ---
	rz_debug_session_restore_reg_mem :: proc(debug: ^Debug, cnum: u32) ---
}

@(export)
rz_debug_goto_cnum :: proc "c" (debug: ^Debug, cnum: u32) -> c.bool {
	if cnum > debug.session.maxcnum {
		libc.fprintf(libc.stderr, "Error: out of cnum range\n")
		return false
	}
	debug.session.cnum = cnum
	rz_debug_session_restore_reg_mem(debug, cnum)
	return true
}

// Goes back to the start if there are not enough steps, or if steps is negative.
// Returns the number of steps.
@(export)
rz_debug_step_back :: proc "c" (debug: ^Debug, steps: c.int) -> c.int {
	cnum := debug.session.cnum
	count := min(u32(steps), cnum)
	return c.int(count) if rz_debug_goto_cnum(debug, cnum - count) else -1
}

// Goes forward to the end if there are not enough steps, or if steps is negative.
// Returns the number of steps.
@(export)
rz_debug_step_cnum :: proc "c" (debug: ^Debug, steps: c.int) -> c.int {
	cnum := debug.session.cnum
	count := min(u32(steps), debug.session.maxcnum - cnum)
	rz_debug_goto_cnum(debug, cnum + count)
	return c.int(count)
}

// Returns the recorded values of the program counter in the order of their cnum.
// ok is false if there are none.
@(private = "file")
recorded_pcs :: proc "contextless" (debug: ^Debug, pc: ^reg.Item) -> (changes: []Register_Change, ok: bool) {
	key := u64(pc.offset | pc.arena << 16)
	vector := (^util.Vector)(util.ht_up_find(debug.session.registers, key, nil))
	if vector == nil {
		return nil, false
	}
	return ([^]Register_Change)(vector.a)[:vector.len], true
}

@(private = "file")
goto_breakpoint :: proc "contextless" (debug: ^Debug, change: Register_Change) -> bool {
	if rz_bp_get_in(debug.bp, change.data, PERMISSION_EXECUTE) == nil {
		return false
	}
	libc.fprintf(libc.stderr, "hit breakpoint at: 0x%llx cnum: %d\n", c.ulonglong(change.data), change.cnum)
	rz_debug_goto_cnum(debug, u32(change.cnum))
	return true
}

// Goes to the next breakpoint, or else to the end of the record.
forward_to_breakpoint :: proc "contextless" (debug: ^Debug) -> c.int {
	pc := reg.rz_reg_get_by_role(debug.reg, ROLE_PC)
	if pc == nil {
		return 0
	}
	changes, _ := recorded_pcs(debug, pc)
	for change in changes {
		if u32(change.cnum) > debug.session.cnum && goto_breakpoint(debug, change) {
			return debug.tid
		}
	}
	rz_debug_goto_cnum(debug, debug.session.maxcnum)
	return debug.tid
}

// Goes to the previous breakpoint, or else to the start of the record.
@(export)
rz_debug_continue_back :: proc "c" (debug: ^Debug) -> c.bool {
	pc := reg.rz_reg_get_by_role(debug.reg, ROLE_PC)
	if pc == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "debug: no PC register known")
		return false
	}
	changes, ok := recorded_pcs(debug, pc)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "debug: cannot find PC change vector")
		return false
	}
	#reverse for change in changes {
		if u32(change.cnum) < debug.session.cnum && goto_breakpoint(debug, change) {
			return true
		}
	}
	if debug.session.maxcnum > 0 {
		rz_debug_goto_cnum(debug, 0)
	}
	return true
}
