// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 jduck <github.jdrake@qoop.org>
// SPDX-FileCopyrightText: 2009-2018 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 saucec0de
// SPDX-License-Identifier: LGPL-3.0-only

// How the debugger stops: the breakpoints of a process, waiting for an event,
// and the two stages of a breakpoint that was hit:
//
// 1. stop_at_breakpoint() removes all software breakpoints from the memory and
//    corrects the program counter.
// 2. recoil() steps over the instruction at the breakpoint when the execution is
//    resumed, and then writes the breakpoints again.
package rz_debug

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_bp_size_at :: proc(bp: ^Breakpoint, addr: u64) -> c.size_t ---
	rz_bp_get_at :: proc(bp: ^Breakpoint, addr: u64) -> ^Breakpoint_Item ---
	rz_bp_get_ending_at :: proc(bp: ^Breakpoint, addr: u64) -> ^Breakpoint_Item ---
	rz_bp_add_sw :: proc(bp: ^Breakpoint, addr: u64, size, perm: c.int) -> ^Breakpoint_Item ---
	rz_bp_add_hw :: proc(bp: ^Breakpoint, addr: u64, size, perm: c.int) -> ^Breakpoint_Item ---
	rz_bp_watch_add :: proc(bp: ^Breakpoint, addr: u64, size, hw, perm: c.int) -> ^Breakpoint_Item ---
	rz_bp_restore :: proc(bp: ^Breakpoint, set: c.bool) -> c.int ---
	rz_bp_restore_except :: proc(bp: ^Breakpoint, set: c.bool, addr: u64) -> c.bool ---
	rz_debug_trace_pc :: proc(debug: ^Debug, pc: u64) -> c.int ---
}

// Mirrors RZ_PERM_X.
PERMISSION_EXECUTE :: 1

// Updates the addresses of the breakpoints which have an expression.
@(export)
rz_debug_bp_update :: proc "c" (debug: ^Debug) {
	node := first_node(debug.bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		if item.expr != nil {
			item.addr = debug.corebind.numGet(debug.corebind.core, item.expr)
		}
	}
}

// Moves all breakpoints together with the program.
@(export)
rz_debug_bp_rebase :: proc "c" (debug: ^Debug, old_base, new_base: u64) {
	debug.bp.baddr = new_base
	node := first_node(debug.bp.bps)
	for item in next_value(&node, ^Breakpoint_Item) {
		item.addr += new_base - old_base
		item.delta = item.addr - new_base
	}
}

@(private = "file")
find_map :: proc "contextless" (debug: ^Debug, addr: u64) -> ^Debug_Map {
	rz_debug_map_sync(debug)
	return rz_debug_map_get(debug, addr)
}

// Returns the address of the first module with this text in its path, and an
// owned copy of the path.
@(private = "file")
find_module :: proc "contextless" (debug: ^Debug, module: cstring) -> (addr: u64, path: cstring, ok: bool) {
	modules := rz_debug_modules_list(debug)
	defer util.rz_list_free(modules)
	node := first_node(modules)
	for area in next_value(&node, ^Debug_Map) {
		if area.file != nil && libc.strstr(area.file, module) != nil {
			return area.addr, util.rz_str_dup(area.file), true
		}
	}
	return
}

@(private = "file")
add_breakpoint :: proc "contextless" (
	debug: ^Debug,
	addr: u64,
	size: c.int,
	hw, watch: bool,
	perm: c.int,
	module: cstring,
	module_delta: i64,
) -> ^Breakpoint_Item {
	item: ^Breakpoint_Item
	if watch {
		// Only the hardware can watch the memory.
		item = rz_bp_watch_add(debug.bp, addr, size, 1, perm)
	} else if hw {
		item = rz_bp_add_hw(debug.bp, addr, size, PERMISSION_EXECUTE)
	} else {
		item = rz_bp_add_sw(debug.bp, addr, size, PERMISSION_EXECUTE)
	}
	if item == nil {
		return nil
	}
	if module != nil {
		item.module_name = util.rz_str_dup(module)
		item.name = util.rz_str_newf("%s+0x%llx", module, c.ulonglong(module_delta))
	}
	item.module_delta = module_delta
	return item
}

// Adds a breakpoint and returns it as borrowed, or nil on failure. size is 0 for
// the usual one. perm only matters for watchpoints. If addr is 0, module is a
// part of the path of a module to which delta is added, or an expression for the
// address if delta is 0.
@(export)
rz_debug_bp_add :: proc "c" (
	debug: ^Debug,
	addr, size: u64,
	hw, watch: c.bool,
	perm: c.int,
	module: cstring,
	delta: i64,
) -> ^Breakpoint_Item {
	if !util.precondition(debug != nil) {
		return nil
	}
	addr, delta := addr, delta
	item_size := c.int(size)
	if size == 0 {
		item_size = 1 if hw && !watch else c.int(rz_bp_size_at(debug.bp, addr))
	}
	name := module
	path: cstring
	defer util.free(rawptr(path))
	if module == nil {
		// So that a saved breakpoint is valid with another address space layout
		if area := find_map(debug, addr); area != nil {
			name = area.file
			delta = i64(addr - area.addr)
		}
	} else if addr == 0 {
		is_expression := delta == 0
		if is_expression {
			addr = util.rz_num_math_ut64(debug.num, module)
			if addr == 0 {
				return nil
			}
		} else if base, file, ok := find_module(debug, module); ok {
			addr = base + u64(delta)
			path = file
			name = file
		}
		area := find_map(debug, addr)
		if area == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"module's base addr + delta is not a valid address\n",
			)
			return nil
		}
		if is_expression {
			name = area.file
			delta = i64(addr - area.addr)
		}
		// The permissions of a map are in the reverse order of RZ_PERM_*.
		if area.perm & 4 == 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"setting bp within mapped memory without exec perm\n",
			)
		}
	}
	return add_breakpoint(debug, addr, item_size, bool(hw), bool(watch), perm, name, delta)
}

// Returns the breakpoint that was hit with this program counter, and whether the
// latter is behind the breakpoint. Which one is the case depends on the target,
// and is remembered after the first breakpoint.
@(private = "file")
find_hit :: proc "contextless" (debug: ^Debug, pc: u64) -> (item: ^Breakpoint_Item, is_behind: bool) {
	ending := rz_bp_get_ending_at(debug.bp, pc)
	at := rz_bp_get_at(debug.bp, pc)
	if !debug.pc_at_bp_set {
		if ending == nil && at == nil {
			if debug.cur != nil && debug.cur.drx != nil {
				index := debug.cur.drx(debug, 0, pc, 0, 0, 0, DRX_GET_BP)
				if index != -1 {
					libc.fprintf(libc.stderr, "hit hardware breakpoint %d at: %llx\n", index, c.ulonglong(pc))
				}
			}
			return nil, false
		}
		debug.pc_at_bp_set = true
		debug.pc_at_bp = ending == nil
	}
	if debug.pc_at_bp && at == nil || !debug.pc_at_bp && ending == nil {
		return nil, false
	}
	return ending if ending != nil else at, ending != nil && !debug.pc_at_bp
}

@(private = "file")
stop_at_breakpoint :: proc "contextless" (
	debug: ^Debug,
	pc_item: ^reg.Item,
	pc: u64,
) -> (
	hit: ^Breakpoint_Item,
	ok: bool,
) {
	pc := pc
	if debug.trace.enabled != 0 {
		rz_debug_trace_pc(debug, pc)
	}
	// The breakpoints must not be visible for an analysis while stopped.
	rz_debug_bp_update(debug)
	if rz_bp_restore(debug.bp, false) == 0 {
		return nil, false
	}
	if !debug.swstep && debug.recoil_mode != .None {
		// Tells recoil() that a breakpoint was ignored.
		debug.reason.bp_addr = 0
		return nil, true
	}

	item, is_behind := find_hit(debug, pc)
	if item == nil {
		return nil, true
	}
	if is_behind && item.size != 0 {
		pc -= u64(item.size)
		if !reg.rz_reg_set_value(debug.reg, pc_item, pc) {
			libc.fprintf(libc.stderr, "failed to set PC!\n")
			return nil, false
		}
		if !rz_debug_reg_sync(debug, REGISTERS_GPR, 1) {
			libc.fprintf(libc.stderr, "cannot set registers!\n")
			return nil, false
		}
	}
	if item.swstep {
		// The user does not see the breakpoints of a step.
		debug.reason.bp_addr = 0
		return item, true
	}

	debug.reason.bp_addr = item.addr
	if debug.hitinfo != 0 {
		kind: cstring = "trace" if item.trace != 0 else "break"
		libc.fprintf(libc.stderr, "hit %spoint at: 0x%llx\n", kind, c.ulonglong(pc))
	}
	if debug.corebind.core != nil && debug.corebind.bphit != nil {
		debug.corebind.bphit(debug.corebind.core, item)
	}
	return item, true
}

@(private = "file")
enable_breakpoints :: proc "contextless" (debug: ^Debug) -> bool {
	if rz_bp_restore(debug.bp, true) == 0 {
		return false
	}
	debug.recoil_mode = .None
	return true
}

// Writes the breakpoints before the execution is resumed. Has already stepped
// once if debug.recoil_mode is .Step afterwards.
recoil :: proc "contextless" (debug: ^Debug, mode: Recoil_Mode) -> bool {
	if debug.reason.bp_addr == 0 {
		return enable_breakpoints(debug)
	}
	if debug.recoil_mode != .None {
		// This is the step below. With software steps its breakpoint exists by
		// now, so restore all of them except the one that was hit.
		return !debug.swstep || bool(rz_bp_restore_except(debug.bp, true, debug.reason.bp_addr))
	}

	debug.recoil_mode = mode
	if rz_debug_step(debug, 1) != 1 {
		// Otherwise the breakpoints would never be enabled again.
		debug.recoil_mode = .None
		return false
	}
	// stop_at_breakpoint() resets bp_addr if it ignored a breakpoint.
	if debug.reason.bp_addr == 0 && debug.recoil_mode == .Step {
		return true
	}
	debug.reason.bp_addr = 0
	return enable_breakpoints(debug)
}

// Handles a breakpoint that was hit and returns the reason to report.
@(private = "file")
handle_breakpoint :: proc "contextless" (
	debug: ^Debug,
	reason: Reason_Type,
) -> (
	item: ^Breakpoint_Item,
	result: Reason_Type,
) {
	pc_item := reg.rz_reg_get_by_role(debug.reg, ROLE_PC)
	if pc_item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "debug: no PC register known")
		return nil, .Error
	}
	ok: bool
	item, ok = stop_at_breakpoint(debug, pc_item, reg.rz_reg_get_value(debug.reg, pc_item))
	if !ok {
		return nil, .Error
	}
	switch {
	case item == nil:
		result = reason
	case item.trace != 0:
		result = .Tracepoint
	case debug.corebind.core != nil && item.cond != nil:
		result = .Cond
	case reason == .Step:
		result = .Breakpoint
	case:
		result = reason
	}
	return
}

// Waits for an event of the selected process. output can be nil.
@(export)
rz_debug_wait :: proc "c" (debug: ^Debug, output: ^^Breakpoint_Item) -> Reason_Type {
	if debug == nil {
		return .Error
	}
	if output != nil {
		output^ = nil
	}
	debug.reason.type = .Unknown
	if rz_debug_is_dead(debug) {
		return .Dead
	}
	if debug.cur == nil || debug.cur.wait == nil {
		return .Error
	}

	reason := debug.cur.wait(debug, debug.pid)
	if reason == .Dead {
		libc.fprintf(libc.stderr, "\n==> Process finished\n\n")
		event := Event_Process_Finished {
			pid = debug.pid,
		}
		util.rz_event_send(debug.ev, EVENT_DEBUG_PROCESS_FINISHED, &event)
		return .Dead
	}
	if debug.continue_all_threads {
		// ptrace() cannot write the breakpoints while other threads are running.
		rz_debug_stop(debug)
	}
	if reason == .Error || !rz_debug_reg_sync(debug, REGISTERS_GPR, 0) {
		return .Error
	}

	is_library := reason == .New_Lib || reason == .Exit_Lib
	stops_at_libraries := debug.glob_libs != nil || debug.glob_unlibs != nil
	if reason == .Breakpoint || reason == .Step || is_library && stops_at_libraries {
		item: ^Breakpoint_Item
		item, reason = handle_breakpoint(debug, reason)
		if reason == .Error {
			return .Error
		}
		if output != nil {
			output^ = item
		}
	}

	debug.reason.type = reason
	if reason == .Signal && debug.reason.signum != -1 {
		options := rz_debug_signal_what(debug, debug.reason.signum)
		name := util.rz_signal_to_string(debug.reason.signum)
		if name != nil && libc.strcmp(name, "SIGTRAP") != 0 {
			cons.rz_cons_printf(
				debug.cons,
				"[+] signal %d aka %s received %d\n",
				debug.reason.signum,
				name,
				options,
			)
		}
	}
	return reason
}
