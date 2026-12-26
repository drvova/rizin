// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the addresses which the code can reach within a number of cycles.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
Cycle_Walk :: struct {
	console:  ^cons.Cons,
	// The function in which the walk is, which holds the places to continue from
	frame:    ^arch.Analysis_Cycle_Frame,
	previous: ^arch.Analysis_Cycle_Frame,
	addr:     u64,
	// Cycles which are left
	budget:   c.int,
	// Where the walk stopped, of arch.Analysis_Cycle_Hook
	stops:    ^util.List,
}

@(private = "file")
new_hook :: proc "contextless" (addr: u64, cycles: c.int) -> ^arch.Analysis_Cycle_Hook {
	hook := (^arch.Analysis_Cycle_Hook)(util.malloc(size_of(arch.Analysis_Cycle_Hook)))
	if hook != nil {
		hook^ = {addr, cycles}
	}
	return hook
}

@(private = "file")
stop_at :: proc "contextless" (walk: ^Cycle_Walk, addr: u64, cycles: c.int) {
	util.rz_list_append(walk.stops, new_hook(addr, cycles))
}

@(private = "file")
continue_later :: proc "contextless" (
	frame: ^arch.Analysis_Cycle_Frame,
	addr: u64,
	cycles: c.int,
) {
	util.rz_list_push(frame.hooks, new_hook(addr, cycles))
}

// Continues at the last place which was put aside. Without one, the walk has no frame.
@(private = "file")
resume :: proc "contextless" (walk: ^Cycle_Walk) {
	for walk.frame != nil {
		if hook := (^arch.Analysis_Cycle_Hook)(util.rz_list_pop(walk.frame.hooks)); hook != nil {
			walk.addr, walk.budget = hook.addr, hook.cycles
			util.free(hook)
			return
		}
		arch.rz_analysis_cycle_frame_free(walk.frame)
		walk.frame = walk.previous
		if walk.frame != nil {
			walk.previous = walk.frame.prev
		}
	}
}

@(private = "file")
enter_call :: proc "contextless" (walk: ^Cycle_Walk, op: ^arch.Analysis_Op) {
	if op.addr == op.jump {
		return
	}
	walk.frame.naddr = walk.addr
	walk.previous = walk.frame
	walk.frame = arch.rz_analysis_cycle_frame_new()
	walk.frame.prev = walk.previous
}

@(private = "file")
return_to_caller :: proc "contextless" (walk: ^Cycle_Walk, op: ^arch.Analysis_Op, cycles: c.int) {
	if walk.previous != nil {
		continue_later(walk.previous, walk.previous.naddr, cycles)
		libc.fprintf(libc.stderr, "0x%08llx < 0x%08llx\r", walk.previous.naddr, op.addr)
	} else {
		libc.fprintf(libc.stderr, "? < 0x%08llx\r", op.addr)
	}
}

@(private = "file")
jump :: proc "contextless" (walk: ^Cycle_Walk, op: ^arch.Analysis_Op, depth: c.int) {
	walk.budget -= op.cycles
	walk.addr = op.jump
	print_progress(walk.console, op.addr, walk.addr, depth)
}

@(private = "file")
walk_instruction :: proc "contextless" (walk: ^Cycle_Walk, op: ^arch.Analysis_Op) {
	cons.rz_cons_clear_line(walk.console, libc.stderr)
	libc.fprintf(libc.stderr, "%i -- ", walk.budget)
	walk.addr += u64(op.size)
	switch op.type {
	case arch.OP_TYPE_JMP:
		jump(walk, op, 0)
	case arch.OP_TYPE_UJMP,
	     arch.OP_TYPE_MJMP,
	     arch.OP_TYPE_UCALL,
	     arch.OP_TYPE_ICALL,
	     arch.OP_TYPE_RCALL,
	     arch.OP_TYPE_IRCALL:
		stop_at(walk, op.addr, walk.budget)
		libc.fprintf(libc.stderr, "0x%08llx > ?\r", op.addr)
		resume(walk)
	case arch.OP_TYPE_CJMP:
		continue_later(walk.frame, walk.addr, walk.budget - op.failcycles)
		jump(walk, op, 0)
	case arch.OP_TYPE_UCJMP, arch.OP_TYPE_UCCALL:
		stop_at(walk, op.addr, walk.budget)
		walk.budget -= op.failcycles
		libc.fprintf(libc.stderr, "0x%08llx > ?\r", op.addr)
	case arch.OP_TYPE_CCALL, arch.OP_TYPE_CALL:
		if op.type == arch.OP_TYPE_CCALL {
			continue_later(walk.frame, walk.addr, walk.budget - op.failcycles)
		}
		enter_call(walk, op)
		jump(walk, op, -1)
	case arch.OP_TYPE_RET:
		if walk.previous != nil {
			walk.budget -= op.cycles
		} else {
			stop_at(walk, op.addr, walk.budget)
		}
		return_to_caller(walk, op, walk.budget)
		resume(walk)
	case arch.OP_TYPE_CRET:
		if walk.previous == nil {
			stop_at(walk, op.addr, walk.budget - op.cycles)
		}
		return_to_caller(walk, op, walk.budget - op.cycles)
		walk.budget -= op.failcycles
	case:
		walk.budget -= op.cycles
		libc.fprintf(libc.stderr, "0x%08llx\r", op.addr)
	}
}

@(private = "file")
free_frames :: proc "contextless" (last: ^arch.Analysis_Cycle_Frame) {
	previous: ^arch.Analysis_Cycle_Frame
	for frame := last; frame != nil; frame = previous {
		for {
			hook := util.rz_list_pop(frame.hooks)
			if hook == nil {
				break
			}
			util.free(hook)
		}
		previous = frame.prev
		arch.rz_analysis_cycle_frame_free(frame)
	}
}

// Follows the code from the seek for the number of cycles and returns where each path ends, as
// a list of arch.Analysis_Cycle_Hook which the caller owns.
@(export)
rz_core_analysis_cycles :: proc "c" (core: ^Core, ccl: c.int) -> ^util.List {
	stops := util.rz_list_newf(util.free)
	if stops == nil {
		return nil
	}
	walk := Cycle_Walk {
		console = core.cons,
		frame   = arch.rz_analysis_cycle_frame_new(),
		addr    = core.offset,
		budget  = ccl,
		stops   = stops,
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for walk.frame != nil && !util.rz_interrupt_is_breaked(core.intr) {
		op := rz_core_analysis_op(core, walk.addr, arch.OP_MASK_BASIC)
		if op != nil && op.cycles != 0 && walk.budget > 0 {
			walk_instruction(&walk, op)
		} else {
			stop_at(&walk, walk.addr, walk.budget)
			resume(&walk)
		}
		arch.rz_analysis_op_free(op)
	}
	free_frames(walk.frame)
	return stops
}
