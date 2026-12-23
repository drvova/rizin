// SPDX-FileCopyrightText: 2010 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// A trace covers the addresses from addr up to addr_end, which is not part of
// it. While it is enabled, its whole memory has breakpoint instructions. Each
// address has one bit in Breakpoint_Trace.bits, which has bitlen bytes.

@(private = "file")
is_hit :: #force_inline proc "contextless" (trace: ^Breakpoint_Trace, offset: int) -> bool {
	return trace.bits[offset / 8] & (1 << uint(offset % 8)) != 0
}

// The end counts as well, traps and bits have space for it.
@(private = "file")
contains :: #force_inline proc "contextless" (trace: ^Breakpoint_Trace, addr: u64) -> bool {
	return addr >= trace.addr && addr <= trace.addr_end
}

@(export)
rz_bp_traptrace_free :: proc "c" (value: rawptr) {
	trace := (^Breakpoint_Trace)(value)
	util.free(trace.buffer)
	util.free(trace.traps)
	util.free(trace.bits)
	util.free(trace)
}

// Returns an empty list which owns the traces.
@(export)
rz_bp_traptrace_new :: proc "c" () -> ^util.List {
	return util.rz_list_newf(rz_bp_traptrace_free)
}

// Writes the breakpoint instructions of all traces, or the original memory.
@(export)
rz_bp_traptrace_enable :: proc "c" (bp: ^Breakpoint, enable: c.int) {
	node := first_node(bp.traces)
	for trace in next_value(&node, ^Breakpoint_Trace) {
		data := trace.traps if enable != 0 else trace.buffer
		bp.iob.write_at(bp.iob.io, trace.addr, data, c.size_t(trace.length))
	}
}

// Forgets which addresses were hit, or deletes all traces if hard is set.
@(export)
rz_bp_traptrace_reset :: proc "c" (bp: ^Breakpoint, hard: c.int) {
	if hard != 0 {
		util.rz_list_purge(bp.traces)
		return
	}
	node := first_node(bp.traces)
	for trace in next_value(&node, ^Breakpoint_Trace) {
		util.memset(trace.bits, 0, c.size_t(trace.bitlen))
	}
}

// Returns the first address that was hit in the traces at addr, not before
// addr, or 0 if there is none.
@(export)
rz_bp_traptrace_next :: proc "c" (bp: ^Breakpoint, addr: u64) -> u64 {
	node := first_node(bp.traces)
	for trace in next_value(&node, ^Breakpoint_Trace) {
		if !contains(trace, addr) {
			continue
		}
		length := int(trace.length)
		for offset := int(addr - trace.addr); offset < length; {
			if trace.bits[offset / 8] == 0 {
				offset = (offset / 8 + 1) * 8
				continue
			}
			if is_hit(trace, offset) {
				return trace.addr + u64(offset)
			}
			offset += 1
		}
	}
	return 0
}

// Fills output with the breakpoint instructions for the addresses from addr on.
@(private = "file")
fill_traps :: proc "contextless" (bp: ^Breakpoint, addr: u64, output: []u8) -> bool {
	done := 0
	for done < len(output) {
		rest := output[done:]
		size := rz_bp_get_bytes(bp, addr + u64(done), raw_data(rest), c.int(len(rest)))
		if size == 0 {
			return false
		}
		done += int(min(size, c.size_t(len(rest))))
	}
	return true
}

// Returns 0 if the original memory or the breakpoint instructions are not
// available, or if the range is invalid. A trace cannot begin at 0.
@(export)
rz_bp_traptrace_add :: proc "c" (bp: ^Breakpoint, from, to: u64) -> c.int {
	if from == 0 || from > to || to - from >= u64(max(i32)) {
		return 0
	}
	length := int(to - from)
	bit_length := length / 8 + 1
	trace := (^Breakpoint_Trace)(util.calloc(1, size_of(Breakpoint_Trace)))
	if trace == nil {
		return 0
	}
	trace^ = {
		addr     = from,
		addr_end = to,
		traps    = ([^]u8)(util.calloc(1, c.size_t(length + 4))),
		buffer   = ([^]u8)(util.calloc(1, c.size_t(length + 1))),
		bits     = ([^]u8)(util.calloc(1, c.size_t(bit_length))),
		length   = c.int(length),
		bitlen   = c.int(bit_length),
	}
	ok := trace.traps != nil && trace.buffer != nil && trace.bits != nil
	if ok && length > 0 {
		ok =
			bool(bp.iob.read_at(bp.iob.io, from, trace.buffer, c.size_t(length))) &&
			fill_traps(bp, from, trace.traps[:length])
	}
	if !ok || util.rz_list_append(bp.traces, trace) == nil {
		rz_bp_traptrace_free(trace)
		return 0
	}
	return 1
}

// Deletes all traces at from and restores their memory. Returns whether there
// were any.
@(export)
rz_bp_traptrace_free_at :: proc "c" (bp: ^Breakpoint, from: u64) -> (deleted: c.int) {
	node := first_node(bp.traces)
	for node != nil {
		current := node
		trace := next_value(&node, ^Breakpoint_Trace) or_break
		if contains(trace, from) {
			bp.iob.write_at(bp.iob.io, trace.addr, trace.buffer, c.size_t(trace.length))
			util.rz_list_delete(bp.traces, current)
			deleted = 1
		}
	}
	return
}

// Prints all addresses that were hit.
@(export)
rz_bp_traptrace_list :: proc "c" (bp: ^Breakpoint) {
	node := first_node(bp.traces)
	for trace in next_value(&node, ^Breakpoint_Trace) {
		for offset in 0 ..< int(trace.length) {
			if is_hit(trace, offset) {
				libc.fprintf(libc.stderr, "  - 0x%08llx\n", c.ulonglong(trace.addr + u64(offset)))
			}
		}
	}
}

// Records a hit of the instruction with length bytes at from. Returns whether it
// is in a trace, so that the debugger should continue.
@(export)
rz_bp_traptrace_at :: proc "c" (bp: ^Breakpoint, from: u64, length: c.int) -> c.int {
	node := first_node(bp.traces)
	for trace in next_value(&node, ^Breakpoint_Trace) {
		if !contains(trace, from) || (length > 0 && u64(length) > trace.addr_end - from) {
			continue
		}
		offset := int(from - trace.addr)
		if is_hit(trace, offset) && trace.traps[offset] == 0 {
			return 0
		}
		trace.bits[offset / 8] |= 1 << uint(offset % 8)
		return 1
	}
	return 0
}
