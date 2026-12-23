// SPDX-FileCopyrightText: 2017 rkx1209 <rkx1209dev@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// A session has checkpoints with all registers and the writable memory, and for
// each register and byte the values which it got after an instruction. So the
// state at any position is that of the checkpoint before it, with the last
// change up to this position.

@(private = "file", default_calling_convention = "c")
foreign {
	rz_debug_reg_sync :: proc(debug: ^Debug, type: c.int, write: c.int) -> c.bool ---
	rz_debug_map_sync :: proc(debug: ^Debug) -> c.bool ---
	rz_debug_snap_map :: proc(debug: ^Debug, mapping: ^Debug_Map) -> ^Debug_Snap ---
	rz_debug_snap_free :: proc(snap: ^Debug_Snap) ---
	rz_debug_snap_get_hash :: proc(debug: ^Debug, snap: ^Debug_Snap, size: ^u32) -> [^]u8 ---
}

@(export)
rz_debug_session_free :: proc "c" (session: ^Debug_Session) {
	if session == nil {
		return
	}
	util.rz_vector_free(session.checkpoints)
	util.ht_up_free(session.registers)
	util.ht_up_free(session.memory)
	util.free(session)
}

@(private = "file")
checkpoint_fini :: proc "c" (element, _: rawptr) {
	checkpoint := (^Debug_Checkpoint)(element)
	for arena in checkpoint.arena {
		reg.rz_reg_arena_free(arena)
	}
	util.rz_list_free(checkpoint.snaps)
}

@(private = "file")
changes_free :: proc "c" (value: rawptr) {
	util.rz_vector_free((^util.Vector)(value))
}

// Returns a session without a checkpoint.
@(export)
rz_debug_session_new :: proc "c" () -> ^Debug_Session {
	session := (^Debug_Session)(util.calloc(1, size_of(Debug_Session)))
	if session == nil {
		return nil
	}
	session.checkpoints = util.rz_vector_new(size_of(Debug_Checkpoint), checkpoint_fini, nil)
	session.registers = util.ht_up_new(nil, changes_free)
	session.memory = util.ht_up_new(nil, changes_free)
	if session.checkpoints == nil || session.registers == nil || session.memory == nil {
		rz_debug_session_free(session)
		return nil
	}
	return session
}

@(private = "file")
snap_free :: proc "c" (value: rawptr) {
	rz_debug_snap_free((^Debug_Snap)(value))
}

// Returns an empty list which owns its elements, for Debug_Checkpoint.snaps.
new_snap_list :: proc "contextless" () -> ^util.List {
	return util.rz_list_newf(snap_free)
}

@(private = "file")
is_writable :: proc "contextless" (mapping: ^Debug_Map) -> bool {
	return mapping.perm & io.PERM_RW == io.PERM_RW
}

@(private = "file")
copy_arena :: proc "contextless" (destination, source: ^reg.Arena) {
	if destination == nil || source == nil || destination.bytes == nil || source.bytes == nil {
		return
	}
	copy(destination.bytes[:max(destination.size, 0)], source.bytes[:max(source.size, 0)])
}

// Saves the registers and the writable memory of the debuggee.
@(export)
rz_debug_add_checkpoint :: proc "c" (debug: ^Debug) -> c.bool {
	if !util.precondition(debug.session != nil) {
		return false
	}
	checkpoint: Debug_Checkpoint
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Any), 0)
	for &set, i in debug.reg.sets {
		arena := reg.rz_reg_arena_new(c.size_t(set.arena.size))
		copy_arena(arena, set.arena)
		checkpoint.arena[i] = arena
	}
	checkpoint.snaps = new_snap_list()
	if checkpoint.snaps == nil {
		checkpoint_fini(&checkpoint, nil)
		return false
	}
	rz_debug_map_sync(debug)
	node := first_node(debug.maps)
	for mapping in next_value(&node, ^Debug_Map) {
		if !is_writable(mapping) {
			continue
		}
		if snap := rz_debug_snap_map(debug, mapping); snap != nil {
			util.rz_list_append(checkpoint.snaps, snap)
		}
	}
	checkpoint.cnum = c.int(debug.session.cnum)
	util.rz_vector_push(debug.session.checkpoints, &checkpoint)

	// The search for a breakpoint in the session needs the first program counter.
	pc := reg.rz_reg_get_by_role(debug.reg, ROLE_PC)
	if pc == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "debug: no PC register known\n")
		return false
	}
	value := reg.rz_reg_get_value(debug.reg, pc)
	rz_debug_session_add_reg_change(debug.session, pc.arena, u64(pc.offset), value)
	return true
}

// Returns the last element whose cnum is not above the given one. The elements
// are sorted by it.
@(private = "file")
last_before :: proc "contextless" (vector: ^util.Vector, cnum: u32, $T: typeid) -> ^T {
	elements := ([^]T)(vector.a)
	low, high := c.size_t(0), vector.len
	for low < high {
		middle := low + (high - low) / 2
		if u32(elements[middle].cnum) <= cnum {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return &elements[low - 1] if low > 0 else nil
}

@(private = "file")
register_key :: #force_inline proc "contextless" (arena: c.int, offset: u64) -> u64 {
	return offset | u64(arena << 16)
}

// Sets the registers to their values at cnum, but only in debug.reg. The current
// checkpoint must be the one before it.
@(export)
_restore_registers :: proc "c" (debug: ^Debug, cnum: u32) {
	session := debug.session
	for &set, i in debug.reg.sets {
		copy_arena(set.arena, session.cur_chkpt.arena[i])
	}
	node := first_node(debug.reg.all)
	for item in next_value(&node, ^reg.Item) {
		changes := (^util.Vector)(
			util.ht_up_find(session.registers, register_key(item.arena, u64(item.offset)), nil),
		)
		if changes == nil {
			continue
		}
		change := last_before(changes, cnum, Register_Change)
		if change != nil && change.cnum > session.cur_chkpt.cnum {
			reg.rz_reg_set_value(debug.reg, item, change.data)
		}
	}
}

@(private = "file")
Restore_Context :: struct {
	debug: ^Debug,
	cnum:  u32,
}

@(private = "file")
restore_byte :: proc "c" (user: rawptr, addr: u64, value: rawptr) -> c.bool {
	ctx := (^Restore_Context)(user)
	debug := ctx.debug
	change := last_before((^util.Vector)(value), ctx.cnum, Memory_Change)
	if change != nil && change.cnum > debug.session.cur_chkpt.cnum {
		debug.iob.write_at(debug.iob.io, addr, &change.data, 1)
	}
	return true
}

// Restores the registers and the memory at the position cnum of the session.
// This does nothing if there is no checkpoint before it.
@(export)
rz_debug_session_restore_reg_mem :: proc "c" (debug: ^Debug, cnum: u32) {
	session := debug.session
	session.cur_chkpt = last_before(session.checkpoints, cnum, Debug_Checkpoint)
	if session.cur_chkpt == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"debug: no checkpoint before the position %u of the session\n",
			cnum,
		)
		return
	}
	_restore_registers(debug, cnum)
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Any), 1)

	node := first_node(session.cur_chkpt.snaps)
	for snap in next_value(&node, ^Debug_Snap) {
		debug.iob.write_at(debug.iob.io, snap.addr, snap.data, c.size_t(snap.size))
	}
	ctx := Restore_Context{debug, cnum}
	util.ht_up_foreach(session.memory, restore_byte, &ctx)
}

// Prints a hash of each writable map.
@(export)
rz_debug_session_list_memory :: proc "c" (debug: ^Debug) {
	rz_debug_map_sync(debug)
	node := first_node(debug.maps)
	for mapping in next_value(&node, ^Debug_Map) {
		if !is_writable(mapping) {
			continue
		}
		snap := rz_debug_snap_map(debug, mapping)
		if snap == nil {
			return
		}
		defer rz_debug_snap_free(snap)
		size: u32
		digest := rz_debug_snap_get_hash(debug, snap, &size)
		if digest == nil {
			return
		}
		defer util.free(digest)
		digits := util.rz_hex_bin2strdup(digest, c.int(size))
		if digits == nil {
			return
		}
		debug.cb_printf(debug.cb_printf_user, "%s: %s\n", snap.name, cstring(digits))
		util.free(digits)
	}
}

// Appends a change to those for the key.
@(private = "file")
add_change :: proc "contextless" (table: ^util.HtUP, key: u64, change: ^$T, message: cstring) -> bool {
	changes := (^util.Vector)(util.ht_up_find(table, key, nil))
	if changes == nil {
		changes = util.rz_vector_new(size_of(T), nil, nil)
		if changes == nil {
			libc.fprintf(libc.stderr, message)
			return false
		}
		util.ht_up_insert(table, key, changes)
	}
	util.rz_vector_push(changes, change)
	return true
}

// Records the value of the register at the current position. offset is in bits.
@(export)
rz_debug_session_add_reg_change :: proc "c" (session: ^Debug_Session, arena: c.int, offset, data: u64) -> c.bool {
	change := Register_Change{c.int(session.cnum), data}
	return c.bool(
		add_change(
			session.registers,
			register_key(arena, offset),
			&change,
			"Error: creating a register vector.\n",
		),
	)
}

// Records the byte at the current position.
@(export)
rz_debug_session_add_mem_change :: proc "c" (session: ^Debug_Session, addr: u64, data: u8) -> c.bool {
	change := Memory_Change{c.int(session.cnum), data}
	return c.bool(add_change(session.memory, addr, &change, "Error: creating a memory vector.\n"))
}
