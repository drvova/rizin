// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

REGISTERS_ANY :: c.int(reg.Register_Type.Any)
REGISTERS_GPR :: c.int(reg.Register_Type.Gpr)

// Reads the registers which the binary contains, like a core dump.
@(private = "file")
sync_from_binary :: proc "contextless" (debug: ^Debug) -> bool {
	if debug.corebind.core == nil {
		return false
	}
	core := (^Core)(debug.corebind.core)
	file := binary.rz_bin_cur(core.bin)
	if file == nil || file.o == nil || file.o.regstate == nil {
		return false
	}
	if core.analysis != nil {
		registers := rz_analysis_get_reg(core.analysis)
		if registers != nil && !util.str_is_empty(registers.reg_profile_text) {
			reg.rz_reg_set_profile_string(debug.reg, registers.reg_profile_text)
		}
	}
	return reg.rz_reg_arena_set_bytes(debug.reg, file.o.regstate) == 0
}

// Returns the type whose arena has the registers of this type. A type without
// registers has no list, for example flg, which lives in the arena of gpr.
@(private = "file")
arena_of_type :: proc "contextless" (registers: ^reg.Reg, type: c.int) -> c.int {
	if type < REGISTERS_GPR || first_node(registers.sets[type].regs) != nil {
		return type
	}
	for &set, i in registers.sets {
		if c.int(i) != type && set.types & (u32(1) << u32(type)) != 0 {
			return c.int(i)
		}
	}
	return type
}

// is_required is whether a failure ends the sync.
@(private = "file")
write_type :: proc "contextless" (debug: ^Debug, type: c.int, is_required: bool) -> bool {
	size: c.int
	data := reg.rz_reg_get_bytes(debug.reg, type, &size)
	defer util.free(data)
	if data != nil && debug.cur.reg_write(debug, type, data, size) != 0 {
		return true
	}
	if type == REGISTERS_GPR {
		libc.fprintf(libc.stderr, "rz_debug_reg: error writing registers %d to %d\n", type, debug.tid)
	}
	return !is_required
}

@(private = "file")
read_type :: proc "contextless" (debug: ^Debug, type: c.int) -> bool {
	size := debug.reg.size
	if size <= 0 {
		return true
	}
	data := ([^]u8)(util.calloc(2, c.size_t(size)))
	if data == nil {
		return false
	}
	defer util.free(data)
	size = debug.cur.reg_read(debug, type, data, size)
	if size > 0 {
		reg.rz_reg_set_bytes(debug.reg, type, data, size)
	}
	return true
}

// Synchronizes debug.reg with the target. A type without registers in its own
// arena is synced through the arena that holds them. Returns false if syncing
// fails. Types which the target cannot read are left unchanged.
@(export)
rz_debug_reg_sync :: proc "c" (debug: ^Debug, type: c.int, write: c.int) -> c.bool {
	if debug == nil || debug.reg == nil {
		return false
	}
	is_write := write != 0
	if !is_write &&
	   (debug.cur == nil ||
			   debug.cur.reg_read == nil && debug.cur.sync_registers == nil ||
			   bool(rz_debug_is_dead(debug))) &&
	   sync_from_binary(debug) {
		return true
	}
	if rz_debug_is_dead(debug) || debug.cur == nil {
		return false
	}

	if debug.cur.sync_registers != nil {
		if !debug.cur.sync_registers(debug, debug.reg, c.bool(is_write)) {
			direction: cstring = "to" if is_write else "from"
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"debug: sync: failed to sync registers (%s debugger)\n",
				direction,
			)
			return false
		}
		return true
	}
	if is_write ? debug.cur.reg_write == nil : debug.cur.reg_read == nil {
		return false
	}

	is_any := type == REGISTERS_ANY
	first := arena_of_type(debug.reg, REGISTERS_GPR if is_any else type)
	last := c.int(reg.TYPE_COUNT) - 1 if is_any else first
	for i := first; i <= last; i += 1 {
		if is_write {
			write_type(debug, i, !is_any || i == REGISTERS_GPR) or_return
		} else {
			read_type(debug, i) or_return
		}
	}
	return true
}

// Writes the register to the target. name is that of a register or role.
@(export)
rz_debug_reg_set :: proc "c" (debug: ^Debug, name: cstring, value: u64) -> c.bool {
	if !util.precondition(debug != nil) {
		return false
	}
	item := reg.rz_reg_get_by_role_or_name(debug.reg, name)
	if item == nil {
		return false
	}
	reg.rz_reg_set_value(debug.reg, item, value)
	rz_debug_reg_sync(debug, REGISTERS_ANY, 1)
	return true
}

// A debugger generally needs a program counter, while other roles are optional.
@(private = "file")
find_role :: proc "contextless" (debug: ^Debug, role: c.uint) -> ^reg.Item {
	item := reg.rz_reg_get_by_role(debug.reg, c.int(role))
	if item == nil && role == ROLE_PC {
		util.rz_log(#procedure, #file, #line, .Error, nil, "debug: no PC register known")
	}
	return item
}

@(export)
rz_debug_reg_set_by_role :: proc "c" (debug: ^Debug, role: c.uint, value: u64) -> c.bool {
	if !util.precondition(debug != nil) {
		return false
	}
	item := find_role(debug, role)
	if item == nil {
		return false
	}
	reg.rz_reg_set_value(debug.reg, item, value)
	rz_debug_reg_sync(debug, REGISTERS_ANY, 1)
	return true
}

// Reads the register from the target. name is that of a register or role.
@(export)
rz_debug_reg_get :: proc "c" (debug: ^Debug, name: cstring) -> u64 {
	rz_debug_reg_sync(debug, REGISTERS_ANY, 0)
	return reg.rz_reg_getv_by_role_or_name(debug.reg, name)
}

@(export)
rz_debug_reg_get_by_role :: proc "c" (debug: ^Debug, role: c.uint) -> u64 {
	rz_debug_reg_sync(debug, REGISTERS_ANY, 0)
	item := find_role(debug, role)
	return reg.rz_reg_get_value(debug.reg, item) if item != nil else 0
}

// The util.Num_Callback with user being the ^Debug.
@(export)
rz_debug_num_callback :: proc "c" (user: rawptr, name: cstring, ok: ^c.int) -> u64 {
	debug := (^Debug)(user)
	rz_debug_reg_sync(debug, REGISTERS_ANY, 0)
	item := reg.rz_reg_get_by_role_or_name(debug.reg, name)
	if item == nil {
		ok^ = 0
		return max(u64)
	}
	ok^ = 1
	return reg.rz_reg_get_value(debug.reg, item)
}

// Loads the register profile of the plugin into debug.reg, and then the registers.
// Returns false if the plugin does not know its profile yet.
@(export)
rz_debug_reg_profile_sync :: proc "c" (debug: ^Debug) -> c.bool {
	if !util.precondition(debug != nil) {
		return false
	}
	if debug.cur == nil || debug.cur.reg_profile == nil {
		return true
	}
	profile := debug.cur.reg_profile(debug)
	if profile == nil {
		reg.rz_reg_set_profile_string(debug.reg, "")
		return false
	}
	reg.rz_reg_set_profile_string(debug.reg, profile)
	rz_debug_reg_sync(debug, REGISTERS_ANY, 0)
	util.free(rawptr(profile))
	return true
}
