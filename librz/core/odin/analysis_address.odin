// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c/libc"
import arch "rz:arch/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RZ_REG_TYPE_GPR.
@(private = "file")
REGISTER_TYPE_GPR :: 0

@(private = "file")
is_register_value :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	reg := arch.rz_analysis_get_reg(core.analysis)
	set := regs.rz_reg_regset_get(reg, REGISTER_TYPE_GPR)
	if set == nil || set.regs == nil {
		return false
	}
	for node := set.regs.head; node != nil; node = node.next {
		item := (^regs.Item)(node.val)
		if int(item.type) == REGISTER_TYPE_GPR && regs.rz_reg_getv(reg, item.name) == addr {
			return true
		}
	}
	return false
}

@(private = "file")
permission_types :: proc "contextless" (perm: i32) -> (types: u64) {
	if perm & io.PERM_X != 0 {
		types |= arch.ADDR_TYPE_EXEC
	}
	if perm & io.PERM_R != 0 {
		types |= arch.ADDR_TYPE_READ
	}
	if perm & io.PERM_W != 0 {
		types |= arch.ADDR_TYPE_WRITE
	}
	return
}

@(private = "file")
map_name_types :: proc "contextless" (name: cstring) -> (types: u64) {
	if name == nil {
		return
	}
	if libc.strstr(name, "heap") != nil {
		types |= arch.ADDR_TYPE_HEAP
	}
	if libc.strstr(name, "stack") != nil {
		types |= arch.ADDR_TYPE_STACK
	}
	return
}

// Uses the maps of the last synchronization, to do it here would be too slow.
@(private = "file")
debug_map_types :: proc "contextless" (core: ^Core, addr: u64) -> u64 {
	maps := core.dbg.maps
	for node := maps.head if maps != nil else nil; node != nil; node = node.next {
		mapping := (^debug.Debug_Map)(node.val)
		if addr < mapping.addr || addr >= mapping.addr_end {
			continue
		}
		types := permission_types(mapping.perm) | map_name_types(mapping.name)
		if has_prefix(mapping.name, "/") {
			descriptor := core.io.descriptor if core.io != nil else nil
			is_program :=
				descriptor != nil && descriptor.name != nil && descriptor.name == mapping.name
			types |= arch.ADDR_TYPE_PROGRAM if is_program else arch.ADDR_TYPE_LIBRARY
		}
		return types
	}
	return 0
}

// Maps can overlap, the lowest permissions count.
@(private = "file")
io_map_types :: proc "contextless" (core: ^Core, addr: u64) -> (types: u64) {
	if core.io == nil {
		return
	}
	perm := i32(-1)
	for item in util.pointers(io.rz_io_maps(core.io)) {
		mapping := (^io.Map)(item)
		interval := mapping.interval
		if addr < interval.addr || addr >= interval.addr + interval.size {
			continue
		}
		perm = min(perm, mapping.perm) if perm != -1 else mapping.perm
		types |= map_name_types(mapping.name)
	}
	if perm != -1 {
		types |= permission_types(perm)
	}
	return
}

@(private = "file")
is_ascii :: proc "contextless" (addr: u64) -> bool {
	for rest := addr; rest != 0; rest >>= 8 {
		if value := u8(rest); value != 0 && !util.str_is_printable(value) {
			return false
		}
	}
	return true
}

// Whether each byte is one more or one less than the one before it.
@(private = "file")
is_sequence :: proc "contextless" (addr: u64) -> bool {
	direction := -1
	for i in uint(1) ..< 8 {
		previous := int(u8(addr >> (8 * (i - 1))))
		value := int(u8(addr >> (8 * i)))
		if direction == -1 && value > previous {
			direction = 1
		}
		if value != previous + direction {
			return false
		}
	}
	return true
}

// Returns a set of arch.ADDR_TYPE_*.
@(export)
rz_core_analysis_address :: proc "c" (core: ^Core, addr: u64) -> u64 {
	if core == nil {
		return 0
	}
	types := u64(0)
	if is_register_value(core, addr) {
		types |= arch.ADDR_TYPE_REG
	}
	if flag.rz_flag_get_i(core.flags, addr) != nil {
		types |= arch.ADDR_TYPE_FLAG
	}
	if arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL) != nil {
		types |= arch.ADDR_TYPE_FUNC
	}
	types |= debug_map_types(core, addr) if rz_core_is_debug(core) else io_map_types(core, addr)
	if addr == 0 {
		return types
	}
	if is_ascii(addr) {
		types |= arch.ADDR_TYPE_ASCII
	}
	if is_sequence(addr) {
		types |= arch.ADDR_TYPE_SEQUENCE
	}
	return types
}
