// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers of the debugger or, without one, of the emulation.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RZ_REG_NAME_PC.
@(private = "file")
ROLE_PC :: 0

// Mirrors RZ_FLAGS_FS_REGISTERS.
FLAGS_SPACE_REGISTERS :: "registers"

// Before using this function, think twice whether it would not make more sense to use the
// registers of core.dbg or core.analysis directly.
@(export)
rz_core_reg_default :: proc "c" (core: ^Core) -> ^regs.Reg {
	return core.dbg.reg if rz_core_is_debug(core) else arch.rz_analysis_get_reg(core.analysis)
}

// The choice of the registers has to be in sync with rz_core_reg_default().
@(export)
rz_core_reg_getv_by_role_or_name :: proc "c" (core: ^Core, name: cstring) -> u64 {
	if rz_core_is_debug(core) {
		// Synchronizes the registers with the process
		return debug.rz_debug_reg_get(core.dbg, name)
	}
	return regs.rz_reg_getv_by_role_or_name(arch.rz_analysis_get_reg(core.analysis), name)
}

// Also updates the flags of the registers, if there are any. The choice of the registers has to
// be in sync with rz_core_reg_default().
@(export)
rz_core_reg_set_by_role_or_name :: proc "c" (core: ^Core, name: cstring, value: u64) -> c.bool {
	is_set: bool
	if rz_core_is_debug(core) {
		// Synchronizes the registers with the process
		is_set = bool(debug.rz_debug_reg_set(core.dbg, name, value))
	} else {
		reg := arch.rz_analysis_get_reg(core.analysis)
		item := regs.rz_reg_get_by_role_or_name(reg, name)
		if item == nil {
			return false
		}
		is_set = bool(regs.rz_reg_set_value(reg, item, value))
	}
	if is_set && util.rz_spaces_get(&core.flags.spaces, FLAGS_SPACE_REGISTERS) != nil {
		rz_core_reg_update_flags(core)
	}
	return c.bool(is_set)
}

// The registers that get flags by default: those with the size of an address, and the program
// counter. The result is empty without general purpose registers.
@(export)
rz_core_reg_flags_candidates :: proc "c" (core: ^Core, reg: ^regs.Reg) -> ^util.List {
	items := regs.rz_reg_get_list(reg, c.int(regs.Register_Type.Gpr))
	size := arch.rz_analysis_get_address_bits(core.analysis)
	result := util.rz_list_new()
	if result == nil {
		return nil
	}
	program_counter := regs.rz_reg_get_by_role(reg, ROLE_PC)
	for node := items.head if items != nil else nil; node != nil; node = node.next {
		item := (^regs.Item)(node.val)
		if size == 0 || size == item.size || item == program_counter {
			util.rz_list_push(result, item)
		}
	}
	return result
}

@(export)
rz_core_reg_update_flags :: proc "c" (core: ^Core) {
	if rz_core_is_debug(core) && !debug.rz_debug_reg_sync(core.dbg, c.int(regs.Register_Type.Gpr), 0) {
		return
	}
	reg := rz_core_reg_default(core)
	if !util.precondition(reg != nil) {
		return
	}
	items := rz_core_reg_flags_candidates(core, reg)
	if items == nil {
		return
	}
	util.rz_spaces_push(&core.flags.spaces, FLAGS_SPACE_REGISTERS)
	for node := items.head; node != nil; node = node.next {
		item := (^regs.Item)(node.val)
		flag.rz_flag_set(core.flags, item.name, regs.rz_reg_get_value(reg, item), u32(item.size / 8))
	}
	util.rz_spaces_pop(&core.flags.spaces)
	util.rz_list_free(items)
}

// Prints the registers that have changed since the last step.
@(export)
rz_core_reg_print_diff :: proc "c" (reg: ^regs.Reg, items: ^util.List, console: ^cons.Cons) {
	for node := items.head if items != nil else nil; node != nil; node = node.next {
		item := (^regs.Item)(node.val)
		value := regs.rz_reg_get_value(reg, item)
		regs.rz_reg_arena_swap(reg, 0)
		old := regs.rz_reg_get_value(reg, item)
		regs.rz_reg_arena_swap(reg, 0)
		if value != old {
			cons.rz_cons_printf(
				console,
				"%s = 0x%llx was 0x%llx delta 0x%llx\n",
				item.name,
				value,
				old,
				value - old,
			)
		}
	}
}
