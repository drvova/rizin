// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Records traces of the emulation with ESIL, and continues it up to some instructions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
esil_or_error :: proc "contextless" (core: ^Core) -> ^arch.Esil {
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"ESIL is not initialized. Use `aeim` first.\n",
		)
	}
	return esil
}

@(export)
rz_core_analysis_esil_trace_start :: proc "c" (core: ^Core) -> c.bool {
	esil := esil_or_error(core)
	if esil == nil {
		return false
	}
	if esil.trace != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "ESIL trace already started\n")
		return false
	}
	esil.trace = arch.rz_analysis_esil_trace_new(esil)
	if esil.trace == nil {
		return false
	}
	config.rz_config_set_i(core.config, "dbg.trace", 1)
	return true
}

@(export)
rz_core_analysis_esil_trace_stop :: proc "c" (core: ^Core) -> c.bool {
	esil := esil_or_error(core)
	if esil == nil {
		return false
	}
	if esil.trace == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No ESIL trace started\n")
		return false
	}
	arch.rz_analysis_esil_trace_free(esil.trace)
	esil.trace = nil
	config.rz_config_set_i(core.config, "dbg.trace", 0)
	return true
}

// Steps until the next instruction has a name, which is logged with its address, or a trap.
@(private = "file")
continue_until :: proc "contextless" (
	core: ^Core,
	mask: c.int,
	name_of: proc "contextless" (type: u32) -> cstring,
) {
	pc := regs.rz_reg_get_name(arch.rz_analysis_get_reg(core.analysis), debug.ROLE_PC)
	// Each step has its own break scope, which would forget a SIGINT when it ends
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for !util.rz_interrupt_is_breaked(core.intr) {
		if rz_core_esil_step(core, max(u64), nil, nil, false) == 0 {
			return
		}
		rz_core_reg_update_flags(core)
		addr := util.rz_num_get(core.num, pc)
		op := rz_core_analysis_op(core, addr, mask)
		if op == nil {
			return
		}
		name := name_of(op.type)
		arch.rz_analysis_op_free(op)
		if name != nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "%s at 0x%08llx\n", name, addr)
			return
		}
		// The first step may have created it
		esil := arch.rz_analysis_get_esil(core.analysis)
		if esil != nil && (esil.trap != 0 || esil.trap_code != 0) {
			return
		}
	}
}

@(export)
rz_core_analysis_continue_until_syscall :: proc "c" (core: ^Core) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	continue_until(
		core,
		arch.OP_MASK_BASIC | arch.OP_MASK_HINT,
		proc "contextless" (type: u32) -> cstring {
			switch type {
			case arch.OP_TYPE_SWI:
				return "syscall"
			case arch.OP_TYPE_TRAP:
				return "trap"
			}
			return nil
		},
	)
	return true
}

@(export)
rz_core_analysis_continue_until_call :: proc "c" (core: ^Core) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	continue_until(core, arch.OP_MASK_BASIC, proc "contextless" (type: u32) -> cstring {
		return "call" if type == arch.OP_TYPE_CALL || type == arch.OP_TYPE_UCALL else nil
	})
	return true
}
