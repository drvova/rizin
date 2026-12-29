// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands aez: emulation with RzIL.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

rz_il_vm_initialize_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_analysis_il_reinit(core)
	return .Ok
}

// The number of steps, which only consists of literals.
@(private = "file")
step_count :: proc "contextless" (argc: c.int, argv: [^]cstring) -> u64 {
	return 1 if argc == 1 else util.rz_num_math_ut64(nil, argv[1])
}

rz_il_vm_step_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	count := step_count(argc, argv)
	return status_of(count == 0 || bool(rz_core_il_step(core, count)))
}

rz_il_vm_step_with_events_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	count := step_count(argc, argv)
	pj: ^util.Pj
	if mode == .Json {
		pj = util.pj_new()
		if pj == nil {
			log_failure("cannot allocate PJ.\n")
			return .Error
		}
		util.pj_a(pj)
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	ok := true
	for step := u64(0); ok && step < count && !util.rz_interrupt_is_breaked(core.intr); step += 1 {
		ok = bool(rz_core_analysis_il_step_with_events(core, pj))
	}
	if pj != nil {
		util.pj_end(pj)
		print_json_document(core.cons, pj)
	}
	return status_of(ok)
}

rz_il_vm_step_until_addr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_il_step_until(core, evaluate(core, argv[1])))
}

rz_il_vm_step_until_addr_with_events_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return status_of(rz_core_il_step_until_with_events(core, evaluate(core, argv[1])))
}

// Prints all variables or one, or sets one.
rz_il_vm_status_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	if argc != 3 {
		return status_of(rz_core_analysis_il_vm_status(core, argv[1] if argc == 2 else nil, mode))
	}
	value := evaluate(core, argv[2])
	if !arch.rz_analysis_il_vm_set_unsigned(core.analysis, argv[1], value) {
		if arch.rz_analysis_get_il_vm(core.analysis) == nil {
			log_failure("RzIL: Run 'aezi' first to initialize the VM\n")
		} else {
			log_failure("RzIL: failed to set variable '%s'\n", argv[1])
		}
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%s = 0x%llx\n", argv[1], value)
	return .Ok
}
