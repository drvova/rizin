// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the RzIL of a function.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
print_function_il :: proc "contextless" (core: ^Core, is_enriched: bool) -> Command_Status {
	function := arch.rz_analysis_first_function_in(core.analysis, core.offset)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "cannot find function at 0x%08llx\n", core.offset)
		return .Error
	}
	ops: util.Iterator
	if !rz_core_analysis_op_function_iter(core, function, arch.OP_MASK_IL, &ops) {
		return .Error
	}
	defer util.rz_iterator_fini(&ops)
	rz_core_il_cons_print(core, &ops, false, c.bool(is_enriched))
	return .Ok
}

@(export)
rz_print_function_rzil_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_function_il(core, false)
}

@(export)
rz_print_function_rzil_enriched_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !config.rz_config_get_b(core.config, "scr.utf8") {
		report_error("Config variable 'scr.utf8' is not set\n")
		return .Error
	}
	return print_function_il(core, true)
}
