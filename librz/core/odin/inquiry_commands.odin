// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which analyze functions with the inquiry module.
package rz_core

import "core:c"
import util "rz:util/odin"

@(private = "file")
has_binary :: #force_inline proc "contextless" (core: ^Core) -> bool {
	return util.precondition(core.analysis != nil && core.io != nil && core.bin.cur != nil && core.bin.cur.o != nil)
}

@(export)
rz_inquiry_analyze_function_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_binary(core) {
		return .Error
	}
	return .Ok if rz_core_inquiry_analyze_at(core, core.offset) else .Error
}

@(export)
rz_inquiry_analyze_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_binary(core) {
		return .Error
	}
	return .Ok if rz_core_inquiry_analyze_all(core) else .Error
}
