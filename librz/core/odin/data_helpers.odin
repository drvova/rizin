// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Helpers of the commands for files, types, marks, comments and the configuration.
package rz_core

import "core:c"
import util "rz:util/odin"

data_status :: #force_inline proc "contextless" (ok: bool) -> Command_Status {
	return .Ok if ok else .Error
}

// The value of an argument with a number or an expression.
data_number :: #force_inline proc "contextless" (core: ^Core, expression: cstring) -> u64 {
	return util.rz_num_math_ut64(core.num, expression)
}

data_argument :: #force_inline proc "contextless" (argc: c.int, argv: [^]cstring, index: c.int) -> cstring {
	return argv[index] if argc > index else nil
}
