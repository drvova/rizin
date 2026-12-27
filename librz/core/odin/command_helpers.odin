// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Small procedures which the commands of several modules share.
package rz_core

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Mirrors bool2status().
@(private)
status_of :: #force_inline proc "contextless" (ok: $T) -> Command_Status where intrinsics.type_is_boolean(T) {
	return .Ok if ok else .Error
}

// Mirrors rz_num_math() for the numbers of the core.
@(private)
evaluate :: #force_inline proc "contextless" (core: ^Core, expression: cstring) -> u64 {
	return util.rz_num_math_ut64(core.num, expression)
}

// The value of an optional argument.
@(private)
evaluate_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring, index: c.int, fallback: u64) -> u64 {
	return evaluate(core, argv[index]) if argc > index else fallback
}

@(private)
data_argument :: #force_inline proc "contextless" (argc: c.int, argv: [^]cstring, index: c.int) -> cstring {
	return argv[index] if argc > index else nil
}

// Whether the output uses the colors of the palette.
@(private)
is_colored :: #force_inline proc "contextless" (core: ^Core) -> bool {
	return .Color in core.print.flags
}

// Orders strings by their bytes, for lists and vectors of strings.
@(private)
compare_texts :: proc "c" (a, b, _: rawptr) -> c.int {
	return util.strcmp(cstring(a), cstring(b))
}
