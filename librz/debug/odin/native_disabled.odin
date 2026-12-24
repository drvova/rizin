#+build !linux, !amd64
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Replaces the native debugger where it is written in C, if it is not built.
// With the debugger, its C files define these procedures.
package rz_debug

import "core:c"
import util "rz:util/odin"

@(export = !DEBUGGER)
rz_debug_native_threads :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	return util.rz_list_new()
}

@(export = !DEBUGGER)
rz_debug_get_tls :: proc "c" (debug: ^Debug, tid: c.int) -> u64 {
	return 0
}
