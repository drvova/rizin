// SPDX-FileCopyrightText: 2009-2024 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of the core which are ported in parallel. This file goes away when they are.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	// seek.c
	rz_core_seek :: proc(core: ^Core, addr: u64, read_block: c.bool) -> c.bool ---
	// core.c
	rz_core_cmd0 :: proc(core: ^Core, command: cstring) -> c.int ---
	// cio.c
	rz_core_get_boundaries_select :: proc(core: ^Core, from_key, to_key, in_key: cstring) -> ^util.List ---
	// cil.c
	rz_core_analysis_il_reinit :: proc(core: ^Core) ---
	rz_core_il_step :: proc(core: ^Core, count: u64) -> c.bool ---
	// canalysis.c
	rz_core_analysis_fcn_get_calls :: proc(core: ^Core, function: ^arch.Analysis_Function) -> ^util.List ---
}
