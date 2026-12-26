// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of modules which are ported at the same time.
package rz_main

import core "rz:core/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_core_new :: proc() -> ^core.Core ---
	rz_core_free :: proc(target: ^core.Core) ---
	rz_core_asm_plugins_print :: proc(target: ^core.Core, state: ^core.Command_Output, flags: cstring) -> core.Command_Status ---
	rz_core_asm_cpu_plugin_print :: proc(target: ^core.Core, state: ^core.Command_Output, arch: cstring) -> core.Command_Status ---
	rz_core_cpu_descs_print :: proc(target: ^core.Core, plugin: cstring) -> core.Command_Status ---
}
