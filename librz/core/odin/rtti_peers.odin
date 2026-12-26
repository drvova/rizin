// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of other files of rz_core which are ported at the same time. Delete
// this file when they are in the package.
package rz_core

import "core:c"

@(default_calling_convention = "c")
foreign _ {
	rz_core_plugin_cmd_desc_group_new :: proc(core: ^Core, name: cstring, cb: Argv_Callback, help, group_help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_core_plugin_cmd_desc_remove :: proc(core: ^Core, descriptor: ^Command_Descriptor) -> c.bool ---
}
