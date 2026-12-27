// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Declarations of modules which are ported at the same time.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import types "rz:type/odin"

TS_Node :: types.TS_Node

Macro_Callback :: proc "c" (registry: ^Command_Registry, macro: ^Command_Macro, user: rawptr) -> c.bool
Command_Name_Callback :: proc "c" (
	registry: ^Command_Registry,
	descriptor: ^Command_Descriptor,
	user: rawptr,
) -> c.bool

@(default_calling_convention = "c")
foreign _ {
	rz_core_cmd_file :: proc(core: ^Core, file: cstring) -> c.int ---
	rz_core_help_vars_get :: proc(core: ^Core) -> [^]cstring ---

	rz_cmd_desc_get_arg :: proc(descriptor: ^Command_Descriptor, index: c.size_t) -> ^Descriptor_Argument ---
	rz_cmd_desc_get_exec :: proc(descriptor: ^Command_Descriptor) -> ^Command_Descriptor ---
	rz_cmd_foreach_cmdname :: proc(registry: ^Command_Registry, begin: ^Command_Descriptor, callback: Command_Name_Callback, user: rawptr) ---
	rz_cmd_get_desc :: proc(registry: ^Command_Registry, name: cstring) -> ^Command_Descriptor ---
	rz_cmd_macro_foreach :: proc(registry: ^Command_Registry, callback: Macro_Callback, user: rawptr) ---
	rz_cmd_state_output_print :: proc(state: ^Command_Output, console: ^cons.Cons) ---
}

// Whether a node has the name in the grammar, or is replaced by one with this name.
is_node :: #force_inline proc "contextless" (node: TS_Node, name: string) -> bool {
	return string(types.ts_node_type(node)) == name
}
