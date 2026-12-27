// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The help of commands as JSON.
package rz_core

import "core:c"
import util "rz:util/odin"

// The version of the format of rz_cmd_get_tree_json()
@(private = "file")
TREE_VERSION :: 1

@(rodata, private = "file")
ARGUMENT_TYPE_NAMES := #partial [Argument_Type]cstring {
	.Fake      = "fake",
	.Num       = "number",
	.Rz_Num    = "expression",
	.String    = "string",
	.Raw       = "raw",
	.Env       = "environment_variable",
	.Choices   = "choice",
	.Fcn       = "function",
	.File      = "filename",
	.Option    = "option",
	.Cmd       = "command",
	.Macro     = "macro",
	.Eval_Key  = "evaluable",
	.Eval_Full = "evaluable_full",
	.Folder    = "directory",
}

@(rodata, private = "file")
DESCRIPTOR_TYPE_NAMES := [Descriptor_Type]cstring {
	.Argv       = "argv",
	.Group      = "group",
	.Inner      = "inner",
	.Fake       = "fake",
	.Argv_Modes = "argv_modes",
	.Argv_State = "argv_state",
}

@(private = "file")
add_choices :: proc "contextless" (pj: ^util.Pj, core: ^Core, argument: ^Descriptor_Argument) {
	util.pj_ka(pj, "choices")
	defer util.pj_end(pj)
	is_generated := argument.choices_cb != nil
	// The callback returns nil if it can not list the values.
	choices := argument.choices_cb(core) if is_generated else argument.choices
	if choices == nil {
		return
	}
	for choice := choices; choice[0] != nil; choice = choice[1:] {
		util.pj_s(pj, choice[0])
		if is_generated {
			util.free(rawptr(choice[0]))
		}
	}
	if is_generated {
		util.free(choices)
	}
}

@(private = "file")
add_argument :: proc "contextless" (pj: ^util.Pj, core: ^Core, argument: ^Descriptor_Argument) {
	util.pj_o(pj)
	defer util.pj_end(pj)
	type_name: cstring
	if argument.type >= min(Argument_Type) && argument.type <= max(Argument_Type) {
		type_name = ARGUMENT_TYPE_NAMES[argument.type]
	}
	util.pj_ks(pj, "type", type_name if type_name != nil else "unknown")
	util.pj_ks(pj, "name", argument.name)
	if argument.type == .Fake {
		return
	}
	if argument.no_space {
		util.pj_kb(pj, "nospace", true)
	}
	if !argument.optional {
		util.pj_kb(pj, "required", true)
	}
	if argument.flags & ARG_FLAG_LAST != 0 {
		util.pj_kb(pj, "is_last", true)
	}
	if argument.flags & ARG_FLAG_ARRAY != 0 {
		util.pj_kb(pj, "is_array", true)
	}
	if argument.flags & ARG_FLAG_OPTION != 0 {
		util.pj_kb(pj, "is_option", true)
	}
	if argument.default_value != nil {
		util.pj_ks(pj, "default", argument.default_value)
	}
	if argument.type == .Choices {
		add_choices(pj, core, argument)
	}
}

@(private = "file")
add_arguments :: proc "contextless" (pj: ^util.Pj, core: ^Core, descriptor: ^Command_Descriptor) {
	util.pj_ka(pj, "args")
	defer util.pj_end(pj)
	if descriptor.help.args == nil {
		return
	}
	for argument := descriptor.help.args; argument[0].name != nil; argument = argument[1:] {
		add_argument(pj, core, argument)
	}
}

@(private = "file")
add_argument_text :: proc "contextless" (pj: ^util.Pj, descriptor: ^Command_Descriptor) {
	if descriptor.help.args_str != nil {
		util.pj_ks(pj, "args_str", descriptor.help.args_str)
		return
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	append_argument_names(&buffer, descriptor)
	util.pj_ks(pj, "args_str", cstring(util.rz_strbuf_get(&buffer)))
}

@(private = "file")
add_details :: proc "contextless" (pj: ^util.Pj, details: [^]Detail) {
	util.pj_ka(pj, "details")
	defer util.pj_end(pj)
	if details == nil {
		return
	}
	for detail := details; detail[0].name != nil; detail = detail[1:] {
		util.pj_o(pj)
		util.pj_ks(pj, "name", detail[0].name)
		util.pj_ka(pj, "entries")
		if detail[0].entries != nil {
			for entry := detail[0].entries; entry[0].text != nil; entry = entry[1:] {
				util.pj_o(pj)
				util.pj_ks(pj, "text", entry[0].text)
				util.pj_ks(pj, "comment", text_or_empty(entry[0].comment))
				util.pj_ks(pj, "arg_str", text_or_empty(entry[0].arg_str))
				util.pj_end(pj)
			}
		}
		util.pj_end(pj)
		util.pj_end(pj)
	}
}

// Adds the help of a command as a member with its name.
@(export)
rz_cmd_get_help_json :: proc "c" (
	registry: ^Command_Registry,
	descriptor: ^Command_Descriptor,
	pj: ^util.Pj,
) -> c.bool {
	if !util.precondition(registry != nil && descriptor != nil && pj != nil) {
		return false
	}
	help := descriptor.help
	util.pj_ko(pj, descriptor.name)
	util.pj_ks(pj, "cmd", descriptor.name)
	util.pj_ks(pj, "type", DESCRIPTOR_TYPE_NAMES[descriptor.type])
	add_argument_text(pj, descriptor)
	add_arguments(pj, registry.core, descriptor)
	util.pj_ks(pj, "description", text_or_empty(help.description))
	util.pj_ks(pj, "summary", text_or_empty(help.summary))
	add_details(pj, help.details)
	util.pj_end(pj)
	return true
}

@(private = "file")
begin_node :: proc "c" (registry: ^Command_Registry, descriptor: ^Command_Descriptor, user: rawptr) {
	pj := (^util.Pj)(user)
	help := descriptor.help
	util.pj_o(pj)
	util.pj_ks(pj, "cmd", descriptor.name)
	util.pj_ks(pj, "type", DESCRIPTOR_TYPE_NAMES[descriptor.type])
	util.pj_ks(pj, "summary", text_or_empty(help.summary))
	util.pj_ks(pj, "description", text_or_empty(help.description))
	add_argument_text(pj, descriptor)
	add_arguments(pj, registry.core, descriptor)
	add_details(pj, help.details)
	util.pj_kb(pj, "executable", rz_cmd_desc_has_handler(descriptor))
	util.pj_ki(pj, "n_children", descriptor.n_children)

	util.pj_ka(pj, "modes")
	if command := rz_cmd_desc_get_exec(descriptor); command != nil {
		for entry in MODE_SUFFIXES {
			if includes_mode(output_modes_of(command), entry.mode) {
				util.pj_s(pj, entry.name)
			}
		}
	}
	util.pj_end(pj)
	util.pj_ka(pj, "children")
}

@(private = "file")
end_node :: proc "c" (registry: ^Command_Registry, descriptor: ^Command_Descriptor, user: rawptr) {
	pj := (^util.Pj)(user)
	util.pj_end(pj)
	util.pj_end(pj)
}

// Adds the whole tree of commands.
@(export)
rz_cmd_get_tree_json :: proc "c" (registry: ^Command_Registry, pj: ^util.Pj) -> c.bool {
	if !util.precondition(registry != nil && pj != nil) {
		return false
	}
	util.pj_o(pj)
	util.pj_ki(pj, "version", TREE_VERSION)
	util.pj_k(pj, "root")
	rz_cmd_desc_foreach_tree(registry, begin_node, end_node, pj)
	util.pj_end(pj)
	return true
}
