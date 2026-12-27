// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Makes the tree of the commands from the tables of command_descriptors.odin, which is
// generated from the YAML files in librz/core/cmd_descs.
package rz_core

import "core:sync"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_batch_end :: proc(registry: ^Command_Registry) ---
	rz_cmd_batch_start :: proc(registry: ^Command_Registry) ---
	rz_cmd_desc_argv_modes_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, modes: Output_Mode, callback: Argv_Modes_Callback, help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_argv_state_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, modes: Output_Mode, callback: Argv_State_Callback, help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_fake_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_group_modes_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, modes: Output_Mode, callback: Argv_Modes_Callback, help, group_help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_group_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, callback: Argv_Callback, help, group_help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_group_state_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, modes: Output_Mode, callback: Argv_State_Callback, help, group_help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_inner_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_cmd_desc_set_default_mode :: proc(descriptor: ^Command_Descriptor, mode: Output_Mode) -> bool ---
	rz_cmd_get_root :: proc(registry: ^Command_Registry) -> ^Command_Descriptor ---
}

// The type of the callback follows from the type of the command.
Command_Handler :: union {
	Argv_Callback,
	Argv_Modes_Callback,
	Argv_State_Callback,
}

Command_Flag :: enum u8 {
	// The next row is the command which runs under the name of this group.
	Exec,
	// The next list of command_arguments belongs to the command.
	Args,
	// The next list of command_details belongs to the command.
	Details,
	Sort_Subcommands,
}

// One command in the generated table
Command_Row :: struct {
	name:         cstring,
	summary:      cstring,
	description:  cstring,
	args_str:     cstring,
	usage:        cstring,
	options:      cstring,
	details_cb:   type_of(Descriptor_Help{}.details_cb),
	handler:      Command_Handler,
	type:         Descriptor_Type,
	// Combination of values
	modes:        Output_Mode,
	// Zero for the default of rz_cmd
	default_mode: Output_Mode,
	// The number of groups above the command
	depth:        u8,
	flags:        bit_set[Command_Flag;u8],
}

// An element of a list of choices, which callers read as an array of cstring
Command_Choice :: struct {
	text: cstring,
}

#assert(size_of(Command_Choice) == size_of(cstring))

@(private = "file")
MAX_COMMAND_DEPTH :: 16

// The descriptors of all cores share the help. It has the same index as the row of the command.
@(private = "file")
command_helps: [len(command_rows)]Descriptor_Help

@(private = "file")
command_helps_once: sync.Once

// The start of the first list of a table, whose lists end with an empty element. Moves the table
// behind this list.
@(private = "file")
next_list :: proc "contextless" (table: ^[]$T) -> [^]T {
	list := raw_data(table^)
	for index in 0 ..< len(table) {
		if (^cstring)(&table[index])^ == nil {
			table^ = table[index + 1:]
			break
		}
	}
	return list
}

// Sets the pointers between the tables, which can not be constants.
@(private = "file")
link_command_helps :: proc "contextless" () {
	choices := command_choices[:]
	for &argument in command_arguments {
		if argument.type == .Choices && argument.choices_cb == nil {
			argument.choices = ([^]cstring)(next_list(&choices))
		}
	}
	entries := command_detail_entries[:]
	for &detail in command_details {
		if detail.name != nil {
			detail.entries = next_list(&entries)
		}
	}

	arguments := command_arguments[:]
	details := command_details[:]
	for &row, index in command_rows {
		command_helps[index] = {
			summary          = row.summary,
			description      = row.description,
			args_str         = row.args_str,
			usage            = row.usage,
			options          = row.options,
			sort_subcommands = .Sort_Subcommands in row.flags,
			details          = next_list(&details) if .Details in row.flags else nil,
			details_cb       = row.details_cb,
			args             = next_list(&arguments) if .Args in row.flags else nil,
		}
	}
}

// Adds a group, together with the command which runs under its name if there is one.
@(private = "file")
add_group :: proc "contextless" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	name: cstring,
	group_help: ^Descriptor_Help,
	exec: ^Command_Row,
	exec_help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if exec == nil {
		return rz_cmd_desc_group_new(registry, parent, name, nil, nil, group_help)
	}
	switch handler in exec.handler {
	case Argv_Callback:
		return rz_cmd_desc_group_new(registry, parent, name, handler, exec_help, group_help)
	case Argv_Modes_Callback:
		return rz_cmd_desc_group_modes_new(
			registry,
			parent,
			name,
			exec.modes,
			handler,
			exec_help,
			group_help,
		)
	case Argv_State_Callback:
		return rz_cmd_desc_group_state_new(
			registry,
			parent,
			name,
			exec.modes,
			handler,
			exec_help,
			group_help,
		)
	}
	return nil
}

@(private = "file")
add_command :: proc "contextless" (
	registry: ^Command_Registry,
	parent: ^Command_Descriptor,
	row: ^Command_Row,
	help: ^Descriptor_Help,
) -> ^Command_Descriptor {
	if row.type == .Inner {
		return rz_cmd_desc_inner_new(registry, parent, row.name, help)
	}
	if row.type == .Fake {
		return rz_cmd_desc_fake_new(registry, parent, row.name, help)
	}
	switch handler in row.handler {
	case Argv_Callback:
		return rz_cmd_desc_argv_new(registry, parent, row.name, handler, help)
	case Argv_Modes_Callback:
		return rz_cmd_desc_argv_modes_new(registry, parent, row.name, row.modes, handler, help)
	case Argv_State_Callback:
		return rz_cmd_desc_argv_state_new(registry, parent, row.name, row.modes, handler, help)
	}
	return nil
}

@(export)
rzshell_cmddescs_init :: proc "c" (core: ^Core) {
	sync.once_do(&command_helps_once, link_command_helps)

	registry := core.rcmd
	// The groups above the current row
	parents: [MAX_COMMAND_DEPTH]^Command_Descriptor
	parents[0] = rz_cmd_get_root(registry)
	rz_cmd_batch_start(registry)
	for index := 0; index < len(command_rows); index += 1 {
		row := &command_rows[index]
		parent := parents[row.depth]
		help := &command_helps[index]
		depth := row.depth
		descriptor: ^Command_Descriptor
		if row.type == .Group {
			exec: ^Command_Row
			exec_help: ^Descriptor_Help
			if .Exec in row.flags {
				index += 1
				exec = &command_rows[index]
				exec_help = &command_helps[index]
			}
			descriptor = add_group(registry, parent, row.name, help, exec, exec_help)
			row = exec if exec != nil else row
		} else {
			descriptor = add_command(registry, parent, row, help)
		}
		util.precondition(descriptor != nil)
		if row.default_mode != Output_Mode(0) {
			rz_cmd_desc_set_default_mode(descriptor, row.default_mode)
		}
		parents[depth + 1] = descriptor
	}
	rz_cmd_batch_end(registry)
}
