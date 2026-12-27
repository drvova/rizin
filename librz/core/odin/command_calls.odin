// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Runs a parsed command.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Without a core, all options are off.
core_option :: proc "contextless" (core: ^Core, name: cstring) -> bool {
	return core != nil && core.config != nil && config.rz_config_get_b(core.config, name)
}

// Joins all arguments from an index on. Those of a command get their quoting again.
@(private = "file")
join_last_argument :: proc "contextless" (args: ^Parsed_Args, index: int, type: Argument_Type) {
	rest := parsed_arguments(args)[index:]
	if type == .Cmd {
		for &argument in rest {
			escaped := rz_cmd_escape_arg(argument, .One_Arg)
			util.free(rawptr(argument))
			argument = escaped
		}
	}
	joined := util.rz_str_array_join(raw_data(rest), c.size_t(len(rest)), " ")
	if joined == nil {
		return
	}
	for argument in rest {
		util.free(rawptr(argument))
	}
	rest[0] = cstring(joined)
	args.argc = c.int(index) + 1
}

// `cmd pd 10` has two arguments, but a command which takes everything as its last argument gets
// one. Adds the default values of missing arguments as well.
@(private = "file")
prepare_arguments :: proc "contextless" (descriptor: ^Command_Descriptor, args: ^Parsed_Args) {
	if descriptor.help.args == nil {
		return
	}
	i := 1
	for argument := descriptor.help.args; argument[0].name != nil; argument = argument[1:] {
		defer i += 1
		if i < int(args.argc) - 1 {
			if argument[0].flags & ARG_FLAG_LAST != 0 {
				join_last_argument(args, i, argument[0].type)
				return
			}
		} else if argument[0].default_value != nil && i >= int(args.argc) {
			rz_cmd_parsed_args_addarg(args, argument[0].default_value)
		}
	}
}

@(private = "file")
run_with_state :: proc "contextless" (
	registry: ^Command_Registry,
	callback: Argv_State_Callback,
	args: ^Parsed_Args,
	mode: Output_Mode,
) -> Command_Status {
	state: Command_Output
	if !rz_cmd_state_output_init(&state, mode, registry.core) {
		return .Invalid
	}
	defer rz_cmd_state_output_fini(&state)
	status := callback(registry.core, args.argc, args.argv, &state)
	if status != .Ok {
		return status
	}
	if args.extra != nil && state.mode == .Table && !util.rz_table_query(state.d.t, args.extra) {
		return status
	}
	if registry.has_cons {
		rz_cmd_state_output_print(&state, registry.core.cons)
	}
	return status
}

@(private = "file")
run_descriptor :: proc "contextless" (
	registry: ^Command_Registry,
	descriptor: ^Command_Descriptor,
	args: ^Parsed_Args,
) -> Command_Status {
	command := descriptor
	for command.type == .Group {
		command = command.d.group_data.exec_cd
		if command == nil {
			return .Nonexisting_Cmd
		}
	}
	if command.type == .Fake || command.type == .Inner {
		util.rz_log(#procedure, #file, #line, .Error, nil, "RzCmdDesc type not handled\n")
		return .Invalid
	}
	if !rz_cmd_desc_has_handler(command) {
		return .Nonexisting_Cmd
	}
	prepare_arguments(command, args)
	if command.type == .Argv {
		data := &command.d.argv_data
		if args.argc < data.min_argc || args.argc > data.max_argc {
			return .Wrong_Args
		}
		return data.cb(registry.core, args.argc, args.argv)
	}
	mode, ok := selected_mode(command, rz_cmd_parsed_args_cmd(args))
	if !ok {
		return .Nonexisting_Cmd
	}
	if command.type == .Argv_Modes {
		data := &command.d.argv_modes_data
		if args.argc < data.min_argc || args.argc > data.max_argc {
			return .Wrong_Args
		}
		return data.cb(registry.core, args.argc, args.argv, mode)
	}
	data := &command.d.argv_state_data
	if args.argc < data.min_argc || args.argc > data.max_argc {
		return .Wrong_Args
	}
	return run_with_state(registry, data.cb, args, mode)
}

@(private = "file")
runs_in_json_mode :: proc "contextless" (descriptor: ^Command_Descriptor, name: cstring) -> bool {
	if descriptor == nil {
		// A missing command has no modes, its last letter is all there is.
		return bool(util.rz_str_endswith(name, "j") || util.rz_str_endswith(name, "J"))
	}
	command := rz_cmd_desc_get_exec(descriptor)
	if command == nil {
		return false
	}
	mode, ok := selected_mode(command, name)
	return ok && (mode == .Json || mode == .Long_Json)
}

// Whether something else processes the output: it is captured, redirected, piped or grepped.
@(private = "file")
is_output_consumed :: proc "contextless" (core: ^Core) -> bool {
	stack := core.cons.current.cons_stack
	return bool(core.is_pipe) || stack != nil && !util.rz_stack_is_empty(stack)
}

@(private = "file")
print_json_status :: proc "contextless" (console: ^cons.Cons, args: ^Parsed_Args, status: Command_Status) {
	pj := util.pj_new()
	if pj == nil {
		return
	}
	defer util.pj_free(pj)
	rz_cmd_status_json(pj, status, args)
	// The status must be a line of its own, but some commands end without a newline.
	length := cons.rz_cons_get_buffer_len(console)
	if length > 0 && cons.rz_cons_get_buffer(console)[length - 1] != '\n' {
		cons.rz_cons_newline(console)
	}
	cons.rz_cons_println(console, cstring(util.pj_string(pj)))
}

// Runs a command, which can change its arguments. With cfg.json.status, the output of a command in
// a JSON mode ends with a line with its status, unless something processes it.
@(export)
rz_cmd_call_parsed_args :: proc "c" (registry: ^Command_Registry, args: ^Parsed_Args) -> Command_Status {
	name := rz_cmd_parsed_args_cmd(args)
	descriptor := rz_cmd_get_desc(registry, name)
	original: ^Parsed_Args
	defer rz_cmd_parsed_args_free(original)
	if core_option(registry.core, "cfg.json.status") &&
	   !is_output_consumed(registry.core) &&
	   runs_in_json_mode(descriptor, name) {
		original = rz_cmd_parsed_args_new(name, args.argc - 1, args.argv[1:])
	}
	status := run_descriptor(registry, descriptor, args) if descriptor != nil else .Nonexisting_Cmd
	if original != nil {
		print_json_status(registry.core.cons, original, status)
	}
	return status
}
