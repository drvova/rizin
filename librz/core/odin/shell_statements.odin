// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Runs the syntax tree of command lines.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import io "rz:io/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// More repetitions of a command must be confirmed in interactive mode.
@(private = "file")
MAX_UNCONFIRMED_REPETITIONS :: 1024

// The line which runs. While arguments are substituted, the text and the tree are those of one
// statement.
Shell_State :: struct {
	core:        ^Core,
	parser:      ^types.TS_Parser,
	input:       cstring,
	tree:        ^types.TS_Tree,
	// Save the statements for repetitions.
	log:         bool,
	// The text is a script: show the output after each statement and stop at interruptions.
	split_lines: bool,
	// The last failure of the line, which a later `q` must not hide
	failed:      Command_Status,
}

Statement_Handler :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status

@(private = "file")
Statement :: struct {
	// The name in the grammar
	name:    string,
	handler: Statement_Handler,
}

// All nodes of the grammar which are named _stmt or _op, except those of the internal rules
@(rodata, private = "file")
STATEMENTS := [?]Statement {
	{"statements", run_statements},
	{"arged_stmt", run_command},
	{"macro_stmt", define_macro},
	{"repeat_stmt", repeat_statement},
	{"help_stmt", show_help},
	{"redirect_stmt", redirect_output},
	{"grep_stmt", grep_output},
	{"html_disable_stmt", disable_html},
	{"html_enable_stmt", enable_html},
	{"pipe_stmt", pipe_output},
	{"tmp_stmt", run_first_modifier},
	{"tmp_seek_op", with_seek},
	{"tmp_blksz_op", with_block_size},
	{"tmp_fromto_op", with_range},
	{"tmp_arch_op", with_arch},
	{"tmp_bits_op", with_bits},
	{"tmp_nthi_op", with_instruction_of_block},
	{"tmp_eval_op", with_options},
	{"tmp_fs_op", with_flag_space},
	{"tmp_reli_op", with_relative_instruction},
	{"tmp_kuery_op", with_query},
	{"tmp_fd_op", with_file_descriptor},
	{"tmp_reg_op", with_register},
	{"tmp_file_op", with_file_content},
	{"tmp_string_op", with_string},
	{"tmp_value_op", with_value},
	{"tmp_hex_op", with_hex_bytes},
	{"iter_file_lines_stmt", for_lines_of_file},
	{"iter_offsets_stmt", for_offsets},
	{"iter_offsetssizes_stmt", for_offsets_with_sizes},
	{"iter_hit_stmt", for_search_hits},
	{"iter_interpret_stmt", for_offsets_of_command},
	{"iter_interpret_offsetssizes_stmt", for_offsets_with_sizes_of_command},
	{"iter_comment_stmt", for_comments},
	{"iter_dbta_stmt", for_frame_addresses},
	{"iter_dbtb_stmt", for_frame_base_pointers},
	{"iter_dbts_stmt", for_frame_stack_pointers},
	{"iter_threads_stmt", for_threads},
	{"iter_bbs_stmt", for_blocks},
	{"iter_instrs_stmt", for_instructions},
	{"iter_import_stmt", for_imports},
	{"iter_sections_stmt", for_sections},
	{"iter_segments_stmt", for_segments},
	{"iter_symbol_stmt", for_symbols},
	{"iter_string_stmt", for_strings},
	{"iter_flags_stmt", for_flags},
	{"iter_function_stmt", for_functions},
	{"iter_iomap_stmt", for_io_maps},
	{"iter_dbgmap_stmt", for_debug_maps},
	{"iter_register_stmt", for_registers},
	{"iter_step_stmt", for_steps},
}

// Prints a message of the shell in builds with debug messages.
trace_shell :: proc "contextless" (format, text: cstring) {
	if BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, format, text)
	}
}

// Creates the registry of the shell without any command.
@(export)
rz_core_cmd_new :: proc "c" (core: ^Core, has_cons: c.bool) -> ^Command_Registry {
	registry := rz_cmd_new(core, has_cons)
	if registry == nil {
		return nil
	}
	language := tree_sitter_rzcmd()
	registry.language = language
	registry.ts_symbols_ht = util.ht_up_new(nil, nil)
	for statement in STATEMENTS {
		symbol := ts_language_symbol_for_name(language, raw_data(statement.name), u32(len(statement.name)), true)
		util.ht_up_insert(registry.ts_symbols_ht, u64(symbol), rawptr(statement.handler))
	}
	return registry
}

// After `R!=`, all commands except the `R` commands run in another instance or by the plugin of the
// file until `R=!` or `q`. Returns false if the statement runs here.
@(private = "file")
run_remotely :: proc "contextless" (state: ^Shell_State) -> bool {
	core := state.core
	if core.cmdremote == nil {
		return false
	}
	input := ([^]u8)(state.input)
	if input[0] == 'q' {
		util.free(rawptr(core.cmdremote))
		core.cmdremote = nil
		return true
	}
	if input[0] == 'R' {
		return false
	}
	if !util.str_is_empty(core.cmdremote) {
		command := util.rz_str_newf("%s %s", core.cmdremote, state.input)
		rz_core_rtr_cmd(core, command)
		util.free(rawptr(command))
	} else if output := io.rz_io_system(core.io, state.input); output != nil {
		cons.rz_cons_printf(core.cons, "%s\n", output)
		util.free(rawptr(output))
	}
	return true
}

run_statement :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	if run_remotely(state) {
		return .Ok
	}
	status := Command_Status.Invalid
	was_repetition := core.is_lastcmd
	core.is_lastcmd = false
	handler := (Statement_Handler)(util.ht_up_find(core.rcmd.ts_symbols_ht, u64(ts_node_symbol(node)), nil))
	if handler != nil {
		if BUILD_DEBUG {
			text := types.node_text(node, state.input)
			trace_shell("statement: '%s'\n", text)
			util.free(rawptr(text))
		}
		status = handler(state, node)
	} else {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"No handler for this kind of command `%s`\n",
			types.ts_node_type(node),
		)
	}
	if state.log && !core.is_lastcmd {
		util.free(rawptr(core.lastcmd))
		core.lastcmd = types.node_text(node, state.input)
	}
	core.is_lastcmd = was_repetition
	return status
}

// Some commands behave differently if the offset is only temporary.
run_statement_elsewhere :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	was_elsewhere := core.tmpseek
	core.tmpseek = true
	defer core.tmpseek = was_elsewhere
	return run_statement(state, node)
}

@(private = "file")
run_empty_line :: proc "contextless" (core: ^Core) -> Command_Status {
	if util.rz_interrupt_is_breaked(core.intr) {
		util.interrupt_set_breaked(core.intr, false)
		return .Invalid
	}
	if core.cmdrepeat == 0 {
		return .Ok
	}
	return .Ok if rz_core_cmd_lastcmd_repeat(core, true) else .Invalid
}

// Runs one statement of a line or script. The status is that of the statement.
@(private = "file")
run_nested_statement :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	core.cons.current.cmd_depth -= 1
	if core.max_cmd_depth - core.cons.current.cmd_depth == 1 {
		core.prompt_offset = core.offset
	}
	status := run_statement(state, node)
	if state.split_lines {
		cons.rz_cons_flush(core.cons)
		rz_core_print_warnings_after(core)
		rz_core_task_yield(&core.tasks)
	}
	core.cons.current.cmd_depth += 1
	// The next statement of the same line can read it.
	core.last_cmd_status = status
	if status != .Ok && status != .Exit {
		state.failed = status
	}
	return status
}

// Stops at the first statement which fails, except with an error: then the others still run.
@(private = "file")
run_statements :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	count := types.ts_node_named_child_count(node)
	if count == 0 && util.str_is_empty(state.input) {
		return run_empty_line(core)
	}
	if state.split_lines {
		util.rz_interrupt_break_push(core.intr, nil, nil)
	}
	defer if state.split_lines {
		util.rz_interrupt_break_pop(core.intr)
	}
	result := Command_Status.Ok
	for i in 0 ..< count {
		if core.cons.current.cmd_depth < 1 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "handle_ts_statements: That was too deep...\n")
			return .Invalid
		}
		if state.split_lines && util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		statement := types.ts_node_named_child(node, i)
		status := run_nested_statement(state, statement)
		if status == .Ok {
			continue
		}
		result = status
		if status == .Error {
			continue
		}
		if status == .Invalid {
			text := types.node_text(statement, state.input)
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: Error while executing command: %s\n",
				text,
			)
			util.free(rawptr(text))
		}
		break
	}
	return result
}

// The name of a command without what is attached to it after a colon, which is returned as well
@(private = "file")
command_name :: proc "contextless" (command: TS_Node, input: cstring) -> (name, extra: cstring) {
	extra_node := types.child_by_field(command, "extra")
	if types.ts_node_is_null(extra_node) {
		name = types.node_text(command, input)
	} else {
		extra = types.node_text(extra_node, input)
		start, end := types.ts_node_start_byte(command), types.ts_node_start_byte(extra_node)
		name = util.rz_str_ndup(([^]u8)(input)[start:], int(end - start))
	}
	util.rz_str_unescape(([^]u8)(name))
	return
}

// Logs the help of a command, if it has one.
@(private = "file")
log_help :: proc "contextless" (core: ^Core, name: cstring) {
	command := util.rz_str_newf("%s?", name)
	defer util.free(rawptr(command))
	args := rz_cmd_parsed_args_newcmd(command)
	defer rz_cmd_parsed_args_free(args)
	if args == nil {
		return
	}
	help := rz_cmd_get_help(core.rcmd, args, .Color in core.print.flags, 0)
	if help != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s", help)
		util.free(rawptr(help))
	}
}

@(private = "file")
report_missing_command :: proc "contextless" (core: ^Core, args: ^Parsed_Args) {
	name := rz_cmd_parsed_args_cmd(args)
	util.rz_log(#procedure, #file, #line, .Error, nil, "Command '%s' does not exist.\n", name)
	if util.rz_str_endswith(name, "?") && args.argc > 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Did you want to see the help? Try `%s` without any argument.\n",
			name,
		)
		return
	}
	similar := rz_cmd_get_desc_best(core.rcmd, name)
	if similar != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Displaying the help of command '%s'.\n\n",
			similar.name,
		)
		log_help(core, similar.name)
	}
}

@(private = "file")
run_command :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	command := types.child_by_field(node, "command")
	arguments := types.child_by_field(node, "args")
	name, extra := command_name(command, state.input)
	defer util.free(rawptr(name))
	defer util.free(rawptr(extra))
	if name == "|." {
		text := types.node_text(arguments, state.input)
		line := util.rz_str_newf(".%s", text)
		util.free(rawptr(text))
		defer util.free(rawptr(line))
		return run_line(core, line, state.split_lines, false)
	}

	args: ^Parsed_Args
	if types.ts_node_is_null(arguments) {
		args = rz_cmd_parsed_args_newcmd(name)
	} else {
		descriptor := rz_cmd_get_desc(core.rcmd, name)
		args = parse_arguments(state, node, 1, arguments, {descriptor = descriptor})
		if args != nil {
			rz_cmd_parsed_args_setcmd(args, name)
		}
	}
	if args == nil {
		return .Invalid
	}
	defer rz_cmd_parsed_args_free(args)
	// It is borrowed.
	args.extra = extra
	args.has_space_after_cmd =
		!types.ts_node_is_null(arguments) &&
		types.ts_node_end_byte(command) < types.ts_node_start_byte(arguments)
	// The maps, the cache or a debugged process can have changed the memory since the last seek.
	// Without `io.ff` a block beyond the end of a file is an error, which belongs to the seek only.
	if core.io != nil && core.io.ff != 0 {
		rz_core_block_read(core)
	}
	status := rz_cmd_call_parsed_args(core.rcmd, args)
	#partial switch status {
	case .Wrong_Args:
		called := rz_cmd_parsed_args_cmd(args)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Wrong number of arguments passed to `%s`, see its help with `%s?`\n\n",
			called,
			called,
		)
		log_help(core, called)
	case .Nonexisting_Cmd:
		report_missing_command(core, args)
	}
	return status
}

// The texts of all children of a node, or none for a null node. The list ends with nil.
@(private = "file")
child_texts :: proc "contextless" (node: TS_Node, input: cstring) -> [^]cstring {
	count := 0 if types.ts_node_is_null(node) else types.ts_node_named_child_count(node)
	texts := ([^]cstring)(util.calloc(c.size_t(count) + 1, size_of(cstring)))
	if texts != nil {
		for i in 0 ..< count {
			texts[i] = types.node_text(types.ts_node_named_child(node, i), input)
		}
	}
	return texts
}

// `(name arg ...; code)` can be followed by values in brackets, with which it runs at once.
@(private = "file")
define_macro :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	content := types.ts_node_named_child(node, 1)
	name := types.node_text(types.child_by_field(content, "name"), state.input)
	defer util.free(rawptr(name))
	arguments := child_texts(types.child_by_field(content, "args"), state.input)
	defer util.rz_str_argv_free(arguments)
	code := types.node_text(types.child_by_field(content, "body"), state.input)
	defer util.free(rawptr(code))
	values: [^]cstring
	defer util.rz_str_argv_free(values)
	if call := types.ts_node_named_child(node, 2); !types.ts_node_is_null(call) {
		values = child_texts(types.child_by_field(call, "argv"), state.input)
		if values == nil {
			return .Error
		}
	}
	if name == nil || arguments == nil || code == nil {
		return .Error
	}
	return rz_macros_handler(state.core, name, arguments, code, values)
}

@(private = "file")
repeat_statement :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	number := types.node_text(types.child_by_field(node, "arg"), state.input)
	count := u64(libc.strtoull(number, nil, 10))
	util.free(rawptr(number))
	console := state.core.cons
	if count > MAX_UNCONFIRMED_REPETITIONS &&
	   cons.rz_cons_is_interactive(console) &&
	   !cons.rz_cons_yesno(console, 'n', "Are you sure to repeat this %llu times? (y/N)", count) {
		return .Invalid
	}
	command := types.child_by_field(node, "command")
	for _ in 0 ..< count {
		run_statement(state, command) or_return
	}
	return .Ok
}

@(private = "file")
print_help_of :: proc "contextless" (core: ^Core, command: cstring) -> Command_Status {
	args := rz_cmd_parsed_args_newcmd(command)
	if args == nil {
		return .Invalid
	}
	defer rz_cmd_parsed_args_free(args)
	help := rz_cmd_get_help(core.rcmd, args, .Color in core.print.flags, 0)
	if help == nil {
		return .Invalid
	}
	print_text(core, help)
	util.free(rawptr(help))
	return .Ok
}

// `cmd?`, `cmd??` and the searches in the help of all commands
@(private = "file")
show_help :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	text := types.node_text(node, state.input)
	defer util.free(rawptr(text))
	bytes := ([^]u8)(text)
	argv := [2]cstring{nil, text}
	length := len(text)
	switch {
	case util.rz_str_startswith(text, "?+"):
		return rz_cmd_catalog_json_handler(core, 1, raw_data(argv[1:]), .Json)
	case util.rz_str_endswith(text, "?*"):
		bytes[length - 2] = 0
		return rz_cmd_help_search_handler(core, 2, raw_data(&argv), .Standard)
	case util.rz_str_endswith(text, "?*j"):
		bytes[length - 3] = 0
		return rz_cmd_help_search_handler(core, 2, raw_data(&argv), .Json)
	case util.rz_str_endswith(text, "?**"):
		return rz_cmd_help_search_interactive_handler(core, 1, raw_data(argv[1:]))
	case util.rz_str_endswith(text, "?**e"):
		return rz_cmd_help_search_interactive_settings_handler(core, 1, raw_data(argv[1:]))
	case util.rz_str_endswith(text, "?***"):
		return rz_cmd_help_search_interactive_everything_handler(core, 1, raw_data(argv[1:]))
	}
	return print_help_of(core, text)
}

@(private = "file")
is_push_command :: proc "contextless" (node: TS_Node, input: cstring) -> bool {
	if !is_node(node, "arged_stmt") {
		return false
	}
	command := types.child_by_field(node, "command")
	if types.ts_node_is_null(command) {
		return false
	}
	name, extra := command_name(command, input)
	defer util.free(rawptr(name))
	defer util.free(rawptr(extra))
	return name != nil && name == "<"
}

@(private = "file")
contains_push :: proc "contextless" (node: TS_Node, input: cstring) -> bool {
	if types.ts_node_is_null(node) {
		return false
	}
	if is_push_command(node, input) {
		return true
	}
	count := types.ts_node_named_child_count(node)
	for i in 0 ..< count {
		if contains_push(types.ts_node_named_child(node, i), input) {
			return true
		}
	}
	return false
}

// Whether a line has a command `<`, whose argument can be a password for the prompt.
rz_core_cmd_has_push :: proc "c" (text: cstring) -> c.bool {
	if util.str_is_empty(text) {
		return false
	}
	parser := new_shell_parser()
	if parser == nil {
		return false
	}
	defer types.ts_parser_delete(parser)
	tree := parse_shell_line(parser, text)
	if tree == nil {
		return false
	}
	defer types.ts_tree_delete(tree)
	root := types.ts_tree_root_node(tree)
	return !types.ts_node_has_error(root) && c.bool(contains_push(root, text))
}

// Parses and runs a line or a script.
@(private)
run_line :: proc "contextless" (core: ^Core, text: cstring, split_lines, log: bool) -> Command_Status {
	parser := new_shell_parser()
	if !util.precondition(parser != nil) {
		return .Invalid
	}
	defer types.ts_parser_delete(parser)
	input := util.rz_str_dup(util.rz_str_trim_head_ro(text))
	defer util.free(rawptr(input))
	tree := parse_shell_line(parser, input)
	if !util.precondition(tree != nil) {
		return .Invalid
	}
	defer types.ts_tree_delete(tree)
	root := types.ts_tree_root_node(tree)
	if log && !contains_push(root, input) {
		cons.rz_line_hist_add(core.cons.line, input)
	}

	state := Shell_State {
		core        = core,
		parser      = parser,
		input       = input,
		tree        = tree,
		log         = log,
		split_lines = split_lines,
	}
	status := Command_Status.Invalid
	if is_node(root, "statements") && !types.ts_node_has_error(root) {
		status = run_statements(&state, root)
	} else {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: Error while parsing command: `%s`\n",
			input,
		)
	}
	core.last_cmd_status = state.failed if status == .Exit && state.failed != .Ok else status
	return status
}
