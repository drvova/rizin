// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Operators which process the output of a command: `>`, `~`, `|` and so on.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
Redirection :: struct {
	is_append: bool,
	is_html:   bool,
	fd:        c.int,
}

@(private = "file")
parse_redirection :: proc "contextless" (state: ^Shell_State, operator: TS_Node) -> (redirection: Redirection) {
	redirection.fd = 1
	switch string(types.ts_node_type(operator)) {
	case "fdn_redirect_operator":
	case "fdn_append_operator":
		redirection.is_append = true
	case "html_redirect_operator":
		redirection.is_html = true
	case "html_append_operator":
		redirection.is_html = true
		redirection.is_append = true
	case:
		util.warn_if_reached()
	}
	number := types.ts_node_named_child(operator, 0)
	if !redirection.is_html && !types.ts_node_is_null(number) {
		text := types.node_text(number, state.input)
		redirection.fd = libc.atoi(text)
		util.free(rawptr(text))
	}
	return
}

// Stores the output as text, whose alias starts with `$`. Only text can be appended to, an alias
// of a command is replaced.
@(private = "file")
redirect_to_alias :: proc "contextless" (
	state: ^Shell_State,
	command: TS_Node,
	alias: cstring,
	is_append: bool,
) -> Command_Status {
	core := state.core
	line := types.node_text(command, state.input)
	defer util.free(rawptr(line))
	output := rz_core_cmd_str(core, line)
	defer util.free(rawptr(output))
	start: cstring = "$"
	if is_append {
		old_value := rz_cmd_alias_get(core.rcmd, alias, 0)
		if old_value != nil && ([^]u8)(old_value)[0] == '$' {
			start = old_value
		}
	}
	value := util.rz_str_newf("%s%s", start, text_or_empty(output))
	defer util.free(rawptr(value))
	rz_cmd_alias_set(core.rcmd, alias, value, 1)
	return .Ok
}

@(private = "file")
redirect_to_file :: proc "contextless" (
	state: ^Shell_State,
	command: TS_Node,
	path: cstring,
	redirection: Redirection,
	is_colored: bool,
) -> Command_Status {
	core := state.core
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_push(core.cons)
	defer cons.rz_cons_pop(core.cons)
	cons.rz_cons_set_flush(core.cons, true)
	pipe := cons.rz_cons_pipe_open(path, redirection.fd, c.bool(redirection.is_append))
	if pipe == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Could not open pipe to %d\n", redirection.fd)
		return .Invalid
	}
	defer cons.rz_cons_pipe_close(pipe)
	if !is_colored {
		config.rz_config_set_i(core.config, "scr.color", 0)
	}
	status := run_statement(state, command)
	cons.rz_cons_flush(core.cons)
	return status
}

// `cmd > path`, `cmd 2> path`, `cmd > $alias`, `cmd >> path`, `cmd H> path`
@(private)
redirect_output :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	is_colored := bool(config.rz_config_get_b(core.config, "scr.color.pipe"))
	color := config.rz_config_get_i(core.config, "scr.color")
	redirection := parse_redirection(state, types.child_by_field(node, "redirect_operator"))
	html := config.rz_config_get_i(core.config, "scr.html")
	if redirection.is_html {
		config.rz_config_set_i(core.config, "scr.html", 1)
		is_colored = true
	}
	was_interactive := cons.rz_cons_is_interactive(core.cons)
	cons.rz_cons_set_interactive(core.cons, false)

	status := Command_Status.Invalid
	target := parse_text_argument(state, node, 2, types.child_by_field(node, "arg"))
	if target != nil {
		command := types.child_by_field(node, "command")
		if ([^]u8)(target)[0] == '$' {
			status = redirect_to_alias(state, command, target, redirection.is_append)
		} else {
			status = redirect_to_file(state, command, target, redirection, is_colored)
		}
		util.free(rawptr(target))
	}

	cons.rz_cons_set_interactive(core.cons, was_interactive)
	if !is_colored {
		config.rz_config_set_i(core.config, "scr.color", color)
	}
	if redirection.is_html {
		config.rz_config_set_i(core.config, "scr.html", html)
	}
	return status
}

// Applies the filter to the output since the last rz_cons_push() and appends the result to the
// output before it. Without it, the next flush applies the filter, which would come after the
// output of other commands and with the filter of an outer command, if the output is captured.
@(private = "file")
filter_captured_output :: proc "contextless" (console: ^cons.Cons) {
	// The outer command converts the whole output to HTML.
	is_html := console.is_html
	console.is_html = false
	cons.rz_cons_filter(console)
	console.is_html = is_html
	length := cons.rz_cons_get_buffer_len(console)
	output: [^]u8
	if length > 0 {
		output = util.rz_str_newlen(cstring(cons.rz_cons_get_buffer(console)), length)
	}
	defer util.free(output)
	cons.rz_cons_pop(console)
	if output != nil {
		cons.rz_cons_memcat(console, output, length)
	}
}

// `cmd~filter`
@(private)
grep_output :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	specifier := parse_text_argument(state, node, 1, types.child_by_field(node, "specifier"))
	if specifier == nil {
		return .Invalid
	}
	defer util.free(rawptr(specifier))
	was_pipe := core.is_pipe
	core.is_pipe = true
	// Macros, scripts, iterators and some handlers flush their output before the filter is known.
	is_captured := core.cons.current.noflush
	if is_captured {
		cons.rz_cons_push(core.cons)
	}
	cons.rz_cons_set_flush(core.cons, false)
	status := run_statement(state, types.child_by_field(node, "command"))
	cons.rz_cons_set_flush(core.cons, !is_captured)
	core.is_pipe = was_pipe

	filter := util.rz_str_newf("~%s", specifier)
	defer util.free(rawptr(filter))
	stripped := cons.rz_cons_grep_strip(([^]u8)(filter), "`")
	defer util.free(stripped)
	// It takes the ownership of the text.
	cons.rz_cons_grep_process(core.cons, ([^]u8)(rz_cmd_unescape_arg(cstring(stripped), .Multi_Arg)))
	if is_captured {
		filter_captured_output(core.cons)
	}
	return status
}

@(private = "file")
run_with_html :: proc "contextless" (state: ^Shell_State, node: TS_Node, html: u64) -> Command_Status {
	core := state.core
	old_html := config.rz_config_get_i(core.config, "scr.html")
	config.rz_config_set_i(core.config, "scr.html", html)
	status := run_statement(state, types.child_by_field(node, "command"))
	cons.rz_cons_flush(core.cons)
	config.rz_config_set_i(core.config, "scr.html", old_html)
	return status
}

// `cmd |`: without HTML and colors
@(private)
disable_html :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	color := config.rz_config_get_i(core.config, "scr.color")
	config.rz_config_set_i(core.config, "scr.color", 0)
	defer config.rz_config_set_i(core.config, "scr.color", color)
	return run_with_html(state, node, 0)
}

// `cmd |H`
@(private)
enable_html :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return run_with_html(state, node, 1)
}

// Programs which not every system has
@(private = "file")
internal_program :: proc "contextless" (name: cstring) -> proc "c" (input: cstring, length: ^c.int) -> cstring {
	switch string(name) {
	case "uniq":
		return util.rz_syscmd_uniq_pipe
	case "sort":
		return util.rz_syscmd_sort_pipe
	}
	return nil
}

// Returns the output of a program if it is captured, else it is empty.
@(private = "file")
run_with_input :: proc "contextless" (
	arguments: []cstring,
	input: []u8,
	is_captured: bool,
) -> (
	output: [^]u8,
	length: c.int,
) {
	if program := internal_program(arguments[0]); program != nil {
		length = c.int(len(input))
		output = ([^]u8)(program(cstring(raw_data(input)), &length))
		return
	}
	if !util.rz_subprocess_init() {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot initialize subprocess.\n")
		return
	}
	defer util.rz_subprocess_fini()
	options := util.Subprocess_Options {
		file        = arguments[0],
		args        = raw_data(arguments[1:]),
		args_size   = c.size_t(len(arguments) - 1),
		stdin_pipe  = .Create,
		stdout_pipe = .Create if is_captured else .None,
		stderr_pipe = .Stdout if is_captured else .None,
	}
	process := util.rz_subprocess_start_opt(&options)
	if process == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot start subprocess.\n")
		return
	}
	defer util.rz_subprocess_free(process)
	util.rz_subprocess_stdin_write(process, raw_data(input), c.size_t(len(input)))
	util.rz_subprocess_wait(process, max(u64))
	// The former only waits for output, this one for the end.
	util.rz_subprocess_ret(process)
	output = util.rz_subprocess_out(process, &length)
	return
}

// Runs a statement and returns its output, or nil if it fails.
@(private = "file")
captured_output :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> (output: [^]u8, length: c.int) {
	console := state.core.cons
	cons.rz_cons_push(console)
	defer cons.rz_cons_pop(console)
	if run_statement(state, node) != .Ok {
		return nil, 0
	}
	cons.rz_cons_filter(console)
	length = cons.rz_cons_get_buffer_len(console)
	output = util.rz_str_newlen(cstring(cons.rz_cons_get_buffer(console)), length)
	return
}

// `cmd | program`
@(private)
pipe_output :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	args := parse_arguments(state, node, 1, types.ts_node_named_child(node, 1), {unwraps = true})
	defer rz_cmd_parsed_args_free(args)
	if args == nil || args.argc < 2 {
		return .Invalid
	}
	was_pipe := core.is_pipe
	core.is_pipe = true
	input, input_length := captured_output(state, types.ts_node_named_child(node, 0))
	core.is_pipe = was_pipe
	if input == nil {
		return .Error
	}
	defer util.free(input)
	cons.rz_cons_echo(core.cons, nil)
	output, length := run_with_input(args.argv[1:args.argc], input[:input_length], bool(was_pipe))
	if output != nil {
		cons.rz_cons_memcat(core.cons, output, length)
		util.free(output)
	}
	return .Ok
}
