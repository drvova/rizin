// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The arguments of commands in the shell: quotes, escapes and commands in backticks. The output of
// these commands replaces them in the text of the statement, which is then parsed again.
package rz_core

import "core:c"
import config "rz:config/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// A replacement in the text of a statement, relative to its start
@(private)
Text_Edit :: struct {
	start, end: u32,
	text:       cstring,
}

// Edits in the order of the text, which own their strings
@(private)
Text_Edits :: struct {
	statement: TS_Node,
	edits:     util.Vector,
}

@(private = "file")
free_edit :: proc "c" (edit, _: rawptr) {
	util.free(rawptr((^Text_Edit)(edit).text))
}

@(private)
init_edits :: proc "contextless" (edits: ^Text_Edits, statement: TS_Node) {
	edits.statement = statement
	util.rz_vector_init(&edits.edits, size_of(Text_Edit), free_edit, nil)
}

@(private)
free_edits :: proc "contextless" (edits: ^Text_Edits) {
	util.rz_vector_fini(&edits.edits)
}

// Takes the ownership of the text.
@(private)
add_edit :: proc "contextless" (edits: ^Text_Edits, node: TS_Node, text: cstring) {
	base := types.ts_node_start_byte(edits.statement)
	edit := Text_Edit{types.ts_node_start_byte(node) - base, types.ts_node_end_byte(node) - base, text}
	util.rz_vector_push(&edits.edits, &edit)
}

// The text and the tree which end_edited_statement() restores
@(private)
Saved_Line :: struct {
	input: cstring,
	tree:  ^types.TS_Tree,
}

@(private = "file")
edited_text :: proc "contextless" (state: ^Shell_State, edits: ^Text_Edits) -> cstring {
	source := ([^]u8)(state.input)[types.ts_node_start_byte(edits.statement):types.ts_node_end_byte(edits.statement)]
	buffer := util.rz_strbuf_new(nil)
	position: u32
	for edit in elements_of(&edits.edits, Text_Edit) {
		util.rz_strbuf_append_n(buffer, raw_data(source[position:]), c.size_t(edit.start - position))
		util.rz_strbuf_append(buffer, edit.text)
		position = edit.end
	}
	util.rz_strbuf_append_n(buffer, raw_data(source[position:]), c.size_t(len(source)) - c.size_t(position))
	return cstring(util.rz_strbuf_drain(buffer))
}

// Applies the edits to a copy of the statement, which replaces the line until
// end_edited_statement(). Fails if the result has an error.
@(private)
begin_edited_statement :: proc "contextless" (
	state: ^Shell_State,
	edits: ^Text_Edits,
) -> (
	saved: Saved_Line,
	statement: TS_Node,
	ok: bool,
) {
	text := edited_text(state, edits)
	trace_shell("edited statement: '%s'\n", text)
	tree := parse_shell_line(state.parser, text)
	if tree == nil {
		util.free(rawptr(text))
		return
	}
	root := types.ts_tree_root_node(tree)
	if types.ts_node_has_error(root) {
		types.ts_tree_delete(tree)
		util.free(rawptr(text))
		return
	}
	saved = {state.input, state.tree}
	state.input, state.tree = text, tree
	return saved, types.ts_node_named_child(root, 0), true
}

@(private)
end_edited_statement :: proc "contextless" (state: ^Shell_State, saved: Saved_Line) {
	types.ts_tree_delete(state.tree)
	util.free(rawptr(state.input))
	state.input, state.tree = saved.input, saved.tree
}

// Replaces comments and all whitespace, so that the text is one line of arguments.
@(private = "file")
flatten_output :: proc "contextless" (text: [^]u8) {
	is_comment := false
	for i := 0; text[i] != 0; i += 1 {
		switch text[i] {
		case '#':
			is_comment = true
		case '\n', '\r':
			is_comment = false
			text[i] = ' '
		case ' ', '\t', '\v', '\f':
			text[i] = ' '
		}
		if is_comment {
			text[i] = ' '
		}
	}
}

// Runs a command and returns its output in one line, or nil if it fails.
@(private)
output_as_arguments :: proc "contextless" (state: ^Shell_State, command: TS_Node) -> cstring {
	core := state.core
	line := types.node_text(command, state.input)
	defer util.free(rawptr(line))
	value := core.num.value
	color := config.rz_config_get_i(core.config, "scr.color")
	config.rz_config_set_i(core.config, "scr.color", 0)
	core.cmd_in_backticks = true

	is_program := ([^]u8)(line)[0] == '!'
	output := rz_core_cmd_str_pipe(core, line) if is_program else rz_core_cmd_str(core, line)

	core.num.value = value
	core.cmd_in_backticks = false
	config.rz_config_set_i(core.config, "scr.color", color)
	if output == nil {
		return nil
	}
	util.rz_str_trim(([^]u8)(output))
	trace_shell("output of inner command: '%s'\n", output)
	flatten_output(([^]u8)(output))
	return output
}

@(private = "file")
substitute_command :: proc "contextless" (state: ^Shell_State, node: TS_Node, edits: ^Text_Edits) -> bool {
	command := ts_node_child(node, 1)
	util.precondition(!types.ts_node_is_null(command)) or_return
	output := output_as_arguments(state, command)
	if output == nil {
		return false
	}
	// Special characters must not become new tokens when the text is parsed again.
	escape := Command_Escape.Multi_Arg
	if is_node(types.ts_node_parent(node), "double_quoted_arg") {
		escape = .Double_Quoted_Arg
	}
	escaped := rz_cmd_escape_arg(output, escape)
	util.free(rawptr(output))
	if escaped == nil {
		return false
	}
	add_edit(edits, node, escaped)
	return true
}

// Runs all commands in backticks below a node.
@(private = "file")
substitute_commands :: proc "contextless" (state: ^Shell_State, node: TS_Node, edits: ^Text_Edits) -> bool {
	switch string(types.ts_node_type(node)) {
	case "args", "concatenation", "double_quoted_arg", "grep_specifier":
		for i in 0 ..< types.ts_node_named_child_count(node) {
			substitute_commands(state, types.ts_node_named_child(node, i), edits) or_return
		}
	case "arg":
		return substitute_commands(state, types.ts_node_named_child(node, 0), edits)
	case "cmd_substitution_arg":
		return substitute_command(state, node, edits)
	}
	return true
}

// Returns the value of an argument. A raw one keeps its quotes and escapes. Without unwrapping,
// quotes are kept, but not the escapes in them.
@(private = "file")
argument_value :: proc "contextless" (state: ^Shell_State, node: TS_Node, is_raw, unwraps: bool) -> cstring {
	kind := string(types.ts_node_type(node))
	switch kind {
	case "arg":
		return argument_value(state, types.ts_node_named_child(node, 0), is_raw, unwraps)
	case "concatenation":
		buffer := util.rz_strbuf_new(nil)
		for i in 0 ..< types.ts_node_named_child_count(node) {
			part := argument_value(state, types.ts_node_named_child(node, i), is_raw, unwraps)
			util.rz_strbuf_append(buffer, part)
			util.free(rawptr(part))
		}
		return cstring(util.rz_strbuf_drain(buffer))
	}

	text := types.node_text(node, state.input)
	if is_raw {
		return text
	}
	escape: Command_Escape
	switch kind {
	case "arg_identifier":
		escape = .One_Arg
	case "single_quoted_arg":
		escape = .Single_Quoted_Arg
	case "double_quoted_arg":
		escape = .Double_Quoted_Arg
	case:
		return text
	}
	defer util.free(rawptr(text))
	value := ([^]u8)(text)
	if escape != .One_Arg && unwraps {
		value[len(text) - 1] = 0
		value = value[1:]
	}
	return rz_cmd_unescape_arg(cstring(value), escape)
}

@(private)
Argument_Options :: struct {
	// Remove the quotes of all arguments. Else a descriptor of the command decides, which has raw
	// arguments. Without both, the quotes are kept.
	unwraps:       bool,
	descriptor:    ^Command_Descriptor,
	// The arguments are those of a modifier: the index is that of the modifier in the statement.
	is_grandchild: bool,
}

@(private = "file")
is_raw_argument :: proc "contextless" (descriptor: ^Command_Descriptor, index: u32) -> bool {
	if descriptor == nil {
		return false
	}
	argument := rz_cmd_desc_get_arg(descriptor, c.size_t(index))
	return argument != nil && argument.type == .Raw
}

@(private = "file")
argument_values :: proc "contextless" (
	state: ^Shell_State,
	node: TS_Node,
	options: Argument_Options,
) -> ^Parsed_Args {
	if types.ts_node_is_null(node) {
		return rz_cmd_parsed_args_newargs(0, nil)
	}
	is_list := is_node(node, "args")
	count := types.ts_node_named_child_count(node) if is_list else 1
	values := ([^]cstring)(util.calloc(c.size_t(max(count, 1)), size_of(cstring)))
	if values == nil {
		return nil
	}
	for i in 0 ..< count {
		argument := types.ts_node_named_child(node, i) if is_list else node
		is_raw := is_raw_argument(options.descriptor, i)
		unwraps := options.unwraps || options.descriptor != nil && !is_raw
		values[i] = argument_value(state, argument, is_raw, unwraps)
	}
	args := rz_cmd_parsed_args_newargs(c.int(count), values)
	for value in values[:count] {
		util.free(rawptr(value))
	}
	util.free(values)
	return args
}

// Runs the commands in backticks in the arguments of a statement and returns the values. The index
// is that of the arguments in the named children of the statement.
@(private)
parse_arguments :: proc "contextless" (
	state: ^Shell_State,
	statement: TS_Node,
	index: u32,
	arguments: TS_Node,
	options: Argument_Options,
) -> ^Parsed_Args {
	edits: Text_Edits
	init_edits(&edits, statement)
	defer free_edits(&edits)
	saved: Saved_Line
	edited: TS_Node
	ok := substitute_commands(state, arguments, &edits)
	if ok {
		saved, edited, ok = begin_edited_statement(state, &edits)
	}
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Error while substituting arguments\n")
		return nil
	}
	defer end_edited_statement(state, saved)
	node := types.ts_node_named_child(edited, index)
	if options.is_grandchild {
		node = types.ts_node_named_child(node, 0)
	}
	args := argument_values(state, node, options)
	if args == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot parse arg\n")
	}
	return args
}

// Like parse_arguments(), but returns all values in one string.
@(private)
parse_text_argument :: proc "contextless" (
	state: ^Shell_State,
	statement: TS_Node,
	index: u32,
	argument: TS_Node,
	is_grandchild := false,
) -> cstring {
	args := parse_arguments(state, statement, index, argument, {unwraps = true, is_grandchild = is_grandchild})
	if args == nil {
		return nil
	}
	defer rz_cmd_parsed_args_free(args)
	return rz_cmd_parsed_args_argstr(args)
}
