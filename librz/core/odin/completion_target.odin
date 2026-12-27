// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds out what is expected at the cursor with the syntax tree of the line. The line is often not
// valid while it is written, then text is inserted at the cursor to see what the parser makes of
// it.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign _ {
	ts_node_named_descendant_for_byte_range :: proc(node: TS_Node, start, end: u32) -> TS_Node ---
	ts_node_prev_sibling :: proc(node: TS_Node) -> TS_Node ---
}

Completion_Kind :: enum {
	Command,
	Argument,
	Modifier,
	Number,
	Architecture,
	Bits,
	File,
	Flag_Space,
	Register,
	Evaluation,
	Flag,
	Function,
}

Completion_Target :: struct {
	kind:           Completion_Kind,
	// The part of the line which an option replaces
	start, end:     u32,
	// Inserted after the only option, or nil for the default
	end_string:     cstring,
	// Only for the kind Argument
	descriptor:     ^Command_Descriptor,
	argument_index: c.size_t,
}

@(private = "file")
Line_Parser :: struct {
	core:   ^Core,
	buffer: ^cons.Line_Buffer,
	parser: ^types.TS_Parser,
}

// The tree of a changed line, and the node in it at the inserted text. The node is null if there is
// none.
@(private = "file")
Guess :: struct {
	line: [^]u8,
	tree: ^types.TS_Tree,
	node: TS_Node,
}

// The kind of the arguments of a statement, and the text which makes such a statement complete.
@(private = "file")
Statement_Argument :: struct {
	node, inserted: string,
	kind:           Completion_Kind,
}

@(rodata, private = "file")
MODIFIER_ARGUMENTS := [?]Statement_Argument {
	{"tmp_seek_op", "a", .Number},
	{"tmp_fromto_op", "a b)", .Number},
	{"tmp_arch_op", "a", .Architecture},
	{"tmp_bits_op", "1", .Bits},
	{"tmp_file_op", "a", .File},
	{"tmp_fs_op", "a", .Flag_Space},
	{"tmp_reg_op", "a", .Register},
	{"tmp_eval_op", "a", .Evaluation},
}

@(rodata, private = "file")
ITERATOR_ARGUMENTS := [?]Statement_Argument {
	{"iter_offsets_stmt", "a", .Number},
	{"iter_offsetssizes_stmt", "a", .Number},
	{"iter_file_lines_stmt", "a", .File},
	{"iter_flags_stmt", "a", .Flag},
	{"iter_function_stmt", "a", .Function},
}

@(private = "file")
Quote :: struct {
	node, quote: string,
	end_string:  cstring,
}

@(rodata, private = "file")
QUOTES := [?]Quote{{"double_quoted_arg", "\"", "\" "}, {"single_quoted_arg", "'", "' "}}

// Length of the longest iterator without its @@, for example "dbta"
@(private = "file")
MAX_ITERATOR_LENGTH :: 4

@(private)
find_completion_target :: proc "contextless" (
	core: ^Core,
	buffer: ^cons.Line_Buffer,
) -> (
	target: Completion_Target,
	ok: bool,
) {
	line := Line_Parser {
		core   = core,
		buffer = buffer,
		parser = types.ts_parser_new(),
	}
	defer types.ts_parser_delete(line.parser)
	types.ts_parser_set_language(line.parser, (^types.TS_Language)(core.rcmd.language))

	tree := types.ts_parser_parse_string(
		line.parser,
		nil,
		cstring(raw_data(&buffer.data)),
		u32(buffer.length),
	)
	defer types.ts_tree_delete(tree)
	root := types.ts_tree_root_node(tree)
	cursor := u32(buffer.index)
	node := ts_node_named_descendant_for_byte_range(root, cursor - 1, cursor)
	if types.ts_node_is_null(node) {
		return
	}
	log_node("root", root)
	log_node("node", node)

	target, ok = find_target_in_tree(core, buffer, node)
	if !ok {
		target, ok = guess_target(&line)
	}
	return
}

@(private = "file")
log_node :: proc "contextless" (name: cstring, node: TS_Node) {
	when LOG_DEBUG_MESSAGES {
		text := types.ts_node_string(node)
		util.rz_log(#procedure, #file, #line, .Debug, nil, "autocomplete_rzshell %s = '%s'\n", name, text)
		util.free(rawptr(text))
	}
}

@(private = "file")
find_target_in_tree :: proc "contextless" (
	core: ^Core,
	buffer: ^cons.Line_Buffer,
	node: TS_Node,
) -> (
	target: Completion_Target,
	ok: bool,
) {
	start := types.ts_node_start_byte(node)
	end := min(types.ts_node_end_byte(node), u32(buffer.index))

	switch string(types.ts_node_type(node)) {
	case "cmd_identifier":
		if end == 0 || buffer.data[end - 1] == ' ' || buffer.data[end - 1] == '(' {
			return
		}
		return {kind = .Command, start = start, end = end}, true
	case "statements":
		return {kind = .Command, start = end, end = end}, types.ts_node_named_child_count(node) == 0
	case "arg_identifier":
		parent := skip_argument_nodes(node)
		if !types.ts_node_is_null(parent) {
			for argument in MODIFIER_ARGUMENTS {
				if is_node(parent, argument.node) {
					return {kind = argument.kind, start = start, end = end}, true
				}
			}
		}
		return argument_target(core, raw_data(&buffer.data), node, start, end)
	}
	for quote in QUOTES {
		if is_node(node, quote.node) {
			target, ok = argument_target(core, raw_data(&buffer.data), node, start + 1, end)
			target.end_string = quote.end_string
			return
		}
	}
	return
}

@(private = "file")
guess_target :: proc "contextless" (line: ^Line_Parser) -> (target: Completion_Target, ok: bool) {
	letter := insert_text(line, "a")
	defer free_guess(letter)

	if target, ok = target_of_new_word(line, letter); ok {
		return
	}
	if target, ok = guess_macro_argument(line); ok {
		return
	}
	for quote in QUOTES {
		if target, ok = guess_quoted_argument(line, quote); ok {
			return
		}
	}
	for arguments in ([2][]Statement_Argument{MODIFIER_ARGUMENTS[:], ITERATOR_ARGUMENTS[:]}) {
		for argument in arguments {
			if target, ok = guess_statement_argument(line, argument, letter); ok {
				return
			}
		}
	}
	if target, ok = guess_new_modifier(line); ok {
		return
	}
	return guess_started_modifier(line)
}

@(private = "file")
insert_text :: proc "contextless" (line: ^Line_Parser, text: string, offset := 0) -> Guess {
	return parse_guess(line, int(line.buffer.index), text, int(line.buffer.index), offset)
}

// Parses the line with the bytes from start to end replaced by the text. The node is the one at the
// offset in the text.
@(private = "file")
parse_guess :: proc "contextless" (line: ^Line_Parser, start: int, text: string, end, offset: int) -> (guess: Guess) {
	before := line.buffer.data[:start]
	after := line.buffer.data[end:max(end, int(line.buffer.length))]
	length := len(before) + len(text) + len(after)
	guess.line = ([^]u8)(util.malloc(c.size_t(length + 1)))
	if guess.line == nil {
		return
	}
	copy_from_string(guess.line[:start], string(before))
	copy_from_string(guess.line[start:length], text)
	copy_from_string(guess.line[start + len(text):length], string(after))
	guess.line[length] = 0
	when LOG_DEBUG_MESSAGES {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"guess_next_autocmplt_token = '%s'\n",
			cstring(guess.line),
		)
	}

	guess.tree = types.ts_parser_parse_string(line.parser, nil, cstring(guess.line), u32(length))
	position := u32(start + offset)
	guess.node = ts_node_named_descendant_for_byte_range(
		types.ts_tree_root_node(guess.tree),
		position,
		position + 1,
	)
	return
}

@(private = "file")
free_guess :: proc "contextless" (guess: Guess) {
	if guess.tree != nil {
		types.ts_tree_delete(guess.tree)
	}
	util.free(guess.line)
}

@(private = "file")
target_of_new_word :: proc "contextless" (line: ^Line_Parser, guess: Guess) -> (target: Completion_Target, ok: bool) {
	if types.ts_node_is_null(guess.node) {
		return
	}
	start := types.ts_node_start_byte(guess.node)
	if is_node(guess.node, "cmd_identifier") {
		return {kind = .Command, start = start, end = start}, true
	}
	if is_argument_node(guess.node) {
		return argument_target(line.core, guess.line, guess.node, start, start)
	}
	return
}

@(private = "file")
guess_macro_argument :: proc "contextless" (line: ^Line_Parser) -> (target: Completion_Target, ok: bool) {
	guess := insert_text(line, "a)")
	defer free_guess(guess)
	if types.ts_node_is_null(guess.node) || !is_argument_node(guess.node) {
		return
	}
	start, end := types.ts_node_start_byte(guess.node), types.ts_node_end_byte(guess.node)
	return argument_target(line.core, guess.line, guess.node, start, end - 1)
}

@(private = "file")
guess_quoted_argument :: proc "contextless" (
	line: ^Line_Parser,
	quote: Quote,
) -> (
	target: Completion_Target,
	ok: bool,
) {
	guess := insert_text(line, quote.quote)
	defer free_guess(guess)
	node := guess.node
	if types.ts_node_is_null(node) || !is_node(node, quote.node) || types.ts_node_has_error(node) {
		return
	}
	start, end := types.ts_node_start_byte(node), types.ts_node_end_byte(node)
	target, ok = argument_target(line.core, guess.line, node, start + 1, end - 1)
	target.end_string = quote.end_string
	return
}

// The letter is the guess for the text "a", which most statements need.
@(private = "file")
guess_statement_argument :: proc "contextless" (
	line: ^Line_Parser,
	argument: Statement_Argument,
	letter: Guess,
) -> (
	target: Completion_Target,
	ok: bool,
) {
	guess := letter
	is_other := argument.inserted != "a"
	if is_other {
		guess = insert_text(line, argument.inserted)
	}
	defer if is_other {
		free_guess(guess)
	}
	if types.ts_node_is_null(guess.node) || !is_node(guess.node, "arg_identifier") {
		return
	}
	parent := skip_argument_nodes(guess.node)
	if types.ts_node_is_null(parent) || !is_node(parent, argument.node) {
		return
	}
	target = {
		kind  = argument.kind,
		start = types.ts_node_start_byte(guess.node),
		end   = types.ts_node_end_byte(guess.node) - 1,
	}
	return target, true
}

// The cursor is after "@", "@@" or "@@@".
@(private = "file")
guess_new_modifier :: proc "contextless" (line: ^Line_Parser) -> (target: Completion_Target, ok: bool) {
	index := line.buffer.index
	data := &line.buffer.data
	if index < 1 || data[index - 1] != '@' {
		return
	}
	at_count := u32(1)
	if index > 1 && data[index - 2] == '@' {
		at_count = 3 if index > 2 && data[index - 3] == '@' else 2
	}
	// The argument must follow the modifier and at least one character of a command.
	guess := insert_text(line, " a" if at_count == 1 else "=a", 1)
	defer free_guess(guess)
	if !is_modifier_argument(guess.node) {
		return
	}
	start, end := types.ts_node_start_byte(guess.node), types.ts_node_end_byte(guess.node)
	modifier_length := at_count + 1
	if start <= max(modifier_length, 3 if at_count > 1 else 2) {
		return
	}
	return {kind = .Modifier, start = start - modifier_length, end = end - 2}, true
}

// The cursor is after a part of an iterator like "@@d", or after "@" and one character.
@(private = "file")
guess_started_modifier :: proc "contextless" (line: ^Line_Parser) -> (target: Completion_Target, ok: bool) {
	index := int(line.buffer.index)
	data := &line.buffer.data
	name := index
	first := max(index - MAX_ITERATOR_LENGTH, 0) if index > MAX_ITERATOR_LENGTH else index
	for name > 2 && name > first && !(data[name - 1] == '@' && data[name - 2] == '@') && data[name] != ' ' {
		name -= 1
	}
	is_iterator :=
		name < int(line.buffer.length) &&
		name > 2 &&
		name > first &&
		name + MAX_ITERATOR_LENGTH < len(data) &&
		data[name] != ' '
	if is_iterator && data[name - 3] == '@' {
		guess := parse_guess(line, name, "=a", name + 1, 1)
		defer free_guess(guess)
		target = {
			kind  = .Modifier,
			start = u32(name - 3),
			end   = u32(index),
		}
		return target, is_modifier_argument(guess.node)
	}
	if is_iterator {
		guess := parse_guess(line, name, "dbta", name + 1, 3)
		defer free_guess(guess)
		target = {
			kind  = .Modifier,
			start = u32(name - 2),
			end   = u32(index),
		}
		return target, !types.ts_node_is_null(guess.node) && is_node(guess.node, "iter_dbta_stmt")
	}
	if index > 1 && data[index - 2] == '@' {
		guess := insert_text(line, ":a", 1)
		defer free_guess(guess)
		if !is_modifier_argument(guess.node) {
			return
		}
		start, end := types.ts_node_start_byte(guess.node), types.ts_node_end_byte(guess.node)
		return {kind = .Modifier, start = start - 3, end = end - 2}, start > 3 && end > 2
	}
	return
}

// The target for an argument of a command. Fails if the command does not exist or has no such
// argument.
@(private = "file")
argument_target :: proc "contextless" (
	core: ^Core,
	line: [^]u8,
	argument: TS_Node,
	start, end: u32,
) -> (
	target: Completion_Target,
	ok: bool,
) {
	descriptor := find_command_of_argument(core, line, argument)
	if descriptor == nil {
		return
	}
	index := argument_position(argument)
	if rz_cmd_desc_get_arg(descriptor, index) == nil {
		return
	}
	target = {
		kind           = .Argument,
		start          = start,
		end            = end,
		descriptor     = descriptor,
		argument_index = index,
	}
	return target, true
}

@(private = "file")
find_command_of_argument :: proc "contextless" (core: ^Core, line: [^]u8, argument: TS_Node) -> ^Command_Descriptor {
	statement := skip_argument_nodes(types.ts_node_parent(argument))
	if types.ts_node_is_null(statement) || !is_node(statement, "arged_stmt") {
		return nil
	}
	command := types.ts_node_named_child(statement, 0)
	if types.ts_node_is_null(command) || !is_node(command, "cmd_identifier") {
		return nil
	}
	start, end := types.ts_node_start_byte(command), types.ts_node_end_byte(command)
	name := util.rz_str_ndup(line[start:], int(end - start))
	defer util.free(rawptr(name))
	return rz_cmd_desc_get_exec(rz_cmd_get_desc(core.rcmd, name))
}

// The number of arguments in front of the one which the node belongs to
@(private = "file")
argument_position :: proc "contextless" (node: TS_Node) -> (position: c.size_t) {
	argument := node
	for !types.ts_node_is_null(argument) && !is_node(argument, "arg") {
		argument = types.ts_node_parent(argument)
	}
	if types.ts_node_is_null(argument) {
		return 0
	}
	for previous := ts_node_prev_sibling(argument);
	    !types.ts_node_is_null(previous);
	    previous = ts_node_prev_sibling(previous) {
		position += 1
	}
	return
}

@(private = "file")
is_argument_node :: proc "contextless" (node: TS_Node) -> bool {
	switch string(types.ts_node_type(node)) {
	case "concatenation", "arg", "args", "arg_identifier", "double_quoted_arg", "single_quoted_arg":
		return true
	}
	return false
}

// Returns the node itself or its first parent which is not a part of an argument. It can be null.
@(private = "file")
skip_argument_nodes :: proc "contextless" (node: TS_Node) -> TS_Node {
	node := node
	for !types.ts_node_is_null(node) && is_argument_node(node) {
		node = types.ts_node_parent(node)
	}
	return node
}

// Whether the node is an argument of a modifier or of an iterator.
@(private = "file")
is_modifier_argument :: proc "contextless" (node: TS_Node) -> bool {
	if types.ts_node_is_null(node) || !is_argument_node(node) {
		return false
	}
	parent := skip_argument_nodes(node)
	if types.ts_node_is_null(parent) {
		return false
	}
	type := string(types.ts_node_type(parent))
	return has_affixes(type, "tmp_", "_op") || has_affixes(type, "iter_", "_stmt")
}

@(private = "file")
has_affixes :: proc "contextless" (text, prefix, suffix: string) -> bool {
	return(
		len(text) >= max(len(prefix), len(suffix)) &&
		text[:len(prefix)] == prefix &&
		text[len(text) - len(suffix):] == suffix \
	)
}
