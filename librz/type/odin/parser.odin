// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("only tested on Linux")
}

@(private = "file", default_calling_convention = "c")
foreign {
	fputs :: proc(text: cstring, file: ^libc.FILE) -> c.int ---
	rz_type_base_type_free :: proc(type: ^Base_Type) ---
	rz_type_callable_free :: proc(callable: ^Callable) ---
	rz_type_db_load_pending :: proc(typedb: ^Type_DB) ---
	rz_type_free :: proc(type: ^Type) ---
}

// Mirrors RZ_BUILD_DEBUG in rz_userconf.h. Only a debug build logs the debug
// messages of the parser, so that others do not collect them.
PARSER_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// The parser, the string conversion of tree-sitter and the functions for types
// recurse over nested nodes. The C standard only requires support for 63 nested
// declarators.
@(private = "file")
MAX_TREE_DEPTH :: 1024

// Prefix of a type descriptor in the C grammar, which is a fork without support
// for alternate roots. See also
// https://github.com/tree-sitter/tree-sitter/issues/1105
@(private = "file")
TYPE_EXPRESSION_FORMAT :: "__TYPE_EXPRESSION %s"

// Whether the parser collects debug messages.
is_verbose :: #force_inline proc "contextless" (state: ^Parser_State) -> bool {
	when PARSER_DEBUG {
		return bool(state.verbose)
	} else {
		return false
	}
}

add_debug :: proc "c" (state: ^Parser_State, format: cstring, #c_vararg args: ..any) {
	when PARSER_DEBUG {
		if state.verbose {
			arguments: c.va_list
			intrinsics.c_va_start(&arguments, args)
			defer intrinsics.c_va_end(&arguments)
			util.rz_strbuf_vappendf(state.debug, format, util.va_list_argument(&arguments))
		}
	}
}

// Adds "name: text of node" and its syntax tree to the debug messages.
add_node_debug :: proc "contextless" (state: ^Parser_State, name: cstring, node: TS_Node, source: cstring) {
	if is_verbose(state) {
		text := node_text(node, source)
		tree := ts_node_string(node)
		add_debug(state, "%s text: %s\n", name, text)
		add_debug(state, "%s ast: %s\n", name, tree)
		util.free(rawptr(text))
		util.free(rawptr(tree))
	}
}

// Reports that node is not a valid expected.
add_malformed_error :: #force_no_inline proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source, expected: cstring,
) {
	tree, text: cstring
	if !ts_node_is_null(node) {
		tree = ts_node_string(node)
		text = node_text(node, source)
	}
	util.rz_strbuf_appendf(state.errors, "Wrongly formed \"(%s)\": \"%s\"\n", expected, tree if tree != nil else "(null)")
	util.rz_strbuf_appendf(state.errors, "\"(%s)\": \"%s\"\n", expected, text if text != nil else "(null)")
	util.free(rawptr(text))
	util.free(rawptr(tree))
}

// Creates a parser state which stores types in the given tables, and in its own
// ones where these are nil.
@(private = "file")
new_state :: proc "contextless" (types, callables: ^util.HtSP) -> ^Parser_State {
	state := (^Parser_State)(util.calloc(1, size_of(Parser_State)))
	if state == nil {
		return nil
	}
	state.types = types
	if types == nil {
		state.types = util.ht_sp_new(.Duplicate, nil, (proc "c" (_: rawptr))(rz_type_base_type_free))
	}
	state.callables = callables
	if callables == nil {
		state.callables = util.ht_sp_new(.Duplicate, nil, (proc "c" (_: rawptr))(rz_type_callable_free))
	}
	state.forward = util.ht_sp_new(.Duplicate, nil, nil)
	state.errors = util.rz_strbuf_new("")
	state.warnings = util.rz_strbuf_new("")
	state.debug = util.rz_strbuf_new("")
	if state.types == nil ||
	   state.callables == nil ||
	   state.forward == nil ||
	   state.errors == nil ||
	   state.warnings == nil ||
	   state.debug == nil {
		if types == nil {
			util.ht_sp_free(state.types)
		}
		if callables == nil {
			util.ht_sp_free(state.callables)
		}
		free_state(state)
		return nil
	}
	return state
}

// Frees state without the tables for types and callables.
@(private = "file")
free_state :: proc "contextless" (state: ^Parser_State) {
	util.ht_sp_free(state.forward)
	util.rz_strbuf_free(state.debug)
	util.rz_strbuf_free(state.warnings)
	util.rz_strbuf_free(state.errors)
	util.free(state)
}

@(private = "file")
free_state_and_tables :: proc "contextless" (state: ^Parser_State) {
	util.ht_sp_free(state.types)
	util.ht_sp_free(state.callables)
	free_state(state)
}

// Drops all messages, the declarations stay.
@(private = "file")
reset_messages :: proc "contextless" (state: ^Parser_State) {
	for buffer in ([3]^util.String_Buffer{state.errors, state.warnings, state.debug}) {
		util.rz_strbuf_fini(buffer)
	}
}

@(private = "file")
load_pending :: proc "contextless" (parser: ^Type_Parser) {
	if parser.typedb != nil {
		rz_type_db_load_pending(parser.typedb)
	}
}

// Sets the database whose tables the parser uses.
@(export)
rz_type_parser_set_typedb :: proc "c" (parser: ^Type_Parser, typedb: ^Type_DB) {
	if util.precondition(parser != nil) {
		parser.typedb = typedb
	}
}

// Creates a parser with empty tables, which it owns.
@(export)
rz_type_parser_new :: proc "c" () -> ^Type_Parser {
	return rz_type_parser_init(nil, nil)
}

// Creates a parser which finds and stores declarations in the given tables for
// base types and callables. Without both tables, it creates and owns them.
@(export)
rz_type_parser_init :: proc "c" (types, callables: ^util.HtSP) -> ^Type_Parser {
	if !util.precondition((types == nil) == (callables == nil)) {
		return nil
	}
	parser := (^Type_Parser)(util.calloc(1, size_of(Type_Parser)))
	if parser == nil {
		return nil
	}
	parser.state = new_state(types, callables)
	if parser.state == nil {
		util.free(parser)
		return nil
	}
	parser.owns_hts = types == nil
	return parser
}

// Frees the parser, and its tables only if it created them.
@(export)
rz_type_parser_free :: proc "c" (parser: ^Type_Parser) {
	if parser.owns_hts {
		free_state_and_tables(parser.state)
	} else {
		free_state(parser.state)
	}
	util.free(parser)
}

// Frees the parser and its tables in any case.
@(export)
rz_type_parser_free_purge :: proc "c" (parser: ^Type_Parser) {
	free_state_and_tables(parser.state)
	util.free(parser)
}

// The syntax tree of a source.
@(private = "file")
Syntax :: struct {
	parser: ^TS_Parser,
	tree:   ^TS_Tree,
	root:   TS_Node,
	count:  u32,
}

@(private = "file")
free_syntax :: proc "contextless" (syntax: Syntax) {
	ts_tree_delete(syntax.tree)
	ts_parser_delete(syntax.parser)
}

@(private = "file")
is_too_deep :: proc "contextless" (root: TS_Node, length: c.size_t) -> bool {
	// Nodes do not nest without tokens between them, apart from a few levels.
	if length < MAX_TREE_DEPTH {
		return false
	}
	cursor := ts_tree_cursor_new(root)
	defer ts_tree_cursor_delete(&cursor)
	depth := 0
	for {
		if ts_tree_cursor_goto_first_child(&cursor) {
			depth += 1
			if depth > MAX_TREE_DEPTH {
				return true
			}
			continue
		}
		for !ts_tree_cursor_goto_next_sibling(&cursor) {
			if !ts_tree_cursor_goto_parent(&cursor) {
				return false
			}
			depth -= 1
		}
	}
}

// Parses source. A result with a count of 0 is an empty source, ok is false for
// one with an error that has been reported. free_syntax() releases the result in
// both cases. code is the text for the debug messages, or nil for none.
@(private = "file")
parse_syntax :: proc "contextless" (state: ^Parser_State, code, source: cstring) -> (syntax: Syntax, ok: bool) {
	syntax.parser = ts_parser_new()
	ts_parser_set_language(syntax.parser, tree_sitter_c())
	length := util.strlen(source)
	syntax.tree = ts_parser_parse_string(syntax.parser, nil, source, u32(length))
	syntax.root = ts_tree_root_node(syntax.tree)
	syntax.count = ts_node_named_child_count(syntax.root)
	if syntax.count == 0 {
		util.rz_strbuf_append(state.warnings, "Root node is empty!\n")
		return syntax, true
	}
	if is_too_deep(syntax.root, length) {
		util.rz_strbuf_append(state.errors, "ERROR: The declarations are nested too deeply!\n")
		return syntax, false
	}
	if is_verbose(state) {
		if code != nil {
			add_debug(state, "code: \"%s\"\n", code)
			if source != code {
				add_debug(state, "patched code: \"%s\"\n", source)
			}
		}
		add_debug(state, "root_node (%d children): %s\n", syntax.count, ts_node_type(syntax.root))
		tree := ts_node_string(syntax.root)
		add_debug(state, "Syntax tree: %s\n", tree)
		util.free(rawptr(tree))
	}
	return syntax, true
}

// Moves the errors to error_msg, unless that is nil, and logs all messages.
@(private = "file")
take_errors :: proc "contextless" (state: ^Parser_State, error_msg: ^cstring) {
	errors := util.rz_strbuf_drain_nofree(state.errors)
	warnings := util.rz_strbuf_drain_nofree(state.warnings)
	when PARSER_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "Errors:\n")
		util.rz_log(#procedure, #file, #line, .Debug, nil, "%s", errors)
		util.rz_log(#procedure, #file, #line, .Debug, nil, "Warnings:\n")
		util.rz_log(#procedure, #file, #line, .Debug, nil, "%s", warnings)
	}
	util.free(warnings)
	if error_msg != nil {
		error_msg^ = cstring(errors)
	} else {
		util.free(errors)
	}
}

@(private = "file")
log_debug_messages :: proc "contextless" (state: ^Parser_State) {
	if is_verbose(state) {
		messages := util.rz_strbuf_drain_nofree(state.debug)
		util.rz_log(#procedure, #file, #line, .Debug, nil, "%s", messages)
		util.free(messages)
	}
}

// Whether node is only a separator between declarations.
@(private = "file")
is_separator :: proc "contextless" (node: TS_Node, source: cstring) -> bool {
	start := ts_node_start_byte(node)
	if ts_node_end_byte(node) - start != 1 {
		return false
	}
	character := ([^]u8)(source)[start]
	return character == ';' || character == ','
}

// Parses all declarations of code and stores them in the tables. Returns 0 or
// the negative number of declarations which failed.
@(private = "file")
parse_declarations :: proc "contextless" (state: ^Parser_State, code: cstring, error_msg: ^cstring) -> c.int {
	syntax, ok := parse_syntax(state, nil, code)
	defer free_syntax(syntax)
	if syntax.count == 0 {
		return 0
	}
	result: c.int
	if ok {
		for i in 0 ..< syntax.count {
			child := ts_node_named_child(syntax.root, i)
			if node_kind(child) == .Comment || is_separator(child, code) {
				continue
			}
			add_debug(state, "Processing %d child...\n", i)
			if !parse_top_level_node(state, child, code) {
				result -= 1
			}
		}
	} else {
		result = -1
	}
	if result != 0 {
		take_errors(state, error_msg)
	}
	log_debug_messages(state)
	return result
}

// Parses the C declarations in code, and keeps the state of the parser with
// forward definitions and numbers of anonymous types. A failure sets error_msg,
// unless it is nil, to a string which the caller releases with free().
@(export)
rz_type_parse_string_stateless :: proc "c" (parser: ^Type_Parser, code: cstring, error_msg: ^cstring) -> c.int {
	load_pending(parser)
	return parse_declarations(parser.state, code, error_msg)
}

// Returns the content of a file, or nil if it cannot be read or is empty.
@(private = "file")
read_source :: proc "contextless" (path: cstring) -> cstring {
	size: c.size_t
	content := util.rz_file_slurp(path, &size)
	if content == nil || size == 0 {
		util.free(content)
		return nil
	}
	when PARSER_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"File size is %lld bytes, read %zu bytes\n",
			util.rz_file_size(path),
			size,
		)
	}
	return cstring(content)
}

// Like rz_type_parse_string_stateless() for a file. dir is not used.
@(export)
rz_type_parse_file_stateless :: proc "c" (parser: ^Type_Parser, path, dir: cstring, error_msg: ^cstring) -> c.int {
	source := read_source(path)
	if source == nil {
		return -1
	}
	defer util.free(rawptr(source))
	return rz_type_parse_string_stateless(parser, source, error_msg)
}

// Like rz_type_parse_string() for a file. dir is not used.
@(export)
rz_type_parse_file :: proc "c" (typedb: ^Type_DB, path, dir: cstring, error_msg: ^cstring) -> c.int {
	source := read_source(path)
	if source == nil {
		return -1
	}
	defer util.free(rawptr(source))
	return rz_type_parse_string(typedb, source, error_msg)
}

// Parses the C declarations in code with a new state of the parser, see
// rz_type_parse_string_stateless().
@(export)
rz_type_parse_string :: proc "c" (typedb: ^Type_DB, code: cstring, error_msg: ^cstring) -> c.int {
	rz_type_db_load_pending(typedb)
	state := new_state(typedb.types, typedb.callables)
	if state == nil {
		fputs("CParserState initialization error!\n", libc.stderr)
		return -1
	}
	defer free_state(state)
	state.verbose = true
	return parse_declarations(state, code, error_msg)
}

// Replaces the parser of the database by one with a new state.
@(export)
rz_type_parse_reset :: proc "c" (typedb: ^Type_DB) {
	rz_type_parser_free(typedb.parser)
	typedb.parser = rz_type_parser_init(typedb.types, typedb.callables)
	rz_type_parser_set_typedb(typedb.parser, typedb)
}

// Parses a single C type without a name, such as "const char *[2]". Offsets of
// the members of a new struct are 0. A failure sets error_msg, unless it is nil,
// which is set to nil otherwise.
//
// If only the declarator is not valid, the result is the part of the type in
// front of the error.
@(export)
rz_type_parse_string_single :: proc "c" (parser: ^Type_Parser, code: cstring, error_msg: ^cstring) -> ^Type {
	if !util.precondition(parser != nil && code != nil) {
		return nil
	}
	load_pending(parser)
	if error_msg != nil {
		error_msg^ = nil
	}
	state := parser.state
	source := util.rz_str_newf(TYPE_EXPRESSION_FORMAT, code)
	if source == nil {
		return nil
	}
	defer util.free(rawptr(source))
	syntax, ok := parse_syntax(state, code, source)
	defer free_syntax(syntax)
	if syntax.count == 0 {
		return nil
	}

	result: ^Type
	if ok {
		for i in 0 ..< syntax.count {
			add_debug(state, "Processing %d child...\n", i)
			child := ts_node_named_child(syntax.root, i)
			kind := node_kind(child)
			if kind == .Comment {
				continue
			}
			if kind != .Type_Descriptor {
				break
			}
			rz_type_free(result)
			result, ok = parse_type_descriptor(state, child, source)
			if !ok {
				break
			}
		}
	}
	if result == nil {
		take_errors(state, error_msg)
	}
	log_debug_messages(state)
	reset_messages(state)
	return result
}

// Parses the first C declaration in code and returns its type, a callable for a
// function. A failure sets error_msg, unless it is nil, which is set to nil
// otherwise.
@(export)
rz_type_parse_string_declaration_single :: proc "c" (
	parser: ^Type_Parser,
	code: cstring,
	error_msg: ^cstring,
) -> ^Type {
	load_pending(parser)
	if error_msg != nil {
		error_msg^ = nil
	}
	state := parser.state
	syntax, ok := parse_syntax(state, code, code)
	defer free_syntax(syntax)
	if syntax.count == 0 {
		return nil
	}

	result: ^Type
	if ok {
		for i in 0 ..< syntax.count {
			add_debug(state, "Processing %d child...\n", i)
			result = parse_declaration(state, ts_node_named_child(syntax.root, i), code)
			if result != nil {
				break
			}
		}
	}
	if result == nil {
		take_errors(state, error_msg)
	}
	log_debug_messages(state)
	reset_messages(state)
	return result
}
