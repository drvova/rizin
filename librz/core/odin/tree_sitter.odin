// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The parser of the shell. The library and the grammar of the rizin-shell-parser subproject stay
// in C. rz_type has the declarations which both parsers need.
package rz_core

import "core:c"
import types "rz:type/odin"

TS_Node :: types.TS_Node

// Mirrors TSSymbol.
TS_Symbol :: distinct u16

@(default_calling_convention = "c")
foreign _ {
	tree_sitter_rzcmd :: proc() -> ^types.TS_Language ---

	ts_language_symbol_for_name :: proc(language: ^types.TS_Language, name: [^]u8, length: u32, is_named: c.bool) -> TS_Symbol ---
	ts_node_symbol :: proc(node: TS_Node) -> TS_Symbol ---
	ts_node_child :: proc(node: TS_Node, index: u32) -> TS_Node ---
	ts_node_prev_named_sibling :: proc(node: TS_Node) -> TS_Node ---
}

// Whether a node has the name in the grammar, or is replaced by one with this name.
is_node :: #force_inline proc "contextless" (node: TS_Node, name: string) -> bool {
	return string(types.ts_node_type(node)) == name
}

parse_shell_line :: proc "contextless" (parser: ^types.TS_Parser, text: cstring) -> ^types.TS_Tree {
	return types.ts_parser_parse_string(parser, nil, text, u32(len(text)))
}

new_shell_parser :: proc "contextless" () -> ^types.TS_Parser {
	parser := types.ts_parser_new()
	if parser != nil && !types.ts_parser_set_language(parser, tree_sitter_rzcmd()) {
		types.ts_parser_delete(parser)
		return nil
	}
	return parser
}
