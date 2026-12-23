// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

// Mirrors RSyntaxHighlightType in rz_annotated_code.h.
@(private = "file")
Highlight :: enum c.int {
	Keyword,
	Comment,
	Datatype,
	Function_Name,
	Function_Parameter,
	Local_Variable,
	Constant_Variable,
	Global_Variable,
}

// Whether node is the name which a function declarator declares.
@(private = "file")
is_function_name :: proc "contextless" (node: TS_Node) -> bool {
	node := node
	parent := ts_node_parent(node)
	for {
		#partial switch node_kind(parent) {
		case .Function_Declarator:
			return bool(ts_node_eq(node, child_by_field(parent, "declarator")))
		case .Pointer_Declarator, .Parenthesized_Declarator, .Attributed_Declarator:
			node = parent
			parent = ts_node_parent(node)
		case:
			return false
		}
	}
}

@(private = "file")
highlight_of :: proc "contextless" (node: TS_Node) -> (highlight: Highlight, ok: bool) {
	#partial switch node_kind(node) {
	case .Primitive_Type, .Type_Identifier, .Sized_Type_Specifier:
		return .Datatype, true
	case .Comment:
		return .Comment, true
	case .Number_Literal, .Char_Literal, .String_Literal, .Null:
		return .Constant_Variable, true
	case .Identifier, .Field_Identifier:
		if is_function_name(node) {
			return .Function_Name, true
		}
		if node_kind(ts_node_parent(node)) == .Enumerator {
			return .Constant_Variable, true
		}
	case .Struct, .Union, .Enum, .Typedef, .Type_Qualifier, .Storage_Class_Specifier:
		return .Keyword, true
	}
	return {}, false
}

// Annotates C declarations for display without changing the type database.
//
// The annotations use byte offsets into a copy of source, in source order and
// without overlaps. The error recovery of tree-sitter also permits incomplete
// declarations. Returns nil if source is longer than the largest u32.
@(export)
rz_type_c_highlight :: proc "c" (source: cstring) -> ^util.Annotated_Code {
	if !util.precondition(source != nil) {
		return nil
	}
	length := util.strlen(source)
	if length > c.size_t(max(u32)) {
		return nil
	}
	parser := ts_parser_new()
	if parser == nil {
		return nil
	}
	defer ts_parser_delete(parser)
	if !ts_parser_set_language(parser, tree_sitter_c()) {
		return nil
	}
	tree := ts_parser_parse_string(parser, nil, source, u32(length))
	if tree == nil {
		return nil
	}
	defer ts_tree_delete(tree)

	text := util.rz_str_dup(source)
	if text == nil {
		return nil
	}
	code := util.rz_annotated_code_new(text)
	if code == nil {
		util.free(rawptr(text))
		return nil
	}

	// A cursor does not need the stack for deeply nested declarations.
	cursor := ts_tree_cursor_new(ts_tree_root_node(tree))
	defer ts_tree_cursor_delete(&cursor)
	for {
		node := ts_tree_cursor_current_node(&cursor)
		highlight, highlighted := highlight_of(node)
		start, end := ts_node_start_byte(node), ts_node_end_byte(node)
		if highlighted && end > start {
			annotation := util.Code_Annotation {
				start = c.size_t(start),
				end   = c.size_t(end),
				type  = .Syntax_Highlight,
			}
			annotation.syntax_highlight.type = c.int(highlight)
			if util.rz_vector_push(&code.annotations, &annotation) == nil {
				util.rz_annotated_code_free(code)
				return nil
			}
		}
		// A highlighted node already covers its children.
		if !highlighted && bool(ts_tree_cursor_goto_first_child(&cursor)) {
			continue
		}
		for !ts_tree_cursor_goto_next_sibling(&cursor) {
			if !ts_tree_cursor_goto_parent(&cursor) {
				return code
			}
		}
	}
}
