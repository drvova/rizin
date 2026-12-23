// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

// The part of tree_sitter/api.h which this package uses. The library and the C
// grammar of the rizin-grammar-c subproject stay in C.

TS_Parser :: struct {}
TS_Tree :: struct {}
TS_Language :: struct {}

// Mirrors TSTreeCursor.
TS_Tree_Cursor :: struct {
	tree:     rawptr,
	id:       rawptr,
	context_: [3]u32,
}

// test_type_tree_sitter_layout checks the C side.
#assert(offset_of(TS_Tree_Cursor, id) == size_of(rawptr))
#assert(offset_of(TS_Tree_Cursor, context_) == 2 * size_of(rawptr))
#assert(size_of(TS_Tree_Cursor) == (2 * size_of(rawptr) + 12 + size_of(rawptr) - 1) / size_of(rawptr) * size_of(rawptr))

@(default_calling_convention = "c")
foreign {
	tree_sitter_c :: proc() -> ^TS_Language ---

	ts_parser_new :: proc() -> ^TS_Parser ---
	ts_parser_delete :: proc(parser: ^TS_Parser) ---
	ts_parser_set_language :: proc(parser: ^TS_Parser, language: ^TS_Language) -> c.bool ---
	ts_parser_parse_string :: proc(parser: ^TS_Parser, old_tree: ^TS_Tree, source: cstring, length: u32) -> ^TS_Tree ---

	ts_tree_delete :: proc(tree: ^TS_Tree) ---
	ts_tree_root_node :: proc(tree: ^TS_Tree) -> TS_Node ---

	ts_node_type :: proc(node: TS_Node) -> cstring ---
	ts_node_start_byte :: proc(node: TS_Node) -> u32 ---
	ts_node_end_byte :: proc(node: TS_Node) -> u32 ---
	// The caller releases the result with free().
	ts_node_string :: proc(node: TS_Node) -> cstring ---
	ts_node_is_null :: proc(node: TS_Node) -> c.bool ---
	ts_node_is_named :: proc(node: TS_Node) -> c.bool ---
	ts_node_is_missing :: proc(node: TS_Node) -> c.bool ---
	ts_node_has_error :: proc(node: TS_Node) -> c.bool ---
	ts_node_eq :: proc(a, b: TS_Node) -> c.bool ---
	ts_node_parent :: proc(node: TS_Node) -> TS_Node ---
	ts_node_named_child :: proc(node: TS_Node, index: u32) -> TS_Node ---
	ts_node_named_child_count :: proc(node: TS_Node) -> u32 ---
	ts_node_next_named_sibling :: proc(node: TS_Node) -> TS_Node ---
	ts_node_child_by_field_name :: proc(node: TS_Node, name: [^]u8, length: u32) -> TS_Node ---

	ts_tree_cursor_new :: proc(node: TS_Node) -> TS_Tree_Cursor ---
	ts_tree_cursor_delete :: proc(cursor: ^TS_Tree_Cursor) ---
	ts_tree_cursor_current_node :: proc(cursor: ^TS_Tree_Cursor) -> TS_Node ---
	ts_tree_cursor_goto_first_child :: proc(cursor: ^TS_Tree_Cursor) -> c.bool ---
	ts_tree_cursor_goto_next_sibling :: proc(cursor: ^TS_Tree_Cursor) -> c.bool ---
	ts_tree_cursor_goto_parent :: proc(cursor: ^TS_Tree_Cursor) -> c.bool ---
}

// The node types of the grammar which have a meaning for this package.
Node_Kind :: enum {
	None,
	Other,
	Comment,

	// Top level
	Declaration,
	Type_Definition,
	Type_Descriptor,

	// Types
	Enum_Specifier,
	Primitive_Type,
	Sized_Type_Specifier,
	Struct_Specifier,
	Type_Identifier,
	Type_Qualifier,
	Union_Specifier,

	// Elements of types
	Bitfield_Clause,
	Enumerator,
	Field_Declaration,
	Parameter_Declaration,
	Parameter_List,
	Variadic_Parameter,

	// Declarators
	Array_Declarator,
	Attributed_Declarator,
	Field_Identifier,
	Function_Declarator,
	Identifier,
	Parenthesized_Declarator,
	Pointer_Declarator,
	Abstract_Array_Declarator,
	Abstract_Function_Declarator,
	Abstract_Parenthesized_Declarator,
	Abstract_Pointer_Declarator,

	// Only highlighted
	Char_Literal,
	Enum,
	Null,
	Number_Literal,
	Storage_Class_Specifier,
	String_Literal,
	Struct,
	Typedef,
	Union,
}

node_kind :: proc "contextless" (node: TS_Node) -> Node_Kind {
	if ts_node_is_null(node) {
		return .None
	}
	switch string(ts_node_type(node)) {
	case "comment":
		return .Comment
	case "declaration":
		return .Declaration
	case "type_definition":
		return .Type_Definition
	case "type_descriptor":
		return .Type_Descriptor
	case "enum_specifier":
		return .Enum_Specifier
	case "primitive_type":
		return .Primitive_Type
	case "sized_type_specifier":
		return .Sized_Type_Specifier
	case "struct_specifier":
		return .Struct_Specifier
	case "type_identifier":
		return .Type_Identifier
	case "type_qualifier":
		return .Type_Qualifier
	case "union_specifier":
		return .Union_Specifier
	case "bitfield_clause":
		return .Bitfield_Clause
	case "enumerator":
		return .Enumerator
	case "field_declaration":
		return .Field_Declaration
	case "parameter_declaration":
		return .Parameter_Declaration
	case "parameter_list":
		return .Parameter_List
	case "variadic_parameter":
		return .Variadic_Parameter
	case "array_declarator":
		return .Array_Declarator
	case "attributed_declarator":
		return .Attributed_Declarator
	case "field_identifier":
		return .Field_Identifier
	case "function_declarator":
		return .Function_Declarator
	case "identifier":
		return .Identifier
	case "parenthesized_declarator":
		return .Parenthesized_Declarator
	case "pointer_declarator":
		return .Pointer_Declarator
	case "abstract_array_declarator":
		return .Abstract_Array_Declarator
	case "abstract_function_declarator":
		return .Abstract_Function_Declarator
	case "abstract_parenthesized_declarator":
		return .Abstract_Parenthesized_Declarator
	case "abstract_pointer_declarator":
		return .Abstract_Pointer_Declarator
	case "char_literal":
		return .Char_Literal
	case "enum":
		return .Enum
	case "null":
		return .Null
	case "number_literal":
		return .Number_Literal
	case "storage_class_specifier":
		return .Storage_Class_Specifier
	case "string_literal":
		return .String_Literal
	case "struct":
		return .Struct
	case "typedef":
		return .Typedef
	case "union":
		return .Union
	}
	return .Other
}

// The child in a field of the grammar, or a null node if there is none.
child_by_field :: #force_inline proc "contextless" (node: TS_Node, field: string) -> TS_Node {
	return ts_node_child_by_field_name(node, raw_data(field), u32(len(field)))
}

// Returns a copy of the text of node, which the caller releases with free().
node_text :: proc "contextless" (node: TS_Node, source: cstring) -> cstring {
	start := ts_node_start_byte(node)
	return util.rz_str_ndup(([^]u8)(source)[start:], int(ts_node_end_byte(node)) - int(start))
}
