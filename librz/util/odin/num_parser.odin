// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Mirrors TSNode of tree-sitter.
Syntax_Node :: struct {
	ctx:  [4]u32,
	id:   rawptr,
	tree: rawptr,
}

// Mirrors TSPoint. Both numbers start at 0.
Syntax_Point :: struct {
	row, column: u32,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Syntax_Node, id) == 16)
	#assert(offset_of(Syntax_Node, tree) == 24)
	#assert(size_of(Syntax_Node) == 32)
}

// The tree-sitter library and the generated parser of the math grammar.
@(default_calling_convention = "c")
foreign _ {
	tree_sitter_rznum :: proc() -> rawptr ---
	ts_language_symbol_for_name :: proc(language: rawptr, name: [^]u8, length: u32, is_named: c.bool) -> u16 ---
	ts_parser_new :: proc() -> rawptr ---
	ts_parser_delete :: proc(parser: rawptr) ---
	ts_parser_set_language :: proc(parser, language: rawptr) -> c.bool ---
	ts_parser_parse_string :: proc(parser, old_tree: rawptr, text: cstring, length: u32) -> rawptr ---
	ts_tree_delete :: proc(tree: rawptr) ---
	ts_tree_root_node :: proc(tree: rawptr) -> Syntax_Node ---
	ts_node_symbol :: proc(node: Syntax_Node) -> u16 ---
	ts_node_type :: proc(node: Syntax_Node) -> cstring ---
	ts_node_start_byte :: proc(node: Syntax_Node) -> u32 ---
	ts_node_end_byte :: proc(node: Syntax_Node) -> u32 ---
	ts_node_start_point :: proc(node: Syntax_Node) -> Syntax_Point ---
	ts_node_is_null :: proc(node: Syntax_Node) -> c.bool ---
	ts_node_is_error :: proc(node: Syntax_Node) -> c.bool ---
	ts_node_has_error :: proc(node: Syntax_Node) -> c.bool ---
	ts_node_child :: proc(node: Syntax_Node, index: u32) -> Syntax_Node ---
	ts_node_child_count :: proc(node: Syntax_Node) -> u32 ---
	ts_node_named_child :: proc(node: Syntax_Node, index: u32) -> Syntax_Node ---
	ts_node_named_child_count :: proc(node: Syntax_Node) -> u32 ---
	ts_node_child_by_field_name :: proc(node: Syntax_Node, name: [^]u8, length: u32) -> Syntax_Node ---
}

// Mirrors RzNumParseResult in num/parser.h.
Num_Parse_Result :: struct {
	parser:        rawptr,
	tree:          rawptr,
	source:        cstring,
	source_length: c.size_t,
	has_error:     c.bool,
	error:         cstring,
}

// The nodes of the grammar, in the order of the members of RzNumSymCache.
Num_Node_Kind :: enum {
	Number,
	Variable,
	Special_Variable,
	Address_Typed,
	String_Bytes,
	Function,
	Parenthesized_Expression,
	Source_File,
	Argument,
	Expression,
	Sum,
	Subtraction,
	Product,
	Division,
	Signed_Division,
	Modulo,
	Signed_Modulo,
	Exponent,
	Logarithm,
	Logical_And,
	Logical_Or,
	Logical_Xor,
	Logical_Shl,
	Logical_Shr,
	Arith_Shr,
	Logical_Rol,
	Logical_Ror,
	Less_Than,
	Less_Equal,
	Greater_Than,
	Greater_Equal,
	Equal,
	Not_Equal,
	Conditional,
	Logical_Negation,
	Logical_Not,
	Increment,
	Decrement,
	Unary_Plus,
	Unary_Minus,
	Assignment,
	Let_Assignment,
}

// Mirrors RzNumSymCache.
Num_Symbol_Cache :: struct {
	is_ready: c.bool,
	// The identifiers of the grammar, 0 if it does not have the node.
	symbols:  [Num_Node_Kind]u16,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Num_Parse_Result, source) == 16)
	#assert(offset_of(Num_Parse_Result, source_length) == 24)
	#assert(offset_of(Num_Parse_Result, has_error) == 32)
	#assert(offset_of(Num_Parse_Result, error) == 40)
	#assert(size_of(Num_Parse_Result) == 48)
}
#assert(offset_of(Num_Symbol_Cache, symbols) == 2)
#assert(size_of(Num_Symbol_Cache) == 86)

@(private = "file", rodata)
node_names := [Num_Node_Kind]string {
	.Number                   = "number",
	.Variable                 = "variable",
	.Special_Variable         = "special_variable",
	.Address_Typed            = "address_typed",
	.String_Bytes             = "string_bytes",
	.Function                 = "function",
	.Parenthesized_Expression = "parenthesized_expression",
	.Source_File              = "source_file",
	.Argument                 = "argument",
	.Expression               = "expression",
	.Sum                      = "sum",
	.Subtraction              = "subtraction",
	.Product                  = "product",
	.Division                 = "division",
	.Signed_Division          = "signed_division",
	.Modulo                   = "modulo",
	.Signed_Modulo            = "signed_modulo",
	.Exponent                 = "exponent",
	.Logarithm                = "logarithm",
	.Logical_And              = "logical_and",
	.Logical_Or               = "logical_or",
	.Logical_Xor              = "logical_xor",
	.Logical_Shl              = "logical_shl",
	.Logical_Shr              = "logical_shr",
	.Arith_Shr                = "arith_shr",
	.Logical_Rol              = "logical_rol",
	.Logical_Ror              = "logical_ror",
	.Less_Than                = "less_than",
	.Less_Equal               = "less_equal",
	.Greater_Than             = "greater_than",
	.Greater_Equal            = "greater_equal",
	.Equal                    = "equal",
	.Not_Equal                = "not_equal",
	.Conditional              = "conditional",
	.Logical_Negation         = "logical_negation",
	.Logical_Not              = "logical_not",
	.Increment                = "increment",
	.Decrement                = "decrement",
	.Unary_Plus               = "unary_plus",
	.Unary_Minus              = "unary_minus",
	.Assignment               = "assignment",
	.Let_Assignment           = "let_assignment",
}

@(private = "file")
symbol_cache: Num_Symbol_Cache

// Returns the identifiers of the nodes, which the first call looks up. Threads
// which do that at the same time write the same values.
@(export)
rz_num_parse_syms :: proc "c" () -> ^Num_Symbol_Cache {
	if !intrinsics.atomic_load_explicit(&symbol_cache.is_ready, .Acquire) {
		language := tree_sitter_rznum()
		for name, kind in node_names {
			symbol := ts_language_symbol_for_name(language, raw_data(name), u32(len(name)), true)
			intrinsics.atomic_store_explicit(&symbol_cache.symbols[kind], symbol, .Relaxed)
		}
		intrinsics.atomic_store_explicit(&symbol_cache.is_ready, true, .Release)
	}
	return &symbol_cache
}

// Returns ok = false for nodes which are only a part of others, like the unit of
// a number.
num_node_kind :: proc "contextless" (node: Syntax_Node) -> (kind: Num_Node_Kind, ok: bool) {
	symbol := ts_node_symbol(node)
	for candidate, candidate_kind in rz_num_parse_syms().symbols {
		if candidate == symbol {
			return candidate_kind, true
		}
	}
	return {}, false
}

num_node_field :: #force_inline proc "contextless" (node: Syntax_Node, $NAME: string) -> Syntax_Node {
	return ts_node_child_by_field_name(node, raw_data(string(NAME)), len(NAME))
}

// Returns the source of the node, which is a part of source.
num_node_text :: proc "contextless" (node: Syntax_Node, source: cstring) -> string {
	start, end := ts_node_start_byte(node), ts_node_end_byte(node)
	return string(([^]u8)(source)[start:max(start, end)])
}

// Replace nodes which only wrap another one with it.
num_node_unwrap :: proc "contextless" (node: Syntax_Node) -> Syntax_Node {
	node := node
	for {
		kind := num_node_kind(node) or_break
		#partial switch kind {
		case .Expression, .Source_File, .Parenthesized_Expression, .Argument:
		case:
			return node
		}
		if ts_node_named_child_count(node) != 1 {
			break
		}
		node = ts_node_named_child(node, 0)
	}
	return node
}

// Returns a description of the first error. This is a loop, because the depth of
// the tree depends on the input.
@(private = "file")
describe_error :: proc "contextless" (root: Syntax_Node) -> cstring {
	node := root
	descend: for !ts_node_is_error(node) {
		for i in 0 ..< ts_node_child_count(node) {
			child := ts_node_child(node, i)
			if ts_node_has_error(child) {
				node = child
				continue descend
			}
		}
		// It is missing itself, or a part which has no node is missing, like the
		// name of an empty variable.
		break
	}
	position := ts_node_start_point(node)
	return rz_str_newf(
		"%s at line %u column %u",
		cstring("syntax error") if ts_node_is_error(node) else cstring("missing token"),
		position.row + 1,
		position.column + 1,
	)
}

// Parse an expression. Returns a result with has_error if it is not valid, and
// nil without memory. Release it with rz_num_parse_result_free().
@(export)
rz_num_parse :: proc "c" (expression: cstring) -> ^Num_Parse_Result {
	if !precondition(expression != nil) {
		return nil
	}
	result := (^Num_Parse_Result)(calloc(1, size_of(Num_Parse_Result)))
	if result == nil {
		return nil
	}
	result.source = rz_str_dup(expression)
	result.parser = ts_parser_new()
	if result.source == nil || result.parser == nil {
		rz_num_parse_result_free(result)
		return nil
	}
	result.source_length = strlen(result.source)

	ts_parser_set_language(result.parser, tree_sitter_rznum())
	result.tree = ts_parser_parse_string(result.parser, nil, result.source, u32(result.source_length))
	if result.tree == nil {
		result.has_error = true
		result.error = rz_str_dup("parser returned no tree")
		return result
	}
	root := ts_tree_root_node(result.tree)
	if ts_node_named_child_count(root) == 0 {
		result.has_error = true
		result.error = rz_str_dup("empty expression")
	} else if ts_node_has_error(root) {
		result.has_error = true
		result.error = describe_error(root)
	}
	return result
}

@(export)
rz_num_parse_result_free :: proc "c" (result: ^Num_Parse_Result) {
	if result == nil {
		return
	}
	if result.tree != nil {
		ts_tree_delete(result.tree)
	}
	if result.parser != nil {
		ts_parser_delete(result.parser)
	}
	free(rawptr(result.source))
	free(rawptr(result.error))
	free(result)
}

@(export)
rz_num_parse_root :: proc "c" (result: ^Num_Parse_Result) -> Syntax_Node {
	if !precondition(result != nil && result.tree != nil) {
		return {}
	}
	return ts_tree_root_node(result.tree)
}

// Returns the text which the nodes refer to. It belongs to result.
@(export)
rz_num_parse_source :: proc "c" (result: ^Num_Parse_Result) -> cstring {
	if !precondition(result != nil) {
		return nil
	}
	return result.source
}
