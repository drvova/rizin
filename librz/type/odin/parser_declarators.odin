// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import util "rz:util/odin"

// Declarators, which turn the type in front of them into a pointer, array or
// callable. They nest from the outside to the inside: "*a[2]" is a pointer
// declarator with an array declarator, and turns "int" into an array of pointers.

@(private = "file", default_calling_convention = "c")
foreign {
	rz_type_callable_free :: proc(callable: ^Callable) ---
	rz_type_free :: proc(type: ^Type) ---
}

Node_Kinds :: bit_set[Node_Kind;u64]

// Declarators of members, variables and parameters.
DECLARATORS :: Node_Kinds {
	.Array_Declarator,
	.Attributed_Declarator,
	.Field_Identifier,
	.Function_Declarator,
	.Identifier,
	.Parenthesized_Declarator,
	.Pointer_Declarator,
}

// Declarators of typedefs.
TYPE_DECLARATORS :: DECLARATORS - {.Field_Identifier, .Identifier} + {.Type_Identifier}

@(private = "file")
ALL_DECLARATORS :: DECLARATORS + TYPE_DECLARATORS

@(private = "file")
ABSTRACT_DECLARATORS :: Node_Kinds {
	.Abstract_Array_Declarator,
	.Abstract_Function_Declarator,
	.Abstract_Parenthesized_Declarator,
	.Abstract_Pointer_Declarator,
}

@(private = "file")
array_count :: proc "contextless" (size: TS_Node, source: cstring) -> u64 {
	if ts_node_is_null(size) {
		return 0
	}
	text := node_text(size, source)
	defer util.free(rawptr(text))
	return util.rz_num_get(nil, text) if text != nil else 0
}

// Applies a declarator without a name to type. If it fails, type is what the
// declarators in front of the malformed one make of it.
//
// Function declarators are not supported, because a callable needs a name.
apply_abstract_declarator :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
	type: ^^Type,
) -> bool {
	#partial switch node_kind(node) {
	case .Abstract_Pointer_Declarator:
		has_qualifier := node_kind(ts_node_named_child(node, 0)) == .Type_Qualifier
		is_const := has_leading_const(state, node, source)
		declarator := child_by_field(node, "declarator")
		if ts_node_is_null(declarator) && !has_qualifier && ts_node_named_child_count(node) > 0 {
			util.rz_strbuf_append(
				state.errors,
				"ERROR: Abstract pointer declarator AST should contain at least one node!\n",
			)
			add_malformed_error(state, node, source, "pointer declarator")
			return false
		}
		pointer := new_pointer_type(type^, is_const)
		if pointer == nil {
			return false
		}
		type^ = pointer
		if node_kind(declarator) in ABSTRACT_DECLARATORS {
			return apply_abstract_declarator(state, declarator, source, type)
		}
		return true

	case .Abstract_Array_Declarator:
		if ts_node_named_child_count(node) > 2 {
			add_malformed_error(state, node, source, "abstract_array_declarator")
			return false
		}
		array := new_array_type(type^, array_count(child_by_field(node, "size"), source))
		if array == nil {
			return false
		}
		type^ = array
		declarator := child_by_field(node, "declarator")
		if node_kind(declarator) in ABSTRACT_DECLARATORS {
			return apply_abstract_declarator(state, declarator, source, type)
		}
		return true

	case .Abstract_Parenthesized_Declarator:
		declarator := ts_node_named_child(node, 0)
		if node_kind(declarator) not_in ABSTRACT_DECLARATORS {
			add_malformed_error(state, node, source, "abstract_parenthesized_declarator")
			return false
		}
		return apply_abstract_declarator(state, declarator, source, type)

	case .Abstract_Function_Declarator:
		if ts_node_named_child_count(node) != 1 {
			add_malformed_error(state, node, source, "abstract_function_declarator")
		} else {
			// The only child is the parameter list.
			add_malformed_error(state, child_by_field(node, "declarator"), source, "parenthesized_declarator")
		}
	}
	return false
}

// Parses a parameter like "int", "int a" or "int *". The name is nil if there is
// none. The caller owns the type and the name.
@(private = "file")
parse_parameter :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
) -> (
	type: ^Type,
	name: cstring,
	ok: bool,
) {
	is_const := has_leading_const(state, node, source)
	type_node := child_by_field(node, "type")
	if ts_node_is_null(type_node) {
		util.rz_strbuf_append(state.errors, "ERROR: Parameter AST should contain at least one node!\n")
		add_malformed_error(state, node, source, "parameter type")
		return nil, nil, false
	}
	base := parse_type_node(state, type_node, source, is_const)
	if base == nil {
		util.rz_strbuf_append(state.errors, "Cannot parse type_descriptor's type field")
		return nil, nil, false
	}
	declarator := child_by_field(node, "declarator")
	if ts_node_is_null(declarator) {
		return base, nil, true
	}
	kind := node_kind(declarator)
	if kind in DECLARATORS {
		return apply_declarator(state, declarator, source, base)
	}
	if kind not_in ABSTRACT_DECLARATORS {
		add_malformed_error(state, declarator, source, "parameter declarator")
	} else if apply_abstract_declarator(state, declarator, source, &base) {
		return base, nil, true
	}
	rz_type_free(base)
	return nil, nil, false
}

// Adds the parameters in list to callable.
@(private = "file")
parse_parameters :: proc "contextless" (
	state: ^Parser_State,
	list: TS_Node,
	source: cstring,
	callable: ^Callable,
) -> bool {
	count := ts_node_named_child_count(list)
	if count == 0 && bool(ts_node_has_error(list)) {
		add_malformed_error(state, list, source, "parameter_list")
		return false
	}
	index: u32
	for i in 0 ..< count {
		add_debug(state, "parameter_list: processing %d field...\n", i)
		child := ts_node_named_child(list, i)
		#partial switch node_kind(child) {
		case .Comment, .Variadic_Parameter:
			continue
		case .Parameter_Declaration:
		case:
			util.rz_strbuf_append(
				state.errors,
				"ERROR: Parameter field AST should contain (parameter_declaration|variadic_parameter) node!\n",
			)
			add_malformed_error(state, child, source, "parameter_declaration|variadic_parameter")
			return false
		}
		type, name, ok := parse_parameter(state, child, source)
		if !ok {
			util.rz_strbuf_append(state.errors, "ERROR: Parsing parameter declarator!\n")
			return false
		}
		if name == nil {
			name = util.rz_str_newf("arg%d", index)
		}
		defer util.free(rawptr(name))
		index += 1
		add_debug(state, "Adding \"%s\" parameter\n", name)
		if !add_callable_argument(callable, name, type) {
			util.rz_strbuf_append(state.errors, "ERROR: Cannot add the parameter to the function!\n")
			return false
		}
	}
	return true
}

// Applies the declarator of a function with the name and the declarators around
// it, for example "(*name[2])" in "int (*name[2])(char)".
@(private = "file")
apply_function_name :: proc "contextless" (
	state: ^Parser_State,
	declarator: TS_Node,
	source: cstring,
	callable: ^Type,
) -> (
	result: ^Type,
	name: cstring,
	ok: bool,
) {
	if node_kind(declarator) == .Identifier {
		return apply_declarator(state, declarator, source, callable)
	}
	inner := ts_node_named_child(declarator, 0)
	if node_kind(inner) not_in ALL_DECLARATORS {
		util.rz_strbuf_append(state.errors, "ERROR: missing function declarator\n")
		add_malformed_error(state, inner, source, "function declarator")
		rz_type_free(callable)
		return nil, nil, false
	}
	result, name, ok = apply_declarator(state, inner, source, callable)
	if !ok {
		util.rz_strbuf_append(state.errors, "ERROR: parsing function declarator\n")
		add_malformed_error(state, inner, source, "function declarator")
	}
	return result, name, ok
}

// Parses the parameters of callable and stores it as name.
@(private = "file")
complete_callable :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source, name: cstring,
	callable: ^Callable,
) -> bool {
	list := child_by_field(node, "parameters")
	if node_kind(list) != .Parameter_List {
		add_malformed_error(state, list, source, "parameter_list")
		return false
	}
	callable.name = util.rz_str_dup(name)
	if callable.name == nil {
		return false
	}
	if !parse_parameters(state, list, source, callable) {
		util.rz_strbuf_appendf(state.errors, "ERROR: parsing parameters for callable type: \"%s\"\n", name)
		return false
	}
	if !parser_store_callable(state, callable) {
		util.rz_strbuf_appendf(state.errors, "ERROR: storing the new callable type: \"%s\"\n", name)
		return false
	}
	return true
}

@(private = "file")
apply_function_declarator :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
	ret: ^Type,
) -> (
	type: ^Type,
	name: cstring,
	ok: bool,
) {
	declarator := child_by_field(node, "declarator")
	valid := true
	if ts_node_named_child_count(node) > 2 {
		add_malformed_error(state, node, source, "function_declarator")
		valid = false
	} else if ts_node_is_null(declarator) || !ts_node_is_named(declarator) {
		add_malformed_error(state, declarator, source, "declarator")
		valid = false
	} else {
		#partial switch node_kind(declarator) {
		case .Identifier, .Parenthesized_Declarator, .Attributed_Declarator:
		case:
			add_malformed_error(state, declarator, source, "function declarator or identifier")
			valid = false
		}
	}
	function := new_callable_type(ret) if valid else nil
	if function == nil {
		rz_type_free(ret)
		return nil, nil, false
	}
	callable := function.callable
	type, name, ok = apply_function_name(state, declarator, source, function)
	if !ok {
		rz_type_callable_free(callable)
		return nil, nil, false
	}
	if complete_callable(state, node, source, name, callable) {
		return type, name, true
	}

	// The name can be the one of another callable, which is stored already and
	// returns this one, as in "void (*signal(int))(int)". It must be removed.
	end := type
	for end.kind == .Pointer || end.kind == .Array {
		end = end.pointer.type if end.kind == .Pointer else end.array.type
	}
	if end.callable != callable {
		util.ht_sp_delete(state.callables, end.callable.name)
	}
	rz_type_free(type)
	rz_type_callable_free(callable)
	util.free(rawptr(name))
	return nil, nil, false
}

// Applies a declarator to type and returns the result with the name in the
// declarator. Takes ownership of type in any case, the caller owns the results,
// which are nil if ok is false. Callables are stored.
apply_declarator :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
	type: ^Type,
) -> (
	result: ^Type,
	name: cstring,
	ok: bool,
) {
	#partial switch node_kind(node) {
	case .Identifier, .Field_Identifier, .Type_Identifier:
		name = node_text(node, source)
		add_debug(state, "identifier: %s\n", name)
		if name != nil {
			return type, name, true
		}

	case .Pointer_Declarator:
		is_const := has_leading_const(state, node, source)
		declarator := child_by_field(node, "declarator")
		if ts_node_is_null(declarator) {
			util.rz_strbuf_append(state.errors, "ERROR: Pointer declarator AST should contain at least one node!\n")
			add_malformed_error(state, node, source, "pointer declarator")
		} else if node_kind(declarator) not_in ALL_DECLARATORS {
			add_malformed_error(state, declarator, source, "pointer declarator")
		} else if pointer := new_pointer_type(type, is_const); pointer != nil {
			return apply_declarator(state, declarator, source, pointer)
		}

	case .Array_Declarator:
		declarator := child_by_field(node, "declarator")
		if ts_node_is_null(declarator) {
			util.rz_strbuf_append(state.errors, "ERROR: Array declarator AST should contain at least one node!\n")
			add_malformed_error(state, node, source, "array declarator")
		} else if node_kind(declarator) not_in ALL_DECLARATORS {
			add_malformed_error(state, declarator, source, "array declarator")
		} else if array := new_array_type(type, array_count(child_by_field(node, "size"), source)); array != nil {
			return apply_declarator(state, declarator, source, array)
		}

	case .Function_Declarator:
		return apply_function_declarator(state, node, source, type)

	case .Attributed_Declarator, .Parenthesized_Declarator:
		// The attributes behind a declarator are ignored.
		declarator := ts_node_named_child(node, 0)
		if !ts_node_is_null(declarator) {
			return apply_declarator(state, declarator, source, type)
		}
		if node_kind(node) == .Attributed_Declarator {
			add_malformed_error(state, node, source, "attributed declarator")
		} else {
			util.rz_strbuf_append(
				state.errors,
				"ERROR: Parenthesized declarator AST should contain at least one inner declarator!\n",
			)
			add_malformed_error(state, node, source, "parenthesized declarator")
		}
	}
	rz_type_free(type)
	return nil, nil, false
}
