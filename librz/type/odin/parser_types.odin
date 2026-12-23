// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

// Type specifiers, definitions and declarations. The functions which return a
// type return a new one, or nil after they reported an error.

@(private = "file", default_calling_convention = "c")
foreign {
	rz_type_base_type_free :: proc(type: ^Base_Type) ---
	rz_type_clone_shallow :: proc(type: ^Type) -> ^Type ---
	rz_type_free :: proc(type: ^Type) ---
	rz_type_identifier :: proc(type: ^Type) -> cstring ---
}

// What differs between structs and unions.
@(private = "file")
Record :: struct {
	kind:                    Base_Type_Kind,
	identifier_kind:         Identifier_Kind,
	// Maximum of named nodes in a specifier.
	max_children:            u32,
	// Whether other nodes may follow the width in the clause of a bitfield.
	is_clause_open:          bool,
	name:                    cstring,
	field_name:              cstring,
	unnamed_debug:           cstring,
	unknown_warning:         cstring,
	forward_error:           cstring,
	exists_error:            cstring,
	forming_error:           cstring,
	field_node_error:        cstring,
	field_type_error:        cstring,
	member_type_error:       cstring,
	no_declarator_error:     cstring,
	bitfield_type_error:     cstring,
	bitfield_width_error:    cstring,
	bitfield_declarator_error: cstring,
	declarator_error:        cstring,
}

@(rodata, private = "file")
struct_record := Record {
	kind                      = .Struct,
	identifier_kind           = .Struct,
	max_children              = 3,
	is_clause_open            = true,
	name                      = "struct",
	field_name                = "struct field",
	unnamed_debug             = "Anonymous struct\n",
	unknown_warning           = "Cannot find \"%s\" structure in the context\n",
	forward_error             = "Cannot create \"%s\" forward structure definition in the context\n",
	exists_error              = "Structure type \"%s\" already exists\n",
	forming_error             = "Error forming RzType and RzBaseType pair out of struct: \"%s\"\n",
	field_node_error          = "ERROR: Struct field AST should contain (field_declaration) node!\n",
	field_type_error          = "ERROR: Struct field AST should contain type",
	member_type_error         = "ERROR: parsing struct member type\n",
	no_declarator_error       = "ERROR: Struct field AST should contain at least one declarator item",
	bitfield_type_error       = "ERROR: Struct bitfield cannot contain non-primitive bitfield!\n",
	bitfield_width_error      = "ERROR: Struct bitfield bits AST node should not be NULL!\n",
	bitfield_declarator_error = "ERROR: parsing bitfield struct member declarator\n",
	declarator_error          = "ERROR: parsing struct member declarator\n",
}

@(rodata, private = "file")
union_record := Record {
	kind                      = .Union,
	identifier_kind           = .Union,
	max_children              = 2,
	name                      = "union",
	field_name                = "union field",
	unnamed_debug             = "Anonymous union\n",
	unknown_warning           = "Cannot find \"%s\" union in the context\n",
	forward_error             = "Cannot create \"%s\" forward union definition in the context\n",
	exists_error              = "Union type \"%s\" already exists\n",
	forming_error             = "Error forming RzType and RzBaseType pair out of union\n",
	field_node_error          = "ERROR: Union field AST should contain (field_declaration) node!\n",
	field_type_error          = "ERROR: Union field AST shoudl contain type",
	member_type_error         = "ERROR: parsing union member type\n",
	no_declarator_error       = "ERROR: Union field AST should contain at least one declarator item",
	bitfield_type_error       = "ERROR: Union bitfield cannot contain non-primitive bitfield!\n",
	bitfield_width_error      = "ERROR: Union bitfield bits AST node should not be NULL!\n",
	bitfield_declarator_error = "ERROR: parsing union member declarator\n",
	declarator_error          = "ERROR: parsing union member declarator\n",
}

// Reports an error in front of the malformed node.
@(private = "file")
add_node_error :: proc "contextless" (
	state: ^Parser_State,
	message: cstring,
	node: TS_Node,
	source, expected: cstring,
) {
	util.rz_strbuf_append(state.errors, message)
	add_malformed_error(state, node, source, expected)
}

// Whether node starts with "const". Another qualifier in front of it hides it.
has_leading_const :: proc "contextless" (state: ^Parser_State, node: TS_Node, source: cstring) -> bool {
	leaf := ts_node_named_child(node, 0)
	if node_kind(leaf) != .Type_Qualifier {
		return false
	}
	start, end := ts_node_start_byte(leaf), ts_node_end_byte(leaf)
	qualifier := string(([^]u8)(source)[start:end])
	add_debug(state, "has qualifier %.*s\n", c.int(len(qualifier)), raw_data(qualifier))
	return qualifier == "const"
}

// Names of builtin types: "int", "size_t", and also "unsigned long long". An
// unknown one becomes an atomic type.
@(private = "file")
parse_primitive_type :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
	is_const: bool,
) -> ^Type {
	name := node_text(node, source)
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	base := parser_find_type(state, name)
	if base == nil {
		base = new_named_base_type(.Atomic, name)
		if base == nil {
			return nil
		}
		// Not a definition: it does not end a forward definition of the name.
		util.ht_sp_insert(state.types, name, base)
	} else if base.kind == .Atomic {
		add_debug(state, "Fetched primitive type: \"%s\"\n", name)
	} else if base.kind == .Typedef {
		add_debug(state, "Fetched type alias: \"%s\"\n", name)
	} else {
		util.rz_strbuf_appendf(state.errors, "Primitive type \"%s\" already exists\n", name)
		util.rz_strbuf_append(state.errors, "Error forming RzType and RzBaseType pair out of primitive type\n")
		return nil
	}
	return new_identifier_type(name, .Unspecified, is_const)
}

// A name without a specifier in front of it, like "socklen_t". It can be unknown.
@(private = "file")
parse_type_name :: proc "contextless" (state: ^Parser_State, node: TS_Node, source: cstring, is_const: bool) -> ^Type {
	name := node_text(node, source)
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	base := parser_find_type(state, name)
	if base != nil && (base.kind == .Atomic || base.kind == .Typedef) {
		add_debug(state, "Fetched type: \"%s\"\n", name)
		return new_identifier_type(name, .Unspecified, is_const)
	}
	if parser_is_forward(state, name) {
		add_debug(state, "Already has forward definition of type: \"%s\"\n", name)
		return new_identifier_type(name, .Unspecified, is_const)
	}
	if base != nil {
		// "MyStruct" instead of "struct MyStruct".
		#partial switch base.kind {
		case .Struct:
			add_debug(state, "Fetched type as struct: \"%s\"\n", name)
			return new_identifier_type(name, .Struct)
		case .Union:
			add_debug(state, "Fetched type as union: \"%s\"\n", name)
			return new_identifier_type(name, .Union)
		case:
			add_debug(state, "Fetched type as enum: \"%s\"\n", name)
			return new_identifier_type(name, .Enum)
		}
	}
	parser_add_forward(state, name)
	add_debug(state, "Added forward definition of type: \"%s\"\n", name)
	return new_identifier_type(name, .Unspecified, is_const)
}

// Returns the name in a specifier, or a new one if it is anonymous.
@(private = "file")
specifier_name :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
	kind: Base_Type_Kind,
	unnamed_debug: cstring,
) -> cstring {
	if ts_node_is_null(node) {
		add_debug(state, unnamed_debug)
		return new_anonymous_name(state, kind)
	}
	return node_text(node, source)
}

// A specifier without a body, like "struct tm" in "const struct tm *a;". The
// type can be unknown, but not of another kind.
@(private = "file")
refer_to_type :: proc "contextless" (
	state: ^Parser_State,
	name: cstring,
	kind: Base_Type_Kind,
	identifier_kind: Identifier_Kind,
	unknown_warning, forward_error: cstring,
) -> ^Type {
	base := parser_find_type(state, name)
	if base == nil || base.kind != kind {
		util.rz_strbuf_appendf(state.warnings, unknown_warning, name)
		if base != nil && !parser_is_forward(state, name) {
			util.rz_strbuf_appendf(state.errors, forward_error, name)
			return nil
		}
	}
	return new_identifier_type(name, identifier_kind)
}

@(private = "file")
add_member :: proc "contextless" (type: ^Base_Type, name: cstring, member_type: ^Type, size: c.size_t) -> bool {
	member := Member {
		name = name,
		type = member_type,
		size = size,
	}
	if util.rz_vector_push(&type.members, &member) == nil {
		util.free(rawptr(name))
		rz_type_free(member_type)
		return false
	}
	return true
}

// Parses the width in the clause of a bitfield.
@(private = "file")
parse_bitfield_width :: proc "contextless" (
	state: ^Parser_State,
	field, field_type, clause: TS_Node,
	source: cstring,
	record: ^Record,
) -> (
	width: c.size_t,
	ok: bool,
) {
	#partial switch node_kind(field_type) {
	case .Primitive_Type, .Sized_Type_Specifier, .Type_Identifier:
	case:
		add_node_error(state, record.bitfield_type_error, field, source, record.field_name)
		return 0, false
	}
	count := ts_node_named_child_count(clause)
	if count < 1 || (count > 1 && !record.is_clause_open) {
		add_malformed_error(state, field, source, record.field_name)
		return 0, false
	}
	text := node_text(ts_node_named_child(clause, 0), source)
	if text == nil {
		return 0, false
	}
	defer util.free(rawptr(text))
	return c.size_t(i32(util.rz_num_get(nil, text))), true
}

// Adds the members which a field declaration has. That is one for each of its
// declarators:
// - "int a;" or "char b[20];"
// - "int a : 7;"
// - "struct { ... } a;"
// - "int a, *b;"
@(private = "file")
parse_field :: proc "contextless" (
	state: ^Parser_State,
	field: TS_Node,
	source: cstring,
	type: ^Base_Type,
	record: ^Record,
) -> bool {
	if ts_node_is_null(ts_node_named_child(field, 0)) {
		add_malformed_error(state, field, source, "field_declaration")
		return false
	}
	is_const := has_leading_const(state, field, source)
	if node_kind(field) != .Field_Declaration {
		add_node_error(state, record.field_node_error, field, source, record.field_name)
		return false
	}
	type_node := child_by_field(field, "type")
	if ts_node_is_null(type_node) {
		add_node_error(state, record.field_type_error, field, source, record.field_name)
		return false
	}
	add_node_debug(state, "field", field, source)

	field_type := parse_type_node(state, type_node, source, is_const)
	if field_type == nil {
		add_node_error(state, record.member_type_error, field, source, record.field_name)
		return false
	}
	defer rz_type_free(field_type)

	declarator := child_by_field(field, "declarator")
	if ts_node_is_null(declarator) {
		add_node_error(state, record.no_declarator_error, field, source, record.field_name)
		return false
	}
	for !ts_node_is_null(declarator) {
		// The siblings also have the clauses of the bitfields.
		next := ts_node_next_named_sibling(declarator)
		is_bitfield := node_kind(next) == .Bitfield_Clause
		if is_bitfield || node_kind(declarator) in DECLARATORS {
			width: c.size_t
			if is_bitfield {
				ok: bool
				width, ok = parse_bitfield_width(state, field, type_node, next, source, record)
				if !ok {
					return false
				}
			}
			member_type, name, ok := parse_declarator(state, declarator, source, field_type)
			if !ok {
				message := record.bitfield_declarator_error if is_bitfield else record.declarator_error
				add_node_error(state, message, field, source, record.field_name)
				return false
			}
			add_debug(state, "Adding member \"%s\" to %s \"%s\"\n", name, record.name, type.name)
			if !add_member(type, name, member_type, width) {
				return false
			}
		}
		declarator = next
	}
	return true
}

@(private = "file")
parse_record :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
	record: ^Record,
) -> ^Type {
	child_count := ts_node_named_child_count(node)
	if child_count < 1 || child_count > record.max_children {
		add_malformed_error(state, node, source, record.name)
		return nil
	}
	name_node := child_by_field(node, "name")
	name := specifier_name(state, name_node, source, record.kind, record.unnamed_debug)
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	add_debug(state, "%s name: %s\n", record.name, name)

	body := child_by_field(node, "body")
	if ts_node_is_null(body) {
		if ts_node_is_null(name_node) {
			add_malformed_error(state, node, source, record.name)
			return nil
		}
		return refer_to_type(
			state,
			name,
			record.kind,
			record.identifier_kind,
			record.unknown_warning,
			record.forward_error,
		)
	}

	if parser_find_type(state, name) != nil {
		util.rz_strbuf_appendf(state.errors, record.exists_error, name)
		util.rz_strbuf_appendf(state.errors, record.forming_error, name)
		return nil
	}
	count := ts_node_named_child_count(body)
	type := new_named_base_type(record.kind, name, count)
	if type == nil {
		return nil
	}
	for i in 0 ..< count {
		add_debug(state, "%s: processing %d field...\n", record.name, i)
		field := ts_node_named_child(body, i)
		if node_kind(field) == .Comment {
			continue
		}
		if !parse_field(state, field, source, type, record) {
			rz_type_base_type_free(type)
			return nil
		}
	}
	if !parser_store_type(state, type) {
		// The body can define a type with the same name.
		util.rz_strbuf_appendf(state.errors, record.exists_error, name)
		rz_type_base_type_free(type)
		return nil
	}
	return new_identifier_type(name, record.identifier_kind)
}

// Adds a case like "A" or "A = 1 << 2".
@(private = "file")
parse_enumerator :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
	type: ^Base_Type,
) -> bool {
	if node_kind(node) != .Enumerator {
		add_node_error(
			state,
			"ERROR: Enum member AST should contain (enumerator) node!\n",
			node,
			source,
			"enum field",
		)
		return false
	}
	child_count := ts_node_named_child_count(node)
	if child_count < 1 || child_count > 2 {
		add_node_error(
			state,
			"ERROR: enum member AST cannot contain less than 1 or more than 2 items",
			node,
			source,
			"enum field",
		)
		return false
	}
	add_node_debug(state, "member", node, source)

	name_node := child_by_field(node, "name")
	value: i64
	if child_count == 1 {
		if ts_node_is_null(name_node) {
			add_node_error(
				state,
				"ERROR: Enum case identifier should not be NULL!\n",
				node,
				source,
				"enum case",
			)
			return false
		}
		cases := cases_of(type)
		if len(cases) > 0 {
			value = cases[len(cases) - 1].val + 1
		}
	} else {
		value_node := child_by_field(node, "value")
		if ts_node_is_null(name_node) || ts_node_is_null(value_node) {
			add_node_error(
				state,
				"ERROR: Enum case identifier and value should not be NULL!\n",
				node,
				source,
				"enum case",
			)
			return false
		}
		text := node_text(value_node, source)
		if text == nil {
			return false
		}
		defer util.free(rawptr(text))
		value = i64(util.rz_num_get(nil, text))
	}
	element := Enum_Case {
		name = node_text(name_node, source),
		val  = value,
	}
	add_debug(state, "enum member: %s value: %lld\n", element.name, element.val)
	if element.name == nil || util.rz_vector_push(&type.cases, &element) == nil {
		util.free(rawptr(element.name))
		return false
	}
	return true
}

@(private = "file")
parse_enum :: proc "contextless" (state: ^Parser_State, node: TS_Node, source: cstring) -> ^Type {
	// Name, underlying type and body.
	child_count := ts_node_named_child_count(node)
	if child_count < 1 || child_count > 3 {
		add_malformed_error(state, node, source, "enum")
		return nil
	}
	name_node := child_by_field(node, "name")
	name := specifier_name(state, name_node, source, .Enum, "Anonymous enum\n")
	if name == nil {
		return nil
	}
	defer util.free(rawptr(name))
	add_debug(state, "enum name: %s\n", name)

	body := child_by_field(node, "body")
	if ts_node_is_null(body) {
		if ts_node_is_null(name_node) {
			add_malformed_error(state, node, source, "enum")
			return nil
		}
		return refer_to_type(
			state,
			name,
			.Enum,
			.Enum,
			"Cannot find \"%s\" enum in the context\n",
			"Cannot create \"%s\" forward enum definition in the context\n",
		)
	}

	if parser_find_type(state, name) != nil {
		util.rz_strbuf_appendf(state.errors, "Enum type \"%s\" already exists\n", name)
		util.rz_strbuf_appendf(state.errors, "Error forming RzType and RzBaseType pair out of enum: \"%s\"\n", name)
		return nil
	}
	count := ts_node_named_child_count(body)
	type := new_named_base_type(.Enum, name, count)
	if type == nil {
		return nil
	}
	for i in 0 ..< count {
		add_debug(state, "enum: processing %d field...\n", i)
		enumerator := ts_node_named_child(body, i)
		if node_kind(enumerator) == .Comment {
			continue
		}
		if !parse_enumerator(state, enumerator, source, type) {
			rz_type_base_type_free(type)
			return nil
		}
	}
	// C23: "enum E : unsigned int { ... }". Without it, the type stays nil.
	underlying := child_by_field(node, "underlying_type")
	if !ts_node_is_null(underlying) {
		type.type = parse_type_node(state, underlying, source, false)
	}
	if !parser_store_type(state, type) {
		// The underlying type can add a type with the same name.
		util.rz_strbuf_appendf(state.errors, "Enum type \"%s\" already exists\n", name)
		rz_type_base_type_free(type)
		return nil
	}
	return new_identifier_type(name, .Enum)
}

@(private = "file")
define_alias :: proc "contextless" (
	state: ^Parser_State,
	declarator: TS_Node,
	source: cstring,
	target: ^Type,
) -> bool {
	type, name, ok := parse_declarator(state, declarator, source, target)
	if !ok {
		add_node_error(state, "ERROR: parsing typedef declarator\n", declarator, source, "typedef declarator")
		return false
	}
	defer util.free(rawptr(name))
	target_name := rz_type_identifier(type)
	add_debug(state, "typedef \"%s\" -> \"%s\"\n", name, target_name)
	if parser_find_type(state, name) != nil {
		util.rz_strbuf_appendf(state.errors, "Typedef \"%s\" already exists\n", name)
		util.rz_strbuf_appendf(state.errors, "Error forming RzType and RzBaseType pair out of typedef: \"%s\"\n", name)
		rz_type_free(type)
		return false
	}
	alias := new_named_base_type(.Typedef, name)
	if alias == nil {
		rz_type_free(type)
		return false
	}
	if parser_find_type(state, target_name) == nil {
		parser_add_forward(state, target_name)
	}
	alias.type = type
	return parser_store_type(state, alias)
}

// Every declarator of a typedef defines a type.
@(private = "file")
parse_typedef :: proc "contextless" (state: ^Parser_State, node: TS_Node, source: cstring) -> bool {
	if ts_node_named_child_count(node) < 2 {
		add_malformed_error(state, node, source, "typedef")
		return false
	}
	is_const := has_leading_const(state, node, source)
	type_node := child_by_field(node, "type")
	if ts_node_is_null(type_node) {
		add_node_error(state, "ERROR: Typedef type node should not be NULL!\n", node, source, "typedef")
		return false
	}
	add_node_debug(state, "type", type_node, source)
	target := parse_type_node(state, type_node, source, is_const)
	if target == nil {
		add_node_error(state, "ERROR: parsing typedef type identifier\n", type_node, source, "typedef type")
		return false
	}
	defer rz_type_free(target)

	declarator := child_by_field(node, "declarator")
	if ts_node_is_null(declarator) || ts_node_is_missing(declarator) {
		add_node_error(
			state,
			"ERROR: Typedef should have at least one declarator node!\n",
			node,
			source,
			"typedef",
		)
		return false
	}
	for {
		if !define_alias(state, declarator, source, target) {
			return false
		}
		declarator = ts_node_next_named_sibling(declarator)
		if node_kind(declarator) not_in TYPE_DECLARATORS {
			return true
		}
	}
}

// Parses a type specifier, and stores the type which it defines.
parse_type_node :: proc "contextless" (state: ^Parser_State, node: TS_Node, source: cstring, is_const: bool) -> ^Type {
	#partial switch node_kind(node) {
	case .Struct_Specifier:
		return parse_record(state, node, source, &struct_record)
	case .Union_Specifier:
		return parse_record(state, node, source, &union_record)
	case .Enum_Specifier:
		return parse_enum(state, node, source)
	case .Sized_Type_Specifier, .Primitive_Type:
		return parse_primitive_type(state, node, source, is_const)
	case .Type_Identifier:
		return parse_type_name(state, node, source, is_const)
	}
	return nil
}

// Parses a type without a name. If ok is false, the result is the part of the
// type in front of the malformed declarator, or nil.
parse_type_descriptor :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
) -> (
	type: ^Type,
	ok: bool,
) {
	if ts_node_named_child_count(node) < 1 {
		add_malformed_error(state, node, source, "type_descriptor")
		return nil, false
	}
	is_const := has_leading_const(state, node, source)
	type_node := child_by_field(node, "type")
	if ts_node_is_null(type_node) {
		add_malformed_error(state, node, source, "type_descriptor")
		util.rz_strbuf_append(state.errors, "type_descriptor's type field cannot be NULL\n")
		return nil, false
	}
	type = parse_type_node(state, type_node, source, is_const)
	if type == nil {
		add_malformed_error(state, node, source, "type_descriptor")
		util.rz_strbuf_append(state.errors, "Cannot parse type_descriptor's type field\n")
		return nil, false
	}
	declarator := child_by_field(node, "declarator")
	if ts_node_is_null(declarator) {
		return type, true
	}
	ok = apply_abstract_declarator(state, declarator, source, &type)
	return type, ok
}

// Parses a declaration like "int *a;" or "int f(char);", of which only the first
// declarator is used. The types and callables in it are stored. Returns nil
// without an error if node is not a declaration.
parse_declaration :: proc "contextless" (state: ^Parser_State, node: TS_Node, source: cstring) -> ^Type {
	if node_kind(node) != .Declaration {
		return nil
	}
	if ts_node_named_child_count(node) < 1 {
		add_malformed_error(state, node, source, "declaration")
		return nil
	}
	is_const := has_leading_const(state, node, source)
	type_node := child_by_field(node, "type")
	if ts_node_is_null(type_node) {
		add_malformed_error(state, node, source, "declaration")
		util.rz_strbuf_append(state.errors, "declaration's type field cannot be NULL\n")
		return nil
	}
	base := parse_type_node(state, type_node, source, is_const)
	if base == nil {
		add_malformed_error(state, node, source, "declaration")
		util.rz_strbuf_append(state.errors, "Cannot parse declaration's type field\n")
		return nil
	}
	declarator := child_by_field(node, "declarator")
	if ts_node_is_null(declarator) {
		return base
	}
	type, name, _ := apply_declarator(state, declarator, source, base)
	util.free(rawptr(name))
	return type
}

// Parses a declaration at the top level of a source, and stores what it defines.
parse_top_level_node :: proc "contextless" (state: ^Parser_State, node: TS_Node, source: cstring) -> bool {
	type: ^Type
	#partial switch node_kind(node) {
	case .Struct_Specifier, .Union_Specifier, .Enum_Specifier:
		type = parse_type_node(state, node, source, false)
	case .Type_Definition:
		return parse_typedef(state, node, source)
	case .Declaration:
		type = parse_declaration(state, node, source)
	case:
		text := node_text(node, source)
		util.rz_strbuf_appendf(state.errors, "Unsupported type definition: %s\n", text)
		util.free(rawptr(text))
		return false
	}
	rz_type_free(type)
	return type != nil
}

// Parses one of the declarators which follow base. Each starts again from base,
// which stays unchanged: b is not a pointer in "int *a, b;". The caller owns the
// type and the name.
@(private = "file")
parse_declarator :: proc "contextless" (
	state: ^Parser_State,
	node: TS_Node,
	source: cstring,
	base: ^Type,
) -> (
	type: ^Type,
	name: cstring,
	ok: bool,
) {
	copy := rz_type_clone_shallow(base)
	if copy == nil {
		return nil, nil, false
	}
	return apply_declarator(state, node, source, copy)
}
