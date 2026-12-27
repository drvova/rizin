// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2024 z3phyr <giridh1337@gmail.com>
// SPDX-FileCopyrightText: 2009-2016 Alexandru Caciulescu <alex.darredevil@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Parses what a gadget has to do with registers, like "eax=ebx+1,ecx++".
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import il "rz:il/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
MAX_REGISTER_NAME :: 255

// A failed step does not go back to where it started.
@(private = "file")
Parser :: struct {
	core: ^Core,
	text: string,
	at:   int,
}

// The parts of a constraint. Those which it does not have are nil.
@(private = "file")
Constraint_Parts :: struct {
	target:      ^reg.Item,
	source:      ^reg.Item,
	second:      ^reg.Item,
	has_number:  bool,
	number:      u64,
	has_operator: bool,
	operator:    il.Pure_Code,
}

@(private = "file")
Operator_Form :: enum {
	Binary,
	// "+="
	Assignment,
	// "++" or "--"
	Step,
}

@(private = "file")
peek :: #force_inline proc "contextless" (parser: ^Parser, distance := 0) -> u8 {
	at := parser.at + distance
	return parser.text[at] if at < len(parser.text) else 0
}

@(private = "file")
skip_blanks :: proc "contextless" (parser: ^Parser) {
	for {
		switch peek(parser) {
		case ' ', '\t', '\n', '\r':
			parser.at += 1
		case:
			return
		}
	}
}

@(private = "file")
is_at_end :: proc "contextless" (parser: ^Parser) -> bool {
	skip_blanks(parser)
	return parser.at >= len(parser.text)
}

@(private = "file")
accept_equal :: proc "contextless" (parser: ^Parser) -> bool {
	skip_blanks(parser)
	if peek(parser) != '=' {
		return false
	}
	parser.at += 1
	return true
}

// Returns nil if there is no register of the architecture.
@(private = "file")
accept_register :: proc "contextless" (parser: ^Parser) -> ^reg.Item {
	skip_blanks(parser)
	start := parser.at
	scan: for {
		switch peek(parser) {
		case '0' ..= '9', 'a' ..= 'z', 'A' ..= 'Z', '_':
			parser.at += 1
		case:
			break scan
		}
	}
	name := parser.text[start:parser.at]
	if len(name) == 0 || len(name) > MAX_REGISTER_NAME {
		return nil
	}
	buffer: [MAX_REGISTER_NAME + 1]u8
	copy(buffer[:], name)
	registers := arch.rz_analysis_get_reg(parser.core.analysis)
	return reg.rz_reg_get(registers, cstring(raw_data(&buffer)), REGISTER_TYPE_ANY)
}

// Numbers which are too large become max(u64).
@(private = "file")
accept_number :: proc "contextless" (parser: ^Parser) -> (value: u64, ok: bool) {
	skip_blanks(parser)
	is_negative := peek(parser) == '-'
	if is_negative {
		parser.at += 1
	}
	skip_blanks(parser)
	base := u64(10)
	if peek(parser) == '0' && (peek(parser, 1) | 0x20) == 'x' {
		base = 16
		parser.at += 2
	}
	is_too_large := false
	scan: for {
		character := peek(parser)
		digit: u64
		switch character {
		case '0' ..= '9':
			digit = u64(character - '0')
		case 'a' ..= 'f', 'A' ..= 'F':
			if base == 10 {
				break scan
			}
			digit = u64(character | 0x20 - 'a') + 10
		case:
			break scan
		}
		is_too_large ||= value > (max(u64) - digit) / base
		value = value * base + digit
		parser.at += 1
		ok = true
	}
	if is_too_large {
		value = max(u64)
	}
	return -value if is_negative else value, ok
}

// The other forms than Binary are only accepted if allow_assignment is set.
@(private = "file")
accept_operator :: proc "contextless" (
	parser: ^Parser,
	allow_assignment: bool,
) -> (
	operator: il.Pure_Code,
	form: Operator_Form,
	ok: bool,
) {
	skip_blanks(parser)
	character := peek(parser)
	next := peek(parser, 1)
	switch character {
	case '+':
		operator = .Add
	case '-':
		operator = .Sub
	case '*':
		operator = .Mul
	case '/':
		operator = .Div
	case '%':
		operator = .Mod
	case '&':
		operator = .And
	case '|':
		operator = .Or
	case '^':
		operator = .Xor
	case '<', '>':
		if next != character {
			return
		}
		parser.at += 2
		return .Shiftl if character == '<' else .Shiftr, .Binary, true
	case:
		return
	}
	parser.at += 1
	if allow_assignment {
		if next == '=' {
			parser.at += 1
			return operator, .Assignment, true
		}
		if next == character && (character == '+' || character == '-') {
			parser.at += 1
			return operator, .Step, true
		}
	}
	return operator, .Binary, true
}

// "a = 1"
@(private = "file")
parse_constant_move :: proc "contextless" (parser: Parser) -> (parts: Constraint_Parts, ok: bool) {
	parser := parser
	parts.target = accept_register(&parser)
	if parts.target == nil || !accept_equal(&parser) {
		return
	}
	parts.number, parts.has_number = accept_number(&parser)
	return parts, parts.has_number && is_at_end(&parser)
}

// "a = b"
@(private = "file")
parse_register_move :: proc "contextless" (parser: Parser) -> (parts: Constraint_Parts, ok: bool) {
	parser := parser
	parts.target = accept_register(&parser)
	if parts.target == nil || !accept_equal(&parser) {
		return
	}
	parts.source = accept_register(&parser)
	return parts, parts.source != nil && is_at_end(&parser)
}

// "a = b + 1", or "a = b + c" if is_register is set
@(private = "file")
parse_operation :: proc "contextless" (parser: Parser, is_register: bool) -> (parts: Constraint_Parts, ok: bool) {
	parser := parser
	parts.target = accept_register(&parser)
	if parts.target == nil || !accept_equal(&parser) {
		return
	}
	parts.source = accept_register(&parser)
	if parts.source == nil {
		return
	}
	parts.operator, _, parts.has_operator = accept_operator(&parser, false)
	if !parts.has_operator {
		return
	}
	if is_register {
		parts.second = accept_register(&parser)
		return parts, parts.second != nil && is_at_end(&parser)
	}
	parts.number, parts.has_number = accept_number(&parser)
	return parts, parts.has_number && is_at_end(&parser)
}

// "a += 1", "a += b", "a++" or "a--"
@(private = "file")
parse_assignment :: proc "contextless" (parser: Parser) -> (parts: Constraint_Parts, ok: bool) {
	parser := parser
	parts.target = accept_register(&parser)
	if parts.target == nil {
		return
	}
	parts.source = parts.target
	form: Operator_Form
	parts.operator, form, parts.has_operator = accept_operator(&parser, true)
	if !parts.has_operator {
		return
	}
	switch form {
	case .Binary:
		return
	case .Assignment:
		parts.number, parts.has_number = accept_number(&parser)
		if !parts.has_number {
			parts.second = accept_register(&parser)
		}
		return parts, (parts.has_number || parts.second != nil) && is_at_end(&parser)
	case .Step:
		parts.number, parts.has_number = 1, true
		return parts, is_at_end(&parser)
	}
	return
}

@(private = "file")
set_constraint :: proc "contextless" (constraint: ^Gadget_Constraint, parts: ^Constraint_Parts) {
	args := &constraint.args
	args[.Dst_Reg] = util.rz_str_dup(parts.target.name)
	if parts.source != nil {
		args[.Src_Reg] = util.rz_str_dup(parts.source.name)
	}
	if parts.second != nil {
		args[.Src_Reg_Second] = util.rz_str_dup(parts.second.name)
	}
	if parts.has_number {
		args[.Src_Const] = util.rz_str_newf("%llu", parts.number)
	}
	if parts.has_operator {
		args[.Op] = util.rz_str_dup(il.rz_il_op_pure_code_stringify(parts.operator))
		constraint.type = .Mov_Op_Const if parts.has_number else .Mov_Op_Reg
	} else {
		constraint.type = .Mov_Const if parts.has_number else .Mov_Reg
	}
}

// Parses a constraint, which does not change if that fails.
@(export)
rz_core_gadget_analyze_constraint :: proc "c" (
	core: ^Core,
	text: cstring,
	constraint: ^Gadget_Constraint,
) -> c.bool {
	if !util.precondition(core != nil && text != nil) {
		return false
	}
	if constraint == nil {
		return false
	}
	parser := Parser {
		core = core,
		text = string(text),
	}
	parts, ok := parse_constant_move(parser)
	if !ok {
		parts, ok = parse_register_move(parser)
	}
	if !ok {
		parts, ok = parse_operation(parser, false)
	}
	if !ok {
		parts, ok = parse_assignment(parser)
	}
	if !ok {
		parts, ok = parse_operation(parser, true)
	}
	if !ok {
		return false
	}
	set_constraint(constraint, &parts)
	return true
}

// Returns nil if the text is not a constraint. The caller owns the result.
@(export)
rz_core_gadget_constraint_parse_args :: proc "c" (core: ^Core, token: cstring) -> ^Gadget_Constraint {
	if !util.precondition(core != nil && token != nil) {
		return nil
	}
	constraint := new_zeroed(Gadget_Constraint)
	if constraint == nil {
		return nil
	}
	if !rz_core_gadget_analyze_constraint(core, token, constraint) {
		util.free(constraint)
		return nil
	}
	return constraint
}

// Returns the constraints of all arguments behind the first one, which is the name of the
// command, without the invalid ones. The caller owns the vector.
@(export)
rz_core_gadget_constraint_map_parse :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> ^util.Pointer_Vector {
	if !util.precondition(core != nil && argv != nil && !util.str_is_empty(argv[0])) {
		return nil
	}
	constraints := util.rz_pvector_new(rz_core_gadget_constraint_free)
	if constraints == nil {
		return nil
	}
	for i in 1 ..< argc {
		tokens := util.rz_str_split_duplist(argv[i], ",", false)
		if tokens == nil {
			return constraints
		}
		node := tokens.head
		for token in next_list_value(&node, cstring) {
			constraint := rz_core_gadget_constraint_parse_args(core, token)
			if constraint != nil {
				util.rz_vector_push(&constraints.v, &constraint)
			}
		}
		util.rz_list_free(tokens)
	}
	return constraints
}

// Creates a search for the whole address range with the configured limits. The context keeps
// state, but not greparg.
@(export)
rz_core_gadget_search_context_new :: proc "c" (
	core: ^Core,
	type: Gadget_Type,
	greparg: cstring,
	regexp: c.bool,
	mask: Gadget_Requests,
	detail_mask: Gadget_Details,
	state: ^Command_Output,
) -> ^Gadget_Search_Context {
	if !util.precondition(core != nil) {
		return nil
	}
	search := new_zeroed(Gadget_Search_Context)
	if search == nil {
		return nil
	}
	search^ = Gadget_Search_Context {
		type              = type,
		max_instr         = c.size_t(config.rz_config_get_i(core.config, "gadget.len")),
		subchains         = config.rz_config_get_b(core.config, "gadget.subchains"),
		allow_conditional = config.rz_config_get_b(core.config, "gadget.conditional"),
		comments          = config.rz_config_get_b(core.config, "gadget.comments"),
		greparg           = util.rz_str_dup(greparg),
		arch              = config.rz_config_get(core.config, "asm.arch"),
		regexp            = regexp,
		cache             = config.rz_config_get_b(core.config, "gadget.cache"),
		mask              = mask,
		detail_mask       = detail_mask,
		state             = state,
		increment         = 1,
		max_count         = config.rz_config_get_i(core.config, "search.maxhits"),
	}
	return search
}

@(export)
rz_core_gadget_search_context_free :: proc "c" (search: ^Gadget_Search_Context) {
	if search == nil {
		return
	}
	util.free(rawptr(search.greparg))
	util.rz_strbuf_free(search.buf)
	util.rz_pvector_free(search.constraints)
	util.free(search)
}
