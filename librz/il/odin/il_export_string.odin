// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints operations as s-expressions, like
//    (store 0 (var ptr) (+ (load 0 (var ptr)) (bv 8 0x1)))
// The pretty form has each operand in its own line:
//    (store 0
//      (var ptr)
//      (+
//        (load 0
//          (var ptr))
//        (bv 8 0x1)))
package rz_il

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_il_float_stringify_rmode :: proc(mode: util.Float_Rounding_Mode) -> cstring ---
}

// The indentation is the number of spaces in front of an operation, or COMPACT
// if everything goes into a single line.
@(private = "file")
COMPACT :: -1

@(private = "file")
INDENTATION_STEP :: 2

@(private = "file")
SPACES :: "                                                                "

@(private = "file")
append_indentation :: proc "contextless" (buffer: ^util.String_Buffer, indentation: int) {
	spaces := SPACES
	for rest := indentation; rest > 0; rest -= len(spaces) {
		util.rz_strbuf_append_n(buffer, raw_data(spaces), uint(min(rest, len(spaces))))
	}
}

@(private = "file")
append_separator :: proc "contextless" (buffer: ^util.String_Buffer, indentation: int) {
	util.rz_strbuf_append(buffer, " " if indentation == COMPACT else "\n")
}

@(private = "file")
append_rounding :: proc "contextless" (buffer: ^util.String_Buffer, rounding: ^Rounding, indentation: int) {
	switch rounding.kind {
	case .Static:
		util.rz_strbuf_append(buffer, rz_il_float_stringify_rmode(rounding.value.static_mode))
	case .Dynamic:
		append_pure(buffer, rounding.value.dynamic_mode, indentation)
	case:
		util.warn_if_reached()
		util.rz_strbuf_append(buffer, "invalid_rmode")
	}
}

@(private = "file")
append_operands :: proc "contextless" (buffer: ^util.String_Buffer, list: ^Operands, indentation: int) {
	is_compact := indentation == COMPACT
	inner := COMPACT if is_compact else indentation + INDENTATION_STEP
	if list.rounding != nil {
		// A constant mode stays in the line of the name.
		is_static := list.rounding.kind == .Static
		util.rz_strbuf_append(buffer, " " if is_compact || is_static else "\n")
		append_rounding(buffer, list.rounding, inner)
		if !is_compact && is_static && list.count > 1 {
			util.rz_strbuf_append(buffer, "\n")
		}
	}
	for &operand in list.items[:list.count] {
		append_separator(buffer, indentation)
		switch op in operand.op {
		case ^Pure:
			append_pure(buffer, op, inner)
		case ^Effect:
			append_effect(buffer, op, inner)
		}
	}
}

@(private = "file")
append_pure :: proc "contextless" (buffer: ^util.String_Buffer, op: ^Pure, indentation: int) {
	append_indentation(buffer, indentation)
	if op == nil {
		util.rz_strbuf_append(buffer, "(null)")
		return
	}
	if !pure_is_known(op.code) {
		util.warn_if_reached()
		util.rz_strbuf_appendf(buffer, "(unk_%u)", u32(op.code))
		return
	}
	symbol := pure_names[op.code].symbol
	if op.code == .B0 || op.code == .B1 {
		util.rz_strbuf_append(buffer, symbol)
		return
	}
	util.rz_strbuf_append(buffer, "(")
	util.rz_strbuf_append(buffer, symbol)
	if op.code == .Frequal && indentation != COMPACT {
		for mode in ([2]util.Float_Rounding_Mode{op.op.frequal.x, op.op.frequal.y}) {
			util.rz_strbuf_append(buffer, "\n")
			append_indentation(buffer, indentation + INDENTATION_STEP)
			util.rz_strbuf_append(buffer, rz_il_float_stringify_rmode(mode))
		}
	} else {
		append_pure_arguments(buffer, op, " ")
	}
	list := operands_of_pure(op)
	append_operands(buffer, &list, indentation)
	util.rz_strbuf_append(buffer, " )" if op.code == .Float else ")")
}

// Print nested sequences like (seq a (seq b c)) as (seq a b c).
@(private = "file")
append_flat_sequence :: proc "contextless" (buffer: ^util.String_Buffer, op: ^Effect, indentation: int) {
	for part, i in ([2]^Effect{op.op.seq.x, op.op.seq.y}) {
		if i > 0 {
			append_separator(buffer, indentation)
		}
		if part != nil && part.code == .Seq {
			append_flat_sequence(buffer, part, indentation)
		} else {
			append_effect(buffer, part, indentation)
		}
	}
}

@(private = "file")
append_effect :: proc "contextless" (buffer: ^util.String_Buffer, op: ^Effect, indentation: int) {
	append_indentation(buffer, indentation)
	if op == nil {
		util.rz_strbuf_append(buffer, "nop")
		return
	}
	if !effect_is_known(op.code) {
		util.warn_if_reached()
		util.rz_strbuf_appendf(buffer, "unk_%u", u32(op.code))
		return
	}
	name := effect_names[op.code].code
	if op.code == .Nop || op.code == .Empty {
		util.rz_strbuf_append(buffer, name)
		return
	}
	util.rz_strbuf_append(buffer, "(")
	util.rz_strbuf_append(buffer, name)
	if op.code == .Seq {
		append_separator(buffer, indentation)
		append_flat_sequence(buffer, op, COMPACT if indentation == COMPACT else indentation + INDENTATION_STEP)
	} else {
		append_effect_arguments(buffer, op, " ")
		list := operands_of_effect(op)
		append_operands(buffer, &list, indentation)
	}
	util.rz_strbuf_append(buffer, ")")
}

@(export)
rz_il_op_pure_stringify :: proc "c" (op: ^Pure, buffer: ^util.String_Buffer, pretty: bool) {
	if util.precondition(op != nil && buffer != nil) {
		append_pure(buffer, op, 0 if pretty else COMPACT)
	}
}

@(export)
rz_il_op_effect_stringify :: proc "c" (op: ^Effect, buffer: ^util.String_Buffer, pretty: bool) {
	if util.precondition(op != nil && buffer != nil) {
		append_effect(buffer, op, 0 if pretty else COMPACT)
	}
}
