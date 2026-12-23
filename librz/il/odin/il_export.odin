// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2026 Ehab-24 <ehabs1775@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The names, arguments and operands of all operations, which the exports as
// text, JSON and graph have in common.
package rz_il

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_il_float_stringify_rmode :: proc(mode: util.Float_Rounding_Mode) -> cstring ---
	rz_il_float_stringify_exception :: proc(exception: util.Float_Exception) -> cstring ---
	rz_il_float_stringify_format :: proc(format: util.Float_Format) -> cstring ---
}

Pure_Names :: struct {
	code:   cstring,
	// Name in s-expressions and JSON
	symbol: cstring,
	graph:  cstring,
	// Name in Unicode expressions, empty if the operation has none.
	glyph:  cstring,
}

@(rodata)
pure_names := [Pure_Code]Pure_Names {
	.Var          = {"var", "var", "var", ""},
	.Ite          = {"ite", "ite", "ite", "↠"},
	.Let          = {"let", "let", "let", "="},
	.B0           = {"b0", "false", "false", "⊥"},
	.B1           = {"b1", "true", "true", "⊤"},
	.Inv          = {"inv", "!", "inv", "¬"},
	.And          = {"and", "&&", "and", "∧"},
	.Or           = {"or", "||", "or", "∨"},
	.Xor          = {"xor", "^^", "xor", "⊻"},
	.Bitv         = {"bitv", "bv", "bv", ""},
	.Msb          = {"msb", "msb", "msb", "↑"},
	.Lsb          = {"lsb", "lsb", "lsb", "↓"},
	.Is_Zero      = {"is_zero", "is_zero", "is_zero", "≡ 0"},
	.Neg          = {"neg", "~-", "neg", "−"},
	.Lognot       = {"lognot", "~", "not", "~"},
	.Add          = {"add", "+", "add", "+"},
	.Sub          = {"sub", "-", "sub", "-"},
	.Mul          = {"mul", "*", "mul", "*"},
	.Div          = {"div", "div", "div", "/"},
	.Sdiv         = {"sdiv", "sdiv", "sdiv", "/⁺"},
	.Mod          = {"mod", "mod", "mod", "%"},
	.Smod         = {"smod", "smod", "smod", "%⁺"},
	.Logand       = {"logand", "&", "and", "&"},
	.Logor        = {"logor", "|", "or", "|"},
	.Logxor       = {"logxor", "^", "xor", "⊕"},
	.Shiftr       = {"shiftr", ">>", "shift right", "≫"},
	.Shiftl       = {"shiftl", "<<", "shift left", "≪"},
	.Eq           = {"eq", "==", "eq", "≡"},
	.Sle          = {"sle", "sle", "sle", "≦⁺"},
	.Ule          = {"ule", "ule", "ule", "≦"},
	.Cast         = {"cast", "cast", "cast", "≈"},
	.Append       = {"append", "append", "append", "⊚"},
	.Float        = {"float", "float", "float", ""},
	.Fbits        = {"fbits", "fbits", "fbits", "ꜰʙ "},
	.Is_Finite    = {"is_finite", "is_finite", "is_finite", "≢ ∞"},
	.Is_Nan       = {"is_nan", "is_nan", "is_nan", "≡ ɴаɴ"},
	.Is_Inf       = {"is_inf", "is_inf", "is_inf", "≡ ∞"},
	.Is_Fzero     = {"is_fzero", "is_fzero", "is_fzero", "≡ 0"},
	.Is_Fneg      = {"is_fneg", "is_fneg", "is_fneg", "< 0"},
	.Is_Fpos      = {"is_fpos", "is_fpos", "is_fpos", "> 0"},
	.Fneg         = {"fneg", "fneg", "fneg", "−"},
	.Fabs         = {"fabs", "fabs", "fpos", "|"},
	.Fcast_Int    = {"fcast_int", "fcast_int", "fcast_int", "ꜰ≈ɪ"},
	.Fcast_Sint   = {"fcast_sint", "fcast_sint", "fcast_sint", "ꜰ≈ɪ⁺"},
	.Fcast_Float  = {"fcast_float", "fcast_float", "fcast_float", "ꜰ≈ꜰ"},
	.Fcast_Sfloat = {"fcast_sfloat", "fcast_sfloat", "fcast_sfloat", "ꜰ≈ꜰ⁺"},
	.Fconvert     = {"fconvert", "fconvert", "fconvert", "≅"},
	.Frequal      = {"frequal", "frequal", "frequal", "≡"},
	.Fsucc        = {"fsucc", "fsucc", "fsucc", "⌊"},
	.Fpred        = {"fpred", "fpred", "fpred", "⌋"},
	.Forder       = {"forder", "<.", "<.", "≷"},
	.Fround       = {"fround", "fround", "fround:", "⭂"},
	.Fsqrt        = {"fsqrt", "fsqrt", "fsqrt", "²√"},
	.Frsqrt       = {"frsqrt", "frsqrt", "frsqrt", "¹/√"},
	.Fadd         = {"fadd", "+.", "fadd", "+"},
	.Fsub         = {"fsub", "-.", "fsub", "-"},
	.Fmul         = {"fmul", "*.", "fmul", "*"},
	.Fdiv         = {"fdiv", "/.", "fdiv", "/"},
	.Fmod         = {"fmod", "%.", "fmod", "%"},
	.Fhypot       = {"fhypot", "hypot", "hypot", "∠"},
	.Fpow         = {"fpow", "pow", "pow", "˰"},
	.Fmad         = {"fmad", "fmad", "fmad", ""},
	.Frootn       = {"frootn", "frootn", "frootn", "ⁿ√"},
	.Fpown        = {"fpown", "fpown", "fpown", "˰ⁿ"},
	.Fcompound    = {"fcompound", "fcompound", "fcompound", "∪"},
	.Fexcept      = {"fexcept", "fexcept", "fexcept", "ᴇ"},
	.Load         = {"load", "load", "load", "ʟᴅ"},
	.Loadw        = {"loadw", "loadw", "loadw", "ʟᴅ"},
}

Effect_Names :: struct {
	// Used everywhere except in Unicode expressions.
	code:  cstring,
	glyph: cstring,
}

@(rodata)
effect_names := [Effect_Code]Effect_Names {
	.Store  = {"store", "ꜱᴛ"},
	.Storew = {"storew", "ꜱᴛ"},
	.Empty  = {"empty", "{}"},
	.Nop    = {"nop", "ɴᴏᴘ"},
	.Set    = {"set", "←"},
	.Jmp    = {"jmp", "↷ "},
	.Goto   = {"goto", "@ "},
	.Seq    = {"seq", ""},
	.Blk    = {"blk", ""},
	.Repeat = {"repeat", "⟳"},
	.Branch = {"branch", "⅄"},
}

pure_is_known :: #force_inline proc "contextless" (code: Pure_Code) -> bool {
	return u32(code) < len(Pure_Code)
}

effect_is_known :: #force_inline proc "contextless" (code: Effect_Code) -> bool {
	return u32(code) < len(Effect_Code)
}

// Returns a constant string.
@(export)
rz_il_op_pure_code_stringify :: proc "c" (code: Pure_Code) -> cstring {
	return pure_names[code].code if pure_is_known(code) else "invalid"
}

// Returns a constant string.
@(export)
rz_il_op_effect_code_stringify :: proc "c" (code: Effect_Code) -> cstring {
	return effect_names[code].code if effect_is_known(code) else "invalid"
}

Operand :: struct {
	// Key in JSON objects
	key: cstring,
	// Always has a type, but the pointer in it can be nil.
	op:  union {
		^Pure,
		^Effect,
	},
}

Operands :: struct {
	// nil if the operation has no rounding mode.
	rounding: ^Rounding,
	count:    int,
	items:    [3]Operand,
}

@(private = "file")
operands :: #force_inline proc "contextless" (
	rounding: ^Rounding,
	first: Operand,
	second: Operand = {},
	third: Operand = {},
) -> Operands {
	count := 3 if third.key != nil else 2 if second.key != nil else 1
	return {rounding, count, {first, second, third}}
}

// The operands in the order of the s-expressions and graphs. A known code is
// required.
operands_of_pure :: proc "contextless" (op: ^Pure) -> Operands {
	args := &op.op
	switch op.code {
	case .Var, .B0, .B1, .Bitv, .Frequal:
		return {}
	case .Ite:
		return operands(nil, {"condition", args.ite.condition}, {"x", args.ite.x}, {"y", args.ite.y})
	case .Let:
		return operands(nil, {"exp", args.let.value}, {"body", args.let.body})
	case .Inv:
		return operands(nil, {"x", args.unop.x})
	case .Msb, .Lsb, .Is_Zero, .Neg, .Lognot:
		return operands(nil, {"bv", args.unop.x})
	case .Fbits, .Is_Finite, .Is_Nan, .Is_Inf, .Is_Fzero, .Is_Fneg, .Is_Fpos, .Fneg, .Fabs, .Fsucc, .Fpred:
		return operands(nil, {"f", args.unop.x})
	case .And, .Or, .Xor, .Add, .Sub, .Mul, .Div, .Sdiv, .Mod, .Smod, .Logand, .Logor, .Logxor, .Eq, .Sle, .Ule, .Forder:
		return operands(nil, {"x", args.binop.x}, {"y", args.binop.y})
	case .Shiftr, .Shiftl:
		return operands(nil, {"x", args.shift.x}, {"y", args.shift.y}, {"fill_bit", args.shift.fill_bit})
	case .Cast:
		return operands(nil, {"fill", args.cast_.fill}, {"value", args.cast_.value})
	case .Append:
		return operands(nil, {"high", args.append.high}, {"low", args.append.low})
	case .Float:
		return operands(nil, {"bv", args.float.bits})
	case .Fcast_Int, .Fcast_Sint:
		return operands(&args.fcast_int.rounding, {"value", args.fcast_int.x})
	case .Fcast_Float, .Fcast_Sfloat:
		return operands(&args.fcast_float.rounding, {"value", args.fcast_float.bits})
	case .Fconvert:
		return operands(&args.fconvert.rounding, {"value", args.fconvert.x})
	case .Fround:
		return operands(&args.unop_rounded.rounding, {"value", args.unop_rounded.x})
	case .Fsqrt, .Frsqrt:
		return operands(&args.unop_rounded.rounding, {"f", args.unop_rounded.x})
	case .Fadd, .Fsub, .Fmul, .Fdiv, .Fmod, .Fhypot, .Fpow:
		return operands(&args.binop_rounded.rounding, {"x", args.binop_rounded.x}, {"y", args.binop_rounded.y})
	case .Fmad:
		return operands(&args.fmad.rounding, {"x", args.fmad.x}, {"y", args.fmad.y}, {"z", args.fmad.z})
	case .Frootn, .Fpown, .Fcompound:
		return operands(&args.hybrid.rounding, {"f", args.hybrid.x}, {"n", args.hybrid.n})
	case .Fexcept:
		return operands(nil, {"x", args.fexcept.x})
	case .Load:
		return operands(nil, {"key", args.load.key})
	case .Loadw:
		return operands(nil, {"key", args.loadw.key})
	}
	return {}
}

// Same as operands_of_pure() for effects.
operands_of_effect :: proc "contextless" (op: ^Effect) -> Operands {
	args := &op.op
	switch op.code {
	case .Empty, .Nop, .Goto:
		return {}
	case .Store, .Storew:
		return operands(nil, {"key", args.store.key}, {"value", args.store.value})
	case .Set:
		return operands(nil, {"src", args.set.x})
	case .Jmp:
		return operands(nil, {"dst", args.jmp.destination})
	case .Seq:
		return operands(nil, {"x", args.seq.x}, {"y", args.seq.y})
	case .Blk:
		return operands(nil, {"data", args.blk.data_effect}, {"ctrl", args.blk.control_effect})
	case .Repeat:
		return operands(nil, {"condition", args.repeat.condition}, {"data_eff", args.repeat.data_effect})
	case .Branch:
		return operands(
			nil,
			{"condition", args.branch.condition},
			{"true_eff", args.branch.true_effect},
			{"false_eff", args.branch.false_effect},
		)
	}
	return {}
}

// The C version formats strings with "%s", which prints nil like this.
text_or_null :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else "(null)"
}

// Append the arguments which are no operations: prefix and then the names and
// numbers separated by spaces, or nothing if there are none.
append_pure_arguments :: proc "contextless" (buffer: ^util.String_Buffer, op: ^Pure, prefix: cstring) {
	args := &op.op
	text: cstring
	#partial switch op.code {
	case .Var:
		text = text_or_null(args.var.name)
	case .Let:
		text = text_or_null(args.let.name)
	case .Bitv:
		number := util.rz_bv_as_hex_string(args.bitv.value, false)
		util.rz_strbuf_appendf(buffer, "%s%u %s", prefix, args.bitv.value.len, number)
		util.free(rawptr(number))
	case .Cast:
		util.rz_strbuf_appendf(buffer, "%s%u", prefix, args.cast_.length)
	case .Float:
		util.rz_strbuf_appendf(buffer, "%s%d", prefix, i32(args.float.format))
	case .Fcast_Int, .Fcast_Sint:
		util.rz_strbuf_appendf(buffer, "%s%u", prefix, args.fcast_int.length)
	case .Fcast_Float, .Fcast_Sfloat:
		text = rz_il_float_stringify_format(args.fcast_float.format)
	case .Fconvert:
		text = rz_il_float_stringify_format(args.fconvert.format)
	case .Frequal:
		x := rz_il_float_stringify_rmode(args.frequal.x)
		y := rz_il_float_stringify_rmode(args.frequal.y)
		util.rz_strbuf_appendf(buffer, "%s%s %s", prefix, x, y)
	case .Fexcept:
		text = rz_il_float_stringify_exception(args.fexcept.exception)
	case .Load:
		util.rz_strbuf_appendf(buffer, "%s%u", prefix, args.load.memory)
	case .Loadw:
		util.rz_strbuf_appendf(buffer, "%s%u %u", prefix, args.loadw.memory, args.loadw.n_bits)
	}
	if text != nil {
		util.rz_strbuf_append(buffer, prefix)
		util.rz_strbuf_append(buffer, text)
	}
}

// Same as append_pure_arguments() for effects.
append_effect_arguments :: proc "contextless" (buffer: ^util.String_Buffer, op: ^Effect, prefix: cstring) {
	text: cstring
	#partial switch op.code {
	case .Store, .Storew:
		util.rz_strbuf_appendf(buffer, "%s%u", prefix, op.op.store.memory)
	case .Set:
		text = text_or_null(op.op.set.name)
	case .Goto:
		text = text_or_null(op.op.goto_.label)
	case .Blk:
		text = text_or_null(op.op.blk.label)
	}
	if text != nil {
		util.rz_strbuf_append(buffer, prefix)
		util.rz_strbuf_append(buffer, text)
	}
}
