// SPDX-FileCopyrightText: 2021-2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Writes operations as JSON objects, whose members are the name of the
// operation, its arguments and its operands. (store 0 (var ptr) (bv 8 0x1)) is
//    {
//        "opcode": "store",
//        "mem": 0,
//        "key": {"opcode": "var", "value": "ptr"},
//        "value": {"opcode": "bitv", "bits": "0x1", "len": 8}
//    }
package rz_il

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_il_float_stringify_rmode :: proc(mode: util.Float_Rounding_Mode) -> cstring ---
	rz_il_float_stringify_exception :: proc(exception: util.Float_Exception) -> cstring ---
	rz_il_float_stringify_format :: proc(format: util.Float_Format) -> cstring ---
}

@(private = "file")
write_unknown :: proc "contextless" (json: ^util.Pj, code: u32) {
	util.warn_if_reached()
	name: [32]u8
	util.snprintf(raw_data(&name), len(name), "unk_%u", code)
	util.pj_o(json)
	util.pj_ks(json, "opcode", cstring(raw_data(&name)))
	util.pj_end(json)
}

@(private = "file")
write_operands :: proc "contextless" (json: ^util.Pj, list: ^Operands) {
	if list.rounding != nil {
		util.pj_k(json, "rmode")
		switch list.rounding.kind {
		case .Static:
			util.pj_s(json, rz_il_float_stringify_rmode(list.rounding.value.static_mode))
		case .Dynamic:
			write_pure(json, list.rounding.value.dynamic_mode)
		case:
			util.warn_if_reached()
			util.pj_s(json, "invalid_rmode")
		}
	}
	for &operand in list.items[:list.count] {
		util.pj_k(json, operand.key)
		switch op in operand.op {
		case ^Pure:
			write_pure(json, op)
		case ^Effect:
			write_effect(json, op)
		}
	}
}

@(private = "file")
write_pure :: proc "contextless" (json: ^util.Pj, op: ^Pure) {
	if op == nil {
		util.pj_o(json)
		util.pj_knull(json, "opcode")
		util.pj_end(json)
		return
	}
	if !pure_is_known(op.code) {
		write_unknown(json, u32(op.code))
		return
	}
	args := &op.op
	name := pure_names[op.code].symbol
	#partial switch op.code {
	case .B0, .B1:
		name = "bool"
	case .Bitv:
		name = "bitv"
	case .Fabs:
		name = "fpos"
	}
	util.pj_o(json)
	defer util.pj_end(json)
	util.pj_ks(json, "opcode", name)
	#partial switch op.code {
	case .Var:
		util.pj_ks(json, "value", args.var.name)
	case .Let:
		util.pj_ks(json, "dst", args.let.name)
	case .B0, .B1:
		util.pj_kb(json, "value", op.code == .B1)
	case .Bitv:
		number := util.rz_bv_as_hex_string(args.bitv.value, false)
		util.pj_ks(json, "bits", number)
		util.pj_kn(json, "len", u64(args.bitv.value.len))
		util.free(rawptr(number))
	case .Cast:
		// The only operation with an argument between its operands
		util.pj_k(json, "value")
		write_pure(json, args.cast_.value)
		util.pj_kn(json, "length", u64(args.cast_.length))
		util.pj_k(json, "fill")
		write_pure(json, args.cast_.fill)
		return
	case .Float:
		util.pj_kn(json, "format", u64(u32(args.float.format)))
	case .Fcast_Int, .Fcast_Sint:
		util.pj_kn(json, "length", u64(args.fcast_int.length))
	case .Fcast_Float, .Fcast_Sfloat:
		util.pj_ks(json, "format", rz_il_float_stringify_format(args.fcast_float.format))
	case .Fconvert:
		util.pj_ks(json, "format", rz_il_float_stringify_format(args.fconvert.format))
	case .Frequal:
		util.pj_ks(json, "rmode_x", rz_il_float_stringify_rmode(args.frequal.x))
		util.pj_ks(json, "rmode_y", rz_il_float_stringify_rmode(args.frequal.y))
	case .Fexcept:
		util.pj_ks(json, "exception", rz_il_float_stringify_exception(args.fexcept.exception))
	case .Load:
		util.pj_kn(json, "mem", u64(args.load.memory))
	case .Loadw:
		util.pj_kn(json, "mem", u64(args.loadw.memory))
	}
	list := operands_of_pure(op)
	write_operands(json, &list)
	if op.code == .Loadw {
		util.pj_kn(json, "bits", u64(args.loadw.n_bits))
	}
}

@(private = "file")
write_effect :: proc "contextless" (json: ^util.Pj, op: ^Effect) {
	if op != nil && !effect_is_known(op.code) {
		write_unknown(json, u32(op.code))
		return
	}
	util.pj_o(json)
	defer util.pj_end(json)
	if op == nil {
		util.pj_ks(json, "opcode", "nop")
		return
	}
	// A block is the only operation without a name.
	if op.code != .Blk {
		util.pj_ks(json, "opcode", effect_names[op.code].code)
	}
	#partial switch op.code {
	case .Store, .Storew:
		util.pj_kn(json, "mem", u64(op.op.store.memory))
	case .Set:
		util.pj_ks(json, "dst", op.op.set.name)
	case .Goto:
		util.pj_ks(json, "label", op.op.goto_.label)
	case .Blk:
		util.pj_ks(json, "label", op.op.blk.label)
	}
	list := operands_of_effect(op)
	write_operands(json, &list)
}

@(export)
rz_il_op_pure_json :: proc "c" (op: ^Pure, json: ^util.Pj) {
	if util.precondition(op != nil && json != nil) {
		write_pure(json, op)
	}
}

@(export)
rz_il_op_effect_json :: proc "c" (op: ^Effect, json: ^util.Pj) {
	if util.precondition(op != nil && json != nil) {
		write_effect(json, op)
	}
}
