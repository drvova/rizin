// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-FileCopyrightText: 2026 Arya-1-HR
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis plugin for compiled Lua code, and what the analysis of all
// versions has in common. Each function (prototype) is loaded at its own multiple
// of LUAC_PROTO_SIZE.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// One instruction during its analysis.
Luac_Analysis :: struct {
	analysis:          ^Analysis,
	op:                ^Analysis_Op,
	address:           u64,
	version:           Luac_Version,
	using instruction: Luac_Instruction,
	// The field ax of the next instruction, if there is one.
	next_ax:           i32,
	has_next:          bool,
	// Becomes the comment at the address, if it is not empty.
	comment:           Luac_Text,
}

@(rodata, private = "file")
metamethods := [?]cstring {
	"__index",
	"__newindex",
	"__gc",
	"__mode",
	"__len",
	"__eq",
	"__add",
	"__sub",
	"__mul",
	"__mod",
	"__pow",
	"__div",
	"__idiv",
	"__band",
	"__bor",
	"__bxor",
	"__shl",
	"__shr",
	"__unm",
	"__bnot",
	"__lt",
	"__le",
	"__concat",
	"__call",
	"__close",
}

// Returns nil if index is too large or if there is no such version.
luac_metamethod_name :: proc "contextless" (minor: u8, index: u32) -> cstring {
	if minor > 5 {
		util.warn_if_reached()
		return nil
	}
	return metamethods[index] if index < len(metamethods) else nil
}

Luac_Arithmetic :: struct {
	type:   u32,
	symbol: string,
}

// The ones with an operand in the instruction (addi and so on) are not here.
@(rodata)
luac_arithmetic := #partial [Luac_Mnemonic]Luac_Arithmetic {
	.Add   = {OP_TYPE_ADD, " + "},
	.Sub   = {OP_TYPE_SUB, " - "},
	.Mul   = {OP_TYPE_MUL, " * "},
	.Div   = {OP_TYPE_DIV, " / "},
	.Mod   = {OP_TYPE_MOD, " MOD "},
	.Pow   = {OP_TYPE_MUL, " ^ "},
	.Idiv  = {OP_TYPE_DIV, " // "},
	.Band  = {OP_TYPE_AND, " & "},
	.Bor   = {OP_TYPE_OR, " | "},
	.Bxor  = {OP_TYPE_XOR, " ~ "},
	.Shl   = {OP_TYPE_SHL, " << "},
	.Shr   = {OP_TYPE_SHR, " >> "},
	.Addk  = {OP_TYPE_ADD, " + "},
	.Subk  = {OP_TYPE_SUB, " - "},
	.Mulk  = {OP_TYPE_MUL, " * "},
	.Divk  = {OP_TYPE_DIV, " / "},
	.Modk  = {OP_TYPE_MOD, " MOD "},
	.Powk  = {OP_TYPE_MUL, " ^ "},
	.Idivk = {OP_TYPE_DIV, " // "},
	.Bandk = {OP_TYPE_AND, " & "},
	.Bork  = {OP_TYPE_OR, " | "},
	.Bxork = {OP_TYPE_XOR, " ~ "},
}

@(private = "file")
proto_base :: proc "contextless" (address: u64) -> u64 {
	return address &~ (binary.LUAC_PROTO_SIZE - 1)
}

// The address of the inner function with the given number.
luac_child_address :: proc "contextless" (address: u64, number: i32) -> u64 {
	return proto_base(address) + u64(i64(number)) * binary.LUAC_PROTO_SIZE
}

luac_upvalue_address :: proc "contextless" (address: u64, index: i32) -> u64 {
	return proto_base(address) + binary.LUAC_UPVALUE_OFFSET + u64(index) * 2
}

// The address of a constant as an operand, which has 32 bytes for each one.
luac_operand_address :: proc "contextless" (address: u64, index: i32) -> u64 {
	return proto_base(address) + binary.LUAC_CONST_OFFSET + (u64(index) + 1) * 32
}

luac_register_value :: proc "contextless" (analysis: ^Analysis, number: i32) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	name: Luac_Text = ---
	name.length = 0
	luac_write(&name, Luac_Register(u8(number)))
	value.reg = regs.rz_reg_get(analysis.reg, luac_cstring(&name), c.int(regs.Register_Type.Gpr))
	return value
}

luac_number_value :: proc "contextless" (number: i64) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value != nil {
		value.imm = number
	}
	return value
}

// The value of an operand of 5.0 to 5.3, a register or the address of a constant.
luac_operand_value :: proc "contextless" (analysis: ^Analysis, address: u64, operand: i32) -> ^Analysis_Value {
	if operand & LUAC_CONSTANT_BIT == 0 {
		return luac_register_value(analysis, operand)
	}
	value := luac_number_value(i64(luac_operand_address(address, operand &~ LUAC_CONSTANT_BIT)))
	if value != nil {
		value.memref = 1
	}
	return value
}

@(private = "file")
element :: proc "contextless" (vector: ^util.Pointer_Vector, index: u64) -> rawptr {
	elements := util.pointers(vector)
	return elements[index] if index < u64(len(elements)) else nil
}

// Returns nil if the current file is not a compiled Lua file, or has no constant
// with this index in the function at address.
@(private = "file")
find_constant :: proc "contextless" (analysis: ^Analysis, address: u64, index: i32) -> ^binary.Lua_Const_Entry {
	bind := &analysis.binb
	if bind.get_bin_object == nil {
		return nil
	}
	object := bind.get_bin_object(bind.bin)
	// Another file may be selected while its bytes are shown as Lua code.
	if object == nil || object.info == nil || object.info.rclass != "luac" || object.bin_obj == nil {
		return nil
	}
	info := (^binary.Luac_Bin_Info)(object.bin_obj)
	proto := (^binary.Lua_Proto)(element(info.protos_vec, address / binary.LUAC_PROTO_SIZE))
	if proto == nil || proto.const_entries == nil {
		return nil
	}
	entry := (^binary.Lua_Const_Entry)(element(proto.const_entries, u64(u32(index))))
	when BUILD_DEBUG {
		if entry == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"const_entrie is null, addr: 0x%llx, index: %d\n",
				address,
				index,
			)
		}
	}
	return entry
}

// Returns the text of a constant, which is in buffer or in the file. It is empty
// if there is no such constant, and for the types without a text.
luac_constant_text :: proc "contextless" (
	analysis: ^Analysis,
	address: u64,
	index: i32,
	buffer: ^Luac_Text,
) -> string {
	entry := find_constant(analysis, address, index)
	if entry == nil {
		return ""
	}
	switch entry.tag {
	case binary.LUA_VNUMINT:
		buffer.length = 0
		luac_write(buffer, (^i64)(entry.data)^)
		return string(buffer.bytes[:buffer.length])
	case binary.LUA_VNUMFLT:
		util.snprintf(&buffer.bytes[0], len(buffer.bytes), "%f", (^f64)(entry.data)^)
		return string(cstring(&buffer.bytes[0]))
	case binary.LUA_VSHRSTR:
		text := string(cstring(entry.data))
		return text[:min(len(text), len(buffer.bytes) - 1)]
	case binary.LUA_VFALSE, binary.LUA_VTRUE:
		// Until 5.3 both values have the first tag.
		return "true" if (^u8)(entry.data)^ != 0 else "false"
	}
	return ""
}

// The address where the constant is in the file, or max(u64).
luac_constant_address :: proc "contextless" (analysis: ^Analysis, address: u64, index: i32) -> u64 {
	entry := find_constant(analysis, address, index)
	return entry.voffset + 2 if entry != nil else max(u64)
}

// Upvalue 0 is the table of the global variables in most functions.
luac_upvalue_name :: proc "contextless" (index: i32) -> Luac_Piece {
	return "_ENV" if index == 0 else Luac_Register(index)
}

// call: the results replace the function and its arguments. A count of 0 stands for
// all values up to the top of the stack.
luac_analyze_call :: proc "contextless" (state: ^Luac_Analysis) {
	target := u64(state.c) * binary.LUAC_PROTO_SIZE
	state.op.type = OP_TYPE_CALL
	state.op.ptr = i64(target)
	state.op.jump = target
	state.op.fail = state.address + 4
	rz_analysis_xrefs_set(state.analysis, state.address, target, .Call)
	arguments := max(state.b - 1, 0)
	results := max(state.c - 1, 0)
	state.op.val = u64(arguments)
	state.op.stackop = .Set
	state.op.stackptr = i64(results - arguments)
	luac_write(
		&state.comment,
		arguments if state.b > 0 else "varargs",
		" in ",
		results if state.c > 0 else "all",
		" out",
	)
	state.op.dst = luac_register_value(state.analysis, state.a)
	state.op.src[0] = luac_register_value(state.analysis, state.a)
}

luac_analyze_return :: proc "contextless" (state: ^Luac_Analysis, type: u32) {
	state.op.type = type
	state.op.type2 = OP_TYPE_RET
	state.op.eob = true
	state.op.stackop = .Inc
	state.op.stackptr = -4
	state.op.src[0] = luac_register_value(state.analysis, state.a)
	if state.b > 0 {
		luac_write(&state.comment, "return ", Luac_Register(state.a), "(args: ", state.b - 1, ")")
	} else {
		luac_write(&state.comment, "return ", Luac_Register(state.a), "(all varargs)")
	}
}

// loadkx: the next instruction has the index of the constant.
luac_analyze_loadkx :: proc "contextless" (state: ^Luac_Analysis) {
	state.op.type = OP_TYPE_LOAD
	state.op.dst = luac_register_value(state.analysis, state.a)
	if !state.has_next {
		return
	}
	state.op.size = 8
	state.op.ptr = i64(luac_operand_address(state.address, state.next_ax))
	luac_write(&state.comment, Luac_Register(state.a), " = constants[", state.next_ax, "]")
}

// The instruction may skip the next one.
luac_analyze_skip :: proc "contextless" (state: ^Luac_Analysis, type: u32) {
	state.op.type = type
	state.op.jump = state.address + 8
	state.op.fail = state.address + 4
}

// The distance is a number of instructions from the next one.
luac_jump_target :: proc "contextless" (address: u64, distance: i32) -> u64 {
	return address + 4 + u64(i64(distance) * 4)
}

@(private = "file")
analyze_official :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	version: Luac_Version,
	data: []u8,
) {
	op^ = {}
	op.size = 4
	op.addr = address

	state: Luac_Analysis = ---
	state.analysis = analysis
	state.op = op
	state.address = address
	state.version = version
	state.instruction = luac_decode(version, luac_read_word(raw_data(data)))
	state.has_next = len(data) >= 8
	state.next_ax = 0
	state.comment.length = 0
	if state.has_next {
		state.next_ax = luac_field(luac_read_word(raw_data(data[4:])), luac_layout(version, .Invalid).ax)
	}

	if state.mnemonic == .Invalid {
		op.family = .Unknown
		op.type = OP_TYPE_ILL
		op.nopcode = 1
		op.cycles = 1
		op.eob = true
		return
	}
	op.jump = address + 4
	if version < .V54 {
		luac_analyze_50(&state)
	} else {
		luac_analyze_54(&state)
	}
	if state.comment.length > 0 {
		rz_meta_set(analysis, .Comment, address, 4, luac_cstring(&state.comment))
	}
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	if analysis.cpu == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot get lua version\n")
		return 0
	}
	if op == nil || length < 4 {
		return 0
	}
	if util.rz_str_startswith(analysis.cpu, "luajit") {
		luajit_analyze(op, address, luajit_read_word(data, analysis.big_endian != 0))
		return op.size
	}
	formats := [?]cstring{"LuaConstant", "LuaUpvalue", "LuaLocalVar"}
	for name in formats {
		if types.rz_type_db_format_get(analysis.typedb, name) == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "%s format not found.\n", name)
			return 0
		}
	}
	version, is_known := luac_version_of_cpu(analysis.cpu)
	if !is_known {
		op^ = {}
		op.size = 4
		op.addr = address
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find a suitable lua version to handle lua analysis.\n",
		)
		return 0
	}
	analyze_official(analysis, op, address, version, data[:length])
	return op.size
}

@(private = "file")
reg_profile :: proc "c" (_: ^Analysis) -> cstring {
	REGISTERS :: 0x20000
	profile := util.rz_strbuf_new("")
	util.rz_strbuf_appendf(profile, "gpr pc .32 %d 0\n", c.int(REGISTERS))
	util.rz_strbuf_appendf(profile, "gpr sp .32 %d 0\n", c.int(REGISTERS + 4))
	for number in c.int(0) ..< 256 {
		util.rz_strbuf_appendf(profile, "gpr r%d .32 %d 0\n", number, REGISTERS + 8 + number * 4)
	}
	util.rz_strbuf_append(profile, "=PC pc\n=SP sp\n=A0 r0\n=A1 r1\n=A2 r2\n=A3 r3")
	return cstring(util.rz_strbuf_drain(profile))
}

@(private = "file")
archinfo :: proc "c" (_: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size:
		return 4
	case .Can_Use_Pointers:
		return 0
	}
	return -1
}

@(export)
rz_analysis_plugin_luac: Analysis_Plugin = {
	name            = "luac",
	desc            = "Lua bytecode analysis plugin",
	license         = "LGPL3",
	arch            = "luac",
	bits            = 32,
	get_reg_profile = reg_profile,
	op              = analyze,
	archinfo        = archinfo,
}
