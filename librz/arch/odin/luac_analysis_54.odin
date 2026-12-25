// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of the instructions of Lua 5.4 and 5.5.
package rz_arch

import types "rz:type/odin"
import util "rz:util/odin"

// The calls of the metamethods from this one on have no comment.
@(private = "file")
METAMETHODS_WITH_COMMENT :: 15

@(private = "file")
set_registers :: proc "contextless" (state: ^Luac_Analysis, type: u32) {
	state.op.type = type
	state.op.dst = luac_register_value(state.analysis, state.a)
	state.op.src[0] = luac_register_value(state.analysis, state.b)
}

@(private = "file")
set_destination :: proc "contextless" (state: ^Luac_Analysis, type: u32) {
	state.op.type = type
	state.op.dst = luac_register_value(state.analysis, state.a)
}

// The text of c, which is the index of a constant if k is set.
@(private = "file")
operand_text :: proc "contextless" (state: ^Luac_Analysis) -> Luac_Piece {
	return state.c if state.k else Luac_Register(state.c)
}

// The value of c, a register or the address of a constant.
@(private = "file")
operand_value :: proc "contextless" (state: ^Luac_Analysis) -> ^Analysis_Value {
	return luac_operand_value(state.analysis, state.address, state.c | (LUAC_CONSTANT_BIT if state.k else 0))
}

@(private = "file")
analyze_arithmetic :: proc "contextless" (state: ^Luac_Analysis) {
	arithmetic := luac_arithmetic[state.mnemonic]
	set_registers(state, arithmetic.type)
	state.op.src[1] = luac_number_value(i64(state.c))
	luac_write(&state.comment, Luac_Register(state.a), " = ", Luac_Register(state.b), arithmetic.symbol)
	if state.mnemonic >= .Addk && state.mnemonic <= .Bxork {
		luac_write(&state.comment, "K[", state.c, "]:number")
	} else {
		luac_write(&state.comment, Luac_Register(state.c))
	}
}

@(private = "file")
analyze_comparison :: proc "contextless" (
	state: ^Luac_Analysis,
	condition: types.Condition,
	value: ^Analysis_Value,
) {
	luac_analyze_skip(state, OP_TYPE_CJMP)
	state.op.cond = condition
	state.op.src[0] = luac_register_value(state.analysis, state.a)
	state.op.src[1] = value
}

// The call of a metamethod after an arithmetic instruction which failed. second is
// the text of the other operand.
@(private = "file")
analyze_metamethod :: proc "contextless" (
	state: ^Luac_Analysis,
	value: ^Analysis_Value,
	second: ..Luac_Piece,
) {
	state.op.type = OP_TYPE_CALL
	target := LUAC_METAMETHODS + u64(state.c) * 4
	state.op.jump = target
	state.op.fail = state.address + 4
	state.op.ptr = i64(target)
	state.op.src[0] = luac_register_value(state.analysis, state.a)
	state.op.src[1] = value
	if state.c < METAMETHODS_WITH_COMMENT {
		name := string(luac_metamethod_name(4, u32(state.c)))
		luac_write(&state.comment, "call metamethod ", name, "(", Luac_Register(state.a), ", ")
		luac_write(&state.comment, ..second)
		luac_write(&state.comment, ")")
	}
}

@(private = "file")
analyze_newtable :: proc "contextless" (state: ^Luac_Analysis) {
	set_destination(state, OP_TYPE_LOAD)
	hash_size: u64 = 1 << u32(state.b - 1) if 0 < state.b && state.b < 32 else 0
	array_size := u64(state.c)
	if state.k {
		// The next instruction has the upper bits.
		array_size += u64(state.next_ax) << luac_layout(state.version, state.mnemonic).c.width
	}
	state.op.val = array_size + hash_size
	luac_write(&state.comment, Luac_Register(state.a), " = {}; array: ", array_size, ", hash: ", hash_size)
	luac_write(&state.comment, " (extra)" if state.k else "")
}

@(private = "file")
analyze_closure :: proc "contextless" (state: ^Luac_Analysis) {
	set_destination(state, OP_TYPE_LOAD)
	child := luac_child_address(state.address, state.bx + 1)
	state.op.ptr = i64(child)
	function := rz_analysis_get_function_at(state.analysis, child)
	if function == nil {
		return
	}
	if function.name != nil {
		luac_write(&state.comment, "instantiate proto ", state.bx + 1, " `", string(function.name))
		luac_write(&state.comment, "` at ", Luac_Address(child))
	} else {
		luac_write(&state.comment, "instantiate proto", state.bx + 1, " at ", Luac_Address(child))
	}
	rz_meta_set(state.analysis, .Data, child, 0, "fcn_ptr")
}

// op has the size, the address and the jump to the next instruction, everything
// else is 0.
luac_analyze_54 :: proc "contextless" (state: ^Luac_Analysis) {
	s_b := state.b - LUAC_BYTE_BIAS
	s_c := state.c - LUAC_BYTE_BIAS
	buffer: Luac_Text = ---
	#partial switch state.mnemonic {
	case .Move:
		set_registers(state, OP_TYPE_MOV)
		luac_write(&state.comment, Luac_Register(state.a), " = ", Luac_Register(state.b))
	case .Unm:
		set_registers(state, OP_TYPE_UNK)
		luac_write(&state.comment, Luac_Register(state.a), " = -", Luac_Register(state.b))
	case .Not:
		set_registers(state, OP_TYPE_NOT)
		luac_write(&state.comment, Luac_Register(state.a), " = not ", Luac_Register(state.b))
	case .Bnot:
		set_registers(state, OP_TYPE_NOT)
		luac_write(&state.comment, Luac_Register(state.a), " = ~", Luac_Register(state.b))
	case .Len:
		set_registers(state, OP_TYPE_LENGTH)
		luac_write(&state.comment, Luac_Register(state.a), " = #", Luac_Register(state.b))
	case .Concat:
		set_destination(state, OP_TYPE_UNK)

	case .Loadi:
		set_destination(state, OP_TYPE_LOAD)
		state.op.src[0] = luac_number_value(i64(state.s_bx))
		state.op.val = u64(i64(state.s_bx))
		luac_write(&state.comment, Luac_Register(state.a), " = ", state.s_bx)
	case .Loadf:
		set_destination(state, OP_TYPE_LOAD)
		state.op.val = u64(i64(state.s_bx))
	case .Loadk:
		set_destination(state, OP_TYPE_LOAD)
		text := luac_constant_text(state.analysis, state.address, state.bx, &buffer)
		luac_write(&state.comment, Luac_Register(state.a), " = ", text)
	case .Loadkx:
		luac_analyze_loadkx(state)
	case .Loadfalse, .Loadnil:
		set_destination(state, OP_TYPE_LOAD)
	case .Lfalseskip:
		set_destination(state, OP_TYPE_LOAD)
		state.op.jump = state.address + 8
		state.op.fail = max(u64)
		luac_write(&state.comment, Luac_Register(state.a), " = false, skip next")
	case .Loadtrue:
		set_destination(state, OP_TYPE_LOAD)
		state.op.val = 1

	case .Getupval:
		set_destination(state, OP_TYPE_LOAD)
		state.op.src[0] = luac_number_value(i64(state.b))
		state.op.ptr = i64(luac_upvalue_address(state.address, state.b))
		luac_write(&state.comment, Luac_Register(state.a), " = upvalue[", state.b, "]")
	case .Setupval:
		state.op.type = OP_TYPE_STORE
		state.op.dst = luac_number_value(i64(state.b))
		state.op.src[0] = luac_register_value(state.analysis, state.a)
		luac_write(&state.comment, "upvalue[", state.b, "] = ", Luac_Register(state.a))
	case .Gettabup:
		set_destination(state, OP_TYPE_LOAD)
		state.op.src[0] = luac_number_value(i64(state.b))
		state.op.ptr = i64(luac_operand_address(state.address, state.c))
		text := luac_constant_text(state.analysis, state.address, state.c, &buffer)
		luac_write(&state.comment, Luac_Register(state.a), " = ", luac_upvalue_name(state.b), "['", text, "']")
	case .Settabup:
		set_destination(state, OP_TYPE_STORE)
		state.op.src[0] = operand_value(state)
		state.op.ptr = i64(luac_operand_address(state.address, state.b))
		text := luac_constant_text(state.analysis, state.address, state.b, &buffer)
		luac_write(&state.comment, luac_upvalue_name(state.a), "['", text, "'] = ", operand_text(state))

	case .Gettable:
		set_registers(state, OP_TYPE_LOAD)
		state.op.src[1] = luac_register_value(state.analysis, state.c)
		luac_write(&state.comment, Luac_Register(state.a), " = ", Luac_Register(state.b), "[", Luac_Register(state.c), "]")
	case .Getvarg:
		set_registers(state, OP_TYPE_LOAD)
		state.op.src[1] = luac_register_value(state.analysis, state.c)
	case .Geti:
		set_registers(state, OP_TYPE_LOAD)
	case .Getfield:
		set_registers(state, OP_TYPE_LOAD)
		text := luac_constant_text(state.analysis, state.address, state.c, &buffer)
		luac_write(&state.comment, Luac_Register(state.a), " = ", Luac_Register(state.b), "['", text, "']")
	case .Settable:
		set_registers(state, OP_TYPE_STORE)
		state.op.src[1] = operand_value(state)
		luac_write(&state.comment, Luac_Register(state.a), "[", Luac_Register(state.b), "] = ", operand_text(state))
	case .Seti:
		set_destination(state, OP_TYPE_STORE)
		state.op.src[0] = operand_value(state)
		state.op.src[1] = luac_number_value(i64(state.b))
		luac_write(&state.comment, Luac_Register(state.a), "[", state.b, "] = ", operand_text(state))
	case .Setfield:
		set_destination(state, OP_TYPE_STORE)
		state.op.src[0] = operand_value(state)
		text := luac_constant_text(state.analysis, state.address, state.b, &buffer)
		luac_write(&state.comment, "table ", Luac_Register(state.a), "['", text, "'] = ", operand_text(state))
	case .Self:
		set_registers(state, OP_TYPE_LOAD)
		state.op.src[1] = operand_value(state)
		state.op.val = luac_constant_address(state.analysis, state.address, state.c) if state.k else max(u64)
		luac_write(&state.comment, Luac_Register(state.a + 1), "=", Luac_Register(state.b), " (self), ")
		luac_write(&state.comment, Luac_Register(state.a), "=", Luac_Register(state.b), "[", operand_text(state), "] self.")
		luac_write(&state.comment, luac_constant_text(state.analysis, state.address, state.c, &buffer), "()")
	case .Newtable:
		analyze_newtable(state)
	case .Setlist:
		set_destination(state, OP_TYPE_STORE)

	case .Addi:
		set_registers(state, OP_TYPE_ADD)
		state.op.src[1] = luac_number_value(i64(state.c))
		luac_write(&state.comment, Luac_Register(state.a), " := ", Luac_Register(state.b), " + (sC=", s_c, ")")
	case .Shri:
		set_registers(state, OP_TYPE_SHR)
		state.op.src[1] = luac_number_value(i64(state.c))
		luac_write(&state.comment, Luac_Register(state.a), " := ", Luac_Register(state.b), " >> (sC=", s_c, ")")
	case .Shli:
		set_registers(state, OP_TYPE_SHL)
		state.op.src[1] = luac_number_value(i64(state.c))
		luac_write(&state.comment, Luac_Register(state.a), " := (sC=", s_c, ") << ", Luac_Register(state.b))
	case .Add, .Sub, .Mul, .Div, .Mod, .Pow, .Idiv ..= .Shr, .Addk ..= .Bxork:
		analyze_arithmetic(state)
	case .Mmbin:
		analyze_metamethod(state, luac_register_value(state.analysis, state.b), Luac_Register(state.b))
	case .Mmbini:
		analyze_metamethod(state, luac_number_value(i64(s_b)), s_b)
		state.op.val = u64(state.c)
	case .Mmbink:
		analyze_metamethod(state, luac_number_value(i64(state.b)), "K[", state.b, "]")
		state.op.val = u64(state.b)

	case .Eq:
		analyze_comparison(state, .Eq, luac_register_value(state.analysis, state.b))
	case .Eqk:
		analyze_comparison(state, .Eq, luac_number_value(i64(state.b)))
	case .Lt:
		analyze_comparison(state, .Lt, luac_register_value(state.analysis, state.b))
	case .Le:
		analyze_comparison(state, .Le, luac_register_value(state.analysis, state.b))
	case .Eqi:
		analyze_comparison(state, .Eq, luac_number_value(i64(s_b)))
	case .Lti:
		analyze_comparison(state, .Lt, luac_number_value(i64(s_b)))
	case .Lei:
		analyze_comparison(state, .Le, luac_number_value(i64(s_b)))
	case .Gti:
		analyze_comparison(state, .Gt, luac_number_value(i64(s_b)))
	case .Gei:
		analyze_comparison(state, .Ge, luac_number_value(i64(s_b)))
	case .Test:
		luac_analyze_skip(state, OP_TYPE_CJMP)
	case .Testset:
		set_registers(state, OP_TYPE_CMOV)
		state.op.jump = state.address + 8
		state.op.fail = state.address + 4

	case .Jmp:
		state.op.type = OP_TYPE_JMP
		state.op.jump = luac_jump_target(state.address, state.ax - LUAC_JUMP_BIAS)
		state.op.fail = state.address + 4
		state.op.eob = true
		luac_write(&state.comment, "jump to ", Luac_Address(state.op.jump))
	case .Forloop:
		state.op.type = OP_TYPE_CJMP
		state.op.jump = luac_jump_target(state.address, -state.bx)
		state.op.fail = state.address + 4
	case .Forprep:
		state.op.type = OP_TYPE_CJMP
		state.op.jump = luac_jump_target(state.address, state.bx + 1)
		state.op.fail = state.address + 4
		luac_write(&state.comment, "to ", Luac_Address(state.op.jump))
	case .Tforprep:
		state.op.type = OP_TYPE_JMP
		state.op.jump = luac_jump_target(state.address, state.bx)
		state.op.val = u64(state.a)
		luac_write(&state.comment, "to ", Luac_Address(state.op.jump))
	case .Tforcall:
		set_destination(state, OP_TYPE_CALL)
		state.op.val = u64(state.c)
	case .Tforloop:
		set_destination(state, OP_TYPE_CJMP)
		state.op.jump = luac_jump_target(state.address, -state.bx)
		luac_write(&state.comment, "to ", Luac_Address(state.op.jump))

	case .Call:
		luac_analyze_call(state)
	case .Closure:
		analyze_closure(state)
	case .Tailcall:
		luac_analyze_return(state, OP_TYPE_TAIL)
		state.op.jump = 0
	case .Return:
		luac_analyze_return(state, OP_TYPE_RET)
		state.op.type2 = 0
		state.comment.length = 0
		if state.b == 0 {
			luac_write(&state.comment, "return all (top of stack)")
		} else {
			luac_write(&state.comment, state.b - 1, " out")
		}
	case .Return0:
		state.op.type = OP_TYPE_RET
		state.op.eob = true
		state.op.stackop = .Inc
		state.op.stackptr = -4
		state.op.jump = max(u64)
		luac_write(&state.comment, "empty return")
	case .Return1:
		state.op.type = OP_TYPE_RET
		state.op.eob = true
		state.op.src[0] = luac_register_value(state.analysis, state.a)
		luac_write(&state.comment, "return ", Luac_Register(state.a))

	case .Vararg:
		set_destination(state, OP_TYPE_LOAD)
		if state.c == 0 {
			luac_write(&state.comment, Luac_Register(state.a), "... = varargs (all)")
		} else {
			luac_write(&state.comment, Luac_Register(state.a), "...", Luac_Register(state.a + state.c - 2), " = varargs")
		}
	case .Varargprep:
		state.op.type = OP_TYPE_NOP
		luac_write(&state.comment, "prepare varargs, ", state.a, " fixed args")
	case .Extraarg:
		state.op.type = OP_TYPE_NOP
		state.op.val = u64(state.ax)
		if state.version == .V54 {
			luac_write(&state.comment, "extension for previous opcode")
		}
	case .Close, .Errnnil:
		state.op.type = OP_TYPE_NOP
	case .Tbc:
		state.op.type = OP_TYPE_UNK
	case:
		util.warn_if_reached()
	}
}
