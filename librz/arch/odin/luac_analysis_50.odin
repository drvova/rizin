// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of the instructions of Lua 5.0 to 5.3.
package rz_arch

import util "rz:util/odin"

// The first index of a constant in b and c of 5.0, smaller values are registers.
@(private = "file")
FIRST_CONSTANT_50 :: 250

@(private = "file")
index_text :: proc "contextless" (operand: i32) -> Luac_Piece {
	if operand & LUAC_CONSTANT_BIT != 0 {
		return luac_constant_index(operand)
	}
	return Luac_Register(operand)
}

@(private = "file")
operand_text :: proc "contextless" (state: ^Luac_Analysis, operand: i32, buffer: ^Luac_Text) -> Luac_Piece {
	if operand & LUAC_CONSTANT_BIT != 0 {
		return luac_constant_text(state.analysis, state.address, operand &~ LUAC_CONSTANT_BIT, buffer)
	}
	return Luac_Register(operand)
}

@(private = "file")
analyze_arithmetic :: proc "contextless" (state: ^Luac_Analysis) {
	arithmetic := luac_arithmetic[state.mnemonic]
	state.op.type = arithmetic.type
	state.op.dst = luac_register_value(state.analysis, state.a)
	state.op.src[0] = luac_operand_value(state.analysis, state.address, state.b)
	state.op.src[1] = luac_operand_value(state.analysis, state.address, state.c)
	assignment := " := " if state.version == .V53 && .Idiv <= state.mnemonic && state.mnemonic <= .Shr else " = "
	luac_write(&state.comment, Luac_Register(state.a), assignment)
	luac_write(&state.comment, index_text(state.b), arithmetic.symbol, index_text(state.c))
}

@(private = "file")
analyze_closure :: proc "contextless" (state: ^Luac_Analysis) {
	state.op.type = OP_TYPE_LOAD
	state.op.dst = luac_register_value(state.analysis, state.a)
	child := luac_child_address(state.address, state.bx + 1)
	rz_meta_set(state.analysis, .Data, child, 0, "fcn_ptr")
	function := rz_analysis_get_function_at(state.analysis, child)
	if function == nil || function.name == nil {
		luac_write(&state.comment, "instantiate proto", state.bx + 1, " at ", Luac_Address(child))
	} else {
		luac_write(&state.comment, "instantiate proto ", state.bx + 1, " `", string(function.name))
		luac_write(&state.comment, "` at ", Luac_Address(child))
	}
}

@(private = "file")
analyze_self :: proc "contextless" (state: ^Luac_Analysis) {
	state.op.type = OP_TYPE_LOAD
	state.op.dst = luac_register_value(state.analysis, state.a)
	state.op.src[0] = luac_register_value(state.analysis, state.b)
	state.op.src[1] = luac_operand_value(state.analysis, state.address, state.c)
	state.op.val = max(u64)
	buffer: Luac_Text = ---
	name: Luac_Piece
	if state.version == .V50 {
		index := state.c - FIRST_CONSTANT_50
		name = luac_constant_text(state.analysis, state.address, index, &buffer)
		if index >= 0 {
			state.op.val = luac_constant_address(state.analysis, state.address, index)
		}
	} else {
		name = operand_text(state, state.c, &buffer)
		if state.c & LUAC_CONSTANT_BIT != 0 {
			state.op.val = luac_constant_address(state.analysis, state.address, state.c &~ LUAC_CONSTANT_BIT)
		}
	}
	luac_write(&state.comment, Luac_Register(state.a + 1), "=", Luac_Register(state.b), " (self), ")
	luac_write(&state.comment, Luac_Register(state.a), "=", Luac_Register(state.b), "[", name, "] self.", name, "()")
}

// The jump to the distance in bx, or to the next instruction.
@(private = "file")
analyze_loop :: proc "contextless" (state: ^Luac_Analysis) {
	state.op.type = OP_TYPE_CJMP
	state.op.dst = luac_register_value(state.analysis, state.a)
	state.op.jump = luac_jump_target(state.address, state.s_bx)
	state.op.fail = state.address + 4
	if state.mnemonic != .Forprep || state.version >= .V52 {
		luac_write(&state.comment, "to ", Luac_Address(state.op.jump))
	}
}

// op has the size, the address and the jump to the next instruction, everything
// else is 0.
luac_analyze_50 :: proc "contextless" (state: ^Luac_Analysis) {
	first, second: Luac_Text = ---, ---
	#partial switch state.mnemonic {
	case .Move:
		state.op.type = OP_TYPE_MOV
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_register_value(state.analysis, state.b)
		luac_write(&state.comment, Luac_Register(state.a), " = ", Luac_Register(state.b))
	case .Getupval:
		state.op.type = OP_TYPE_LOAD
		state.op.ptr = i64(luac_upvalue_address(state.address, state.b))
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_number_value(i64(state.b))
		luac_write(&state.comment, Luac_Register(state.a), " = upvalue[", state.b, "]")
	case .Setupval:
		state.op.type = OP_TYPE_STORE
		state.op.dst = luac_number_value(i64(state.b))
		state.op.src[0] = luac_register_value(state.analysis, state.a)
		luac_write(&state.comment, "upvalue[", state.b, "] = ", Luac_Register(state.a))
	case .Unm:
		state.op.type = OP_TYPE_UNK
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_register_value(state.analysis, state.b)
		luac_write(&state.comment, Luac_Register(state.a), " = -", Luac_Register(state.b))
	case .Not:
		state.op.type = OP_TYPE_NOT
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_register_value(state.analysis, state.b)
		luac_write(&state.comment, Luac_Register(state.a), " = not ", Luac_Register(state.b))
	case .Bnot:
		state.op.type = OP_TYPE_NOT
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_register_value(state.analysis, state.b)
		luac_write(&state.comment, Luac_Register(state.a), " = ~", Luac_Register(state.b))
	case .Len:
		state.op.type = OP_TYPE_LENGTH
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_register_value(state.analysis, state.b)
	case .Loadk:
		state.op.type = OP_TYPE_LOAD
		state.op.dst = luac_register_value(state.analysis, state.a)
		text := luac_constant_text(state.analysis, state.address, state.bx, &first)
		luac_write(&state.comment, Luac_Register(state.a), " = ", text)
	case .Getglobal:
		state.op.type = OP_TYPE_LOAD
		state.op.dst = luac_register_value(state.analysis, state.a)
		text := luac_constant_text(state.analysis, state.address, state.bx, &first)
		luac_write(&state.comment, Luac_Register(state.a), " = Gbl[", text, "]")
	case .Loadkx:
		luac_analyze_loadkx(state)
	case .Loadnil, .Newtable:
		state.op.type = OP_TYPE_LOAD
		state.op.dst = luac_register_value(state.analysis, state.a)
	case .Closure:
		analyze_closure(state)
	case .Return:
		luac_analyze_return(state, OP_TYPE_RET)
	case .Tailcall:
		luac_analyze_return(state, OP_TYPE_TAIL)
	case .Test, .Loadbool:
		luac_analyze_skip(state, OP_TYPE_CJMP)
	case .Testset:
		luac_analyze_skip(state, OP_TYPE_CMOV)
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_register_value(state.analysis, state.b)
	case .Eq, .Lt, .Le:
		luac_analyze_skip(state, OP_TYPE_CJMP)
		state.op.cond = .Eq if state.mnemonic == .Eq else .Lt if state.mnemonic == .Lt else .Le
		state.op.src[0] = luac_operand_value(state.analysis, state.address, state.b)
		state.op.src[1] = luac_operand_value(state.analysis, state.address, state.c)
	case .Setlist:
		state.op.type = OP_TYPE_STORE
		state.op.dst = luac_register_value(state.analysis, state.a)
	case .Setlisto:
		state.op.type = OP_TYPE_STORE
	case .Call:
		luac_analyze_call(state)
	case .Gettable:
		state.op.type = OP_TYPE_LOAD
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_register_value(state.analysis, state.b)
		state.op.src[1] = luac_operand_value(state.analysis, state.address, state.c)
		luac_write(&state.comment, Luac_Register(state.a), " = ", Luac_Register(state.b))
		luac_write(&state.comment, "[", operand_text(state, state.c, &first), "]")
	case .Settable:
		state.op.type = OP_TYPE_STORE
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_operand_value(state.analysis, state.address, state.b)
		state.op.src[1] = luac_operand_value(state.analysis, state.address, state.c)
		luac_write(
			&state.comment,
			Luac_Register(state.a),
			"[",
			operand_text(state, state.b, &first),
			"] = ",
			operand_text(state, state.c, &second),
		)
	case .Gettabup:
		state.op.type = OP_TYPE_LOAD
		if state.version == .V53 {
			index := state.c &~ LUAC_CONSTANT_BIT
			state.op.ptr = i64(luac_operand_address(state.address, index))
			state.op.dst = luac_register_value(state.analysis, state.a)
			state.op.src[0] = luac_number_value(i64(state.b))
			text := luac_constant_text(state.analysis, state.address, index, &first)
			luac_write(&state.comment, Luac_Register(state.a), " = ", luac_upvalue_name(state.b), "['", text, "']")
		}
	case .Settabup:
		index := state.b &~ LUAC_CONSTANT_BIT
		state.op.type = OP_TYPE_STORE
		state.op.ptr = i64(luac_operand_address(state.address, index))
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_operand_value(state.analysis, state.address, state.c)
		text := luac_constant_text(state.analysis, state.address, index, &first)
		luac_write(&state.comment, luac_upvalue_name(state.a), "['", text, "'] = ", operand_text(state, state.c, &second))
	case .Self:
		analyze_self(state)
	case .Add, .Sub, .Mul, .Div, .Mod, .Pow, .Idiv, .Band, .Bor, .Bxor, .Shl, .Shr:
		analyze_arithmetic(state)
	case .Concat:
		state.op.type = OP_TYPE_NOP
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.src[0] = luac_register_value(state.analysis, state.b)
		state.op.src[1] = luac_register_value(state.analysis, state.c)
	case .Jmp:
		state.op.type = OP_TYPE_JMP
		state.op.jump = luac_jump_target(state.address, state.s_bx)
		state.op.fail = state.address + 4
		state.op.eob = true
		luac_write(&state.comment, "jump to ", Luac_Address(state.op.jump))
	case .Tforprep:
		state.op.type = OP_TYPE_JMP
		state.op.jump = luac_jump_target(state.address, state.s_bx)
		state.op.fail = state.address + 4
		luac_write(&state.comment, "to ", Luac_Address(state.op.jump))
	case .Forloop, .Forprep:
		analyze_loop(state)
	case .Tforloop:
		#partial switch state.version {
		case .V50:
			state.op.type = OP_TYPE_CJMP
			state.op.dst = luac_register_value(state.analysis, state.a)
			state.op.jump = luac_jump_target(state.address, -state.s_bx)
			luac_write(&state.comment, "to ", Luac_Address(state.op.jump))
		case .V51, .V51_TPLink:
			// The jump follows, the end of the iteration skips it.
			luac_analyze_skip(state, OP_TYPE_CJMP)
		case:
			analyze_loop(state)
		}
	case .Tforcall:
		state.op.type = OP_TYPE_CALL
		state.op.dst = luac_register_value(state.analysis, state.a)
		state.op.val = u64(state.c)
		if state.version == .V53 {
			state.op.fail = state.address + 4
		}
	case .Setglobal, .Close, .Vararg, .Extraarg:
	// No information.
	case:
		util.warn_if_reached()
	}
}
