// SPDX-FileCopyrightText: 2017-2021 xvilka <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2017-2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of WebAssembly. A branch names the block that it leaves, so
// that its target is found by reading the code up to the end of that block.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Control :: enum u8 {
	Trap                 = 0x00,
	Block                = 0x02,
	Loop                 = 0x03,
	If                   = 0x04,
	Else                 = 0x05,
	End                  = 0x0b,
	Br                   = 0x0c,
	Br_If                = 0x0d,
	Call                 = 0x10,
	Call_Indirect        = 0x11,
	Return_Call          = 0x12,
	Return_Call_Indirect = 0x13,
	Ref_Func             = 0xd2,
}

// The open blocks are hints at the addresses from scope_hint up to the end of
// the address space. Their opcode is the name of the block, jump its address.
@(private = "file")
Context :: struct {
	scope_hint:      u64,
	last:            u64,
	// The last end was the one of a function
	is_function_end: bool,
}

@(private = "file")
call_target :: proc "contextless" (analysis: ^Analysis, index: u32) -> u64 {
	core := &analysis.coreb
	if core.cmdstrf == nil {
		return max(u64)
	}
	core.consPush(core.core)
	// Functions which are imported from JavaScript have the address 0xffff...
	address := core.cmdstrf(core.core, "is~FUNC[2:%u]", index)
	core.consPop(core.core)
	defer util.free(rawptr(address))
	return max(u64) if util.str_is_empty(address) else util.rz_num_get(nil, address)
}

@(private = "file")
decode_at :: proc "contextless" (
	analysis: ^Analysis,
	address: u64,
) -> (
	instruction: Wasm_Instruction,
	ok: bool,
) {
	io := &analysis.iob
	// Enough for everything except a branch table
	buffer: [32]u8 = ---
	if io.read_at == nil || !io.read_at(io.io, address, raw_data(buffer[:]), len(buffer)) {
		return
	}
	instruction = wasm_decode(raw_data(buffer[:]), len(buffer), nil)
	for instruction.needed != 0 {
		needed := instruction.needed
		table := ([^]u8)(util.malloc(c.size_t(needed)))
		defer util.free(table)
		if table == nil || !io.read_at(io.io, address, table, c.size_t(needed)) {
			return
		}
		instruction = wasm_decode(table, needed, nil)
	}
	return instruction, true
}

// Finds the end of the block which is depth levels outside of address, or its
// else if use_else is set.
@(private = "file")
find_scope_end :: proc "contextless" (
	analysis: ^Analysis,
	start: u64,
	levels: u32,
	use_else: bool,
) -> (
	target: u64,
	found: bool,
) {
	address, depth := start, levels
	for {
		instruction := decode_at(analysis, address) or_return
		// Probably an unknown extension if it is invalid
		if instruction.definition != nil && instruction.kind == .Core {
			#partial switch Control(instruction.opcode) {
			case .Trap:
				return
			case .Block, .Loop, .If:
				depth += 1
			case .Else:
				if use_else && depth == 0 {
					return address + 1, true
				}
			case .End:
				if depth == 0 {
					return address, true
				}
				depth -= 1
			}
		}
		address += u64(instruction.size)
	}
}

@(private = "file")
open_scope :: proc "contextless" (analysis: ^Analysis, ctx: ^Context, address: u64, name: cstring) {
	ctx.scope_hint -= 1
	rz_analysis_hint_set_opcode(analysis, ctx.scope_hint, name)
	rz_analysis_hint_set_jump(analysis, ctx.scope_hint, address)
}

@(private = "file")
close_scope :: proc "contextless" (analysis: ^Analysis, ctx: ^Context, address: u64) -> (is_function_end: bool) {
	inside := ctx.scope_hint < max(u64)
	hint := rz_analysis_hint_get(analysis, ctx.scope_hint if inside else address)
	defer rz_analysis_hint_free(hint)
	if hint == nil {
		// All functions end with an end.
		ctx.scope_hint = max(u64)
		return true
	}
	if !inside {
		return false
	}
	switch string(hint.opcode) {
	case "block":
		rz_analysis_hint_set_jump(analysis, hint.jump, address)
		fallthrough
	case "loop":
		// The hint tells that this is not the end of the function.
		rz_analysis_hint_set_jump(analysis, address, max(u64))
	}
	rz_analysis_hint_set_opcode(analysis, ctx.scope_hint, "invalid")
	rz_analysis_hint_set_jump(analysis, ctx.scope_hint, max(u64))
	rz_analysis_hint_del(analysis, ctx.scope_hint, 1)
	ctx.scope_hint += 1
	return false
}

@(private = "file")
branch_target :: proc "contextless" (
	analysis: ^Analysis,
	ctx: ^Context,
	address, next: u64,
	levels: u32,
	name: cstring,
) -> (
	target: u64,
	found: bool,
) {
	known := rz_analysis_hint_get(analysis, address)
	defer rz_analysis_hint_free(known)
	if known != nil && known.jump != max(u64) {
		return known.jump, true
	}
	scope := rz_analysis_hint_get(analysis, ctx.scope_hint)
	defer rz_analysis_hint_free(scope)
	if scope != nil && string(scope.opcode) == "loop" {
		target = scope.jump
	} else {
		target, found = find_scope_end(analysis, next, levels, false)
		if scope == nil {
			format: cstring =
				"wasm: cannot find jump type for %s (using block type)\n" if found else "wasm: cannot find jump for %s\n"
			util.rz_log(#procedure, #file, #line, .Error, nil, format, name)
		}
		if !found {
			return max(u64), false
		}
	}
	rz_analysis_hint_set_jump(analysis, address, target)
	return target, true
}

@(private = "file")
analyze_core :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	ctx: ^Context,
	opcode: u8,
	address: u64,
	operands, end: [^]u8,
) {
	next := address + u64(op.size)
	control := Control(opcode)
	// An instruction can be analyzed several times in a row, but opens or closes
	// a block only once.
	is_repeated := ctx.last == address
	#partial switch control {
	case .Block, .Loop, .If, .Else:
		hint := rz_analysis_hint_get(analysis, address)
		defer rz_analysis_hint_free(hint)
		if hint == nil && control != .Else && !is_repeated {
			open_scope(analysis, ctx, address, wasm_core[opcode].name)
		}
		if control == .Block || control == .Loop {
			return
		}
		target, found := max(u64), true
		if hint != nil {
			target = hint.jump
		} else {
			target, found = find_scope_end(analysis, next, 0, true)
		}
		if found {
			op.type = OP_TYPE_CJMP if control == .If else OP_TYPE_JMP
			op.jump = target
			if control == .If {
				op.fail = next
			}
		}
	case .Br, .Br_If:
		levels: u32
		util.read_u32_leb128(operands, end, &levels)
		if target, found := branch_target(analysis, ctx, address, next, levels, wasm_core[opcode].name); found {
			op.type = OP_TYPE_JMP if control == .Br else OP_TYPE_CJMP
			op.jump = target
			if control == .Br_If {
				op.fail = next
			}
		}
	case .End:
		if !is_repeated {
			ctx.is_function_end = close_scope(analysis, ctx, address)
		}
		op.eob = ctx.is_function_end
		op.type = OP_TYPE_RET if ctx.is_function_end else OP_TYPE_NOP
	// A tail call ends the function like return, but the analysis must go on to its last end.
	case .Call, .Return_Call:
		index: u32
		util.read_u32_leb128(operands, end, &index)
		op.jump = call_target(analysis, index)
		op.fail = next
		if op.jump != max(u64) {
			op.ptr = i64(op.jump)
		}
	case .Ref_Func:
		index: u32
		util.read_u32_leb128(operands, end, &index)
		if function := call_target(analysis, index); function != max(u64) {
			op.ptr = i64(function)
		}
	case .Call_Indirect, .Return_Call_Indirect:
		// The operand is the index of the type, the function is on the stack.
		op.fail = next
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
	ctx := (^Context)(analysis.plugin_data)
	instruction := wasm_decode(data, length, nil)
	op.size = instruction.size
	op.addr = address
	op.sign = true
	switch instruction.kind {
	case .Core:
		op.id = c.int(instruction.opcode)
	case .Atomic:
		op.id = 0xfe << 8 | c.int(instruction.opcode)
	case .Vector:
		op.id = 0xfd
	case .Misc:
		op.id = 0xfc << 8 | c.int(instruction.opcode)
	}
	if instruction.definition == nil {
		op.type = OP_TYPE_ILL
		return -instruction.needed if instruction.needed != 0 && mask & OP_MASK_INPUT_SIZE != 0 else -1
	}
	op.type = instruction.definition.type
	if instruction.kind == .Core {
		analyze_core(analysis, op, ctx, u8(instruction.opcode), address, data[1:], data[length:])
	}
	ctx.last = address
	return op.size
}

@(private = "file")
info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align:
		return 1
	case .Can_Use_Pointers:
		return 0
	}
	// The maximum size is unknown, because a branch table has a variable number of labels.
	return -1
}

@(private = "file")
register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC	pc\n" +
		"=BP	bp\n" +
		"=SP	sp\n" +
		"=A0	r0\n" +
		"gpr	sp	.32	0	0\n" +
		"gpr	pc	.32	4	0\n" +
		"gpr	bp	.32	8	0\n",
	)
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	ctx := (^Context)(util.malloc(size_of(Context)))
	if ctx == nil {
		return false
	}
	ctx^ = {max(u64), max(u64), false}
	user^ = ctx
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	util.free(user)
	return true
}

@(export)
rz_analysis_plugin_wasm: Analysis_Plugin = {
	name            = "wasm",
	desc            = "WebAssembly analysis plugin",
	license         = "LGPL3",
	arch            = "wasm",
	bits            = 64,
	archinfo        = info,
	get_reg_profile = register_profile,
	op              = analyze,
	init            = init,
	fini            = fini,
}
