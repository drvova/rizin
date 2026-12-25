// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Names of the types, families and stack operations of instructions.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Named_Type :: struct {
	type: u32,
	name: cstring,
}

@(rodata, private = "file")
type_names := [?]Named_Type {
	{OP_TYPE_IO, "io"},
	{OP_TYPE_ACMP, "acmp"},
	{OP_TYPE_ADD, "add"},
	{OP_TYPE_SYNC, "sync"},
	{OP_TYPE_AND, "and"},
	{OP_TYPE_CALL, "call"},
	{OP_TYPE_CCALL, "ccall"},
	{OP_TYPE_CJMP, "cjmp"},
	{OP_TYPE_MJMP, "mjmp"},
	{OP_TYPE_CMP, "cmp"},
	{OP_TYPE_CRET, "cret"},
	{OP_TYPE_ILL, "ill"},
	{OP_TYPE_JMP, "jmp"},
	{OP_TYPE_LEA, "lea"},
	{OP_TYPE_LEAVE, "leave"},
	{OP_TYPE_LOAD, "load"},
	{OP_TYPE_NEW, "new"},
	{OP_TYPE_MOD, "mod"},
	{OP_TYPE_CMOV, "cmov"},
	{OP_TYPE_MOV, "mov"},
	{OP_TYPE_CAST, "cast"},
	{OP_TYPE_ABS, "abs"},
	{OP_TYPE_BCNT, "bcnt"},
	{OP_TYPE_REV, "rev"},
	{OP_TYPE_MUL, "mul"},
	{OP_TYPE_DIV, "div"},
	{OP_TYPE_NOP, "nop"},
	{OP_TYPE_NOT, "not"},
	{OP_TYPE_NULL, "null"},
	{OP_TYPE_OR, "or"},
	{OP_TYPE_POP, "pop"},
	{OP_TYPE_PUSH, "push"},
	{OP_TYPE_REP, "rep"},
	{OP_TYPE_RET, "ret"},
	{OP_TYPE_ROL, "rol"},
	{OP_TYPE_ROR, "ror"},
	{OP_TYPE_SAL, "sal"},
	{OP_TYPE_SAR, "sar"},
	{OP_TYPE_SHL, "shl"},
	{OP_TYPE_SHR, "shr"},
	{OP_TYPE_STORE, "store"},
	{OP_TYPE_SUB, "sub"},
	{OP_TYPE_SWI, "swi"},
	{OP_TYPE_CSWI, "cswi"},
	{OP_TYPE_SWITCH, "switch"},
	{OP_TYPE_TRAP, "trap"},
	{OP_TYPE_UCALL, "ucall"},
	{OP_TYPE_RCALL, "rcall"},
	{OP_TYPE_ICALL, "icall"},
	{OP_TYPE_IRCALL, "ircall"},
	{OP_TYPE_UCCALL, "uccall"},
	{OP_TYPE_UCJMP, "ucjmp"},
	{OP_TYPE_UJMP, "ujmp"},
	{OP_TYPE_RJMP, "rjmp"},
	{OP_TYPE_IJMP, "ijmp"},
	{OP_TYPE_IRJMP, "irjmp"},
	{OP_TYPE_UNK, "unk"},
	{OP_TYPE_UPUSH, "upush"},
	{OP_TYPE_RPUSH, "rpush"},
	{OP_TYPE_XCHG, "xchg"},
	{OP_TYPE_XOR, "xor"},
	{OP_TYPE_CASE, "case"},
	{OP_TYPE_CPL, "cpl"},
	{OP_TYPE_CRYPTO, "crypto"},
	{OP_TYPE_SIMD, "simd"},
}

@(rodata, private = "file")
family_names := [?]struct {
	family: Analysis_Op_Family,
	name:   cstring,
} {
	{.Cpu, "cpu"},
	{.Fpu, "fpu"},
	{.Mmx, "mmx"},
	{.Sse, "sse"},
	{.Priv, "priv"},
	{.Virt, "virt"},
	{.Crypto, "crpt"},
	{.Io, "io"},
	{.Security, "sec"},
	{.Thread, "thread"},
}

// Returns OP_TYPE_*, or -1 for an unknown name.
@(export)
rz_analysis_optype_from_string :: proc "c" (name: cstring) -> c.int {
	if !util.precondition(name != nil) {
		return -1
	}
	for &entry in type_names {
		if util.strcmp(entry.name, name) == 0 {
			return c.int(entry.type)
		}
	}
	return -1
}

@(private = "file")
type_name :: proc "contextless" (type: u32) -> cstring {
	for &entry in type_names {
		if entry.type == type {
			return entry.name
		}
	}
	return nil
}

// Modifiers of the type are ignored if there is no name for the combination.
@(export)
rz_analysis_optype_to_string :: proc "c" (type: c.int) -> cstring {
	name := type_name(u32(type))
	if name == nil {
		name = type_name(u32(type) & OP_TYPE_MASK)
	}
	return name if name != nil else "undefined"
}

// Returns nil for an unknown family.
@(export)
rz_analysis_op_family_to_string :: proc "c" (family: c.int) -> cstring {
	for &entry in family_names {
		if c.int(entry.family) == family {
			return entry.name
		}
	}
	return nil
}

@(export)
rz_analysis_op_family_from_string :: proc "c" (name: cstring) -> c.int {
	if util.precondition(name != nil) {
		for &entry in family_names {
			if util.strcmp(name, entry.name) == 0 {
				return c.int(entry.family)
			}
		}
	}
	return c.int(Analysis_Op_Family.Unknown)
}

@(export)
rz_analysis_stackop_tostring :: proc "c" (operation: c.int) -> cstring {
	#partial switch Analysis_Stack_Op(operation) {
	case .Null:
		return "null"
	case .Nop:
		return "nop"
	case .Inc:
		return "inc"
	case .Get:
		return "get"
	case .Set:
		return "set"
	case .Reset:
		return "reset"
	}
	return "unk"
}
