// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import util "rz:util/odin"

// Copies and frees whole trees of operations.

// The members of Pure.op as words. All pointers are at a multiple of their size.
@(private = "file")
WORDS :: size_of(Pure{}.op) / size_of(rawptr)
@(private = "file")
Words :: bit_set[0 ..< 8;u8]
#assert(WORDS <= 8)

// Describes where an operation has its operands.
@(private = "file")
Operand_Layout :: struct {
	// Words with a ^Pure
	operands: Words,
	// Those of them which can be nil.
	optional: Words,
	// Start of a Rounding, whose mode can be another operand.
	rounding: Maybe_Word,
}

@(private = "file")
Maybe_Word :: enum i8 {
	None = -1,
	First,
	Second,
}

@(private = "file")
WORD :: size_of(rawptr)
// The hash before it has the size of two words on 32-bit targets.
@(private = "file")
LET_VALUE :: int(offset_of(type_of(Pure{}.op.let), value) / WORD)
@(private = "file")
NO_OPERANDS :: Operand_Layout{{}, {}, .None}
@(private = "file")
UNARY :: Operand_Layout{{0}, {}, .None}
@(private = "file")
BINARY :: Operand_Layout{{0, 1}, {}, .None}
@(private = "file")
SHIFT :: Operand_Layout{{0, 1, 2}, {}, .None}
@(private = "file")
UNARY_ROUNDED :: Operand_Layout{{2}, {}, .First}
@(private = "file")
BINARY_ROUNDED :: Operand_Layout{{2, 3}, {}, .First}
@(private = "file")
CONVERT_ROUNDED :: Operand_Layout{{3}, {}, .Second}

@(rodata, private = "file")
layouts := [Pure_Code]Operand_Layout {
	.Var          = NO_OPERANDS,
	.Ite          = {{0, 1, 2}, {1, 2}, .None},
	.Let          = {{LET_VALUE, LET_VALUE + 1}, {}, .None},
	.B0           = NO_OPERANDS,
	.B1           = NO_OPERANDS,
	.Inv          = UNARY,
	.And          = BINARY,
	.Or           = BINARY,
	.Xor          = BINARY,
	.Bitv         = NO_OPERANDS,
	.Msb          = UNARY,
	.Lsb          = UNARY,
	.Is_Zero      = UNARY,
	.Neg          = UNARY,
	.Lognot       = UNARY,
	.Add          = BINARY,
	.Sub          = BINARY,
	.Mul          = BINARY,
	.Div          = BINARY,
	.Sdiv         = BINARY,
	.Mod          = BINARY,
	.Smod         = BINARY,
	.Logand       = BINARY,
	.Logor        = BINARY,
	.Logxor       = BINARY,
	.Shiftr       = SHIFT,
	.Shiftl       = SHIFT,
	.Eq           = BINARY,
	.Sle          = BINARY,
	.Ule          = BINARY,
	.Cast         = {{1, 2}, {}, .None},
	.Append       = BINARY,
	.Float        = {{1}, {}, .None},
	.Fbits        = UNARY,
	.Is_Finite    = UNARY,
	.Is_Nan       = UNARY,
	.Is_Inf       = UNARY,
	.Is_Fzero     = UNARY,
	.Is_Fneg      = UNARY,
	.Is_Fpos      = UNARY,
	.Fneg         = UNARY,
	.Fabs         = UNARY,
	.Fcast_Int    = CONVERT_ROUNDED,
	.Fcast_Sint   = CONVERT_ROUNDED,
	.Fcast_Float  = CONVERT_ROUNDED,
	.Fcast_Sfloat = CONVERT_ROUNDED,
	.Fconvert     = CONVERT_ROUNDED,
	.Frequal      = NO_OPERANDS,
	.Fsucc        = UNARY,
	.Fpred        = UNARY,
	.Forder       = BINARY,
	.Fround       = UNARY_ROUNDED,
	.Fsqrt        = UNARY_ROUNDED,
	.Frsqrt       = UNARY_ROUNDED,
	.Fadd         = BINARY_ROUNDED,
	.Fsub         = BINARY_ROUNDED,
	.Fmul         = BINARY_ROUNDED,
	.Fdiv         = BINARY_ROUNDED,
	.Fmod         = BINARY_ROUNDED,
	.Fhypot       = BINARY_ROUNDED,
	.Fpow         = BINARY_ROUNDED,
	.Fmad         = {{2, 3, 4}, {}, .First},
	.Frootn       = BINARY_ROUNDED,
	.Fpown        = BINARY_ROUNDED,
	.Fcompound    = BINARY_ROUNDED,
	.Fexcept      = {{1}, {}, .None},
	.Load         = {{1}, {}, .None},
	.Loadw        = {{1}, {}, .None},
}

// The positions above, for all sizes of a pointer.
#assert(offset_of(type_of(Pure{}.op.let), body) == uintptr(LET_VALUE + 1) * WORD)
#assert(offset_of(type_of(Pure{}.op.ite), y) == 2 * WORD)
#assert(offset_of(type_of(Pure{}.op.unop), x) == 0 * WORD)
#assert(offset_of(type_of(Pure{}.op.binop), y) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.append), low) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.shift), y) == 2 * WORD)
#assert(offset_of(type_of(Pure{}.op.cast_), fill) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.cast_), value) == 2 * WORD)
#assert(offset_of(type_of(Pure{}.op.load), key) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.loadw), key) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.float), bits) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.fexcept), x) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.fcast_int), rounding) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.fcast_int), x) == 3 * WORD)
#assert(offset_of(type_of(Pure{}.op.fcast_float), rounding) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.fcast_float), bits) == 3 * WORD)
#assert(offset_of(type_of(Pure{}.op.fconvert), rounding) == 1 * WORD)
#assert(offset_of(type_of(Pure{}.op.fconvert), x) == 3 * WORD)
#assert(offset_of(type_of(Pure{}.op.unop_rounded), rounding) == 0 * WORD)
#assert(offset_of(type_of(Pure{}.op.unop_rounded), x) == 2 * WORD)
#assert(offset_of(type_of(Pure{}.op.binop_rounded), rounding) == 0 * WORD)
#assert(offset_of(type_of(Pure{}.op.binop_rounded), y) == 3 * WORD)
#assert(offset_of(type_of(Pure{}.op.hybrid), rounding) == 0 * WORD)
#assert(offset_of(type_of(Pure{}.op.hybrid), n) == 3 * WORD)
#assert(offset_of(type_of(Pure{}.op.fmad), rounding) == 0 * WORD)
#assert(offset_of(type_of(Pure{}.op.fmad), z) == 4 * WORD)

@(private = "file")
words_of :: #force_inline proc "contextless" (op: ^Pure) -> ^[WORDS]^Pure {
	return (^[WORDS]^Pure)(&op.op)
}

@(private = "file")
rounding_of :: #force_inline proc "contextless" (op: ^Pure, position: Maybe_Word) -> ^Rounding {
	return (^Rounding)(&words_of(op)[int(position)])
}

// The part of rz_il_op_pure_dup() for the operands, which copy still shares with
// op. Without success it has no shared operands any more, so it can be freed.
@(private = "file")
unshare_operands :: #force_inline proc "contextless" (copy: ^Pure) -> bool {
	if copy.code == .Bitv {
		copy.op.bitv.value = util.rz_bv_dup(copy.op.bitv.value)
		return copy.op.bitv.value != nil
	}
	layout := layouts[copy.code]
	words := words_of(copy)
	valid := true
	for position in layout.operands {
		if !valid {
			words[position] = nil
		} else if words[position] != nil || position not_in layout.optional {
			words[position] = rz_il_op_pure_dup(words[position])
			valid = words[position] != nil
		}
	}
	if layout.rounding == .None {
		return valid
	}
	rounding := rounding_of(copy, layout.rounding)
	if !valid {
		rounding^ = {}
		return false
	}
	switch rounding.kind {
	case .Static:
		return true
	case .Dynamic:
		if rounding.value.dynamic_mode != nil {
			rounding.value.dynamic_mode = rz_il_op_pure_dup(rounding.value.dynamic_mode)
		}
		return rounding.value.dynamic_mode != nil
	}
	util.warn_if_reached()
	return false
}

// Hot: lifting duplicates operands which an instruction uses more than once.
@(export)
rz_il_op_pure_dup :: proc "c" (op: ^Pure) -> ^Pure {
	if !util.precondition(op != nil) {
		return nil
	}
	copy := (^Pure)(util.malloc(size_of(Pure)))
	if copy == nil {
		return nil
	}
	if op.code > max(Pure_Code) {
		util.warn_if_reached()
		copy^ = {
			code = op.code,
		}
		return copy
	}
	copy^ = op^
	if !unshare_operands(copy) {
		rz_il_op_pure_free(copy)
		return nil
	}
	return copy
}

@(private = "file")
log_unknown_opcode :: #force_no_inline proc "contextless" (procedure: cstring, code: u32) {
	util.warn_if_reached()
	util.rz_log(procedure, #file, #line, .Error, nil, "RzIL: unknown opcode %u\n", code)
}

// Hot: every lifted instruction is freed after its use. The last operand needs
// no recursion.
@(export)
rz_il_op_pure_free :: proc "c" (op: ^Pure) {
	op := op
	for op != nil {
		next: ^Pure
		if op.code == .Bitv {
			util.rz_bv_free(op.op.bitv.value)
		} else if op.code > max(Pure_Code) {
			log_unknown_opcode(#procedure, u32(op.code))
		} else {
			layout := layouts[op.code]
			if layout.rounding != .None {
				rounding := rounding_of(op, layout.rounding)
				switch rounding.kind {
				case .Static:
				case .Dynamic:
					rz_il_op_pure_free(rounding.value.dynamic_mode)
				case:
					util.warn_if_reached()
				}
			}
			words := words_of(op)
			for position in layout.operands {
				if next != nil {
					rz_il_op_pure_free(next)
				}
				next = words[position]
			}
		}
		util.free(op)
		op = next
	}
}

@(export)
rz_il_op_effect_free :: proc "c" (op: ^Effect) {
	op := op
	for op != nil {
		next: ^Effect
		switch op.code {
		case .Empty, .Nop, .Goto:
		case .Store, .Storew:
			rz_il_op_pure_free(op.op.store.key)
			rz_il_op_pure_free(op.op.store.value)
		case .Set:
			rz_il_op_pure_free(op.op.set.x)
		case .Jmp:
			rz_il_op_pure_free(op.op.jmp.destination)
		case .Seq:
			rz_il_op_effect_free(op.op.seq.x)
			next = op.op.seq.y
		case .Blk:
			rz_il_op_effect_free(op.op.blk.data_effect)
			next = op.op.blk.control_effect
		case .Repeat:
			rz_il_op_pure_free(op.op.repeat.condition)
			next = op.op.repeat.data_effect
		case .Branch:
			rz_il_op_pure_free(op.op.branch.condition)
			rz_il_op_effect_free(op.op.branch.true_effect)
			next = op.op.branch.false_effect
		case:
			log_unknown_opcode(#procedure, u32(op.code))
		}
		util.free(op)
		op = next
	}
}
