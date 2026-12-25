// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the floating point instructions of MIPS. The registers of the FPU
// have the same size as the general ones. If these have 32 bits, a double is in a
// pair of registers, where the even one has the low half. The rounding mode in
// FCSR is ignored.
package rz_arch

import "core:c/libc"
import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
Format :: enum {
	Single,
	Double,
	Paired_Single,
}

@(private = "file")
Operation :: proc "c" (mode: util.Float_Rounding_Mode, x, y: ^il.Pure) -> ^il.Pure

@(rodata, private = "file")
odd_registers := [16]cstring {
	"f1",
	"f3",
	"f5",
	"f7",
	"f9",
	"f11",
	"f13",
	"f15",
	"f17",
	"f19",
	"f21",
	"f23",
	"f25",
	"f27",
	"f29",
	"f31",
}

// The other register of the pair, or nil if there is none.
@(private = "file")
other_register :: proc "contextless" (i: ^Mips_Instruction, index: int) -> cstring {
	name := mips_register_name(i, index)
	if name == nil || ([^]u8)(name)[0] != 'f' {
		return nil
	}
	number := libc.atoi(cstring(([^]u8)(name)[1:]))
	return odd_registers[number / 2] if number & 1 == 0 && number >= 0 && number < 32 else nil
}

// Whether the registers can hold the doubles. They can not if the FPU has 64-bit
// registers, because the profile has only 32-bit ones.
@(private = "file")
has_doubles :: proc "contextless" (i: ^Mips_Instruction, count: int) -> bool {
	if i.gpr_size > 32 {
		return true
	}
	for index in 0 ..< count {
		if other_register(i, index) == nil {
			return false
		}
	}
	return !mips_has_group(i, cs.MIPS_FEATURE_ISFP64BIT)
}

@(private = "file")
register :: #force_inline proc "contextless" (i: ^Mips_Instruction, index: int) -> ^il.Pure {
	return il_varg(mips_register_name(i, index))
}

@(private = "file")
double_register :: proc "contextless" (i: ^Mips_Instruction, index: int) -> ^il.Pure {
	if i.gpr_size > 32 {
		return register(i, index)
	}
	return il_append(il_varg(other_register(i, index)), register(i, index))
}

@(private = "file")
move :: proc "contextless" (i: ^Mips_Instruction, format: Format) -> ^il.Effect {
	low := il_setg(mips_register_name(i, 0), register(i, 1))
	if format == .Single || i.gpr_size > 32 {
		return low
	}
	return il_seq(low, il_setg(other_register(i, 0), il_varg(other_register(i, 1))))
}

@(private = "file")
apply :: proc "contextless" (operation: Operation, format: util.Float_Format, x, y: ^il.Pure) -> ^il.Pure {
	return il_f2bv(operation(.Nearest_Even, il_bv2f(format, x), il_bv2f(format, y)))
}

@(private = "file")
high_word :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_unsigned(32, il_shiftr0(value, il_u8(32)))
}

@(private = "file")
calculate :: proc "contextless" (i: ^Mips_Instruction, format: Format, operation: Operation) -> ^il.Effect {
	target := mips_register_name(i, 0)
	switch format {
	case .Single:
		if i.gpr_size == 32 {
			return il_setg(target, apply(operation, .Binary32, register(i, 1), register(i, 2)))
		}
		x, y := il_unsigned(32, register(i, 1)), il_unsigned(32, register(i, 2))
		return il_setg(target, il_unsigned(i.gpr_size, apply(operation, .Binary32, x, y)))
	case .Paired_Single:
		if i.gpr_size == 32 {
			return nil
		}
		low := apply(operation, .Binary32, il_unsigned(32, register(i, 1)), il_unsigned(32, register(i, 2)))
		high := apply(operation, .Binary32, high_word(register(i, 1)), high_word(register(i, 2)))
		return il_setg(target, il_append(high, low))
	case .Double:
		if !has_doubles(i, 3) {
			return nil
		}
		result := apply(operation, .Binary64, double_register(i, 1), double_register(i, 2))
		if i.gpr_size > 32 {
			return il_setg(target, result)
		}
		return il_seq(
			il_setl("temp", result),
			il_setg(target, il_unsigned(32, il_varl("temp"))),
			il_setg(other_register(i, 0), high_word(il_varl("temp"))),
		)
	}
	return nil
}

@(private = "file")
Move_Condition :: enum {
	Always,
	If_Zero,
	If_Not_Zero,
}

@(private = "file")
move_if :: proc "contextless" (i: ^Mips_Instruction, format: Format, condition: Move_Condition) -> ^il.Effect {
	if format == .Double && !has_doubles(i, 2) {
		return nil
	}
	switch condition {
	case .Always:
		return move(i, format)
	case .If_Zero:
		return il_branch(il_is_zero(mips_il_register(i, 2)), move(i, format), il_nop())
	case .If_Not_Zero:
		return il_branch(il_is_zero(mips_il_register(i, 2)), il_nop(), move(i, format))
	}
	return nil
}

// Returns nil if an instruction has no RzIL.
mips_float_il :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	switch i.id {
	case cs.MIPS_INS_DIV_S:
		return calculate(i, .Single, il_fdiv)
	case cs.MIPS_INS_DIV_D:
		return calculate(i, .Double, il_fdiv)
	case cs.MIPS_INS_MUL_S:
		return calculate(i, .Single, il_fmul)
	case cs.MIPS_INS_MUL_D:
		return calculate(i, .Double, il_fmul)
	case cs.MIPS_INS_MUL_PS:
		return calculate(i, .Paired_Single, il_fmul)
	case cs.MIPS_INS_MOV_S:
		return move_if(i, .Single, .Always)
	case cs.MIPS_INS_MOV_D:
		return move_if(i, .Double, .Always)
	case cs.MIPS_INS_MOVZ_S:
		return move_if(i, .Single, .If_Zero)
	case cs.MIPS_INS_MOVZ_D:
		return move_if(i, .Double, .If_Zero)
	case cs.MIPS_INS_MOVN_S:
		return move_if(i, .Single, .If_Not_Zero)
	case cs.MIPS_INS_MOVN_D:
		return move_if(i, .Double, .If_Not_Zero)
	}
	return nil
}
