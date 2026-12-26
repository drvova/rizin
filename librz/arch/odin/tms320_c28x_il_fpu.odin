// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the FPU32 and FPU64 of the TMS320C28x (SPRUHS1C chapters 1 and 2).
//
// TI's note SPRAAN9A describes how the FPU computes: a denormal operand counts as
// zero and a NaN as infinity, a result is never denormal or NaN, and additions,
// subtractions and products round to the nearest even number or to zero, as STF
// tells (SPRUHS1C table 1-2).
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

@(rodata, private = "file")
REGISTERS := [8]cstring{"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"}

@(rodata, private = "file")
SHADOW_REGISTERS := [8]cstring{"r0s", "r1s", "r2s", "r3s", "r4s", "r5s", "r6s", "r7s"}

// The flags of STF from bit 0 on (SPRUHS1C figures 1-3 and 2-3). SHDWS at bit 31 only
// changes with SAVE and RESTORE.
@(rodata, private = "file")
STF_BITS := [11]cstring{"lvf", "luf", "nf", "zf", "ni", "zi", "tf", "", "", "rnd32", "rnd64"}

// A format in which the FPU computes, in a half of a register or in a whole one.
C28x_Float :: struct {
	format:        util.Float_Format,
	bits:          u32,
	mantissa_bits: u64,
	// the exponent of infinity and NaN
	exponent_mask: u64,
	// the flag which rounds to the nearest number
	round:         cstring,
}

C28X_BINARY32 :: C28x_Float{.Binary32, 32, 23, 0xff, "rnd32"}
C28X_BINARY64 :: C28x_Float{.Binary64, 64, 52, 0x7ff, "rnd64"}

@(private = "file")
UNCF :: 15

@(private = "file")
value_mask :: proc "contextless" (float: C28x_Float) -> u64 {
	return max(u64) >> (64 - float.bits)
}

@(private = "file")
mantissa_mask :: proc "contextless" (float: C28x_Float) -> u64 {
	return 1 << float.mantissa_bits - 1
}

// The bits of the positive infinity, which are the ones of the exponent.
@(private = "file")
infinity :: proc "contextless" (float: C28x_Float) -> u64 {
	return float.exponent_mask << float.mantissa_bits
}

@(private = "file")
sign_mask :: proc "contextless" (float: C28x_Float) -> u64 {
	return 1 << (float.bits - 1)
}

// The register of RaH or RaL.
@(private = "file")
find_half :: proc "contextless" (operand: ^C28x_Operand) -> (name: cstring, is_high: bool) {
	if operand.kind == .Reg {
		#partial switch operand.reg {
		case .R0h ..= .R7h:
			return REGISTERS[int(operand.reg) - int(C28x_Register.R0h)], true
		case .R0l ..= .R7l:
			return REGISTERS[int(operand.reg) - int(C28x_Register.R0l)], false
		}
	}
	return
}

// The register of Ra, or nil.
@(private = "file")
find_whole :: proc "contextless" (operand: ^C28x_Operand) -> cstring {
	if operand.kind == .Reg {
		#partial switch operand.reg {
		case .R0 ..= .R7:
			return REGISTERS[int(operand.reg) - int(C28x_Register.R0)]
		}
	}
	return nil
}

// Whether the operand is a register which holds such a number.
c28x_holds_float :: proc "contextless" (float: C28x_Float, operand: ^C28x_Operand) -> bool {
	if float.bits == 64 {
		return find_whole(operand) != nil
	}
	name, _ := find_half(operand)
	return name != nil
}

@(private = "file")
is_half :: proc "contextless" (operand: ^C28x_Operand) -> bool {
	return c28x_holds_float(C28X_BINARY32, operand)
}

// The bits of such a register.
c28x_read_float :: proc "contextless" (float: C28x_Float, operand: ^C28x_Operand) -> ^il.Pure {
	if float.bits == 64 {
		return il_varg(find_whole(operand))
	}
	name, is_high := find_half(operand)
	value := il_varg(name)
	return il_unsigned(32, il_shiftr0(value, il_un(8, 32)) if is_high else value)
}

// Sets the bits of such a register. A write to one half of a register keeps the other.
c28x_write_float :: proc "contextless" (float: C28x_Float, operand: ^C28x_Operand, value: ^il.Pure) -> ^il.Effect {
	if float.bits == 64 {
		return il_setg(find_whole(operand), value)
	}
	name, is_high := find_half(operand)
	half := il_unsigned(64, value)
	if is_high {
		half = il_shiftl0(half, il_un(8, 32))
	}
	kept := il_logand(il_varg(name), il_un(64, 0xffffffff if is_high else 0xffffffff00000000))
	return il_setg(name, il_logor(kept, half))
}

// A source can also be the upper 16 bits of a number, or #0.0.
@(private = "file")
is_source :: proc "contextless" (float: C28x_Float, operand: ^C28x_Operand) -> bool {
	return operand.kind == .Imm || operand.kind == .Fzero || c28x_holds_float(float, operand)
}

@(private = "file")
read_source :: proc "contextless" (float: C28x_Float, operand: ^C28x_Operand) -> ^il.Pure {
	#partial switch operand.kind {
	case .Imm:
		return il_un(float.bits, u64(operand.imm & 0xffff) << (float.bits - 16))
	case .Fzero:
		return il_un(float.bits, 0)
	}
	return c28x_read_float(float, operand)
}

@(private = "file")
exponent :: proc "contextless" (float: C28x_Float, local: cstring) -> ^il.Pure {
	shifted := il_shiftr0(il_varl(local), il_un(8, float.mantissa_bits))
	return il_logand(shifted, il_un(float.bits, float.exponent_mask))
}

// The local without its mantissa: the infinity of its sign if it is a NaN.
@(private = "file")
without_mantissa :: proc "contextless" (float: C28x_Float, local: cstring) -> ^il.Pure {
	return il_logand(il_varl(local), il_un(float.bits, sign_mask(float) | infinity(float)))
}

// The number in the local as the FPU computes with it.
@(private = "file")
as_operand :: proc "contextless" (float: C28x_Float, local: cstring) -> ^il.Pure {
	is_big := il_eq(exponent(float, local), il_un(float.bits, float.exponent_mask))
	value := il_ite(is_big, without_mantissa(float, local), il_varl(local))
	value = il_ite(il_is_zero(exponent(float, local)), il_un(float.bits, 0), value)
	return il_bv2f(float.format, value)
}

// The bits of the result in the local as the FPU delivers it.
@(private = "file")
as_result :: proc "contextless" (float: C28x_Float, local: cstring) -> ^il.Pure {
	has_mantissa := il_non_zero(il_logand(il_varl(local), il_un(float.bits, mantissa_mask(float))))
	is_tiny := il_and(il_is_zero(exponent(float, local)), has_mantissa)
	has_big_exponent := il_eq(exponent(float, local), il_un(float.bits, float.exponent_mask))
	is_nan := il_and(has_big_exponent, il_dup(has_mantissa))
	value := il_ite(is_nan, without_mantissa(float, local), il_varl(local))
	return il_ite(is_tiny, il_un(float.bits, 0), value)
}

// The locals of an operation: the bits of its operands and the numbers which the FPU
// takes for them, then the bits, exponent and mantissa of the result, whether it
// becomes zero, and the exact result.
C28x_Float_Locals :: struct {
	left_bits, right_bits, left, right:     cstring,
	result, exponent, mantissa, zero, wide: cstring,
}

C28X_FLOAT_LOCALS :: C28x_Float_Locals{"xa", "xb", "fa", "fb", "fr", "fe", "fm", "ft", "fw"}

// The ones of the second operation of a parallel instruction.
@(private = "file")
SECOND_LOCALS :: C28x_Float_Locals{"ya", "yb", "ga", "gb", "gr", "ge", "gm", "gt", "gw"}

c28x_set_float_operands :: proc "contextless" (
	locals: C28x_Float_Locals,
	float: C28x_Float,
	left, right: ^il.Pure,
) -> ^il.Effect {
	return il_seq(
		il_setl(locals.left_bits, left),
		il_setl(locals.right_bits, right),
		il_setl(locals.left, as_operand(float, locals.left_bits)),
		il_setl(locals.right, as_operand(float, locals.right_bits)),
	)
}

// The same with only a left operand, in the locals "xa" and "fa".
c28x_set_float_operand :: proc "contextless" (float: C28x_Float, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setl("xa", value), il_setl("fa", as_operand(float, "xa")))
}

// The rounding mode of STF as a value of the IL.
@(private = "file")
rounding_mode :: proc "contextless" (float: C28x_Float) -> ^il.Pure {
	Mode :: util.Float_Rounding_Mode
	return il_ite(il_varg(float.round), il_un(32, u64(Mode.Nearest_Even)), il_un(32, u64(Mode.To_Zero)))
}

// Sets a flag which stays set, such as LVF.
c28x_latch :: proc "contextless" (flag: cstring, value: ^il.Pure) -> ^il.Effect {
	return il_setg(flag, il_or(il_varg(flag), value))
}

// Writes the result of an operation. A denormal one becomes +0 and sets LUF, as does
// a product of two numbers which are not zero that is zero. TI does not say what the
// FPU gives in the place of a NaN; this takes +infinity.
@(private = "file")
write_result :: proc "contextless" (
	locals: C28x_Float_Locals,
	float: C28x_Float,
	target: ^C28x_Operand,
	result: ^il.Pure,
	is_product: bool,
	overflow: ^il.Pure,
) -> ^il.Effect {
	is_tiny := il_and(il_is_zero(il_varl(locals.exponent)), il_varl(locals.mantissa))
	if is_product {
		has_factors := il_and(il_inv(il_is_fzero(il_varl(locals.left))), il_inv(il_is_fzero(il_varl(locals.right))))
		is_zero := il_is_zero(il_logand(il_varl(locals.result), il_un(float.bits, value_mask(float) >> 1)))
		is_tiny = il_or(is_tiny, il_and(is_zero, has_factors))
	}
	has_big_exponent := il_eq(il_varl(locals.exponent), il_un(float.bits, float.exponent_mask))
	is_nan := il_and(has_big_exponent, il_varl(locals.mantissa))
	value := il_ite(is_nan, il_un(float.bits, infinity(float)), il_varl(locals.result))
	value = il_ite(il_varl(locals.zero), il_un(float.bits, 0), value)
	mantissa := il_logand(il_varl(locals.result), il_un(float.bits, mantissa_mask(float)))
	return il_seq(
		il_setl(locals.result, il_f2bv(result)),
		il_setl(locals.exponent, exponent(float, locals.result)),
		il_setl(locals.mantissa, il_non_zero(mantissa)),
		il_setl(locals.zero, is_tiny),
		c28x_latch("luf", il_varl(locals.zero)),
		c28x_latch("lvf", overflow),
		c28x_write_float(float, target, value),
	)
}

// NF and ZF of the number in the local. Minus zero and denormals count as +0
// (SPRUHS1C table 1-2).
@(private = "file")
set_float_flags :: proc "contextless" (float: C28x_Float, local: cstring) -> ^il.Effect {
	is_zero := il_is_zero(il_logand(il_varl(local), il_un(float.bits, infinity(float))))
	is_negative := il_and(il_msb(il_varl(local)), il_inv(il_dup(is_zero)))
	return il_seq(il_setg("zf", is_zero), il_setg("nf", is_negative))
}

// NF, ZF, NI and ZI like MOV32 sets them.
@(private = "file")
set_move_flags :: proc "contextless" (float: C28x_Float, local: cstring) -> ^il.Effect {
	return il_seq(
		set_float_flags(float, local),
		il_setg("ni", il_msb(il_varl(local))),
		il_setg("zi", il_is_zero(il_varl(local))),
	)
}

// The flags of MOV32 after its write of the local "mv". MOV32 RaL,mem32 completes a
// binary64 number: NF and ZF are those of all of Ra, ZI is only cleared, by a low half
// which is not zero, and NI stays.
@(private = "file")
set_mov32_flags :: proc "contextless" (target: ^C28x_Operand) -> ^il.Effect {
	name, is_high := find_half(target)
	if is_high {
		return set_move_flags(C28X_BINARY32, "mv")
	}
	return il_seq(
		il_setl("whole", il_varg(name)),
		set_float_flags(C28X_BINARY64, "whole"),
		il_setg("zi", il_and(il_varg("zi"), il_is_zero(il_varl("mv")))),
	)
}

@(private = "file")
read_stf :: proc "contextless" () -> ^il.Pure {
	value := il_ite(il_varg("shdws"), il_un(32, 0x80000000), il_un(32, 0))
	for name, bit in STF_BITS {
		if name != "" {
			value = il_logor(value, il_ite(il_varg(name), il_un(32, 1 << uint(bit)), il_un(32, 0)))
		}
	}
	return value
}

// SHDWS keeps its value (SPRUHS1C table 1-2).
@(private = "file")
write_stf :: proc "contextless" (local: cstring) -> ^il.Effect {
	effect := il_nop()
	for name, bit in STF_BITS {
		if name != "" {
			is_set := il_non_zero(il_logand(il_varl(local), il_un(32, 1 << uint(bit))))
			effect = il_seq(effect, il_setg(name, is_set))
		}
	}
	return effect
}

// A condition of the FPU (SPRUHS1C table 1-7), or nil for a reserved code. The table
// prints LEQ as "ZF == 1 AND NF == 1", which no comparison gives, so this is OR as in
// the core.
@(private = "file")
fpu_condition :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Pure {
	switch u32(operand.imm) {
	case 0:
		return il_inv(il_varg("zf"))
	case 1:
		return il_varg("zf")
	case 2:
		return il_and(il_inv(il_varg("zf")), il_inv(il_varg("nf")))
	case 3:
		return il_inv(il_varg("nf"))
	case 4:
		return il_varg("nf")
	case 5:
		return il_or(il_varg("zf"), il_varg("nf"))
	case 10:
		return il_varg("tf")
	case 11:
		return il_inv(il_varg("tf"))
	case 12:
		return il_varg("luf")
	case 13:
		return il_varg("lvf")
	case 14, UNCF:
		return il_true()
	}
	return nil
}

@(private = "file")
Operator :: enum {
	Add,
	Sub,
	Mul,
}

@(private = "file")
operator_of :: proc "contextless" (id: C28x_Instruction_Id) -> Operator {
	#partial switch id {
	case .Addf32, .Addf64:
		return .Add
	case .Subf32, .Subf64:
		return .Sub
	}
	return .Mul
}

// The effects of an operation which read its operands and write its result. So
// parallel operations can read all operands before the first result is written.
@(private = "file")
Operation :: struct {
	read, write: ^il.Effect,
}

// An overflow of a binary32 result is decided with the exact one in binary64: it is
// above the largest number plus a half of its last bit if it is rounded to the nearest
// number, or at 2^128 if it is truncated. There is no wider format for binary64, so
// there the result which is rounded to the nearest number has to be infinite. For
// truncation this also counts results less than half a bit below 2^1024.
@(private = "file")
operate :: proc "contextless" (
	locals: C28x_Float_Locals,
	float: C28x_Float,
	operator: Operator,
	target: ^C28x_Operand,
	left, right: ^il.Pure,
) -> Operation {
	widen :: proc "contextless" (float: C28x_Float, local: cstring) -> ^il.Pure {
		return il_varl(local) if float.bits == 64 else c28x_widen_float(local)
	}
	is_double := float.bits == 64
	compute := il_fadd_dyn_rmode
	compute_wide := il_fadd
	switch operator {
	case .Add:
	case .Sub:
		compute, compute_wide = il_fsub_dyn_rmode, il_fsub
	case .Mul:
		compute, compute_wide = il_fmul_dyn_rmode, il_fmul
	}
	result := compute(rounding_mode(float), il_varl(locals.left), il_varl(locals.right))
	wide := compute_wide(
		.Nearest_Even if is_double else .To_Zero,
		widen(float, locals.left),
		widen(float, locals.right),
	)
	is_too_big: ^il.Pure
	if is_double {
		is_too_big = il_is_finf(il_varl(locals.wide))
	} else {
		limit := il_ite(il_varg("rnd32"), il_f64(C28X_ROUNDED_LIMIT32), il_f64(C28X_LIMIT32))
		is_too_big = il_inv(il_forder(il_fabs(il_varl(locals.wide)), limit))
	}
	are_finite := il_and(il_is_finite(il_varl(locals.left)), il_is_finite(il_varl(locals.right)))
	write := write_result(locals, float, target, result, operator == .Mul, il_and(are_finite, is_too_big))
	return {
		read = c28x_set_float_operands(locals, float, left, right),
		write = il_seq(il_setl(locals.wide, wide), write),
	}
}

// 2^128, and the largest number of binary32 plus a half of its last bit.
C28X_LIMIT32 :: 0h47f0000000000000
C28X_ROUNDED_LIMIT32 :: 0h47effffff0000000

// The exact binary64 value of a binary32 local.
c28x_widen_float :: proc "contextless" (local: cstring) -> ^il.Pure {
	return il_fconvert(.Binary64, .Nearest_Even, il_varl(local))
}

// The parallel half MOV32 mem32,RaH or MOV32 RaH,mem32, the latter with its flags.
@(private = "file")
parallel_mov32 :: proc "contextless" (target, source: ^C28x_Operand) -> ^il.Effect {
	switch {
	case c28x_is_memory(target) && is_half(source):
		return c28x_access_as(target, true, c28x_store(32, c28x_read_float(C28X_BINARY32, source)))
	case !c28x_is_memory(target) && c28x_is_memory(source) && is_half(target):
		return c28x_access_as(source, true, load_mov32(target))
	}
	return nil
}

@(private = "file")
load_mov32 :: proc "contextless" (target: ^C28x_Operand) -> ^il.Effect {
	return il_seq(
		il_setl("mv", c28x_load(32)),
		c28x_write_float(C28X_BINARY32, target, il_varl("mv")),
		set_mov32_flags(target),
	)
}

@(private = "file")
free_operation :: proc "contextless" (operation: Operation) {
	il.rz_il_op_effect_free(operation.read)
	il.rz_il_op_effect_free(operation.write)
}

// ADDF32, SUBF32 and MPYF32 alone or with a parallel MOV32, MPYF32 also with a parallel
// ADDF32 or SUBF32, and the same for binary64.
@(private = "file")
lift_operation :: proc "contextless" (instruction: ^C28x_Instruction, float: C28x_Float) -> ^il.Effect {
	ops := &instruction.ops
	is_parallel := instruction.nops > 3 && ops[3].kind == .Par
	if instruction.nops != 3 && !is_parallel {
		return nil
	}
	if !c28x_holds_float(float, &ops[0]) || !is_source(float, &ops[1]) || !is_source(float, &ops[2]) {
		return nil
	}
	first := operate(
		C28X_FLOAT_LOCALS,
		float,
		operator_of(instruction.id),
		&ops[0],
		read_source(float, &ops[1]),
		read_source(float, &ops[2]),
	)
	if !is_parallel {
		return il_seq(first.read, first.write)
	}
	id := C28x_Instruction_Id(ops[3].imm)
	if id == .Mov32 && instruction.nops == 6 {
		if move := parallel_mov32(&ops[4], &ops[5]); move != nil {
			return il_seq(first.read, move, first.write)
		}
	} else if instruction.nops == 7 &&
	   c28x_holds_float(float, &ops[4]) &&
	   c28x_holds_float(float, &ops[5]) &&
	   c28x_holds_float(float, &ops[6]) {
		second := operate(
			SECOND_LOCALS,
			float,
			operator_of(id),
			&ops[4],
			c28x_read_float(float, &ops[5]),
			c28x_read_float(float, &ops[6]),
		)
		return il_seq(first.read, second.read, first.write, second.write)
	}
	free_operation(first)
	return nil
}

// MACF32 R3H,R2H,RdH,ReH,RfH || MOV32 adds the product before, R3H += R2H, while
// RdH = ReH * RfH. MACF64 does the same with whole registers.
@(private = "file")
lift_macf_parallel :: proc "contextless" (instruction: ^C28x_Instruction, float: C28x_Float) -> ^il.Effect {
	ops := &instruction.ops
	for &operand in ops[:5] {
		if !c28x_holds_float(float, &operand) {
			return nil
		}
	}
	move := parallel_mov32(&ops[6], &ops[7])
	if move == nil {
		return nil
	}
	sum := operate(
		C28X_FLOAT_LOCALS,
		float,
		.Add,
		&ops[0],
		c28x_read_float(float, &ops[0]),
		c28x_read_float(float, &ops[1]),
	)
	product := operate(
		SECOND_LOCALS,
		float,
		.Mul,
		&ops[2],
		c28x_read_float(float, &ops[3]),
		c28x_read_float(float, &ops[4]),
	)
	return il_seq(sum.read, product.read, move, sum.write, product.write)
}

// MACF32 R7H,R3H,mem32,*XAR7++ is R3H += R2H with R2H = [mem32] * [XAR7++]. After RPT
// it alternates with R7H and R6H, which the IL of one instruction cannot show.
@(private = "file")
lift_macf32_memory :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	ops := &instruction.ops
	if !c28x_is_register(&ops[0], .R7h) || !c28x_is_register(&ops[1], .R3h) || !c28x_is_memory(&ops[2]) || !c28x_is_memory(&ops[3]) {
		return nil
	}
	r2 := C28x_Operand{kind = .Reg, reg = .R2h}
	sum := operate(
		C28X_FLOAT_LOCALS,
		C28X_BINARY32,
		.Add,
		&ops[1],
		c28x_read_float(C28X_BINARY32, &ops[1]),
		c28x_read_float(C28X_BINARY32, &r2),
	)
	product := operate(SECOND_LOCALS, C28X_BINARY32, .Mul, &r2, il_varl("ma"), il_varl("mb"))
	// *XAR7++ is a fixed operand and no location, so it leaves ARP alone.
	loads := il_seq(
		il_setl("ma", c28x_load(32)),
		il_setl("mb", il_loadw(32, c28x_access_address(32, il_varg("xar7")))),
		il_setg("xar7", il_add(il_varg("xar7"), il_un(32, 2))),
	)
	return il_seq(sum.read, c28x_access_as(&ops[2], true, loads), product.read, sum.write, product.write)
}

@(private = "file")
lift_cmpf :: proc "contextless" (instruction: ^C28x_Instruction, float: C28x_Float) -> ^il.Effect {
	left, right := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || !is_source(float, left) || !is_source(float, right) {
		return nil
	}
	is_less := il_forder(il_varl("fa"), il_varl("fb"))
	is_equal := il_and(il_inv(il_dup(is_less)), il_inv(il_forder(il_varl("fb"), il_varl("fa"))))
	return il_seq(
		c28x_set_float_operands(C28X_FLOAT_LOCALS, float, read_source(float, left), read_source(float, right)),
		il_setg("zf", is_equal),
		il_setg("nf", is_less),
	)
}

// MOV32 without a condition.
@(private = "file")
lift_mov32_plain :: proc "contextless" (target, source: ^C28x_Operand) -> ^il.Effect {
	switch {
	case is_half(source):
		value := c28x_read_float(C28X_BINARY32, source)
		if c28x_is_memory(target) {
			return c28x_access_as(target, true, c28x_store(32, value))
		}
		name := c28x_register32(target)
		if name == nil {
			il.rz_il_op_pure_free(value)
			return nil
		}
		move := il_setg(name, value)
		return il_seq(move, c28x_set_nz_of("acc")) if target.reg == .Acc else move
	case is_half(target):
		if c28x_is_memory(source) {
			return c28x_access_as(source, true, c28x_write_float(C28X_BINARY32, target, c28x_load(32)))
		}
		name := c28x_register32(source)
		return c28x_write_float(C28X_BINARY32, target, il_varg(name)) if name != nil else nil
	case c28x_is_register(source, .Stf) && c28x_is_memory(target):
		return c28x_access_as(target, true, c28x_store(32, read_stf()))
	case c28x_is_register(target, .Stf) && c28x_is_memory(source):
		return c28x_access_as(source, true, il_seq(il_setl("sw", c28x_load(32)), write_stf("sw")))
	}
	return nil
}

// MOV32. Only the condition UNCF, which is the one without a name, sets flags. The
// decoder also knows MOV32 RaH,RbL and MOV32 RaL,RbH, which SPRUHS1C does not have:
// they are not lifted because their flags are unknown.
@(private = "file")
lift_mov32 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source, condition := &instruction.ops[0], &instruction.ops[1], &instruction.ops[2]
	if instruction.nops == 2 {
		return lift_mov32_plain(target, source)
	}
	if instruction.nops != 3 || condition.kind != .Fcond || !is_half(target) {
		return nil
	}
	if !c28x_is_memory(source) && !is_half(source) {
		return nil
	}
	is_taken := fpu_condition(condition)
	if is_taken == nil {
		return nil
	}
	write := c28x_write_float(C28X_BINARY32, target, il_varl("mv"))
	if condition.imm == UNCF {
		write = il_seq(write, set_mov32_flags(target))
	}
	write = il_branch(is_taken, write, il_nop())
	if c28x_is_memory(source) {
		return c28x_access_as(source, true, il_seq(il_setl("mv", c28x_load(32)), write))
	}
	return il_seq(il_setl("mv", c28x_read_float(C28X_BINARY32, source)), write)
}

@(private = "file")
lift_mov64 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source, condition := find_whole(&instruction.ops[0]), find_whole(&instruction.ops[1]), &instruction.ops[2]
	if instruction.nops != 3 || target == nil || source == nil {
		return nil
	}
	is_taken := fpu_condition(condition)
	if is_taken == nil {
		return nil
	}
	write := il_setg(target, il_varl("mv"))
	if condition.imm == UNCF {
		write = il_seq(write, set_move_flags(C28X_BINARY64, "mv"))
	}
	return il_seq(il_setl("mv", il_varg(source)), il_branch(is_taken, write, il_nop()))
}

// SPRUHS1C has RND32 and RND64 only for products, additions and subtractions, so this
// rounds to the nearest even number.
@(private = "file")
lift_integer_to_float :: proc "contextless" (
	instruction: ^C28x_Instruction,
	float: C28x_Float,
	bits: u32,
	is_signed: bool,
) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || !c28x_holds_float(float, target) {
		return nil
	}
	convert := il_sint2f if is_signed else il_int2f
	write := c28x_write_float(float, target, il_f2bv(convert(float.format, .Nearest_Even, il_varl("xa"))))
	if c28x_is_memory(source) {
		return c28x_access_as(source, bits != 16, il_seq(il_setl("xa", c28x_load(16 if bits == 16 else 32)), write))
	}
	source_kind := C28X_BINARY64 if bits == 64 else C28X_BINARY32
	if !c28x_holds_float(source_kind, source) {
		il.rz_il_op_effect_free(write)
		return nil
	}
	value := c28x_read_float(source_kind, source)
	return il_seq(il_setl("xa", il_unsigned(16, value) if bits == 16 else value), write)
}

// The conversions truncate, except for the ones with an R, which round to the nearest
// even number. SPRUHS1C describes a saturation only for F32TOUI16 and F32TOUI16R; here
// all conversions saturate. The limits are converted towards zero because some of them
// are no numbers of the format.
@(private = "file")
lift_float_to_integer :: proc "contextless" (
	instruction: ^C28x_Instruction,
	float: C28x_Float,
	bits: u32,
	is_signed: bool,
	is_rounded := false,
) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	target_kind := C28X_BINARY64 if bits == 64 else C28X_BINARY32
	if instruction.nops != 2 || !c28x_holds_float(float, source) || !c28x_holds_float(target_kind, target) {
		return nil
	}
	highest := max(u64) >> (64 - bits)
	lowest: u64
	if is_signed {
		highest >>= 1
		lowest = highest + 1
	}
	to_float := il_sint2f if is_signed else il_int2f
	to_integer := il_f2sint if is_signed else il_f2int
	is_above := il_forder(to_float(float.format, .To_Zero, il_un(bits, highest)), il_varl("fr"))
	is_below := il_forder(il_varl("fr"), to_float(float.format, .To_Zero, il_un(bits, lowest)))
	value := il_ite(is_below, il_un(bits, lowest), to_integer(bits, .To_Zero, il_varl("fr")))
	value = il_ite(is_above, il_un(bits, highest), value)
	if bits == 16 {
		value = il_signed(32, value) if is_signed else il_unsigned(32, value)
	}
	return il_seq(
		c28x_set_float_operand(float, c28x_read_float(float, source)),
		il_setl("fr", il_fround(.Nearest_Even if is_rounded else .To_Zero, il_varl("fa"))),
		c28x_write_float(target_kind, target, value),
	)
}

// F32TOF64 and F32DTOF64 are exact and set NF and ZF. F32DTOF64 also copies the number
// two words upwards.
@(private = "file")
lift_widen :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || find_whole(target) == nil {
		return nil
	}
	in_memory := c28x_is_memory(source)
	is_delay := instruction.id == .F32dtof64
	if !in_memory && (is_delay || !is_half(source)) {
		return nil
	}
	wide := il_fconvert(.Binary64, .Nearest_Even, as_operand(C28X_BINARY32, "xa"))
	body := il_seq(
		il_setl("xr", il_f2bv(wide)),
		c28x_write_float(C28X_BINARY64, target, il_varl("xr")),
		set_float_flags(C28X_BINARY64, "xr"),
	)
	if !in_memory {
		return il_seq(il_setl("xa", c28x_read_float(C28X_BINARY32, source)), body)
	}
	if is_delay {
		body = il_seq(il_storew(c28x_address_above(2, 32), il_varl("xa")), body)
	}
	return c28x_access_as(source, true, il_seq(il_setl("xa", c28x_load(32)), body))
}

// F64TOF32 rounds as RND32 tells and sets no flags.
@(private = "file")
lift_narrow :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || !is_half(target) || find_whole(source) == nil {
		return nil
	}
	narrow := il_fconvert_dyn_rmode(.Binary32, rounding_mode(C28X_BINARY32), il_varl("fa"))
	return il_seq(
		c28x_set_float_operand(C28X_BINARY64, c28x_read_float(C28X_BINARY64, source)),
		il_setl("xr", il_f2bv(narrow)),
		c28x_write_float(C28X_BINARY32, target, as_result(C28X_BINARY32, "xr")),
	)
}

// FRACF32 and FRACF64: the number without its integer part.
@(private = "file")
lift_fracf :: proc "contextless" (instruction: ^C28x_Instruction, float: C28x_Float) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || !c28x_holds_float(float, target) || !c28x_holds_float(float, source) {
		return nil
	}
	fraction := il_fsub(.Nearest_Even, il_varl("fa"), il_fround(.To_Zero, il_varl("fa")))
	return il_seq(
		il_setl("xa", c28x_read_float(float, source)),
		il_setl("fa", as_operand(float, "xa")),
		il_setl("xr", il_f2bv(fraction)),
		c28x_write_float(float, target, as_result(float, "xr")),
	)
}

// MOVIZ and ZERO set all of Ra, although SPRUHS1C describes them for RaH: TI's compiler
// for the FPU64 returns the number 2.5 only with MOVIZ R0,#0x4004.
@(private = "file")
lift_constant :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	name := find_whole(target)
	if instruction.id == .Zero {
		return il_setg(name, il_un(64, 0)) if name != nil else nil
	}
	if instruction.nops != 2 || source.kind != .Imm {
		return nil
	}
	constant := u64(source.imm) & 0xffff
	if instruction.id == .Moviz {
		return il_setg(name, il_un(64, constant << 48)) if name != nil else nil
	}
	if !is_half(target) {
		return nil
	}
	old := c28x_read_float(C28X_BINARY32, target)
	kept: u64 = 0xffff0000
	if instruction.id == .Movix {
		kept = 0xffff
		constant <<= 16
	}
	value := il_logor(il_logand(old, il_un(32, kept)), il_un(32, constant))
	return c28x_write_float(C28X_BINARY32, target, value)
}

@(private = "file")
lift_zeroa :: proc "contextless" () -> ^il.Effect {
	effect := il_setg(REGISTERS[0], il_un(64, 0))
	for name in REGISTERS[1:] {
		effect = il_seq(effect, il_setg(name, il_un(64, 0)))
	}
	return effect
}

// ABSF and NEGF only change the sign bit. NEGF sets NF and ZF only with the condition
// UNCF.
@(private = "file")
lift_absf_negf :: proc "contextless" (instruction: ^C28x_Instruction, float: C28x_Float) -> ^il.Effect {
	target, source, condition := &instruction.ops[0], &instruction.ops[1], &instruction.ops[2]
	if instruction.nops < 2 || !c28x_holds_float(float, target) || !c28x_holds_float(float, source) {
		return nil
	}
	result: ^il.Pure
	has_flags := true
	if instruction.id == .Absf32 || instruction.id == .Absf64 {
		result = il_logand(il_varl("xa"), il_un(float.bits, value_mask(float) >> 1))
	} else {
		is_taken := fpu_condition(condition) if instruction.nops == 3 else nil
		if is_taken == nil {
			return nil
		}
		result = il_ite(is_taken, il_logxor(il_varl("xa"), il_un(float.bits, sign_mask(float))), il_varl("xa"))
		has_flags = condition.imm == UNCF
	}
	read := il_setl("xa", c28x_read_float(float, source))
	write := c28x_write_float(float, target, il_varl("xr"))
	if !has_flags {
		return il_seq(read, il_setl("xr", result), write)
	}
	return il_seq(read, il_setl("xr", result), write, set_float_flags(float, "xr"))
}

// MAXF and MINF compare like CMPF. A parallel move happens only if the number is
// replaced.
@(private = "file")
lift_maxf_minf :: proc "contextless" (instruction: ^C28x_Instruction, float: C28x_Float, is_max: bool) -> ^il.Effect {
	ops := &instruction.ops
	is_parallel := instruction.nops == 5 && ops[2].kind == .Par
	if instruction.nops != 2 && !is_parallel || !c28x_holds_float(float, &ops[0]) || !is_source(float, &ops[1]) {
		return nil
	}
	if is_parallel && (!c28x_holds_float(float, &ops[3]) || !c28x_holds_float(float, &ops[4])) {
		return nil
	}
	is_less := il_forder(il_varl("fa"), il_varl("fb"))
	is_greater := il_forder(il_varl("fb"), il_varl("fa"))
	is_replaced := il_dup(is_less if is_max else is_greater)
	flags := il_seq(
		il_setg("zf", il_and(il_inv(is_less), il_inv(is_greater))),
		il_setg("nf", il_forder(il_varl("fa"), il_varl("fb"))),
	)
	set := il_seq(
		il_setl("xr", il_ite(il_varl("mt"), il_varl("xb"), il_varl("xa"))),
		c28x_write_float(float, &ops[0], as_result(float, "xr")),
	)
	left, right := c28x_read_float(float, &ops[0]), read_source(float, &ops[1])
	effect := il_seq(
		c28x_set_float_operands(C28X_FLOAT_LOCALS, float, left, right),
		il_setl("mt", is_replaced),
		flags,
		set,
	)
	if !is_parallel {
		return effect
	}
	return il_seq(
		il_setl("pd", c28x_read_float(float, &ops[4])),
		effect,
		il_branch(il_varl("mt"), c28x_write_float(float, &ops[3], il_varl("pd")), il_nop()),
	)
}

// The flags of the mask take their values.
@(private = "file")
set_flags :: proc "contextless" (operand: ^C28x_Operand) -> ^il.Effect {
	effect := il_nop()
	for name, bit in STF_BITS {
		if name != "" && operand.mask >> uint(bit) & 1 != 0 {
			effect = il_seq(effect, il_setg(name, c28x_bool(operand.imm >> uint(bit) & 1 != 0)))
		}
	}
	return effect
}

// SAVE copies the registers and STF to their shadows, sets flags like SETFLG and then
// SHDWS. The shadows hold all of each register: TI's compiler for the FPU64 relies on
// that, although SPRUHS1C only names the high halves.
@(private = "file")
lift_save :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	effect := il_setg("stfs", read_stf())
	for name, i in REGISTERS {
		effect = il_seq(effect, il_setg(SHADOW_REGISTERS[i], il_varg(name)))
	}
	return il_seq(effect, set_flags(&instruction.ops[0]), il_setg("shdws", il_true()))
}

@(private = "file")
lift_restore :: proc "contextless" () -> ^il.Effect {
	effect := il_seq(il_setl("sw", il_varg("stfs")), write_stf("sw"))
	for name, i in REGISTERS {
		effect = il_seq(effect, il_setg(name, il_varg(SHADOW_REGISTERS[i])))
	}
	return il_seq(effect, il_setg("shdws", il_false()))
}

// The operand of MOVST0. SPRUHS1C only has its width; the order of the bits is the one
// of TI's assembler. It knows a flag CI at bit 6, which SPRUHS1C does not have and
// which changes nothing here.
@(private = "file")
Moved_Flag :: enum u8 {
	Lvf = 0,
	Luf = 1,
	Nf  = 2,
	Ni  = 3,
	Zf  = 4,
	Zi  = 5,
	Tf  = 7,
}

@(private = "file")
Moved_Flags :: bit_set[Moved_Flag;u8]

// Two flags of STF, whose OR becomes a flag of ST0.
@(private = "file")
Moved_Pair :: struct {
	target:        cstring,
	first, second: Moved_Flag,
	names:         [2]cstring,
}

@(rodata, private = "file")
MOVED_PAIRS := [3]Moved_Pair {
	{"v", .Lvf, .Luf, {"lvf", "luf"}},
	{"n", .Nf, .Ni, {"nf", "ni"}},
	{"z", .Zf, .Zi, {"zf", "zi"}},
}

// MOVST0 copies flags of STF to ST0 and clears a copied LVF or LUF (SPRUHS1C table 1-2).
@(private = "file")
lift_movst0 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 1 || instruction.ops[0].kind != .Fflags {
		return nil
	}
	flags := transmute(Moved_Flags)u8(instruction.ops[0].imm)
	effect := il_nop()
	for pair in MOVED_PAIRS {
		if flags & {pair.first, pair.second} == {} {
			continue
		}
		first := il_varg(pair.names[0]) if pair.first in flags else il_false()
		second := il_varg(pair.names[1]) if pair.second in flags else il_false()
		effect = il_seq(effect, il_setg(pair.target, il_or(first, second)))
		if pair.first == .Lvf {
			if .Lvf in flags {
				effect = il_seq(effect, il_setg("lvf", il_false()))
			}
			if .Luf in flags {
				effect = il_seq(effect, il_setg("luf", il_false()))
			}
		}
	}
	if .Tf in flags {
		effect = il_seq(effect, il_setg("c", il_varg("tf")), il_setg("tc", il_varg("tf")))
	}
	return effect
}

// SWAPF swaps whole registers.
@(private = "file")
lift_swapf :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	left, right := find_whole(&instruction.ops[0]), find_whole(&instruction.ops[1])
	if instruction.nops != 3 || left == nil || right == nil {
		return nil
	}
	is_taken := fpu_condition(&instruction.ops[2])
	if is_taken == nil {
		return nil
	}
	swap := il_seq(il_setl("sa", il_varg(left)), il_setg(left, il_varg(right)), il_setg(right, il_varl("sa")))
	return il_branch(is_taken, swap, il_nop())
}

@(private = "file")
lift_mov16 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || !c28x_is_memory(target) || !is_half(source) {
		return nil
	}
	return c28x_access_as(target, false, c28x_store(16, il_unsigned(16, c28x_read_float(C28X_BINARY32, source))))
}

// MOVD32 and MOVDD32 RaH,mem32 load like MOV32 and copy the number two or four words
// upwards. The page of MOVDD32 RaL repeats the text for RaH against its own table of
// flags, so that form is not lifted.
@(private = "file")
lift_load_delay :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	name, is_high := find_half(target)
	if instruction.nops != 2 || name == nil || !is_high || !c28x_is_memory(source) {
		return nil
	}
	body := il_seq(
		il_setl("mv", c28x_load(32)),
		c28x_write_float(C28X_BINARY32, target, il_varl("mv")),
		il_storew(c28x_address_above(2 if instruction.id == .Movd32 else 4, 32), il_varl("mv")),
		set_move_flags(C28X_BINARY32, "mv"),
	)
	return c28x_access_as(source, true, body)
}

// PUSH RB and POP RB are MOVL *SP++,RB and MOVL RB,*--SP.
@(private = "file")
lift_push_pop_rb :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 1 || !c28x_is_register(&instruction.ops[0], .Rb) {
		return nil
	}
	is_push := instruction.id == .Push
	location := C28x_Operand {
		kind = .Mem,
		mode = .Sp_Postinc if is_push else .Sp_Predec,
		wide = true,
	}
	return c28x_access(&location, c28x_store(32, il_varg("rb")) if is_push else il_setg("rb", c28x_load(32)))
}

// The effect of an instruction of the FPU, TMU or FINTDIV, or nil if it has none yet.
// PREDIVF64, SUBC3F64 and POSTDIVF64, the steps with which TI's compiler divides, are not
// in SPRUHS1C, so nobody knows what each one leaves in the registers.
c28x_lift_fpu :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	#partial switch instruction.id {
	case .Addf32, .Subf32, .Mpyf32:
		return lift_operation(instruction, C28X_BINARY32)
	case .Addf64, .Subf64, .Mpyf64:
		return lift_operation(instruction, C28X_BINARY64)
	case .Macf32, .Macf64:
		if instruction.nops == 8 && instruction.ops[5].kind == .Par {
			return lift_macf_parallel(instruction, C28X_BINARY32 if instruction.id == .Macf32 else C28X_BINARY64)
		}
		return lift_macf32_memory(instruction) if instruction.id == .Macf32 && instruction.nops == 4 else nil
	case .Cmpf32:
		return lift_cmpf(instruction, C28X_BINARY32)
	case .Cmpf64:
		return lift_cmpf(instruction, C28X_BINARY64)
	case .Maxf32, .Minf32:
		return lift_maxf_minf(instruction, C28X_BINARY32, instruction.id == .Maxf32)
	case .Maxf64, .Minf64:
		return lift_maxf_minf(instruction, C28X_BINARY64, instruction.id == .Maxf64)
	case .Absf32, .Negf32:
		return lift_absf_negf(instruction, C28X_BINARY32)
	case .Absf64, .Negf64:
		return lift_absf_negf(instruction, C28X_BINARY64)
	case .Fracf32:
		return lift_fracf(instruction, C28X_BINARY32)
	case .Fracf64:
		return lift_fracf(instruction, C28X_BINARY64)
	case .Mov32:
		return lift_mov32(instruction)
	case .Mov64:
		return lift_mov64(instruction)
	case .Mov16:
		return lift_mov16(instruction)
	case .Movd32, .Movdd32:
		return lift_load_delay(instruction)
	case .Moviz, .Movxi, .Movix, .Zero:
		return lift_constant(instruction)
	case .Zeroa:
		return lift_zeroa()
	case .Swapf:
		return lift_swapf(instruction)
	case .I32tof32, .Ui32tof32:
		return lift_integer_to_float(instruction, C28X_BINARY32, 32, instruction.id == .I32tof32)
	case .I16tof32, .Ui16tof32:
		return lift_integer_to_float(instruction, C28X_BINARY32, 16, instruction.id == .I16tof32)
	case .I32tof64, .Ui32tof64:
		return lift_integer_to_float(instruction, C28X_BINARY64, 32, instruction.id == .I32tof64)
	case .I64tof64, .Ui64tof64:
		return lift_integer_to_float(instruction, C28X_BINARY64, 64, instruction.id == .I64tof64)
	case .F32toi32, .F32toui32:
		return lift_float_to_integer(instruction, C28X_BINARY32, 32, instruction.id == .F32toi32)
	case .F32toi16, .F32toui16:
		return lift_float_to_integer(instruction, C28X_BINARY32, 16, instruction.id == .F32toi16)
	case .F32toi16r, .F32toui16r:
		return lift_float_to_integer(instruction, C28X_BINARY32, 16, instruction.id == .F32toi16r, true)
	case .F64toi32, .F64toui32:
		return lift_float_to_integer(instruction, C28X_BINARY64, 32, instruction.id == .F64toi32)
	case .F64toi64, .F64toui64:
		return lift_float_to_integer(instruction, C28X_BINARY64, 64, instruction.id == .F64toi64)
	case .F32tof64, .F32dtof64:
		return lift_widen(instruction)
	case .F64tof32:
		return lift_narrow(instruction)
	case .Setflg, .Save:
		if instruction.nops != 1 || instruction.ops[0].kind != .Fsetflg {
			return nil
		}
		return lift_save(instruction) if instruction.id == .Save else set_flags(&instruction.ops[0])
	case .Restore:
		return lift_restore()
	case .Movst0:
		return lift_movst0(instruction)
	case .Testtf:
		condition := fpu_condition(&instruction.ops[0]) if instruction.nops == 1 else nil
		return il_setg("tf", condition) if condition != nil else nil
	case .Push, .Pop:
		return lift_push_pop_rb(instruction)
	case .Divf32:
		return c28x_lift_divf32(instruction)
	case .Sqrtf32:
		return c28x_lift_sqrtf32(instruction)
	case .Mpy2pif32, .Div2pif32:
		return c28x_lift_scale_2pi(instruction)
	}
	return c28x_lift_integer_division(instruction)
}
