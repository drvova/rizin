// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The lifter of the TMS320C6000: the registers of the IL VM, the access to operands
// and the lift of one instruction. Forms without a lift give nil, which leaves the
// analysis op without IL.
//
// An instruction is lifted as if it ran alone and wrote its results at once. When
// they land, and what the rest of its execute packet and the packets after it see
// meanwhile, is the business of c6x_lift_window().
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// The registers bound to variables of the VM: the general ones, then the control
// registers which MVC reaches, those of every C6000, of C64x+ and for floats. Only
// what the profile of the variant has may be bound. PCE1 is left to the program
// counter of the VM: bound as a variable it would be written back over the PC of the
// profile after every run of steps.
//
// Bindings end with a nil: the empty names of the float registers where there are
// none, else the field after them.
@(private = "file")
Bindings_32 :: struct {
	a, b:     [32]cstring,
	control:  [10]cstring,
	extended: [16]cstring,
	float:    [3]cstring,
	end:      cstring,
}

@(private = "file")
Bindings_16 :: struct {
	a, b:    [16]cstring,
	control: [10]cstring,
	float:   [3]cstring,
	end:     cstring,
}

@(private = "file")
CONTROL_NAMES :: [10]cstring{"amr", "csr", "gfpgfr", "icr", "ier", "ifr", "irp", "isr", "istp", "nrp"}

@(private = "file")
EXTENDED_NAMES :: [16]cstring {
	"dier", "dnum", "ecr", "efr", "gplya", "gplyb", "ierr", "ilc", "itsr",
	"ntsr", "rep", "rilc", "ssr", "tsch", "tscl", "tsr",
}

@(private = "file")
FLOAT_NAMES :: [3]cstring{"fadcr", "faucr", "fmcr"}

@(private = "file")
A_NAMES :: [32]cstring {
	"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15",
	"a16", "a17", "a18", "a19", "a20", "a21", "a22", "a23", "a24", "a25", "a26", "a27", "a28", "a29", "a30", "a31",
}

@(private = "file")
B_NAMES :: [32]cstring {
	"b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9", "b10", "b11", "b12", "b13", "b14", "b15",
	"b16", "b17", "b18", "b19", "b20", "b21", "b22", "b23", "b24", "b25", "b26", "b27", "b28", "b29", "b30", "b31",
}

@(private = "file")
A_LOW_NAMES :: [16]cstring {
	"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15",
}

@(private = "file")
B_LOW_NAMES :: [16]cstring {
	"b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9", "b10", "b11", "b12", "b13", "b14", "b15",
}

@(rodata, private = "file")
FIXED_32 := Bindings_32 {
	a        = A_NAMES,
	b        = B_NAMES,
	control  = CONTROL_NAMES,
	extended = EXTENDED_NAMES,
}

@(rodata, private = "file")
FLOAT_32 := Bindings_32 {
	a        = A_NAMES,
	b        = B_NAMES,
	control  = CONTROL_NAMES,
	extended = EXTENDED_NAMES,
	float    = FLOAT_NAMES,
}

@(rodata, private = "file")
FIXED_16 := Bindings_16 {
	a       = A_LOW_NAMES,
	b       = B_LOW_NAMES,
	control = CONTROL_NAMES,
}

@(rodata, private = "file")
FLOAT_16 := Bindings_16 {
	a       = A_LOW_NAMES,
	b       = B_LOW_NAMES,
	control = CONTROL_NAMES,
	float   = FLOAT_NAMES,
}

// The configuration of the VM: a 32-bit PC in little-endian memory of bytes.
@(export)
tms320_c6x_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	config := rz_analysis_il_config_new(32, false, 32)
	if config == nil {
		return nil
	}
	architecture := c6x_desc_from_cpu(rz_analysis_get_cpu(analysis))
	has_floats := architecture != nil && architecture.features & C6X_FEATURE_FP != 0
	if architecture != nil && architecture.num_regs <= 16 {
		config.reg_bindings = raw_data((has_floats ? &FLOAT_16 : &FIXED_16).a[:])
	} else {
		config.reg_bindings = raw_data((has_floats ? &FLOAT_32 : &FIXED_32).a[:])
	}
	return config
}

// The IL variable of general register number of side (0 = A, 1 = B).
c6x_il_reg :: proc "contextless" (side, number: u8) -> cstring {
	return side & 1 == 0 ? FIXED_32.a[number & 31] : FIXED_32.b[number & 31]
}

// The IL variable of the register offset registers after the first one of an operand.
c6x_register_name :: proc "contextless" (register: C6x_Register_Operand, offset: u8 = 0) -> cstring {
	return c6x_il_reg(u8(register.side), register.num + offset)
}

// The value of a register or constant, or nil for another kind of operand.
c6x_read_word_of :: proc "contextless" (operand: ^C6x_Operand) -> ^il.Pure {
	#partial switch operand.kind {
	case .Reg:
		return il_varg(c6x_register_name(operand.v.reg))
	case .Imm:
		return il_s32(operand.v.imm.value)
	}
	return nil
}

// The register of a pair, 0 for the even one with the low word, or nil if the operand
// is no pair.
c6x_read_half_pair :: proc "contextless" (operand: ^C6x_Operand, index: u8) -> ^il.Pure {
	return operand.kind == .Regpair ? il_varg(c6x_register_name(operand.v.reg, index)) : nil
}

// The register of a quad, 0 for the least significant one, or nil for no quad.
c6x_read_quarter :: proc "contextless" (operand: ^C6x_Operand, index: u8) -> ^il.Pure {
	return operand.kind == .Regquad ? il_varg(c6x_register_name(operand.v.reg, index)) : nil
}

// The 64 bits of a pair, or nil if the operand is none.
c6x_read_pair :: proc "contextless" (operand: ^C6x_Operand) -> ^il.Pure {
	if operand.kind != .Regpair {
		return nil
	}
	return il_append(c6x_read_half_pair(operand, 1), c6x_read_half_pair(operand, 0))
}

// Either both operands or none, freeing the one there is.
c6x_both :: #force_inline proc "contextless" (a, b: ^il.Pure) -> (first, second: ^il.Pure, ok: bool) {
	if a == nil || b == nil {
		il.rz_il_op_pure_free(a)
		il.rz_il_op_pure_free(b)
		return nil, nil, false
	}
	return a, b, true
}

// The first two operands, which are words.
c6x_read_words :: proc "contextless" (insn: ^C6x_Instruction) -> (a, b: ^il.Pure, ok: bool) {
	return c6x_both(c6x_read_word_of(&insn.ops[0]), c6x_read_word_of(&insn.ops[1]))
}

// The register index of each of the first two operands, which are pairs.
c6x_read_half_pairs :: proc "contextless" (insn: ^C6x_Instruction, index: u8) -> (a, b: ^il.Pure, ok: bool) {
	return c6x_both(c6x_read_half_pair(&insn.ops[0], index), c6x_read_half_pair(&insn.ops[1], index))
}

// The register index of each of the first two operands, which are quads.
c6x_read_quarters :: proc "contextless" (insn: ^C6x_Instruction, index: u8) -> (a, b: ^il.Pure, ok: bool) {
	return c6x_both(c6x_read_quarter(&insn.ops[0], index), c6x_read_quarter(&insn.ops[1], index))
}

// The first two operands, which are pairs, as 64 bits each.
c6x_read_pairs :: proc "contextless" (insn: ^C6x_Instruction) -> (a, b: ^il.Pure, ok: bool) {
	return c6x_both(c6x_read_pair(&insn.ops[0]), c6x_read_pair(&insn.ops[1]))
}

// The register index of each of the first two operands of a double-word form, where a
// word applies to both registers of the other one.
c6x_read_lanes :: proc "contextless" (insn: ^C6x_Instruction, index: u8) -> (a, b: ^il.Pure, ok: bool) {
	read :: proc "contextless" (operand: ^C6x_Operand, index: u8) -> ^il.Pure {
		return operand.kind == .Regpair ? c6x_read_half_pair(operand, index) : c6x_read_word_of(operand)
	}
	return c6x_both(read(&insn.ops[0], index), read(&insn.ops[1], index))
}

// Write a word. The value is freed if the operand is no register.
c6x_write_word :: proc "contextless" (operand: ^C6x_Operand, value: ^il.Pure) -> ^il.Effect {
	if operand.kind != .Reg {
		il.rz_il_op_pure_free(value)
		return nil
	}
	return il_setg(c6x_register_name(operand.v.reg), value)
}

// Write 64 bits, the low word into the even register. The value is freed if the
// operand is no pair.
c6x_write_pair :: proc "contextless" (operand: ^C6x_Operand, value: ^il.Pure) -> ^il.Effect {
	if operand.kind != .Regpair {
		il.rz_il_op_pure_free(value)
		return nil
	}
	return il_seq(
		il_setl("_d", value),
		il_setg(c6x_register_name(operand.v.reg), il_unsigned(32, il_varl("_d"))),
		il_setg(c6x_register_name(operand.v.reg, 1), il_unsigned(32, il_shiftr0(il_varl("_d"), il_u32(32)))),
	)
}

// Write a word into each register of a pair. Both are freed if one is nil.
c6x_write_halves :: proc "contextless" (operand: ^C6x_Operand, odd, even: ^il.Pure) -> ^il.Effect {
	high, low, ok := c6x_both(odd, even)
	return ok ? c6x_write_pair(operand, il_append(high, low)) : nil
}

// Write a word into each register of a quad, the least significant one first, all of
// them computed before any register is written. They are freed if one is nil or the
// operand is no quad.
c6x_write_quad :: proc "contextless" (operand: ^C6x_Operand, words: [4]^il.Pure) -> ^il.Effect {
	is_complete := operand.kind == .Regquad
	for word in words {
		is_complete &&= word != nil
	}
	if !is_complete {
		for word in words {
			il.rz_il_op_pure_free(word)
		}
		return nil
	}
	return il_seq(
		il_setl("_q0", words[0]),
		il_setl("_q1", words[1]),
		il_setl("_q2", words[2]),
		il_setl("_q3", words[3]),
		il_setg(c6x_register_name(operand.v.reg, 0), il_varl("_q0")),
		il_setg(c6x_register_name(operand.v.reg, 1), il_varl("_q1")),
		il_setg(c6x_register_name(operand.v.reg, 2), il_varl("_q2")),
		il_setg(c6x_register_name(operand.v.reg, 3), il_varl("_q3")),
	)
}

// Lane index of a word, lanes of width bits counted from the least significant one.
c6x_lane :: proc "contextless" (value: ^il.Pure, index, width: u32) -> ^il.Pure {
	return il_unsigned(width, index != 0 ? il_shiftr0(value, il_u32(u64(index * width))) : value)
}

// Widen a value to length bits by its signedness.
c6x_extend :: proc "contextless" (length: u32, value: ^il.Pure, is_signed: bool) -> ^il.Pure {
	return is_signed ? il_signed(length, value) : il_unsigned(length, value)
}

// The lanes put together, the least significant one first.
c6x_join :: proc "contextless" (lanes: ..^il.Pure) -> ^il.Pure {
	result := lanes[0]
	for lane in lanes[1:] {
		result = il_append(lane, result)
	}
	return result
}

// Clamp a signed 64-bit value to 32 bits. The callers compute the exact result in 64
// bits, so that what a 32-bit operation would drop is visible here.
c6x_saturate32 :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_let(
		"_s",
		value,
		il_ite(
			il_sgt(il_varlp("_s"), il_s64(0x7fffffff)),
			il_u32(0x7fffffff),
			il_ite(
				il_slt(il_varlp("_s"), il_s64(-0x80000000)),
				il_u32(0x80000000),
				il_unsigned(32, il_varlp("_s")),
			),
		),
	)
}

// Clamp a signed 32-bit value to a signed one of width bits.
c6x_saturate :: proc "contextless" (value: ^il.Pure, width: u32) -> ^il.Pure {
	high := i64(1) << (width - 1) - 1
	low := -high - 1
	return il_let(
		"_sat",
		value,
		il_ite(
			il_sgt(il_varlp("_sat"), il_s32(high)),
			il_sn(width, high),
			il_ite(il_slt(il_varlp("_sat"), il_s32(low)), il_sn(width, low), il_unsigned(width, il_varlp("_sat"))),
		),
	)
}

// Run an effect only when the predicate of the instruction holds, where z tests the
// register for zero.
@(private = "file")
predicated :: proc "contextless" (insn: ^C6x_Instruction, effect: ^il.Effect) -> ^il.Effect {
	predicate := c6x_pred_reg_name(insn.creg)
	if effect == nil || predicate == nil {
		return effect
	}
	condition := insn.z ? il_is_zero(il_varg(predicate)) : il_non_zero(il_varg(predicate))
	return il_branch(condition, effect, il_nop())
}

// Lift an instruction at pc, or return nil for a form without a lift. The header of a
// fetch packet is no instruction, and a SPLOOP and its buffer controls are lifted
// with the whole loop by c6x_lift_window().
@(export)
c6x_lift :: proc "c" (insn: ^C6x_Instruction, pc: u64) -> ^il.Effect {
	if !util.precondition(insn != nil) {
		return nil
	}
	// each one takes the opcodes of its group and gives nil for the others
	effect := c6x_lift_control(insn, pc)
	if effect == nil {
		effect = c6x_lift_memory(insn)
	}
	if effect == nil {
		effect = c6x_lift_integer(insn)
	}
	if effect == nil {
		effect = c6x_lift_shift(insn)
	}
	if effect == nil {
		effect = c6x_lift_packed(insn)
	}
	if effect == nil {
		effect = c6x_lift_double_word(insn)
	}
	if effect == nil {
		effect = c6x_lift_multiply(insn)
	}
	if effect == nil {
		effect = c6x_lift_complex(insn)
	}
	if effect == nil {
		effect = c6x_lift_float(insn)
	}
	return predicated(insn, effect)
}

// Whether an instruction loads into the register which its address mode updates. It
// writes that register twice: the address in its own cycle, and what it loaded after
// its delay slots (SPRUFE8B, LDW: baseR is written in E1, dst in E5).
c6x_load_into_base :: proc "contextless" (insn: ^C6x_Instruction) -> bool {
	source := &insn.ops[0]
	destination := &insn.ops[1]
	if c6x_loaded_bytes(insn.id) == 0 ||
	   insn.nops != 2 ||
	   source.kind != .Mem ||
	   !c6x_updates_base(source.v.mem.mode) ||
	   source.v.mem.base_side != destination.v.reg.side {
		return false
	}
	number := destination.v.reg.num
	return number == source.v.mem.base || (destination.kind == .Regpair && number + 1 == source.v.mem.base)
}

// Lift one of the two writes of a load for which c6x_load_into_base() holds: the
// update of the address, or the load. Both read the registers as the instruction found
// them.
c6x_lift_load_part :: proc "contextless" (insn: ^C6x_Instruction, pc: u64, update: bool) -> ^il.Effect {
	if !util.precondition(c6x_load_into_base(insn)) {
		return nil
	}
	if update {
		return predicated(insn, c6x_lift_base_update(insn))
	}
	// the same access with its address computed and not written back
	load := insn^
	memory := &load.ops[0].v.mem
	#partial switch memory.mode {
	case .Predec_Cst:
		memory.mode = .Neg_Cst
	case .Preinc_Cst:
		memory.mode = .Pos_Cst
	case .Predec_Reg:
		memory.mode = .Neg_Reg
	case .Preinc_Reg:
		memory.mode = .Pos_Reg
	case:
		// the address is updated after the access, which is at the base
		memory.mode = .Pos_Cst
		memory.off_cst = 0
	}
	return c6x_lift(&load, pc)
}
