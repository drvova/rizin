// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of TriCore: the access to the operands and to the status word, which the
// files tricore_il_*.odin share, and the choice between them.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

TRICORE_WORD_BITS :: 32
TRICORE_DOUBLE_WORD_BITS :: 64
TRICORE_WORD_BYTES :: 4

// Fields of the program status word (PSW).
TRICORE_PSW_CARRY :: u32(0x80000000)
TRICORE_PSW_OVERFLOW :: u32(0x40000000)
TRICORE_PSW_STICKY_OVERFLOW :: u32(0x20000000)
TRICORE_PSW_ADVANCED_OVERFLOW :: u32(0x10000000)
TRICORE_PSW_STICKY_ADVANCED_OVERFLOW :: u32(0x08000000)
TRICORE_PSW_ROUNDING :: u32(0x03000000)

@(private = "file")
ADDRESS_BITS :: 32

// An instruction which is lifted.
Tricore_Lifter :: struct {
	instruction: ^cs.cs_insn,
	operands:    []cs.cs_tricore_op,
	// The bits of the instruction
	word:        u32,
	// The architecture version
	mode:        cs.cs_mode,
}

// Compares the kinds of the operands with a shape of letters: 'r' is an address or
// data register, 'p' a pair of them, 'i' an immediate, 'v' a register or an
// immediate and 'm' is memory. All other functions rely on it, because the
// operands of the same instruction depend on the CPU.
tricore_operands_are :: proc "contextless" (l: ^Tricore_Lifter, shape: string) -> bool {
	if len(l.operands) != len(shape) {
		return false
	}
	for &op, i in l.operands {
		is_immediate := op.type == cs.TRICORE_OP_IMM
		is_register := op.type == cs.TRICORE_OP_REG
		is_single := is_register && op.reg >= cs.TRICORE_REG_A0 && op.reg <= cs.TRICORE_REG_D15
		ok := false
		switch shape[i] {
		case 'r':
			ok = is_single
		case 'p':
			ok = is_register && tricore_is_pair(op.reg)
		case 'i':
			ok = is_immediate
		case 'v':
			ok = is_single || is_immediate
		case 'm':
			ok = op.type == cs.TRICORE_OP_MEM
		}
		if !ok {
			return false
		}
	}
	return true
}

tricore_is_pair :: proc "contextless" (register: u32) -> bool {
	return register >= cs.TRICORE_REG_E0 && register <= cs.TRICORE_REG_P14
}

// Whether the first operand exists and is a pair of registers.
tricore_has_double_result :: proc "contextless" (l: ^Tricore_Lifter) -> bool {
	return len(l.operands) > 0 && tricore_is_pair(l.operands[0].reg)
}

// Returns the index of a register in TRICORE_REGISTERS, for a pair that of the
// register with the lower half.
tricore_register_index :: proc "contextless" (register: u32) -> u32 {
	if register >= cs.TRICORE_REG_P0 {
		return (register - cs.TRICORE_REG_P0) * 2
	}
	if register >= cs.TRICORE_REG_E0 {
		return TRICORE_BANK_SIZE + (register - cs.TRICORE_REG_E0) * 2
	}
	return register - cs.TRICORE_REG_A0
}

tricore_immediate :: proc "contextless" (l: ^Tricore_Lifter, index: int) -> u32 {
	return u32(l.operands[index].imm)
}

tricore_word_bits :: proc "contextless" (l: ^Tricore_Lifter, start, length: u32) -> u32 {
	return l.word >> start & (1 << length - 1)
}

// Returns the size of the constant which is the last source operand, or 32 if
// Capstone always extends it in the right way.
@(private = "file")
constant_bits :: proc "contextless" (l: ^Tricore_Lifter) -> u32 {
	switch l.instruction.bytes[0] {
	case 0x13, 0x33, 0x53, 0xab, 0x8b, 0x8f:
		return 9
	case 0x9f, 0xbf, 0xdf, 0xff:
		return 4
	case 0xfb:
		return 16
	}
	return TRICORE_WORD_BITS
}

// Returns the value of a register, of a pair of registers (64 bits) or of an
// immediate. Capstone does not know which instructions extend the sign of the
// immediate.
tricore_source :: proc "contextless" (l: ^Tricore_Lifter, index: int, is_signed: bool) -> ^il.Pure {
	op := &l.operands[index]
	if op.type == cs.TRICORE_OP_IMM {
		unused := TRICORE_WORD_BITS - constant_bits(l)
		x := u32(op.imm) << unused
		return il_u32(u64(u32(i32(x) >> unused) if is_signed else x >> unused))
	}
	register := tricore_register_index(op.reg)
	if tricore_is_pair(op.reg) {
		return il_append(il_varg(TRICORE_REGISTERS[register + 1]), il_varg(TRICORE_REGISTERS[register]))
	}
	return il_varg(TRICORE_REGISTERS[register])
}

tricore_value :: proc "contextless" (l: ^Tricore_Lifter, index: int) -> ^il.Pure {
	return tricore_source(l, index, true)
}

// Returns the name of the register with the lower half of a pair, or of a single
// register.
tricore_low_name :: proc "contextless" (l: ^Tricore_Lifter, index: int) -> cstring {
	return TRICORE_REGISTERS[tricore_register_index(l.operands[index].reg)]
}

tricore_high_name :: proc "contextless" (l: ^Tricore_Lifter, index: int) -> cstring {
	return TRICORE_REGISTERS[tricore_register_index(l.operands[index].reg) + 1]
}

tricore_low_word :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_unsigned(TRICORE_WORD_BITS, x)
}

tricore_high_word :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_unsigned(TRICORE_WORD_BITS, il_shiftr0(x, il_u8(TRICORE_WORD_BITS)))
}

// Writes a register, or 64 bits to a pair of registers.
tricore_write :: proc "contextless" (l: ^Tricore_Lifter, index: int, x: ^il.Pure) -> ^il.Effect {
	if !tricore_is_pair(l.operands[index].reg) {
		return il_setg(tricore_low_name(l, index), x)
	}
	return il_seq(
		il_setl("pair", x),
		il_setg(tricore_low_name(l, index), tricore_low_word(il_varl("pair"))),
		il_setg(tricore_high_name(l, index), tricore_high_word(il_varl("pair"))),
	)
}

// Returns the sequence of two effects of which one can be nil.
tricore_then :: proc "contextless" (first, second: ^il.Effect) -> ^il.Effect {
	if first == nil {
		return second
	}
	return il_seq(first, second) if second != nil else first
}

tricore_bool_word :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_bool_to_bv(x, TRICORE_WORD_BITS)
}

tricore_extend :: proc "contextless" (bits: u32, is_signed: bool, x: ^il.Pure) -> ^il.Pure {
	return il_signed(bits, x) if is_signed else il_unsigned(bits, x)
}

// Whether one of the bits of a global variable is set.
tricore_any_bit :: proc "contextless" (name: cstring, mask: u32) -> ^il.Pure {
	return il_non_zero(il_logand(il_varg(name), il_u32(u64(mask))))
}

// Replaces the bits of a global variable which are in the mask.
tricore_set_bits :: proc "contextless" (name: cstring, mask: u32, x: ^il.Pure) -> ^il.Effect {
	return il_setg(name, il_logor(il_logand(il_varg(name), il_u32(u64(~mask))), x))
}

// Sets the status flags of an arithmetic instruction. The carry does not change if
// it is nil, the overflow flags are cleared then. Their sticky bits are only ever set.
tricore_set_status :: proc "contextless" (carry, overflow, advanced: ^il.Pure) -> ^il.Effect {
	mask := TRICORE_PSW_OVERFLOW | TRICORE_PSW_ADVANCED_OVERFLOW
	bits: ^il.Pure
	if overflow != nil {
		bits = il_ite(overflow, il_u32(u64(TRICORE_PSW_OVERFLOW | TRICORE_PSW_STICKY_OVERFLOW)), il_u32(0))
	}
	if advanced != nil {
		set := TRICORE_PSW_ADVANCED_OVERFLOW | TRICORE_PSW_STICKY_ADVANCED_OVERFLOW
		x := il_ite(advanced, il_u32(u64(set)), il_u32(0))
		bits = il_logor(bits, x) if bits != nil else x
	}
	if carry != nil {
		mask |= TRICORE_PSW_CARRY
		x := il_ite(carry, il_u32(u64(TRICORE_PSW_CARRY)), il_u32(0))
		bits = il_logor(bits, x) if bits != nil else x
	}
	if bits == nil {
		return il_setg("PSW", il_logand(il_varg("PSW"), il_u32(u64(~mask))))
	}
	return tricore_set_bits("PSW", mask, bits)
}

// Returns the effect of an instruction, or nil if it is not supported.
tricore_lift :: proc "contextless" (instruction: ^cs.cs_insn, mode: cs.cs_mode) -> ^il.Effect {
	if instruction.detail == nil {
		return nil
	}
	details := &instruction.detail.tricore
	lifter := Tricore_Lifter {
		instruction = instruction,
		operands    = details.operands[:details.op_count],
		word        = u32(instruction.bytes[0]) | u32(instruction.bytes[1]) << 8,
		mode        = mode,
	}
	if instruction.size == TRICORE_WORD_BYTES {
		lifter.word |= u32(instruction.bytes[2]) << 16 | u32(instruction.bytes[3]) << 24
	}
	// Each of them knows other instructions.
	if effect, is_known := tricore_lift_arithmetic(&lifter); is_known {
		return effect
	}
	if effect, is_known := tricore_lift_bits(&lifter); is_known {
		return effect
	}
	if effect, is_known := tricore_lift_multiply(&lifter); is_known {
		return effect
	}
	if effect, is_known := tricore_lift_memory(&lifter); is_known {
		return effect
	}
	if effect, is_known := tricore_lift_control(&lifter); is_known {
		return effect
	}
	return tricore_lift_float(&lifter)
}

// Traps are not modeled, their effect is empty.
@(private = "file")
trap_hook :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
}

tricore_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(ADDRESS_BITS, false, ADDRESS_BITS)
	if config == nil {
		return nil
	}
	config.reg_bindings = &TRICORE_REGISTERS[0]
	trap := il.rz_il_effect_label_new("trap", .Syscall)
	if trap != nil {
		trap.target.hook = rawptr(trap_hook)
		rz_analysis_il_config_add_label(config, trap)
	}
	return config
}
