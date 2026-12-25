// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of jumps, calls, contexts and system instructions of TriCore.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

// Enables the call depth counter, which is in the bits below.
@(private = "file")
PSW_CALL_DEPTH_ENABLE :: 0x80

// Segment and offset of a context save area in the registers FCX and PCXI.
@(private = "file")
LINK :: 0x000fffff

@(private = "file")
LINK_SEGMENT :: 0x000f0000

@(private = "file")
LINK_OFFSET :: 0x0000ffff

// The current CPU priority number in ICR.
@(private = "file")
PRIORITY :: 0xff

@(private = "file")
DEBUG_ENABLE :: 1

@(private = "file")
DEBUG_TRAP_ACTIVE :: 1

// The address of the program counter as core register.
@(private = "file")
PROGRAM_COUNTER :: 0xfe08

@(private = "file")
CONTEXT_WORDS :: 16

// The registers of a context in the order in which they are in the memory.
@(private = "file")
Context :: [CONTEXT_WORDS]cstring

@(rodata, private = "file")
UPPER_CONTEXT := Context {
	"PCXI",
	"PSW",
	"a10",
	"a11",
	"d8",
	"d9",
	"d10",
	"d11",
	"a12",
	"a13",
	"a14",
	"a15",
	"d12",
	"d13",
	"d14",
	"d15",
}

@(rodata, private = "file")
LOWER_CONTEXT := Context {
	"PCXI",
	"a11",
	"a2",
	"a3",
	"d0",
	"d1",
	"d2",
	"d3",
	"a4",
	"a5",
	"a6",
	"a7",
	"d4",
	"d5",
	"d6",
	"d7",
}

@(private = "file")
context_registers :: proc "contextless" (is_upper: bool) -> ^Context {
	return &UPPER_CONTEXT if is_upper else &LOWER_CONTEXT
}

@(private = "file")
context_word_address :: proc "contextless" (index: int) -> ^il.Pure {
	return il_add(il_varl("ea"), il_u32(u64(index * TRICORE_WORD_BYTES))) if index != 0 else il_varl("ea")
}

@(private = "file")
store_context :: proc "contextless" (registers: ^Context) -> ^il.Effect {
	effect: ^il.Effect
	for name, i in registers {
		effect = tricore_then(effect, il_storew(context_word_address(i), il_varg(name)))
	}
	return effect
}

// Loads the words from first up to and without end.
@(private = "file")
load_context :: proc "contextless" (registers: ^Context, first: int, end := CONTEXT_WORDS) -> ^il.Effect {
	effect: ^il.Effect
	for i in first ..< end {
		x := il_loadw(TRICORE_WORD_BITS, context_word_address(i))
		effect = tricore_then(effect, il_setg(registers[i], x))
	}
	return effect
}

// Returns the address of the context save area in a register.
@(private = "file")
context_address :: proc "contextless" (link: cstring) -> ^il.Pure {
	return il_logor(
		il_shiftl0(il_logand(il_varg(link), il_u32(LINK_SEGMENT)), il_u8(12)),
		il_shiftl0(il_logand(il_varg(link), il_u32(LINK_OFFSET)), il_u8(6)),
	)
}

// The positions of the fields which have moved in version 1.6.1.
@(private = "file")
System_Fields :: struct {
	// The previous CPU priority number in PCXI
	priority:                  u32,
	// The previous interrupt enable in PCXI
	previous_interrupt_enable: u32,
	// Set in PCXI if the context is an upper context
	is_upper:                  u32,
	// The interrupt enable in ICR
	interrupt_enable:          u32,
}

@(private = "file")
system_fields :: proc "contextless" (l: ^Tricore_Lifter) -> System_Fields {
	switch l.mode {
	case cs.CS_MODE_TRICORE_110,
	     cs.CS_MODE_TRICORE_120,
	     cs.CS_MODE_TRICORE_130,
	     cs.CS_MODE_TRICORE_131,
	     cs.CS_MODE_TRICORE_160:
		return {24, 23, 22, 8}
	}
	return {22, 21, 20, 15}
}

// Moves one bit of a global variable to another position.
@(private = "file")
moved_bit :: proc "contextless" (name: cstring, from, to: u32) -> ^il.Pure {
	bit := il_logand(il_varg(name), il_u32(1 << from))
	return il_shiftr0(bit, il_u8(u64(from - to))) if from > to else il_shiftl0(bit, il_u8(u64(to - from)))
}

// Stores a context into the first free context save area and puts it onto the list
// of the used ones.
@(private = "file")
save_context :: proc "contextless" (l: ^Tricore_Lifter, is_upper: bool) -> ^il.Effect {
	fields := system_fields(l)
	mask: u32 = PRIORITY << fields.priority | 1 << fields.previous_interrupt_enable | 1 << fields.is_upper | LINK
	link := il_logor(
		il_logand(il_varg("FCX"), il_u32(LINK)),
		il_logor(
			il_shiftl0(il_logand(il_varg("ICR"), il_u32(PRIORITY)), il_u8(u64(fields.priority))),
			moved_bit("ICR", fields.interrupt_enable, fields.previous_interrupt_enable),
		),
	)
	if is_upper {
		link = il_logor(link, il_u32(1 << fields.is_upper))
	}
	return il_seq(
		il_setl("ea", context_address("FCX")),
		il_setl("next", il_loadw(TRICORE_WORD_BITS, il_varl("ea"))),
		store_context(context_registers(is_upper)),
		tricore_set_bits("PCXI", mask, link),
		tricore_set_bits("FCX", LINK, il_logand(il_varl("next"), il_u32(LINK))),
	)
}

// Loads the context to which PCXI points and returns its save area to the list of
// the free ones.
@(private = "file")
restore_context :: proc "contextless" (is_upper: bool) -> ^il.Effect {
	return il_seq(
		il_setl("ea", context_address("PCXI")),
		il_setl("next", il_loadw(TRICORE_WORD_BITS, il_varl("ea"))),
		load_context(context_registers(is_upper), 1),
		il_storew(il_varl("ea"), il_varg("FCX")),
		tricore_set_bits("FCX", LINK, il_logand(il_varg("PCXI"), il_u32(LINK))),
		il_setg("PCXI", il_varl("next")),
	)
}

// `ldlcx`, `lducx`, `stlcx` and `stucx`, which do not change the lists of the
// context save areas.
@(private = "file")
transfer_context :: proc "contextless" (l: ^Tricore_Lifter, is_upper, is_store: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "m") && !tricore_operands_are(l, "i") && !tricore_operands_are(l, "ri") {
		return nil
	}
	address, ok := tricore_address_operand(l, 0, TRICORE_WORD_BYTES)
	if !ok {
		return nil
	}
	if len(l.operands) == 2 {
		address.offset = i32(tricore_immediate(l, 1))
	}
	registers := context_registers(is_upper)
	// The link and the word after it are not loaded.
	return il_seq(
		tricore_address_before(address),
		store_context(registers) if is_store else load_context(registers, 2),
	)
}

// Returns the mask of the call depth counter, whose size is given by the set bits
// before it. It is 0 if the counter is disabled.
@(private = "file")
call_depth_mask :: proc "contextless" () -> ^il.Pure {
	mask := il_u32(0)
	for bits in u64(1) ..= 6 {
		// The counter with this size is below the first cleared bit.
		is_clear := il_is_zero(il_logand(il_varg("PSW"), il_u32(1 << bits)))
		mask = il_ite(is_clear, il_u32(1 << bits - 1), mask)
	}
	return mask
}

// Counts the depth of the calls if it is enabled. An overflow would be a trap,
// which is not modeled.
@(private = "file")
count_call_depth :: proc "contextless" (is_return: bool) -> ^il.Effect {
	depth := il_sub(il_varg("PSW"), il_u32(1)) if is_return else il_add(il_varg("PSW"), il_u32(1))
	others := il_logand(il_varg("PSW"), il_lognot(il_varl("mask")))
	return il_branch(
		tricore_any_bit("PSW", PSW_CALL_DEPTH_ENABLE),
		il_seq(
			il_setl("mask", call_depth_mask()),
			il_setg("PSW", il_logor(others, il_logand(depth, il_varl("mask")))),
		),
		il_nop(),
	)
}

@(private = "file")
next_address :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Pure {
	return il_u32(u64(u32(l.instruction.address + u64(l.instruction.size))))
}

@(private = "file")
instruction_address :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_logand(x, il_u32(0xfffffffe))
}

@(private = "file")
set_return_target :: proc "contextless" () -> ^il.Effect {
	return il_setl("target", instruction_address(il_varg("a11")))
}

// Returns the address of a jump from an immediate or an address register.
@(private = "file")
jump_target :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Pure {
	x := tricore_value(l, 0)
	return x if l.operands[0].type == cs.TRICORE_OP_IMM else instruction_address(x)
}

@(private = "file")
jump_to_immediate :: proc "contextless" (l: ^Tricore_Lifter, index: int) -> ^il.Effect {
	return il_jmp(il_u32(u64(tricore_immediate(l, index))))
}

@(private = "file")
lift_jump :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	return il_jmp(jump_target(l)) if tricore_operands_are(l, "v") else nil
}

// `jl`, `jla` and `jli`: jumps and writes the address of the next instruction to A[11].
@(private = "file")
lift_jump_and_link :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "v") {
		return nil
	}
	return il_seq(il_setl("target", jump_target(l)), il_setg("a11", next_address(l)), il_jmp(il_varl("target")))
}

@(private = "file")
lift_call :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "v") {
		return nil
	}
	return il_seq(
		il_setl("target", jump_target(l)),
		count_call_depth(false),
		il_setg("PSW", il_logor(il_varg("PSW"), il_u32(PSW_CALL_DEPTH_ENABLE))),
		save_context(l, true),
		il_setg("a11", next_address(l)),
		il_jmp(il_varl("target")),
	)
}

@(private = "file")
lift_return :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		count_call_depth(true),
		set_return_target(),
		il_setl("rounding", il_logand(il_varg("PSW"), il_u32(u64(TRICORE_PSW_ROUNDING)))),
		restore_context(true),
		tricore_set_bits("PSW", TRICORE_PSW_ROUNDING, il_varl("rounding")),
		il_jmp(il_varl("target")),
	)
}

// Restores the interrupt enable and the priority from the previous ones in PCXI.
@(private = "file")
restore_priority :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	fields := system_fields(l)
	priority := il_logand(il_shiftr0(il_varg("PCXI"), il_u8(u64(fields.priority))), il_u32(PRIORITY))
	enable := moved_bit("PCXI", fields.previous_interrupt_enable, fields.interrupt_enable)
	return tricore_set_bits("ICR", PRIORITY | 1 << fields.interrupt_enable, il_logor(priority, enable))
}

@(private = "file")
lift_return_from_exception :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	return il_seq(set_return_target(), restore_priority(l), restore_context(true), il_jmp(il_varl("target")))
}

// `rfm`: returns from the debug monitor, whose context is where DCX points.
@(private = "file")
lift_return_from_monitor :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	inactive := il_logand(il_varg("DBGTCR"), il_u32(u64(~u32(DEBUG_TRAP_ACTIVE))))
	return il_branch(
		tricore_any_bit("DBGSR", DEBUG_ENABLE),
		il_seq(
			set_return_target(),
			restore_priority(l),
			il_setl("ea", il_varg("DCX")),
			load_context(&UPPER_CONTEXT, 0, 4),
			il_setg("DBGTCR", inactive),
			il_jmp(il_varl("target")),
		),
		il_nop(),
	)
}

// `bisr`: saves the lower context, enables the interrupts and sets the priority.
@(private = "file")
lift_begin_interrupt :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "i") {
		return nil
	}
	enable := u32(1) << system_fields(l).interrupt_enable
	priority := tricore_immediate(l, 0) & PRIORITY
	return il_seq(save_context(l, false), tricore_set_bits("ICR", PRIORITY | enable, il_u32(u64(enable | priority))))
}

@(private = "file")
lift_fast_call :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "v") {
		return nil
	}
	return il_seq(
		il_setl("target", jump_target(l)),
		il_setg("a10", il_sub(il_varg("a10"), il_u32(TRICORE_WORD_BYTES))),
		il_storew(il_varg("a10"), il_varg("a11")),
		il_setg("a11", next_address(l)),
		il_jmp(il_varl("target")),
	)
}

@(private = "file")
lift_fast_return :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		set_return_target(),
		il_setg("a11", il_loadw(TRICORE_WORD_BITS, il_varg("a10"))),
		il_setg("a10", il_add(il_varg("a10"), il_u32(TRICORE_WORD_BYTES))),
		il_jmp(il_varl("target")),
	)
}

// Compares two operands and jumps to the third one.
@(private = "file")
lift_compare_and_jump :: proc "contextless" (l: ^Tricore_Lifter, comparison: Tricore_Comparison) -> ^il.Effect {
	if !tricore_operands_are(l, "rvi") {
		return nil
	}
	return il_branch(tricore_compare_operands(l, comparison, 0, 1), jump_to_immediate(l, 2), il_nop())
}

// Compares a register with zero and jumps.
@(private = "file")
lift_test_and_jump :: proc "contextless" (l: ^Tricore_Lifter, comparison: Tricore_Comparison) -> ^il.Effect {
	if !tricore_operands_are(l, "ri") {
		return nil
	}
	condition := tricore_compare(comparison, tricore_value(l, 0), il_u32(0))
	return il_branch(condition, jump_to_immediate(l, 1), il_nop())
}

@(private = "file")
lift_test_bit_and_jump :: proc "contextless" (l: ^Tricore_Lifter, if_set: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rii") {
		return nil
	}
	bit := tricore_bit_of(tricore_value(l, 0), tricore_immediate(l, 1))
	return il_branch(il_non_zero(bit) if if_set else il_is_zero(bit), jump_to_immediate(l, 2), il_nop())
}

// `jned`, `jnei` and `loop`: compares a register, changes it by step and jumps if it
// was different.
@(private = "file")
lift_step_and_jump :: proc "contextless" (l: ^Tricore_Lifter, step: i64) -> ^il.Effect {
	end: ^il.Pure
	if tricore_operands_are(l, "rvi") {
		end = tricore_value(l, 1)
	} else if tricore_operands_are(l, "ri") {
		end = il_u32(0)
	} else {
		return nil
	}
	return il_seq(
		il_setl("continue", il_ne(tricore_value(l, 0), end)),
		tricore_write(l, 0, il_add(tricore_value(l, 0), il_s32(step))),
		il_branch(il_varl("continue"), jump_to_immediate(l, len(l.operands) - 1), il_nop()),
	)
}

@(private = "file")
lift_read_core_register :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "ri") {
		return nil
	}
	address := u16(tricore_immediate(l, 1))
	if address == PROGRAM_COUNTER {
		return tricore_write(l, 0, il_u32(u64(u32(l.instruction.address))))
	}
	name := tricore_core_register(address)
	return tricore_write(l, 0, il_varg(name)) if name != nil else nil
}

@(private = "file")
lift_write_core_register :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "ir") {
		return nil
	}
	name := tricore_core_register(u16(tricore_immediate(l, 0)))
	return il_setg(name, tricore_value(l, 1)) if name != nil else nil
}

// `disable`, which can also return the old state.
@(private = "file")
lift_disable_interrupts :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	position := system_fields(l).interrupt_enable
	disable := il_setg("ICR", il_logand(il_varg("ICR"), il_u32(u64(~(u32(1) << position)))))
	if !tricore_operands_are(l, "r") {
		return disable
	}
	return il_seq(tricore_write(l, 0, moved_bit("ICR", position, 0)), disable)
}

@(private = "file")
lift_enable_interrupts :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	return il_setg("ICR", il_logor(il_varg("ICR"), il_u32(1 << system_fields(l).interrupt_enable)))
}

@(private = "file")
lift_restore_interrupts :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "r") {
		return nil
	}
	position := system_fields(l).interrupt_enable
	state := il_logand(tricore_value(l, 0), il_u32(1))
	return tricore_set_bits("ICR", 1 << position, il_shiftl0(state, il_u8(u64(position))))
}

// `rstv`: clears the overflow flags.
@(private = "file")
lift_reset_overflow :: proc "contextless" () -> ^il.Effect {
	flags ::
		TRICORE_PSW_OVERFLOW |
		TRICORE_PSW_STICKY_OVERFLOW |
		TRICORE_PSW_ADVANCED_OVERFLOW |
		TRICORE_PSW_STICKY_ADVANCED_OVERFLOW
	return il_setg("PSW", il_logand(il_varg("PSW"), il_u32(u64(~flags))))
}

tricore_lift_control :: proc "contextless" (l: ^Tricore_Lifter) -> (effect: ^il.Effect, is_known: bool) {
	switch l.instruction.id {
	case cs.TRICORE_INS_LDLCX:
		effect = transfer_context(l, false, false)
	case cs.TRICORE_INS_LDUCX:
		effect = transfer_context(l, true, false)
	case cs.TRICORE_INS_STLCX:
		effect = transfer_context(l, false, true)
	case cs.TRICORE_INS_STUCX:
		effect = transfer_context(l, true, true)
	case cs.TRICORE_INS_J, cs.TRICORE_INS_JA, cs.TRICORE_INS_JI, cs.TRICORE_INS_LOOPU:
		effect = lift_jump(l)
	case cs.TRICORE_INS_JL, cs.TRICORE_INS_JLA, cs.TRICORE_INS_JLI:
		effect = lift_jump_and_link(l)
	case cs.TRICORE_INS_CALL, cs.TRICORE_INS_CALLA, cs.TRICORE_INS_CALLI:
		effect = lift_call(l)
	case cs.TRICORE_INS_FCALL, cs.TRICORE_INS_FCALLA, cs.TRICORE_INS_FCALLI:
		effect = lift_fast_call(l)
	case cs.TRICORE_INS_RET:
		effect = lift_return()
	case cs.TRICORE_INS_FRET:
		effect = lift_fast_return()
	case cs.TRICORE_INS_JEQ, cs.TRICORE_INS_JEQ_A:
		effect = lift_compare_and_jump(l, .Equal)
	case cs.TRICORE_INS_JNE, cs.TRICORE_INS_JNE_A:
		effect = lift_compare_and_jump(l, .Not_Equal)
	case cs.TRICORE_INS_JGE:
		effect = lift_compare_and_jump(l, .Greater_Equal)
	case cs.TRICORE_INS_JGE_U:
		effect = lift_compare_and_jump(l, .Greater_Equal_Unsigned)
	case cs.TRICORE_INS_JLT:
		effect = lift_compare_and_jump(l, .Less)
	case cs.TRICORE_INS_JLT_U:
		effect = lift_compare_and_jump(l, .Less_Unsigned)
	case cs.TRICORE_INS_JZ, cs.TRICORE_INS_JZ_A:
		effect = lift_test_and_jump(l, .Equal)
	case cs.TRICORE_INS_JNZ, cs.TRICORE_INS_JNZ_A:
		effect = lift_test_and_jump(l, .Not_Equal)
	case cs.TRICORE_INS_JGEZ:
		effect = lift_test_and_jump(l, .Greater_Equal)
	case cs.TRICORE_INS_JGTZ:
		effect = lift_test_and_jump(l, .Greater)
	case cs.TRICORE_INS_JLEZ:
		effect = lift_test_and_jump(l, .Less_Equal)
	case cs.TRICORE_INS_JLTZ:
		effect = lift_test_and_jump(l, .Less)
	case cs.TRICORE_INS_JZ_T:
		effect = lift_test_bit_and_jump(l, false)
	case cs.TRICORE_INS_JNZ_T:
		effect = lift_test_bit_and_jump(l, true)
	case cs.TRICORE_INS_JNED, cs.TRICORE_INS_LOOP:
		effect = lift_step_and_jump(l, -1)
	case cs.TRICORE_INS_JNEI:
		effect = lift_step_and_jump(l, 1)
	case cs.TRICORE_INS_BISR:
		effect = lift_begin_interrupt(l)
	case cs.TRICORE_INS_SVLCX:
		effect = save_context(l, false)
	case cs.TRICORE_INS_RSLCX:
		effect = restore_context(false)
	case cs.TRICORE_INS_RFE:
		effect = lift_return_from_exception(l)
	case cs.TRICORE_INS_RFM:
		effect = lift_return_from_monitor(l)
	case cs.TRICORE_INS_MFCR:
		effect = lift_read_core_register(l)
	case cs.TRICORE_INS_MTCR:
		effect = lift_write_core_register(l)
	case cs.TRICORE_INS_DISABLE:
		effect = lift_disable_interrupts(l)
	case cs.TRICORE_INS_ENABLE:
		effect = lift_enable_interrupts(l)
	case cs.TRICORE_INS_RESTORE:
		effect = lift_restore_interrupts(l)
	case cs.TRICORE_INS_RSTV:
		effect = lift_reset_overflow()
	case cs.TRICORE_INS_DEBUG,
	     cs.TRICORE_INS_DSYNC,
	     cs.TRICORE_INS_ISYNC,
	     cs.TRICORE_INS_NOP,
	     cs.TRICORE_INS_SYSCALL,
	     cs.TRICORE_INS_TRAPSV,
	     cs.TRICORE_INS_TRAPV,
	     cs.TRICORE_INS_WAIT:
		effect = il_nop()
	case:
		return nil, false
	}
	return effect, true
}
