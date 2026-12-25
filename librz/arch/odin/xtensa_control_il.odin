// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the branches and jumps of Xtensa and the instructions for the register
// windows.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
Compare :: proc "c" (x, y: ^il.Pure) -> ^il.Pure

Xtensa_Ps_Field :: enum {
	Interrupt_Level,
	Exception_Mode,
	Old_Window_Base,
	Call_Increment,
	Window_Overflow_Enable,
}

@(private = "file")
Bit_Field :: struct {
	offset: u32,
	width:  u32,
}

@(rodata, private = "file")
PS_FIELDS := [Xtensa_Ps_Field]Bit_Field {
	.Interrupt_Level        = {0, 4},
	.Exception_Mode         = {4, 1},
	.Old_Window_Base        = {8, 4},
	.Call_Increment         = {16, 2},
	.Window_Overflow_Enable = {18, 1},
}

// The registers for the return address of the calls which move the window by 0 to
// 3 times 4 registers.
@(rodata, private = "file")
RETURN_REGISTERS := [4]cstring{"a0", "a4", "a8", "a12"}

@(rodata, private = "file")
EPC_REGISTERS := [7]cstring{"epc1", "epc2", "epc3", "epc4", "epc5", "epc6", "epc7"}
@(rodata, private = "file")
EPS_REGISTERS := [7]cstring{"eps1", "eps2", "eps3", "eps4", "eps5", "eps6", "eps7"}

// The upper 2 bits of a windowed return address are the call increment.
@(private = "file")
RETURN_ADDRESS_BITS :: 30
@(private = "file")
RETURN_ADDRESS_MASK :: 1 << RETURN_ADDRESS_BITS - 1

xtensa_set_ps :: proc "contextless" (field: Xtensa_Ps_Field, value: ^il.Pure) -> ^il.Effect {
	position := PS_FIELDS[field]
	return il_setg("ps", il_deposit32(il_varg("ps"), il_u32(u64(position.offset)), il_u32(u64(position.width)), value))
}

@(private = "file")
get_ps :: proc "contextless" (field: Xtensa_Ps_Field) -> ^il.Pure {
	position := PS_FIELDS[field]
	return il_extract32(il_varg("ps"), il_u32(u64(position.offset)), il_u32(u64(position.width)))
}

@(private = "file")
next_address :: proc "contextless" (x: ^Xtensa_Instruction) -> u64 {
	return x.address + u64(x.size)
}

// The address of a displacement which is relative to the instruction
@(private = "file")
target_address :: proc "contextless" (x: ^Xtensa_Instruction, index: u8) -> u64 {
	return x.address + u64(i64(xtensa_immediate(x, index)))
}

@(private = "file")
branch_if :: proc "contextless" (x: ^Xtensa_Instruction, condition: ^il.Pure, target: u8) -> ^il.Effect {
	return il_branch(condition, il_jmp(il_u32(target_address(x, target))), il_nop())
}

@(private = "file")
branch_registers :: proc "contextless" (x: ^Xtensa_Instruction, compare: Compare) -> ^il.Effect {
	return branch_if(x, compare(xtensa_read(x, 0), xtensa_read(x, 1)), 2)
}

@(private = "file")
branch_immediate :: proc "contextless" (x: ^Xtensa_Instruction, compare: Compare) -> ^il.Effect {
	return branch_if(x, compare(xtensa_read(x, 0), xtensa_constant(x, 1)), 2)
}

@(private = "file")
branch_zero :: proc "contextless" (x: ^Xtensa_Instruction, compare: Compare) -> ^il.Effect {
	return branch_if(x, compare(xtensa_read(x, 0), il_u32(0)), 1)
}

// Branches if the bit is set or clear. The operand is its number.
@(private = "file")
branch_bit :: proc "contextless" (x: ^Xtensa_Instruction, number: ^il.Pure, is_set: bool) -> ^il.Effect {
	bit := il_extract32(xtensa_read(x, 0), il_varl("b"), il_u32(1))
	return il_seq(
		// The numbers would be inverted for a big endian CPU, which Capstone refuses.
		il_setl("b", il_logxor(number, il_u32(0))),
		branch_if(x, il_non_zero(bit) if is_set else il_is_zero(bit), 2),
	)
}

xtensa_lift_branch :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	missing_bits :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Pure {
		return il_logand(il_lognot(xtensa_read(x, 0)), xtensa_read(x, 1))
	}
	common_bits :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Pure {
		return il_logand(xtensa_read(x, 0), xtensa_read(x, 1))
	}
	bit_number :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Pure {
		return il_extract32(xtensa_read(x, 1), il_u32(0), il_u32(5))
	}
	switch x.id {
	case cs.XTENSA_INS_BALL:
		return branch_if(x, il_is_zero(missing_bits(x)), 2)
	case cs.XTENSA_INS_BNALL:
		return branch_if(x, il_non_zero(missing_bits(x)), 2)
	case cs.XTENSA_INS_BANY:
		return branch_if(x, il_non_zero(common_bits(x)), 2)
	case cs.XTENSA_INS_BNONE:
		return branch_if(x, il_is_zero(common_bits(x)), 2)
	case cs.XTENSA_INS_BBC:
		return branch_bit(x, bit_number(x), false)
	case cs.XTENSA_INS_BBS:
		return branch_bit(x, bit_number(x), true)
	case cs.XTENSA_INS_BBCI:
		return branch_bit(x, xtensa_constant(x, 1), false)
	case cs.XTENSA_INS_BBSI:
		return branch_bit(x, xtensa_constant(x, 1), true)
	case cs.XTENSA_INS_BEQ:
		return branch_registers(x, il_eq)
	case cs.XTENSA_INS_BNE:
		return branch_registers(x, il_ne)
	case cs.XTENSA_INS_BGE:
		return branch_registers(x, il_sge)
	case cs.XTENSA_INS_BLT:
		return branch_registers(x, il_slt)
	case cs.XTENSA_INS_BGEU:
		return branch_registers(x, il_uge)
	case cs.XTENSA_INS_BLTU:
		return branch_registers(x, il_ult)
	case cs.XTENSA_INS_BEQI:
		return branch_immediate(x, il_eq)
	case cs.XTENSA_INS_BNEI:
		return branch_immediate(x, il_ne)
	case cs.XTENSA_INS_BGEI:
		return branch_immediate(x, il_sge)
	case cs.XTENSA_INS_BLTI:
		return branch_immediate(x, il_slt)
	case cs.XTENSA_INS_BGEUI:
		return branch_immediate(x, il_uge)
	case cs.XTENSA_INS_BLTUI:
		return branch_immediate(x, il_ult)
	case cs.XTENSA_INS_BEQZ:
		return branch_zero(x, il_eq)
	case cs.XTENSA_INS_BNEZ:
		return branch_zero(x, il_ne)
	case cs.XTENSA_INS_BGEZ:
		return branch_zero(x, il_sge)
	case cs.XTENSA_INS_BLTZ:
		return branch_zero(x, il_slt)
	case cs.XTENSA_INS_BF:
		return branch_if(x, il_inv(xtensa_read(x, 0)), 1)
	case cs.XTENSA_INS_BT:
		return branch_if(x, xtensa_read(x, 0), 1)
	}
	return nil
}

@(private = "file")
begin_loop :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	return il_seq(
		il_setg("lcount", il_sub(xtensa_read(x, 0), il_u32(1))),
		il_setg("lbeg", il_u32(next_address(x))),
		il_setg("lend", il_u32(target_address(x, 1))),
	)
}

// The loop is skipped if the condition for the number of repetitions is true.
@(private = "file")
begin_loop_unless :: proc "contextless" (x: ^Xtensa_Instruction, compare: Compare) -> ^il.Effect {
	return il_seq(begin_loop(x), branch_zero(x, compare))
}

// Returns from an exception. `window_bit` is the new state of the window which the
// handler has stored or loaded.
@(private = "file")
return_from_window_exception :: proc "contextless" (window_bit: u64) -> ^il.Effect {
	return il_seq(
		xtensa_set_ps(.Exception_Mode, il_u32(0)),
		il_setg(
			"windowstart",
			il_deposit32(il_varg("windowstart"), il_varg("windowbase"), il_u32(1), il_u32(window_bit)),
		),
		il_setg("windowbase", get_ps(.Old_Window_Base)),
		il_jmp(il_varg(EPC_REGISTERS[0])),
	)
}

xtensa_lift_jump :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_J:
		return il_jmp(il_u32(target_address(x, 0)))
	case cs.XTENSA_INS_JX:
		return il_jmp(xtensa_read(x, 0))
	case cs.XTENSA_INS_RET, cs.XTENSA_INS_RET_N:
		return il_jmp(xtensa_get("a0"))
	case cs.XTENSA_INS_CALL0:
		return il_seq(xtensa_set("a0", il_u32(next_address(x))), il_jmp(call_target(x)))
	case cs.XTENSA_INS_CALLX0:
		return il_seq(
			il_setl("next", xtensa_read(x, 0)),
			xtensa_set("a0", il_u32(next_address(x))),
			il_jmp(il_varl("next")),
		)
	case cs.XTENSA_INS_LOOP:
		return begin_loop(x)
	case cs.XTENSA_INS_LOOPGTZ:
		return begin_loop_unless(x, il_sle)
	case cs.XTENSA_INS_LOOPNEZ:
		return begin_loop_unless(x, il_eq)
	case cs.XTENSA_INS_RFDE:
		return il_jmp(il_ite(il_varg("ndepc"), il_varg("depc"), il_varg(EPC_REGISTERS[0])))
	case cs.XTENSA_INS_RFE:
		return il_seq(xtensa_set_ps(.Exception_Mode, il_u32(0)), il_jmp(il_varg(EPC_REGISTERS[0])))
	case cs.XTENSA_INS_RFI:
		level := xtensa_immediate(x, 0)
		if level < 1 || level > len(EPC_REGISTERS) {
			return nil
		}
		return il_seq(il_setg("ps", il_varg(EPS_REGISTERS[level - 1])), il_jmp(il_varg(EPC_REGISTERS[level - 1])))
	case cs.XTENSA_INS_RFWO:
		return return_from_window_exception(0)
	case cs.XTENSA_INS_RFWU:
		return return_from_window_exception(1)
	}
	return nil
}

@(private = "file")
call_target :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Pure {
	return il_u32(target_address(x, 0) &~ XTENSA_CALL_ALIGNMENT_MASK)
}

// Whether the bit of WindowStart for the window at WindowBase + offset is set
@(private = "file")
is_window_started :: proc "contextless" (offset: i64) -> ^il.Pure {
	window := il_add(il_varg("windowbase"), il_s32(offset))
	return il_non_zero(il_extract32(il_varg("windowstart"), window, il_u32(1)))
}

// Whether PS.WOE = 0 or PS.EXCM = 1
@(private = "file")
are_windows_disabled :: proc "contextless" () -> ^il.Pure {
	return il_or(il_is_zero(get_ps(.Window_Overflow_Enable)), il_non_zero(get_ps(.Exception_Mode)))
}

// Executes the body unless it needs the registers of a window which is in use:
// then the handler for the overflow of that window is called. This is the procedure
// WindowCheck of the instruction set reference. The increment is the upper two bits
// of the number of the highest register, the only one which is checked.
@(private = "file")
check_window :: proc "contextless" (x: ^Xtensa_Instruction, increment: ^il.Pure, body: ^il.Effect) -> ^il.Effect {
	is_third := il_and(il_eq(il_varl("inc"), il_u32(3)), is_window_started(3))
	is_second := il_and(il_non_zero(il_logand(il_varl("inc"), il_u32(2))), is_window_started(2))
	is_first := il_and(il_non_zero(il_varl("inc")), is_window_started(1))
	used := il_ite(is_third, il_u32(3), il_u32(0))
	used = il_ite(is_second, il_u32(2), used)
	used = il_ite(is_first, il_u32(1), used)
	// windowbase has its new value when the vector is chosen.
	vector := il_ite(is_window_started(2), il_varg("windowoverflow8"), il_varg("windowoverflow12"))
	vector = il_ite(is_window_started(1), il_varg("windowoverflow4"), vector)
	overflow := il_seq(
		xtensa_set_ps(.Old_Window_Base, il_varg("windowbase")),
		xtensa_set_ps(.Exception_Mode, il_u32(1)),
		il_setg("epc1", il_u32(x.address)),
		il_setg("windowbase", il_add(il_varg("windowbase"), il_varl("n"))),
		il_jmp(vector),
	)
	is_overflow := il_and(il_non_zero(il_varl("n")), il_inv(are_windows_disabled()))
	return il_seq(il_setl("inc", increment), il_setl("n", used), il_branch(is_overflow, overflow, body))
}

// The callee moves the window by 4 times the increment, 1 to 3.
@(private = "file")
call_windowed :: proc "contextless" (x: ^Xtensa_Instruction, increment: u32, target: ^il.Pure) -> ^il.Effect {
	address := u64(increment) << RETURN_ADDRESS_BITS | next_address(x) & RETURN_ADDRESS_MASK
	call := il_seq(
		il_setl("next", target),
		xtensa_set_ps(.Call_Increment, il_u32(u64(increment))),
		xtensa_set(RETURN_REGISTERS[increment], il_u32(address)),
		il_jmp(il_varl("next")),
	)
	return check_window(x, il_u32(u64(increment)), call)
}

@(private = "file")
enter :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	is_defined :: proc "contextless" (name: cstring) -> bool {
		return name == "a0" || name == "a1" || name == "a2" || name == "a3"
	}
	body: ^il.Effect
	if is_defined(xtensa_register_name(x, 0)) {
		started := il_logor(il_varg("windowstart"), il_shiftl0(il_u32(1), il_varg("windowbase")))
		body = il_branch(
			are_windows_disabled(),
			il_nop(),
			il_seq(
				il_setl("sp", il_sub(xtensa_read(x, 0), xtensa_constant(x, 1))),
				il_setg("windowbase", il_add(il_varg("windowbase"), get_ps(.Call_Increment))),
				xtensa_write(x, 0, il_varl("sp")),
				il_setg("windowstart", started),
			),
		)
	} else {
		body = il_nop()
	}
	return check_window(x, get_ps(.Call_Increment), body)
}

// Calls the handler for the underflow of the window of the caller. "n" is the call
// increment, and "owb" was WindowBase.
@(private = "file")
raise_underflow :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	vector := il_ite(il_eq(il_varl("n"), il_u32(2)), il_varg("windowunderflow8"), il_varg("windowunderflow12"))
	vector = il_ite(il_eq(il_varl("n"), il_u32(1)), il_varg("windowunderflow4"), vector)
	return il_seq(
		xtensa_set_ps(.Exception_Mode, il_u32(1)),
		il_setg("epc1", il_u32(x.address)),
		xtensa_set_ps(.Old_Window_Base, il_varl("owb")),
		il_setl("nextPC", vector),
	)
}

// The operation RETW of the instruction set reference. Nothing happens if it is
// undefined, which may raise an illegal instruction exception on a CPU.
@(private = "file")
return_windowed :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	is_other := il_and(il_non_zero(il_varl("m")), il_ne(il_varl("m"), il_varl("n")))
	is_undefined := il_or(il_is_zero(il_varl("n")), il_or(is_other, are_windows_disabled()))
	ended := il_logand(il_varg("windowstart"), il_lognot(il_shiftl0(il_u32(1), il_varl("owb"))))
	// windowbase has its new value when the window of the caller is checked.
	leave := il_seq(
		il_setg("windowbase", il_sub(il_varg("windowbase"), il_varl("n"))),
		il_branch(is_window_started(0), il_setg("windowstart", ended), raise_underflow(x)),
		xtensa_set_ps(.Call_Increment, il_varl("n")),
		il_jmp(il_varl("nextPC")),
	)
	previous := il_ite(is_window_started(-3), il_u32(3), il_u32(0))
	previous = il_ite(is_window_started(-2), il_u32(2), previous)
	previous = il_ite(is_window_started(-1), il_u32(1), previous)
	region := il_u32(u64(u32(x.address) &~ u32(RETURN_ADDRESS_MASK)))
	return il_seq(
		il_setl("n", il_extract32(xtensa_get("a0"), il_u32(RETURN_ADDRESS_BITS), il_u32(2))),
		il_setl("nextPC", il_logor(region, il_logand(xtensa_get("a0"), il_u32(RETURN_ADDRESS_MASK)))),
		il_setl("owb", il_varg("windowbase")),
		il_setl("m", previous),
		il_branch(is_undefined, il_nop(), leave),
	)
}

xtensa_lift_window :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_CALL4:
		return call_windowed(x, 1, call_target(x))
	case cs.XTENSA_INS_CALL8:
		return call_windowed(x, 2, call_target(x))
	case cs.XTENSA_INS_CALL12:
		return call_windowed(x, 3, call_target(x))
	case cs.XTENSA_INS_CALLX4:
		return call_windowed(x, 1, xtensa_read(x, 0))
	case cs.XTENSA_INS_CALLX8:
		return call_windowed(x, 2, xtensa_read(x, 0))
	case cs.XTENSA_INS_CALLX12:
		return call_windowed(x, 3, xtensa_read(x, 0))
	case cs.XTENSA_INS_ENTRY:
		return enter(x)
	case cs.XTENSA_INS_RETW, cs.XTENSA_INS_RETW_N:
		return return_windowed(x)
	case cs.XTENSA_INS_MOVSP:
		// The registers of the caller must be in the window, otherwise there is an
		// exception, which is not modelled.
		is_caller_started := il_or(is_window_started(-2), is_window_started(-3))
		is_caller_started = il_or(is_window_started(-1), is_caller_started)
		return il_branch(is_caller_started, xtensa_write(x, 0, xtensa_read(x, 1)), il_nop())
	case cs.XTENSA_INS_ROTW:
		// The operand is a signed number with 4 bits.
		number := i64(xtensa_immediate(x, 0))
		return il_setg("windowbase", il_add(il_varg("windowbase"), il_s32((number & 7) - (number & 8))))
	}
	return nil
}
