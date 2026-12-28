// SPDX-FileCopyrightText: 2023 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the mid-range and the baseline PIC.
//
// The data memory with the special function registers is the memory 0. The
// registers up to INTCON and the common RAM are the same in all banks, so they are
// always accessed in bank 0. `_bank` mirrors the BSR.
//
// The baseline has an FSR of 8 bits, and neither BSR, WREG nor PCLATH are mapped to
// memory: W is the register `wreg`, the upper bits of the FSR select the bank and
// the page of the program memory is in the STATUS register. Only few devices have a
// BSR, `_bank` is 0 on the others.
//
// TOSH and TOSL hold the top of the return address stack, and `_callers` the 15
// entries below it, the next one in the lowest bits. These are the 16 levels of the
// enhanced mid-range, which includes the 8 ones of the older devices. The stack is
// circular: when it is empty, returns start again with the last entry. The baseline
// only has 2 levels, a return copies the second one to the first one.
package rz_arch

import il "rz:il/odin"

@(private = "file")
OPTION_REGISTER :: 0x95

// The top of the return address stack, which holds the address of a byte.
@(private = "file")
TOS_LOW :: 0xfee

@(private = "file")
TOS_HIGH :: 0xfef

@(private = "file")
CALLERS_BITS :: 15 * 16

@(private = "file")
INTERRUPT_ENABLE_BIT :: 7

// Both lists end with nil.
@(rodata, private = "file")
MIDRANGE_REGISTERS := [4]cstring {
	0 = "tris",
	1 = "_bank",
	2 = "_callers",
}

@(rodata, private = "file")
BASELINE_REGISTERS := [5]cstring {
	0 = "wreg",
	1 = "tris",
	2 = "_bank",
	3 = "_callers",
}

pic_midrange_il_config :: proc "contextless" (is_baseline: bool) -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(16, false, 16)
	config.reg_bindings = raw_data(BASELINE_REGISTERS[:]) if is_baseline else raw_data(MIDRANGE_REGISTERS[:])
	return config
}

@(private = "file")
result :: #force_inline proc "contextless" () -> ^il.Pure {
	return il_varl("_res")
}

@(private = "file")
core_address :: #force_inline proc "contextless" (file: Pic_Midrange_File) -> ^il.Pure {
	return il_u16(u64(file))
}

@(private = "file")
core :: proc "contextless" (file: Pic_Midrange_File) -> ^il.Pure {
	return il_load(core_address(file))
}

@(private = "file")
set_core :: proc "contextless" (file: Pic_Midrange_File, value: ^il.Pure) -> ^il.Effect {
	return il_store(core_address(file), value)
}

@(private = "file")
w :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Pure {
	return il_varg("wreg") if instruction.baseline else core(.Wreg)
}

@(private = "file")
set_w :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_setg("wreg", value) if instruction.baseline else set_core(.Wreg, value)
}

@(private = "file")
fsr_low :: #force_inline proc "contextless" (fsr: u8) -> Pic_Midrange_File {
	return .Fsr1l if fsr == 1 else .Fsr0l
}

@(private = "file")
fsr_high :: #force_inline proc "contextless" (fsr: u8) -> Pic_Midrange_File {
	return .Fsr1h if fsr == 1 else .Fsr0h
}

@(private = "file")
fsr_value :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, fsr: u8) -> ^il.Pure {
	if instruction.baseline {
		// the first registers of each bank are those of bank 0
		return il_unsigned(
			16,
			il_ite(
				il_non_zero(il_logand(core(.Fsr0l), il_u8(u64(PIC_BASELINE_BANKED)))),
				il_logand(core(.Fsr0l), il_u8(0x7f)),
				il_logand(core(.Fsr0l), il_u8(0x0f)),
			),
		)
	}
	return il_append(core(fsr_high(fsr)), core(fsr_low(fsr)))
}

@(private = "file")
set_fsr :: proc "contextless" (fsr: u8, value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("_fsr", value),
		set_core(fsr_high(fsr), il_unsigned(8, il_shiftr0(il_varl("_fsr"), il_u8(8)))),
		set_core(fsr_low(fsr), il_unsigned(8, il_varl("_fsr"))),
	)
}

@(private = "file")
file_address :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Pure {
	file := instruction.file
	if file == .Indf0 || file == .Indf1 && !instruction.baseline {
		return fsr_value(instruction, u8(file))
	}
	if instruction.baseline {
		if file < PIC_BASELINE_BANKED {
			return core_address(file)
		}
		bank := il_logor(il_logand(core(.Fsr0l), il_u8(0x60)), il_shiftl0(il_varg("_bank"), il_u8(5)))
		return il_add(core_address(file), il_unsigned(16, bank))
	}
	if file <= .Intcon || file >= PIC_MIDRANGE_COMMON_RAM {
		return core_address(file)
	}
	return il_add(core_address(file), il_mul(il_unsigned(16, il_varg("_bank")), il_u16(0x80)))
}

@(private = "file")
file_value :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Pure {
	if instruction.file == .Pcl {
		return il_u8(pic_midrange_next(instruction) / PIC_MIDRANGE_SIZE)
	}
	return il_load(file_address(instruction))
}

// Jump to an instruction by its number, which has 16 bits.
@(private = "file")
jump_to :: proc "contextless" (number: ^il.Pure) -> ^il.Effect {
	return il_jmp(il_shiftl0(number, il_u8(1)))
}

// The bits of the program counter which are not in the instruction.
@(private = "file")
program_page :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, mask: u8) -> ^il.Pure {
	if instruction.baseline {
		return il_shiftl0(il_unsigned(16, il_logand(core(.Status), il_u8(0x60))), il_u8(4))
	}
	return il_shiftl0(il_unsigned(16, il_logand(core(.Pclath), il_u8(u64(mask)))), il_u8(8))
}

// Write the file register. It is a jump for PCL, so nothing may follow.
//
// An instruction which affects flags does not write them if its destination is the
// STATUS register.
@(private = "file")
set_file :: proc "contextless" (
	instruction: ^Pic_Midrange_Instruction,
	value: ^il.Pure,
	affects_flags := false,
) -> ^il.Effect {
	#partial switch instruction.file {
	case .Pcl:
		return jump_to(il_logor(program_page(instruction, 0x7f), il_unsigned(16, value)))
	case .Status:
		keep := PIC_MIDRANGE_READ_ONLY_FLAGS
		if affects_flags {
			keep += PIC_MIDRANGE_ALU_FLAGS
		}
		bits := transmute(u8)keep
		return set_core(
			.Status,
			il_logor(il_logand(value, il_u8(u64(~bits))), il_logand(core(.Status), il_u8(u64(bits)))),
		)
	case .Bsr:
		if !instruction.baseline {
			return set_bank(value)
		}
	}
	return il_store(file_address(instruction), value)
}

@(private = "file")
set_bank :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(set_core(.Bsr, value), il_setg("_bank", il_logand(core(.Bsr), il_u8(0x3f))))
}

// Zero depends on the local variable `_res`, the others are the local variables `_c`
// and `_dc`.
@(private = "file")
set_flags :: proc "contextless" (flags: Pic_Midrange_Flags) -> ^il.Effect {
	status := il_logand(core(.Status), il_u8(u64(~transmute(u8)flags)))
	if .Carry in flags {
		status = il_logor(status, pic_il_flag(il_varl("_c"), u8(Pic_Midrange_Flag.Carry)))
	}
	if .Digit_Carry in flags {
		status = il_logor(status, pic_il_flag(il_varl("_dc"), u8(Pic_Midrange_Flag.Digit_Carry)))
	}
	if .Zero in flags {
		status = il_logor(status, pic_il_flag(il_is_zero(result()), u8(Pic_Midrange_Flag.Zero)))
	}
	return set_core(.Status, status)
}

@(private = "file")
set_status_bit :: proc "contextless" (status: ^il.Pure, flag: Pic_Midrange_Flag, set: bool) -> ^il.Pure {
	return pic_il_bit_set(status, u8(flag), set)
}

// Write `_res` to W or to the file register, and set the flags.
@(private = "file")
set_destination :: proc "contextless" (
	instruction: ^Pic_Midrange_Instruction,
	flags: Pic_Midrange_Flags,
) -> ^il.Effect {
	write :=
		set_file(instruction, result(), flags != {}) if instruction.to_file else set_w(instruction, result())
	if flags == {} {
		return write
	}
	if instruction.to_file && instruction.file == .Pcl {
		return il_seq(set_flags(flags), write)
	}
	return il_seq(write, set_flags(flags))
}

@(private = "file")
is_carry_set :: proc "contextless" () -> ^il.Pure {
	return pic_il_bit(core(.Status), u8(Pic_Midrange_Flag.Carry))
}

@(private = "file")
arithmetic :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, a, b, carry: ^il.Pure) -> ^il.Effect {
	sum := pic_il_add(a, b, carry)
	if instruction.format == .Literal {
		return il_seq(sum, set_w(instruction, result()), set_flags(PIC_MIDRANGE_ALU_FLAGS))
	}
	return il_seq(sum, set_destination(instruction, PIC_MIDRANGE_ALU_FLAGS))
}

@(private = "file")
logic :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setl("_res", value), set_destination(instruction, {.Zero}))
}

@(private = "file")
logic_w :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setl("_res", value), set_w(instruction, result()), set_flags({.Zero}))
}

@(private = "file")
skip_if :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, condition: ^il.Pure) -> ^il.Effect {
	return il_branch(condition, il_jmp(il_u16(pic_midrange_skip(instruction))), il_nop())
}

@(private = "file")
skip_if_zero :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, value: ^il.Pure) -> ^il.Effect {
	if instruction.to_file && instruction.file == .Pcl {
		return set_file(instruction, value)
	}
	return il_seq(
		il_setl("_res", value),
		set_destination(instruction, {}),
		skip_if(instruction, il_is_zero(result())),
	)
}

// Shift or rotate the file register, which is the local variable `_f`. The carry is
// the bit which gets lost.
@(private = "file")
shift :: proc "contextless" (
	instruction: ^Pic_Midrange_Instruction,
	carry: ^il.Pure,
	value: ^il.Pure,
	flags: Pic_Midrange_Flags,
) -> ^il.Effect {
	return il_seq(
		il_setl("_f", file_value(instruction)),
		il_setl("_c", carry),
		il_setl("_res", value),
		set_destination(instruction, flags),
	)
}

@(private = "file")
shifted_left :: proc "contextless" (distance: u64) -> ^il.Pure {
	return il_shiftl0(il_varl("_f"), il_u8(distance))
}

@(private = "file")
shifted_right :: proc "contextless" (distance: u64) -> ^il.Pure {
	return il_shiftr0(il_varl("_f"), il_u8(distance))
}

@(private = "file")
clear_file :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Effect {
	write := set_file(instruction, il_u8(0), true)
	flag := set_core(.Status, set_status_bit(core(.Status), .Zero, true))
	return il_seq(flag, write) if instruction.file == .Pcl else il_seq(write, flag)
}

@(private = "file")
set_power_bits :: proc "contextless" (power_down: bool) -> ^il.Effect {
	status := set_status_bit(core(.Status), .Time_Out, true)
	return set_core(.Status, set_status_bit(status, .Power_Down, power_down))
}

@(private = "file")
push_next :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Effect {
	next := pic_midrange_next(instruction)
	return il_seq(
		il_setg("_callers", il_append(il_unsigned(CALLERS_BITS - 16, il_varg("_callers")), top_of_stack())),
		il_store(il_u16(TOS_HIGH), il_u8(next >> 8)),
		il_store(il_u16(TOS_LOW), il_u8(next)),
	)
}

@(private = "file")
top_of_stack :: proc "contextless" () -> ^il.Pure {
	return il_append(il_load(il_u16(TOS_HIGH)), il_load(il_u16(TOS_LOW)))
}

@(private = "file")
pop_and_jump :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Effect {
	pop := il_seq(
		il_store(il_u16(TOS_HIGH), il_unsigned(8, il_shiftr0(il_varg("_callers"), il_u8(8)))),
		il_store(il_u16(TOS_LOW), il_unsigned(8, il_varg("_callers"))),
	)
	if !instruction.baseline {
		below := il_unsigned(CALLERS_BITS - 16, il_shiftr0(il_varg("_callers"), il_u8(16)))
		pop = il_seq(pop, il_setg("_callers", il_append(il_varl("_pc"), below)))
	}
	return il_seq(il_setl("_pc", top_of_stack()), pop, il_jmp(il_varl("_pc")))
}

@(private = "file")
jump_to_literal :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Effect {
	return jump_to(il_logor(program_page(instruction, 0x78), il_u16(u64(instruction.literal))))
}

@(private = "file")
step_fsr :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Effect {
	fsr := fsr_value(instruction, instruction.fsr)
	is_decrement := pic_midrange_step_offset(instruction.step) < 0
	return set_fsr(instruction.fsr, il_sub(fsr, il_u16(1)) if is_decrement else il_add(fsr, il_u16(1)))
}

@(private = "file")
access_with_step :: proc "contextless" (instruction: ^Pic_Midrange_Instruction, access: ^il.Effect) -> ^il.Effect {
	step := step_fsr(instruction)
	return il_seq(access, step) if pic_midrange_steps_after_access(instruction.step) else il_seq(step, access)
}

@(private = "file")
fsr_with_offset :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Pure {
	return il_add(fsr_value(instruction, instruction.fsr), il_s16(i64(instruction.literal)))
}

pic_midrange_lift :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> ^il.Effect {
	literal := u64(instruction.literal)
	switch instruction.opcode {
	case .Nop:
		return il_nop()
	case .Addlw:
		return arithmetic(instruction, w(instruction), il_u8(literal), il_u16(0))
	case .Sublw:
		return arithmetic(instruction, il_u8(literal), il_lognot(w(instruction)), il_u16(1))
	case .Addwf:
		return arithmetic(instruction, file_value(instruction), w(instruction), il_u16(0))
	case .Addwfc:
		return arithmetic(
			instruction,
			file_value(instruction),
			w(instruction),
			il_bool_to_bv(is_carry_set(), 16),
		)
	case .Subwf:
		return arithmetic(instruction, file_value(instruction), il_lognot(w(instruction)), il_u16(1))
	case .Subwfb:
		return arithmetic(
			instruction,
			file_value(instruction),
			il_lognot(w(instruction)),
			il_bool_to_bv(is_carry_set(), 16),
		)
	case .Andlw:
		return logic_w(instruction, il_logand(w(instruction), il_u8(literal)))
	case .Iorlw:
		return logic_w(instruction, il_logor(w(instruction), il_u8(literal)))
	case .Xorlw:
		return logic_w(instruction, il_logxor(w(instruction), il_u8(literal)))
	case .Andwf:
		return logic(instruction, il_logand(w(instruction), file_value(instruction)))
	case .Iorwf:
		return logic(instruction, il_logor(w(instruction), file_value(instruction)))
	case .Xorwf:
		return logic(instruction, il_logxor(w(instruction), file_value(instruction)))
	case .Comf:
		return logic(instruction, il_lognot(file_value(instruction)))
	case .Decf:
		return logic(instruction, il_sub(file_value(instruction), il_u8(1)))
	case .Incf:
		return logic(instruction, il_add(file_value(instruction), il_u8(1)))
	case .Movf:
		return logic(instruction, file_value(instruction))
	case .Clrf:
		return clear_file(instruction)
	case .Clrw:
		return il_seq(
			set_w(instruction, il_u8(0)),
			set_core(.Status, set_status_bit(core(.Status), .Zero, true)),
		)
	case .Bcf:
		return set_file(instruction, pic_il_bit_set(file_value(instruction), instruction.bit, false))
	case .Bsf:
		return set_file(instruction, pic_il_bit_set(file_value(instruction), instruction.bit, true))
	case .Btfsc:
		return skip_if(instruction, il_inv(pic_il_bit(file_value(instruction), instruction.bit)))
	case .Btfss:
		return skip_if(instruction, pic_il_bit(file_value(instruction), instruction.bit))
	case .Decfsz:
		return skip_if_zero(instruction, il_sub(file_value(instruction), il_u8(1)))
	case .Incfsz:
		return skip_if_zero(instruction, il_add(file_value(instruction), il_u8(1)))
	case .Rlf:
		return shift(
			instruction,
			il_msb(il_varl("_f")),
			il_logor(shifted_left(1), il_bool_to_bv(is_carry_set(), 8)),
			{.Carry},
		)
	case .Rrf:
		return shift(
			instruction,
			il_lsb(il_varl("_f")),
			il_logor(shifted_right(1), il_shiftl0(il_bool_to_bv(is_carry_set(), 8), il_u8(7))),
			{.Carry},
		)
	case .Lslf:
		return shift(instruction, il_msb(il_varl("_f")), shifted_left(1), {.Carry, .Zero})
	case .Lsrf:
		return shift(instruction, il_lsb(il_varl("_f")), shifted_right(1), {.Carry, .Zero})
	case .Asrf:
		return shift(
			instruction,
			il_lsb(il_varl("_f")),
			il_shiftra(il_varl("_f"), il_u8(1)),
			{.Carry, .Zero},
		)
	case .Swapf:
		return il_seq(
			il_setl("_f", file_value(instruction)),
			il_setl("_res", il_logor(shifted_left(4), shifted_right(4))),
			set_destination(instruction, {}),
		)
	case .Movlw:
		return set_w(instruction, il_u8(literal))
	case .Movwf:
		return set_file(instruction, w(instruction))
	case .Movlb:
		return il_setg("_bank", il_u8(literal)) if instruction.baseline else set_bank(il_u8(literal))
	case .Movlp:
		return set_core(.Pclath, il_u8(literal))
	case .Option:
		// write-only and not mapped to memory on the baseline
		return il_nop() if instruction.baseline else il_store(il_u16(OPTION_REGISTER), w(instruction))
	case .Tris:
		// the TRIS registers are not mapped to one place on all devices, `tris` is the last written one
		return il_setg("tris", w(instruction))
	case .Clrwdt:
		return set_power_bits(true)
	case .Sleep:
		return set_power_bits(false)
	case .Call:
		return il_seq(push_next(instruction), jump_to_literal(instruction))
	case .Callw:
		return il_seq(
			push_next(instruction),
			jump_to(il_logor(program_page(instruction, 0x7f), il_unsigned(16, w(instruction)))),
		)
	case .Goto:
		return jump_to_literal(instruction)
	case .Bra:
		return il_jmp(il_u16(pic_midrange_branch_target(instruction)))
	case .Brw:
		return il_jmp(
			il_add(
				il_u16(pic_midrange_next(instruction)),
				il_shiftl0(il_unsigned(16, w(instruction)), il_u8(1)),
			),
		)
	case .Return:
		return pop_and_jump(instruction)
	case .Retfie:
		if instruction.baseline {
			return pop_and_jump(instruction)
		}
		return il_seq(
			set_core(.Intcon, pic_il_bit_set(core(.Intcon), INTERRUPT_ENABLE_BIT, true)),
			pop_and_jump(instruction),
		)
	case .Retlw:
		return il_seq(set_w(instruction, il_u8(literal)), pop_and_jump(instruction))
	case .Reset:
		return il_jmp(il_u16(0))
	case .Moviw_Step:
		load := il_setl("_res", il_load(fsr_value(instruction, instruction.fsr)))
		return il_seq(
			access_with_step(instruction, load),
			set_w(instruction, result()),
			set_flags({.Zero}),
		)
	case .Moviw_Offset:
		return logic_w(instruction, il_load(fsr_with_offset(instruction)))
	case .Movwi_Step:
		return access_with_step(
			instruction,
			il_store(fsr_value(instruction, instruction.fsr), w(instruction)),
		)
	case .Movwi_Offset:
		return il_store(fsr_with_offset(instruction), w(instruction))
	case .Addfsr:
		return set_fsr(instruction.fsr, fsr_with_offset(instruction))
	}
	return nil
}
