// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the high-end PIC.
//
// The data memory with the special function registers is the memory 0.
//
// An instruction which skips the next one sets the variable `_skip`, because the
// next one can have two or four bytes. Every instruction checks it first.
//
// TOSU, TOSH and TOSL hold the top of the return address stack. The hardware has
// its own memory for the entries below it, they are the register `_stack` with 24
// bits for each one, the first one is in the lowest bits.
package rz_arch

import il "rz:il/odin"

// Special function registers. A register with several bytes has the address of the
// lowest one.
@(private = "file")
Sfr :: enum u16 {
	Rcon   = 0xfd0,
	Status = 0xfd8,
	Fsr2   = 0xfd9,
	Plusw2 = 0xfdb,
	Bsr    = 0xfe0,
	Fsr1   = 0xfe1,
	Plusw1 = 0xfe3,
	Wreg   = 0xfe8,
	Fsr0   = 0xfe9,
	Plusw0 = 0xfeb,
	Intcon = 0xff2,
	Prodl  = 0xff3,
	Prodh  = 0xff4,
	Tablat = 0xff5,
	Tblptr = 0xff6,
	Pcl    = 0xff9,
	Pclath = 0xffa,
	Pclatu = 0xffb,
	Stkptr = 0xffc,
	Tos    = 0xffd,
}

@(private = "file")
ACCESS_RAM_END :: 0x80

@(private = "file")
SFR_BANK :: 0xf00

@(private = "file")
STACK_ENTRY_BITS :: 24

@(private = "file")
STACK_BITS :: 32 * STACK_ENTRY_BITS

@(private = "file")
INTERRUPT_PRIORITY_BIT :: 7

@(private = "file")
INTERRUPT_HIGH_BIT :: 7

@(private = "file")
INTERRUPT_LOW_BIT :: 6

@(private = "file")
Flag :: enum u8 {
	Carry,
	Digit_Carry,
	Zero,
	Overflow,
	Negative,
}

@(private = "file")
Flags :: bit_set[Flag;u8]

@(private = "file")
ZN :: Flags{.Zero, .Negative}

@(private = "file")
ALL_FLAGS :: Flags{.Carry, .Digit_Carry, .Zero, .Overflow, .Negative}

// The registers which access the memory at an FSR, in the order of their addresses.
@(private = "file")
Access_Mode :: enum u8 {
	Plus_W,
	Pre_Increment,
	Post_Decrement,
	Post_Increment,
	Plain,
}

@(private = "file")
Indirect :: struct {
	fsr:  Sfr,
	mode: Access_Mode,
}

// An operand in the data memory.
@(private = "file")
File_Operand :: struct {
	// It has 12 bits, or 8 if it is banked
	address:       u16,
	// The bank is in the BSR
	banked:        bool,
	// The local variable for the address of an indirect access
	address_local: cstring,
}

// It ends with nil.
@(rodata, private = "file")
REGISTERS := [7]cstring {
	0 = "wregs",
	1 = "statuss",
	2 = "bsrs",
	3 = "_sram",
	4 = "_stack",
	5 = "_skip",
}

@(rodata, private = "file")
FSRS := [3]Sfr{.Fsr0, .Fsr1, .Fsr2}

pic_highend_il_config :: proc "contextless" () -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(24, false, 24)
	config.reg_bindings = raw_data(REGISTERS[:])
	return config
}

@(private = "file")
il_u24 :: #force_inline proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(24, value)
}

@(private = "file")
result :: #force_inline proc "contextless" () -> ^il.Pure {
	return il_varl("_res")
}

@(private = "file")
sfr :: proc "contextless" (register: Sfr, byte: u16 = 0) -> ^il.Pure {
	return il_load(il_u24(u64(u16(register) + byte)))
}

@(private = "file")
set_sfr :: proc "contextless" (register: Sfr, value: ^il.Pure, byte: u16 = 0) -> ^il.Effect {
	return il_store(il_u24(u64(u16(register) + byte)), value)
}

@(private = "file")
w :: #force_inline proc "contextless" () -> ^il.Pure {
	return sfr(.Wreg)
}

@(private = "file")
set_w :: #force_inline proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return set_sfr(.Wreg, value)
}

// A byte of a local variable.
@(private = "file")
byte_of :: proc "contextless" (local: cstring, byte: u64) -> ^il.Pure {
	return il_unsigned(8, il_shiftr0(il_varl(local), il_u8(8 * byte)) if byte > 0 else il_varl(local))
}

@(private = "file")
sfr24 :: proc "contextless" (register: Sfr) -> ^il.Pure {
	return il_append(sfr(register, 2), il_append(sfr(register, 1), sfr(register)))
}

@(private = "file")
set_sfr24 :: proc "contextless" (register: Sfr, value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("_x", value),
		set_sfr(register, byte_of("_x", 2), 2),
		set_sfr(register, byte_of("_x", 1), 1),
		set_sfr(register, byte_of("_x", 0)),
	)
}

@(private = "file")
status_bit :: proc "contextless" (flag: Flag) -> ^il.Pure {
	return pic_il_bit(sfr(.Status), u8(flag))
}

@(private = "file")
carry_in :: proc "contextless" () -> ^il.Pure {
	return il_bool_to_bv(status_bit(.Carry), 16)
}

@(private = "file")
operand_of :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> File_Operand {
	file := u16(instruction.file)
	if !instruction.banked && file >= ACCESS_RAM_END {
		file |= SFR_BANK
	}
	return {address = file, banked = instruction.banked, address_local = "_f"}
}

@(private = "file")
is_sfr :: #force_inline proc "contextless" (operand: File_Operand, register: Sfr) -> bool {
	return !operand.banked && operand.address == u16(register)
}

// Whether the operand is one of INDFn, POSTINCn, POSTDECn, PREINCn and PLUSWn.
@(private = "file")
indirect_access :: proc "contextless" (operand: File_Operand) -> (access: Indirect, ok: bool) {
	if operand.banked {
		return
	}
	plusw := [3]Sfr{.Plusw0, .Plusw1, .Plusw2}
	for first, i in plusw {
		if mode := operand.address - u16(first); mode < len(Access_Mode) {
			return {FSRS[i], Access_Mode(mode)}, true
		}
	}
	return
}

@(private = "file")
fsr_value :: proc "contextless" (fsr: Sfr) -> ^il.Pure {
	return il_logand(il_append(sfr(fsr, 1), sfr(fsr)), il_u16(0xfff))
}

@(private = "file")
step_fsr :: proc "contextless" (fsr: Sfr, increment: bool) -> ^il.Effect {
	value := fsr_value(fsr)
	stepped := il_add(value, il_u16(1)) if increment else il_sub(value, il_u16(1))
	return il_seq(
		il_setl("_fsr", il_logand(stepped, il_u16(0xfff))),
		set_sfr(fsr, byte_of("_fsr", 1), 1),
		set_sfr(fsr, byte_of("_fsr", 0)),
	)
}

// The effects of the access to an operand on the FSR or on the PCLATH, nil if there
// are none.
@(private = "file")
prepare_operand :: proc "contextless" (
	instruction: ^Pic_Highend_Instruction,
	operand: File_Operand,
	is_read: bool,
) -> ^il.Effect {
	if access, ok := indirect_access(operand); ok {
		address := fsr_value(access.fsr)
		if access.mode == .Plus_W {
			address = il_logand(il_add(address, il_signed(16, w())), il_u16(0xfff))
		}
		set_address := il_setl(operand.address_local, il_unsigned(24, address))
		switch access.mode {
		case .Plus_W, .Plain:
			return set_address
		case .Pre_Increment:
			return il_seq(step_fsr(access.fsr, true), set_address)
		case .Post_Increment:
			return il_seq(set_address, step_fsr(access.fsr, true))
		case .Post_Decrement:
			return il_seq(set_address, step_fsr(access.fsr, false))
		}
	}
	if is_read && is_sfr(operand, .Pcl) {
		next := pic_highend_next(instruction)
		return il_seq(set_sfr(.Pclath, il_u8(next >> 8)), set_sfr(.Pclatu, il_u8(next >> 16)))
	}
	return nil
}

@(private = "file")
operand_address :: proc "contextless" (operand: File_Operand) -> ^il.Pure {
	if operand.banked {
		bank := il_logand(sfr(.Bsr), il_u8(0x0f))
		return il_unsigned(24, il_append(bank, il_u8(u64(operand.address))))
	}
	_, is_indirect := indirect_access(operand)
	return il_varl(operand.address_local) if is_indirect else il_u24(u64(operand.address))
}

@(private = "file")
load_operand :: proc "contextless" (
	instruction: ^Pic_Highend_Instruction,
	operand: File_Operand,
) -> ^il.Pure {
	if is_sfr(operand, .Pcl) {
		return il_u8(pic_highend_next(instruction))
	}
	return il_load(operand_address(operand))
}

// It is a jump for PCL, so nothing may follow.
@(private = "file")
store_operand :: proc "contextless" (operand: File_Operand, value: ^il.Pure) -> ^il.Effect {
	if is_sfr(operand, .Pcl) {
		low := il_logand(value, il_u8(0xfe))
		return il_jmp(il_append(sfr(.Pclatu), il_append(sfr(.Pclath), low)))
	}
	return il_store(operand_address(operand), value)
}

@(private = "file")
file_value :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Pure {
	return load_operand(instruction, operand_of(instruction))
}

@(private = "file")
set_file :: proc "contextless" (instruction: ^Pic_Highend_Instruction, value: ^il.Pure) -> ^il.Effect {
	return store_operand(operand_of(instruction), value)
}

// Zero and Negative depend on the local variable `_res`, the others are the local
// variables `_c`, `_dc` and `_ov`.
@(private = "file")
set_flags :: proc "contextless" (flags: Flags) -> ^il.Effect {
	status := il_logand(sfr(.Status), il_u8(u64(~transmute(u8)flags)))
	for flag in flags {
		condition: ^il.Pure
		switch flag {
		case .Carry:
			condition = il_varl("_c")
		case .Digit_Carry:
			condition = il_varl("_dc")
		case .Zero:
			condition = il_is_zero(result())
		case .Overflow:
			condition = il_varl("_ov")
		case .Negative:
			condition = il_msb(result())
		}
		status = il_logor(status, pic_il_flag(condition, u8(flag)))
	}
	return set_sfr(.Status, status)
}

@(private = "file")
result_to_w :: proc "contextless" (flags: Flags) -> ^il.Effect {
	return il_seq(set_flags(flags), set_w(result()))
}

@(private = "file")
result_to_file :: proc "contextless" (instruction: ^Pic_Highend_Instruction, flags: Flags) -> ^il.Effect {
	operand := operand_of(instruction)
	if is_sfr(operand, .Status) {
		// the result is not written if the instruction affects the flags
		return set_flags(flags)
	}
	return il_seq(set_flags(flags), store_operand(operand, result()))
}

@(private = "file")
result_to_destination :: proc "contextless" (
	instruction: ^Pic_Highend_Instruction,
	flags: Flags,
) -> ^il.Effect {
	return result_to_file(instruction, flags) if instruction.to_file else result_to_w(flags)
}

// Write the destination of an instruction which affects no flags.
@(private = "file")
set_destination :: proc "contextless" (
	instruction: ^Pic_Highend_Instruction,
	value: ^il.Pure,
) -> ^il.Effect {
	return set_file(instruction, value) if instruction.to_file else set_w(value)
}

@(private = "file")
arithmetic :: proc "contextless" (instruction: ^Pic_Highend_Instruction, a, b, carry: ^il.Pure) -> ^il.Effect {
	return il_seq(pic_il_add(a, b, carry), result_to_destination(instruction, ALL_FLAGS))
}

@(private = "file")
logic :: proc "contextless" (instruction: ^Pic_Highend_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setl("_res", value), result_to_destination(instruction, ZN))
}

// Rotate the file register, which is the local variable `_v`. The carry is the bit
// which gets lost, or nil.
@(private = "file")
rotate :: proc "contextless" (
	instruction: ^Pic_Highend_Instruction,
	value: ^il.Pure,
	carry: ^il.Pure = nil,
) -> ^il.Effect {
	load := il_setl("_v", file_value(instruction))
	if carry == nil {
		return il_seq(load, il_setl("_res", value), result_to_destination(instruction, ZN))
	}
	return il_seq(
		load,
		il_setl("_c", carry),
		il_setl("_res", value),
		result_to_destination(instruction, ZN + {.Carry}),
	)
}

@(private = "file")
shifted_left :: proc "contextless" (distance: u64) -> ^il.Pure {
	return il_shiftl0(il_varl("_v"), il_u8(distance))
}

@(private = "file")
shifted_right :: proc "contextless" (distance: u64) -> ^il.Pure {
	return il_shiftr0(il_varl("_v"), il_u8(distance))
}

@(private = "file")
branch :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	return il_jmp(il_u24(pic_highend_branch_target(instruction)))
}

@(private = "file")
branch_if :: proc "contextless" (instruction: ^Pic_Highend_Instruction, condition: ^il.Pure) -> ^il.Effect {
	return il_branch(condition, branch(instruction), il_nop())
}

@(private = "file")
skip_if :: proc "contextless" (condition: ^il.Pure) -> ^il.Effect {
	return il_branch(condition, il_setg("_skip", il_u8(1)), il_nop())
}

// Add 1 or -1 to the file register, and skip if the result is zero or if it is not.
@(private = "file")
step_and_skip :: proc "contextless" (
	instruction: ^Pic_Highend_Instruction,
	addend: i8,
	skip_if_zero: bool,
) -> ^il.Effect {
	return il_seq(
		il_setl("_res", il_add(file_value(instruction), il_u8(u64(u8(addend))))),
		skip_if(il_is_zero(result()) if skip_if_zero else il_non_zero(result())),
		set_destination(instruction, result()),
	)
}

// The factor has 16 bits.
@(private = "file")
multiply_w :: proc "contextless" (factor: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("_res", il_mul(il_unsigned(16, w()), factor)),
		set_sfr(.Prodh, byte_of("_res", 1)),
		set_sfr(.Prodl, byte_of("_res", 0)),
	)
}

// The number of the lowest bit of the entry of the stack to which STKPTR points
@(private = "file")
stack_entry_shift :: proc "contextless" () -> ^il.Pure {
	index := il_unsigned(16, il_logand(sfr(.Stkptr), il_u8(0x1f)))
	return il_mul(index, il_u16(STACK_ENTRY_BITS))
}

@(private = "file")
push_next :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	mask := il_shiftl0(il_unsigned(STACK_BITS, il_u24(0xffffff)), stack_entry_shift())
	entry := il_shiftl0(il_unsigned(STACK_BITS, sfr24(.Tos)), stack_entry_shift())
	return il_seq(
		il_setg("_stack", il_logor(il_logand(il_varg("_stack"), il_lognot(mask)), entry)),
		set_sfr(.Stkptr, il_add(sfr(.Stkptr), il_u8(1))),
		set_sfr24(.Tos, il_u24(pic_highend_next(instruction))),
	)
}

@(private = "file")
pop :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		set_sfr(.Stkptr, il_sub(sfr(.Stkptr), il_u8(1))),
		set_sfr24(.Tos, il_unsigned(24, il_shiftr0(il_varg("_stack"), stack_entry_shift()))),
	)
}

@(private = "file")
pop_and_jump :: proc "contextless" () -> ^il.Effect {
	return il_seq(il_setl("_pc", sfr24(.Tos)), pop(), il_jmp(il_varl("_pc")))
}

@(private = "file")
lift_return :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	if !instruction.fast {
		return pop_and_jump()
	}
	return il_seq(
		set_w(il_varg("wregs")),
		set_sfr(.Status, il_varg("statuss")),
		set_sfr(.Bsr, il_varg("bsrs")),
		pop_and_jump(),
	)
}

@(private = "file")
lift_retfie :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	is_low_priority := il_and(
		pic_il_bit(sfr(.Rcon), INTERRUPT_PRIORITY_BIT),
		pic_il_bit(sfr(.Intcon), INTERRUPT_HIGH_BIT),
	)
	enable := il_branch(
		is_low_priority,
		set_sfr(.Intcon, pic_il_bit_set(sfr(.Intcon), INTERRUPT_LOW_BIT, true)),
		set_sfr(.Intcon, pic_il_bit_set(sfr(.Intcon), INTERRUPT_HIGH_BIT, true)),
	)
	return il_seq(enable, lift_return(instruction))
}

@(private = "file")
lift_call :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	push := push_next(instruction)
	jump := il_jmp(il_u24(u64(instruction.literal)))
	if !instruction.fast {
		return il_seq(push, jump)
	}
	return il_seq(
		push,
		il_setg("wregs", w()),
		il_setg("statuss", sfr(.Status)),
		il_setg("bsrs", sfr(.Bsr)),
		jump,
	)
}

@(private = "file")
lift_lfsr :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	fsr := FSRS[instruction.fsr]
	literal := u64(instruction.literal)
	return il_seq(set_sfr(fsr, il_u8(literal)), set_sfr(fsr, il_u8(literal >> 8), 1))
}

// The carry of the correction of the lower digit counts for the upper one.
@(private = "file")
lift_daw :: proc "contextless" () -> ^il.Effect {
	fix_low := il_or(il_ugt(il_logand(w(), il_u8(0x0f)), il_u8(9)), status_bit(.Digit_Carry))
	fix_high := il_ite(il_varl("_c"), il_u16(0x60), il_u16(0))
	return il_seq(
		il_setl("_low", il_add(il_unsigned(16, w()), il_ite(fix_low, il_u16(6), il_u16(0)))),
		il_setl("_c", il_or(il_ugt(il_varl("_low"), il_u16(0x9f)), status_bit(.Carry))),
		il_setl("_res", il_unsigned(8, il_add(il_varl("_low"), fix_high))),
		set_flags({.Carry}),
		set_w(result()),
	)
}

@(private = "file")
lift_clrf :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	operand := operand_of(instruction)
	set_zero := set_sfr(.Status, pic_il_bit_set(sfr(.Status), u8(Flag.Zero), true))
	if is_sfr(operand, .Status) {
		return set_zero
	}
	return il_seq(set_zero, store_operand(operand, il_u8(0)))
}

@(private = "file")
lift_movff :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	source := File_Operand {
		address       = instruction.source,
		address_local = "_src",
	}
	target := File_Operand {
		address       = instruction.target,
		address_local = "_dst",
	}
	prepare_source := prepare_operand(instruction, source, true)
	prepare_target := prepare_operand(instruction, target, false)
	return il_seq(
		prepare_source if prepare_source != nil else il_nop(),
		il_setl("_v", load_operand(instruction, source)),
		prepare_target if prepare_target != nil else il_nop(),
		store_operand(target, il_varl("_v")),
	)
}

@(private = "file")
table_read :: proc "contextless" () -> ^il.Effect {
	return set_sfr(.Tablat, il_load(sfr24(.Tblptr)))
}

@(private = "file")
table_write :: proc "contextless" () -> ^il.Effect {
	return il_store(sfr24(.Tblptr), sfr(.Tablat))
}

@(private = "file")
increment_table :: proc "contextless" () -> ^il.Effect {
	return set_sfr24(.Tblptr, il_add(sfr24(.Tblptr), il_u24(1)))
}

@(private = "file")
decrement_table :: proc "contextless" () -> ^il.Effect {
	return set_sfr24(.Tblptr, il_sub(sfr24(.Tblptr), il_u24(1)))
}

@(private = "file")
lift_operation :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	literal := u64(instruction.literal)
	bit := instruction.bit
	switch instruction.opcode {
	case .Nop, .Clrwdt, .Sleep:
		return il_nop()
	case .Addlw:
		return il_seq(pic_il_add(w(), il_u8(literal), il_u16(0)), result_to_w(ALL_FLAGS))
	case .Sublw:
		return il_seq(pic_il_add(il_u8(literal), il_lognot(w()), il_u16(1)), result_to_w(ALL_FLAGS))
	case .Andlw:
		return logic(instruction, il_logand(w(), il_u8(literal)))
	case .Iorlw:
		return logic(instruction, il_logor(w(), il_u8(literal)))
	case .Xorlw:
		return logic(instruction, il_logxor(w(), il_u8(literal)))
	case .Movlw:
		return set_w(il_u8(literal))
	case .Mullw:
		return multiply_w(il_u16(literal))
	case .Movlb:
		return set_sfr(.Bsr, il_logor(il_u8(literal), il_logand(sfr(.Bsr), il_u8(0xf0))))
	case .Lfsr:
		return lift_lfsr(instruction)
	case .Daw:
		return lift_daw()

	case .Addwf:
		return arithmetic(instruction, file_value(instruction), w(), il_u16(0))
	case .Addwfc:
		return arithmetic(instruction, file_value(instruction), w(), carry_in())
	case .Subwf:
		return arithmetic(instruction, file_value(instruction), il_lognot(w()), il_u16(1))
	case .Subwfb:
		return arithmetic(instruction, file_value(instruction), il_lognot(w()), carry_in())
	case .Subfwb:
		return arithmetic(instruction, w(), il_lognot(file_value(instruction)), carry_in())
	case .Incf:
		return arithmetic(instruction, file_value(instruction), il_u8(1), il_u16(0))
	case .Decf:
		return arithmetic(instruction, file_value(instruction), il_u8(0xff), il_u16(0))
	case .Negf:
		return il_seq(
			pic_il_add(il_u8(0), il_lognot(file_value(instruction)), il_u16(1)),
			result_to_file(instruction, ALL_FLAGS),
		)

	case .Andwf:
		return logic(instruction, il_logand(w(), file_value(instruction)))
	case .Iorwf:
		return logic(instruction, il_logor(w(), file_value(instruction)))
	case .Xorwf:
		return logic(instruction, il_logxor(w(), file_value(instruction)))
	case .Comf:
		return logic(instruction, il_lognot(file_value(instruction)))
	case .Movf:
		return logic(instruction, file_value(instruction))

	case .Rlcf:
		return rotate(
			instruction,
			il_logor(shifted_left(1), il_unsigned(8, carry_in())),
			il_msb(il_varl("_v")),
		)
	case .Rrcf:
		return rotate(
			instruction,
			il_logor(shifted_right(1), il_shiftl0(il_unsigned(8, carry_in()), il_u8(7))),
			il_lsb(il_varl("_v")),
		)
	case .Rlncf:
		return rotate(instruction, il_logor(shifted_left(1), shifted_right(7)))
	case .Rrncf:
		return rotate(instruction, il_logor(shifted_right(1), shifted_left(7)))
	case .Swapf:
		return il_seq(
			il_setl("_v", file_value(instruction)),
			set_destination(instruction, il_logor(shifted_left(4), shifted_right(4))),
		)

	case .Clrf:
		return lift_clrf(instruction)
	case .Setf:
		return set_file(instruction, il_u8(0xff))
	case .Movwf:
		return set_file(instruction, w())
	case .Movff:
		return lift_movff(instruction)
	case .Mulwf:
		return multiply_w(il_unsigned(16, file_value(instruction)))

	case .Bcf:
		return set_file(instruction, pic_il_bit_set(file_value(instruction), bit, false))
	case .Bsf:
		return set_file(instruction, pic_il_bit_set(file_value(instruction), bit, true))
	case .Btg:
		return set_file(instruction, il_logxor(file_value(instruction), il_u8(1 << bit)))

	case .Btfsc:
		return skip_if(il_inv(pic_il_bit(file_value(instruction), bit)))
	case .Btfss:
		return skip_if(pic_il_bit(file_value(instruction), bit))
	case .Tstfsz:
		return skip_if(il_is_zero(file_value(instruction)))
	case .Cpfseq:
		return skip_if(il_eq(file_value(instruction), w()))
	case .Cpfsgt:
		return skip_if(il_ugt(file_value(instruction), w()))
	case .Cpfslt:
		return skip_if(il_ult(file_value(instruction), w()))
	case .Decfsz:
		return step_and_skip(instruction, -1, true)
	case .Dcfsnz:
		return step_and_skip(instruction, -1, false)
	case .Incfsz:
		return step_and_skip(instruction, 1, true)
	case .Infsnz:
		return step_and_skip(instruction, 1, false)

	case .Bc:
		return branch_if(instruction, status_bit(.Carry))
	case .Bn:
		return branch_if(instruction, status_bit(.Negative))
	case .Bov:
		return branch_if(instruction, status_bit(.Overflow))
	case .Bz:
		return branch_if(instruction, status_bit(.Zero))
	case .Bnc:
		return branch_if(instruction, il_inv(status_bit(.Carry)))
	case .Bnn:
		return branch_if(instruction, il_inv(status_bit(.Negative)))
	case .Bnov:
		return branch_if(instruction, il_inv(status_bit(.Overflow)))
	case .Bnz:
		return branch_if(instruction, il_inv(status_bit(.Zero)))
	case .Bra:
		return branch(instruction)
	case .Goto:
		return il_jmp(il_u24(literal))

	case .Call:
		return lift_call(instruction)
	case .Rcall:
		return il_seq(push_next(instruction), branch(instruction))
	case .Return:
		return lift_return(instruction)
	case .Retfie:
		return lift_retfie(instruction)
	case .Retlw:
		return il_seq(set_w(il_u8(literal)), pop_and_jump())
	case .Push:
		return push_next(instruction)
	case .Pop:
		return pop()
	case .Reset:
		return il_jmp(il_u24(0))

	case .Tblrd:
		return table_read()
	case .Tblrd_Pre_Increment:
		return il_seq(increment_table(), table_read())
	case .Tblrd_Post_Decrement:
		return il_seq(table_read(), decrement_table())
	case .Tblrd_Post_Increment:
		return il_seq(table_read(), increment_table())
	case .Tblwt:
		return table_write()
	case .Tblwt_Pre_Increment:
		return il_seq(increment_table(), table_write())
	case .Tblwt_Post_Decrement:
		return il_seq(table_write(), decrement_table())
	case .Tblwt_Post_Increment:
		return il_seq(table_write(), increment_table())
	}
	return nil
}

// The effects of the file register before the instruction, nil if there are none.
@(private = "file")
prepare_file :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	#partial switch instruction.format {
	case .File, .File_Destination, .File_Bit:
		writes_only := instruction.opcode == .Movwf || instruction.opcode == .Clrf || instruction.opcode == .Setf
		return prepare_operand(instruction, operand_of(instruction), !writes_only)
	}
	return nil
}

pic_highend_lift :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> ^il.Effect {
	effect := lift_operation(instruction)
	if prepare := prepare_file(instruction); prepare != nil {
		effect = il_seq(prepare, effect)
	}
	return il_branch(il_non_zero(il_varg("_skip")), il_setg("_skip", il_u8(0)), effect)
}
