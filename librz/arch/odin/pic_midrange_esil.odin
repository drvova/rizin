// SPDX-FileCopyrightText: 2015-2018 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2015-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 courk <courk@courk.cc>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the mid-range and the baseline PIC.
//
// The special function registers which are the same in all banks are registers of
// the profile, all the other ones are in the memory at `_sram`.
//
// All values are pushed before the first register is written, because the
// destination can be an operand of the flags, the STATUS or the FSR.
//
// Every part ends with a comma.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The value of STKPTR. The stack has 16 entries.
PIC_MIDRANGE_EMPTY_STACK :: 0x1f

@(rodata, private = "file")
CORE_REGISTERS := #partial [Pic_Midrange_File]cstring {
	.Status = "status",
	.Fsr0l  = "fsr0l",
	.Fsr0h  = "fsr0h",
	.Fsr1l  = "fsr1l",
	.Fsr1h  = "fsr1h",
	.Bsr    = "bsr",
	.Wreg   = "wreg",
	.Pclath = "pclath",
	.Intcon = "intcon",
}

@(private = "file")
Carry_In :: enum u8 {
	Zero,
	One,
	Flag,
}

@(rodata, private = "file")
CARRIES := [Carry_In]cstring {
	.Zero = "0",
	.One  = "1",
	.Flag = "c",
}

// The name in the profile, nil if the file register is in the memory.
@(private = "file")
core_register :: proc "contextless" (instruction: ^Pic_Midrange_Instruction) -> cstring {
	last: Pic_Midrange_File = .Fsr0l if instruction.baseline else .Intcon
	return CORE_REGISTERS[instruction.file] if instruction.file <= last else nil
}

@(private = "file")
push_file_address :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	file := c.uint(instruction.file)
	switch {
	case instruction.baseline && instruction.file == .Indf0:
		// the first registers of each bank are those of bank 0
		util.rz_strbuf_append(text, "0x10,fsr0l,&,!,!,0x70,*,0xf,|,fsr0l,&,_sram,+,")
	case instruction.baseline && instruction.file >= PIC_BASELINE_BANKED:
		util.rz_strbuf_appendf(text, "5,bsr,<<,0x60,fsr0l,&,|,0x%x,+,_sram,+,", file)
	case !instruction.baseline && instruction.file <= .Indf1:
		util.rz_strbuf_appendf(text, "8,fsr%uh,<<,fsr%ul,|,_sram,+,", file, file)
	case instruction.baseline || instruction.file >= PIC_MIDRANGE_COMMON_RAM:
		util.rz_strbuf_appendf(text, "0x%x,_sram,+,", file)
	case:
		util.rz_strbuf_appendf(text, "0x80,bsr,*,0x%x,+,_sram,+,", file)
	}
}

@(private = "file")
push_file :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	if instruction.file == .Pcl {
		util.rz_strbuf_appendf(text, "0x%x,", c.uint(u8(pic_midrange_next(instruction) / PIC_MIDRANGE_SIZE)))
	} else if name := core_register(instruction); name != nil {
		// an operator makes it a number, the name of a register is only resolved when it is used
		util.rz_strbuf_appendf(text, "0,%s,+,", name)
	} else {
		push_file_address(text, instruction)
		util.rz_strbuf_append(text, "[1],")
	}
}

// Push the bits of the program counter which are not in the instruction.
@(private = "file")
push_page :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction, mask: u8) {
	if instruction.baseline {
		util.rz_strbuf_append(text, "4,0x60,status,&,<<,")
	} else {
		util.rz_strbuf_appendf(text, "8,0x%x,pclath,&,<<,", c.uint(mask))
	}
}

// Pop the value of the file register. An instruction which affects flags does not
// write them if its destination is the STATUS register.
@(private = "file")
pop_file :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	affects_flags: bool,
) {
	#partial switch instruction.file {
	case .Pcl:
		push_page(text, instruction, 0x7f)
		util.rz_strbuf_append(text, "|,2,*,pc,=,")
	case .Status:
		keep := PIC_MIDRANGE_READ_ONLY_FLAGS
		if affects_flags {
			keep += PIC_MIDRANGE_ALU_FLAGS
		}
		bits := transmute(u8)keep
		util.rz_strbuf_appendf(text, "0x%x,&,0x%x,status,&,|,status,=,", c.uint(~bits), c.uint(bits))
	case:
		if name := core_register(instruction); name != nil {
			util.rz_strbuf_appendf(text, "%s,=,", name)
		} else {
			push_file_address(text, instruction)
			util.rz_strbuf_append(text, "=[1],")
		}
	}
}

@(private = "file")
pop_result :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	affects_flags: bool,
) {
	if instruction.to_file {
		pop_file(text, instruction, affects_flags)
	} else {
		util.rz_strbuf_append(text, "wreg,=,")
	}
}

@(private = "file")
pop_result_set_zero :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	util.rz_strbuf_append(text, "DUP,!,SWAP,")
	pop_result(text, instruction, true)
	util.rz_strbuf_append(text, "z,=,")
}

@(private = "file")
push_operand :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	if instruction.format == .Literal {
		util.rz_strbuf_appendf(text, "0x%x,", c.uint(instruction.literal))
	} else {
		push_file(text, instruction)
	}
}

// Add W to the file register or the literal, and set all flags.
@(private = "file")
append_addition :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	w: cstring,
	carry_in: Carry_In,
) {
	carry := CARRIES[carry_in]
	util.rz_strbuf_appendf(text, "4,%s,0xf,%s,&,+,0xf,", carry, w)
	push_operand(text, instruction)
	util.rz_strbuf_appendf(text, "&,+,>>,8,%s,%s,+,", carry, w)
	push_operand(text, instruction)
	util.rz_strbuf_appendf(text, "+,>>,0xff,%s,%s,+,", carry, w)
	push_operand(text, instruction)
	util.rz_strbuf_append(text, "+,&,")
	pop_result_set_zero(text, instruction)
	util.rz_strbuf_append(text, "c,=,dc,=,")
}

@(private = "file")
append_sum :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction, carry_in: Carry_In) {
	append_addition(text, instruction, "0,wreg,+", carry_in)
}

// The operand minus W is a sum with the complement of W.
@(private = "file")
append_difference :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	carry_in: Carry_In,
) {
	append_addition(text, instruction, "0xff,wreg,^", carry_in)
}

// Apply an operator to the file register. Both the values which are pushed before
// it and the operators can be more than one.
@(private = "file")
apply_to_file :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	operand: cstring,
	operator: cstring,
) {
	util.rz_strbuf_appendf(text, "%s,", operand)
	push_file(text, instruction)
	util.rz_strbuf_appendf(text, "%s,", operator)
}

@(private = "file")
append_logic :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	operator: cstring,
) {
	if instruction.format == .Literal {
		util.rz_strbuf_appendf(text, "0x%x,wreg,%s,", c.uint(instruction.literal), operator)
	} else {
		apply_to_file(text, instruction, "wreg", operator)
	}
	pop_result_set_zero(text, instruction)
}

// Push the file register plus 1 or -1.
@(private = "file")
push_step :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction, addend: i8) {
	util.rz_strbuf_appendf(text, "0xff,0x%x,", c.uint(u8(addend)))
	push_file(text, instruction)
	util.rz_strbuf_append(text, "+,&,")
}

@(private = "file")
pop_condition_and_skip :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	util.rz_strbuf_appendf(text, "?{,0x%llx,pc,=,},", c.ulonglong(pic_midrange_skip(instruction)))
}

@(private = "file")
append_step_and_skip :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	addend: i8,
) {
	push_step(text, instruction, addend)
	if instruction.to_file && instruction.file == .Pcl {
		pop_file(text, instruction, false)
		return
	}
	util.rz_strbuf_append(text, "DUP,!,SWAP,")
	pop_result(text, instruction, false)
	pop_condition_and_skip(text, instruction)
}

@(private = "file")
append_return :: proc "contextless" (text: ^util.String_Buffer) {
	util.rz_strbuf_append(
		text,
		"0x1f,stkptr,==,$z,?{,BREAK,}," +
		"_stack,stkptr,2,*,+,[2],2,*,pc,=," +
		"0x01,stkptr,-=," +
		"0xff,stkptr,==,$z,?{,0x1f,stkptr,=,},",
	)
}

@(private = "file")
append_push_next :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	util.rz_strbuf_append(
		text,
		"0x1f,stkptr,==,$z,?{,0xff,stkptr,=,}," +
		"0x0f,stkptr,==,$z,?{,0xff,stkptr,=,}," +
		"0x01,stkptr,+=,",
	)
	util.rz_strbuf_appendf(
		text,
		"0x%llx,_stack,stkptr,2,*,+,=[2],",
		c.ulonglong(pic_midrange_next(instruction) / PIC_MIDRANGE_SIZE),
	)
}

@(private = "file")
append_goto :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction) {
	push_page(text, instruction, 0x78)
	util.rz_strbuf_appendf(text, "0x%x,|,2,*,pc,=,", c.uint(instruction.literal))
}

// Push an FSR plus an offset.
@(private = "file")
push_fsr :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Midrange_Instruction, offset: i16) {
	fsr := c.uint(instruction.fsr)
	util.rz_strbuf_appendf(text, "0xffff,0x%x,8,fsr%uh,<<,fsr%ul,|,+,&,", c.uint(u16(offset)), fsr, fsr)
}

@(private = "file")
append_add_to_fsr :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	offset: i16,
) {
	push_fsr(text, instruction, offset)
	fsr := c.uint(instruction.fsr)
	util.rz_strbuf_appendf(text, "DUP,8,SWAP,>>,fsr%uh,=,0xff,&,fsr%ul,=,", fsr, fsr)
}

@(private = "file")
append_indirect_load :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	offset: i16,
) {
	push_fsr(text, instruction, offset)
	util.rz_strbuf_append(text, "_sram,+,[1],")
	pop_result_set_zero(text, instruction)
}

@(private = "file")
append_indirect_store :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	offset: i16,
) {
	util.rz_strbuf_append(text, "wreg,")
	push_fsr(text, instruction, offset)
	util.rz_strbuf_append(text, "_sram,+,=[1],")
}

@(private = "file")
append_indirect_with_step :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
	access: proc "contextless" (^util.String_Buffer, ^Pic_Midrange_Instruction, i16),
) {
	step := pic_midrange_step_offset(instruction.step)
	if pic_midrange_steps_after_access(instruction.step) {
		access(text, instruction, 0)
		append_add_to_fsr(text, instruction, step)
	} else {
		append_add_to_fsr(text, instruction, step)
		access(text, instruction, 0)
	}
}

pic_midrange_append_esil :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Midrange_Instruction,
) {
	bit := c.uint(1) << instruction.bit
	switch instruction.opcode {
	case .Nop, .Retfie, .Option, .Tris, .Clrf, .Clrw:
	// they have no ESIL
	case .Return:
		append_return(text)
	case .Retlw:
		util.rz_strbuf_appendf(text, "0x%x,wreg,=,", c.uint(instruction.literal))
		append_return(text)
	case .Call:
		append_goto(text, instruction)
		append_push_next(text, instruction)
	case .Callw:
		push_page(text, instruction, 0x7f)
		util.rz_strbuf_append(text, "wreg,|,2,*,pc,=,")
		append_push_next(text, instruction)
	case .Goto:
		append_goto(text, instruction)
	case .Bra:
		util.rz_strbuf_appendf(text, "0x%llx,pc,=,", c.ulonglong(pic_midrange_branch_target(instruction)))
	case .Brw:
		util.rz_strbuf_appendf(text, "2,wreg,*,0x%llx,+,pc,=,", c.ulonglong(pic_midrange_next(instruction)))
	case .Reset:
		util.rz_strbuf_append(text, "0x0,pc,=,0x1f,stkptr,=,")
	case .Sleep:
		util.rz_strbuf_append(text, "1,to,=,0,pd,=,")
	case .Clrwdt:
		util.rz_strbuf_append(text, "1,to,=,1,pd,=,")
	case .Bcf:
		util.rz_strbuf_appendf(text, "0x%x,", c.uint(~u8(bit)))
		push_file(text, instruction)
		util.rz_strbuf_append(text, "&,")
		pop_file(text, instruction, false)
	case .Bsf:
		util.rz_strbuf_appendf(text, "0x%x,", bit)
		push_file(text, instruction)
		util.rz_strbuf_append(text, "|,")
		pop_file(text, instruction, false)
	case .Btfsc:
		util.rz_strbuf_appendf(text, "0x%x,", bit)
		push_file(text, instruction)
		util.rz_strbuf_append(text, "&,!,")
		pop_condition_and_skip(text, instruction)
	case .Btfss:
		util.rz_strbuf_appendf(text, "0x%x,", bit)
		push_file(text, instruction)
		util.rz_strbuf_append(text, "&,")
		pop_condition_and_skip(text, instruction)
	case .Decfsz:
		append_step_and_skip(text, instruction, -1)
	case .Incfsz:
		append_step_and_skip(text, instruction, 1)
	case .Decf:
		push_step(text, instruction, -1)
		pop_result_set_zero(text, instruction)
	case .Incf:
		push_step(text, instruction, 1)
		pop_result_set_zero(text, instruction)
	case .Addwf, .Addlw:
		append_sum(text, instruction, .Zero)
	case .Addwfc:
		append_sum(text, instruction, .Flag)
	case .Subwf, .Sublw:
		append_difference(text, instruction, .One)
	case .Subwfb:
		append_difference(text, instruction, .Flag)
	case .Iorwf, .Iorlw:
		append_logic(text, instruction, "|")
	case .Andwf, .Andlw:
		append_logic(text, instruction, "&")
	case .Xorwf, .Xorlw:
		append_logic(text, instruction, "^")
	case .Comf:
		apply_to_file(text, instruction, "0xff", "^")
		pop_result_set_zero(text, instruction)
	case .Movlw:
		util.rz_strbuf_appendf(text, "0x%x,wreg,=,", c.uint(instruction.literal))
	case .Movlp:
		util.rz_strbuf_appendf(text, "0x%x,pclath,=,", c.uint(instruction.literal))
	case .Movlb:
		util.rz_strbuf_appendf(text, "0x%x,bsr,=,", c.uint(instruction.literal))
	case .Movwf:
		util.rz_strbuf_append(text, "0,wreg,+,")
		pop_file(text, instruction, false)
	case .Movf:
		push_file(text, instruction)
		pop_result_set_zero(text, instruction)
	case .Swapf:
		apply_to_file(text, instruction, "0xf0,4", "<<,&")
		apply_to_file(text, instruction, "4", ">>")
		util.rz_strbuf_append(text, "|,")
		pop_result(text, instruction, false)
	case .Lslf:
		apply_to_file(text, instruction, "7", ">>")
		apply_to_file(text, instruction, "0xff,1", "<<,&")
		pop_result_set_zero(text, instruction)
		util.rz_strbuf_append(text, "c,=,")
	case .Lsrf:
		apply_to_file(text, instruction, "1", "&")
		apply_to_file(text, instruction, "1", ">>")
		pop_result_set_zero(text, instruction)
		util.rz_strbuf_append(text, "c,=,")
	case .Asrf:
		apply_to_file(text, instruction, "1", "&")
		apply_to_file(text, instruction, "0x80", "&")
		apply_to_file(text, instruction, "1", ">>")
		util.rz_strbuf_append(text, "|,")
		pop_result_set_zero(text, instruction)
		util.rz_strbuf_append(text, "c,=,")
	case .Rrf:
		apply_to_file(text, instruction, "1", "&")
		apply_to_file(text, instruction, "7,c,<<,1", ">>")
		util.rz_strbuf_append(text, "|,")
		pop_result(text, instruction, true)
		util.rz_strbuf_append(text, "c,=,")
	case .Rlf:
		apply_to_file(text, instruction, "7", ">>")
		apply_to_file(text, instruction, "0xff,c,1", "<<")
		util.rz_strbuf_append(text, "|,&,")
		pop_result(text, instruction, true)
		util.rz_strbuf_append(text, "c,=,")
	case .Addfsr:
		append_add_to_fsr(text, instruction, instruction.literal)
	case .Moviw_Offset:
		append_indirect_load(text, instruction, instruction.literal)
	case .Movwi_Offset:
		append_indirect_store(text, instruction, instruction.literal)
	case .Moviw_Step:
		append_indirect_with_step(text, instruction, append_indirect_load)
	case .Movwi_Step:
		append_indirect_with_step(text, instruction, append_indirect_store)
	}
}
