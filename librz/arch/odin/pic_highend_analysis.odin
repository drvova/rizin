// SPDX-FileCopyrightText: 2015-2018 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2015-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 courk <courk@courk.cc>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
type_of :: proc "contextless" (opcode: Pic_Highend_Opcode) -> u32 {
	switch opcode {
	case .Nop:
		return OP_TYPE_NOP
	case .Call, .Rcall:
		return OP_TYPE_CALL
	case .Bra, .Goto:
		return OP_TYPE_JMP
	case .Bz, .Bnz, .Bc, .Bnc, .Bov, .Bnov, .Bn, .Bnn:
		return OP_TYPE_CJMP
	case .Btfsc, .Btfss, .Tstfsz, .Cpfsgt, .Cpfseq, .Cpfslt, .Decfsz, .Dcfsnz, .Incfsz, .Infsnz:
		return OP_TYPE_CJMP
	case .Return, .Retfie, .Retlw:
		return OP_TYPE_RET
	case .Addlw, .Addwf, .Addwfc, .Incf:
		return OP_TYPE_ADD
	case .Sublw, .Subwf, .Subfwb, .Subwfb, .Decf:
		return OP_TYPE_SUB
	case .Mullw, .Mulwf:
		return OP_TYPE_MUL
	case .Andlw, .Andwf:
		return OP_TYPE_AND
	case .Iorlw, .Iorwf:
		return OP_TYPE_OR
	case .Xorlw, .Xorwf:
		return OP_TYPE_XOR
	case .Comf:
		return OP_TYPE_CPL
	case .Rlcf, .Rlncf:
		return OP_TYPE_ROL
	case .Rrcf, .Rrncf:
		return OP_TYPE_ROR
	case .Movf, .Movff:
		return OP_TYPE_MOV
	case .Movwf, .Tblwt, .Tblwt_Pre_Increment, .Tblwt_Post_Decrement, .Tblwt_Post_Increment:
		return OP_TYPE_STORE
	case .Movlw, .Movlb, .Lfsr, .Tblrd, .Tblrd_Pre_Increment, .Tblrd_Post_Decrement, .Tblrd_Post_Increment:
		return OP_TYPE_LOAD
	case .Push:
		return OP_TYPE_PUSH
	case .Pop:
		return OP_TYPE_POP
	case .Bcf, .Bsf, .Btg, .Swapf, .Negf, .Clrf, .Setf, .Reset, .Daw, .Clrwdt, .Sleep:
		return OP_TYPE_UNK
	}
	return OP_TYPE_UNK
}

// The cycles if a conditional branch is taken.
@(private = "file")
cycles_of :: proc "contextless" (instruction: ^Pic_Highend_Instruction) -> c.int {
	#partial switch instruction.format {
	case .File_To_File, .Address, .Address_Fast, .Fast, .Branch_8, .Branch_11, .Fsr_Literal:
		return 2
	}
	#partial switch instruction.opcode {
	case .Retlw, .Tblrd ..= .Tblwt_Post_Increment:
		return 2
	}
	return 1
}

// The next instruction can have two or four bytes.
@(private = "file")
address_after_skipped :: proc "contextless" (instruction: ^Pic_Highend_Instruction, data: []u8) -> u64 {
	next := pic_highend_next(instruction)
	skipped, ok := pic_highend_decode(data[instruction.size:], next)
	return pic_highend_next(&skipped) if ok else next + PIC_HIGHEND_MIN_SIZE
}

@(private = "file")
set_targets :: proc "contextless" (op: ^Analysis_Op, instruction: ^Pic_Highend_Instruction, data: []u8) {
	switch {
	case instruction.format == .Address || instruction.format == .Address_Fast:
		op.jump = u64(instruction.literal)
	case instruction.format == .Branch_11:
		op.jump = pic_highend_branch_target(instruction)
	case instruction.format == .Branch_8:
		op.jump = pic_highend_branch_target(instruction)
		op.fail = pic_highend_next(instruction)
	case op.type == OP_TYPE_CJMP:
		op.jump = address_after_skipped(instruction, data)
		op.fail = pic_highend_next(instruction)
	}
}

@(private = "file")
append_conditional_branch :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Highend_Instruction,
	condition: cstring,
) {
	target := c.ulonglong(pic_highend_branch_target(instruction))
	util.rz_strbuf_appendf(text, "%s,?{,0x%llx,pc,=,}", condition, target)
}

@(private = "file")
append_literal :: proc "contextless" (
	text: ^util.String_Buffer,
	instruction: ^Pic_Highend_Instruction,
	operation: cstring,
) {
	util.rz_strbuf_appendf(text, "0x%x,%s", instruction.literal, operation)
}

// The carries are inverted borrows. All flags are pushed before W changes.
@(private = "file")
append_sublw :: proc "contextless" (text: ^util.String_Buffer, k: u32) {
	util.rz_strbuf_appendf(text, "4,1,0xf,0xff,wreg,^,&,+,0x%x,+,>>,", k & 0xf)
	util.rz_strbuf_appendf(text, "8,1,0xff,wreg,^,+,0x%x,+,>>,", k)
	util.rz_strbuf_appendf(text, "1,7,wreg,0x%x,-,0x%x,^,wreg,0x%x,^,&,>>,&,", k, k, k)
	util.rz_strbuf_appendf(text, "0xff,wreg,0x%x,-,&,", k)
	util.rz_strbuf_append(text, "DUP,!,SWAP,DUP,7,SWAP,>>,SWAP,wreg,=,n,=,z,=,ov,=,c,=,dc,=,")
}

// The instructions which are not in the list have no ESIL.
@(private = "file")
append_esil :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pic_Highend_Instruction) {
	#partial switch instruction.opcode {
	case .Nop:
		util.rz_strbuf_append(text, ",")
	case .Bra:
		util.rz_strbuf_appendf(text, "0x%llx,pc,=", c.ulonglong(pic_highend_branch_target(instruction)))
	case .Goto:
		append_literal(text, instruction, "pc,=")
	case .Bz:
		append_conditional_branch(text, instruction, "z")
	case .Bnz:
		append_conditional_branch(text, instruction, "z,!")
	case .Bc:
		append_conditional_branch(text, instruction, "c")
	case .Bnc:
		append_conditional_branch(text, instruction, "c,!")
	case .Bov:
		append_conditional_branch(text, instruction, "ov")
	case .Bnov:
		append_conditional_branch(text, instruction, "ov,!")
	case .Bn:
		append_conditional_branch(text, instruction, "n")
	case .Bnn:
		append_conditional_branch(text, instruction, "n,!")
	case .Addlw:
		append_literal(text, instruction, "wreg,+=,$z,z,:=,7,$s,n,:=,3,$c,dc,:=,7,$c,c,:=,7,$o,ov,:=,")
	case .Sublw:
		append_sublw(text, instruction.literal)
	case .Andlw:
		append_literal(text, instruction, "wreg,&=,$z,z,:=,7,$s,n,:=,")
	case .Iorlw:
		append_literal(text, instruction, "wreg,|=,$z,z,:=,7,$s,n,:=,")
	case .Xorlw:
		append_literal(text, instruction, "wreg,^=,$z,z,:=,7,$s,n,:=,")
	case .Movlw:
		append_literal(text, instruction, "wreg,=,")
	case .Mullw:
		append_literal(text, instruction, "wreg,*,prod,=")
	case .Movlb:
		append_literal(text, instruction, "bsr,=,")
	case .Retlw:
		append_literal(text, instruction, "wreg,=,tos,pc,=,")
	case .Return:
		util.rz_strbuf_append(text, "tos,pc,=,")
	}
}

pic_highend_analyze :: proc "contextless" (op: ^Analysis_Op, data: []u8, address: u64, mask: c.uint) -> c.int {
	instruction, ok := pic_highend_decode(data, address)
	if !ok {
		op.size = PIC_HIGHEND_MIN_SIZE
		op.type = OP_TYPE_ILL
		return op.size
	}
	op.size = c.int(instruction.size)
	op.type = type_of(instruction.opcode)
	op.cycles = cycles_of(&instruction)
	set_targets(op, &instruction, data)
	if mask & OP_MASK_ESIL != 0 {
		append_esil(&op.esil, &instruction)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = pic_highend_lift(&instruction)
	}
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		pic_highend_print(&text, &instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	return op.size
}
