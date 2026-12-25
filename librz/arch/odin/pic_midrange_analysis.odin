// SPDX-FileCopyrightText: 2015-2018 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2015-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 courk <courk@courk.cc>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The data of the plugin
Pic_State :: struct {
	// The data memory and the stack for the ESIL are mapped
	has_memory: bool,
}

// The memory of the ESIL. The code is at the address 0.
@(private = "file")
SRAM_START :: 0x10000

@(private = "file")
SRAM_URI :: "malloc://4096"

@(private = "file")
STACK_START :: 0x11000

@(private = "file")
STACK_URI :: "malloc://32"

@(rodata, private = "file")
TYPES := [Pic_Midrange_Opcode]u32 {
	.Nop          = OP_TYPE_NOP,
	.Return       = OP_TYPE_RET,
	.Retfie       = OP_TYPE_RET,
	.Option       = OP_TYPE_STORE,
	.Sleep        = OP_TYPE_SWI,
	.Clrwdt       = OP_TYPE_MOV,
	.Clrf         = OP_TYPE_MOV,
	.Clrw         = OP_TYPE_MOV,
	.Tris         = OP_TYPE_STORE,
	.Movwf        = OP_TYPE_STORE,
	.Subwf        = OP_TYPE_SUB,
	.Decf         = OP_TYPE_SUB,
	.Iorwf        = OP_TYPE_OR,
	.Andwf        = OP_TYPE_AND,
	.Xorwf        = OP_TYPE_XOR,
	.Addwf        = OP_TYPE_ADD,
	.Movf         = OP_TYPE_LOAD,
	.Comf         = OP_TYPE_CPL,
	.Incf         = OP_TYPE_ADD,
	.Decfsz       = OP_TYPE_CJMP,
	.Rrf          = OP_TYPE_ROR,
	.Rlf          = OP_TYPE_ROL,
	.Swapf        = OP_TYPE_MOV,
	.Incfsz       = OP_TYPE_CJMP,
	.Bcf          = OP_TYPE_AND,
	.Bsf          = OP_TYPE_OR,
	.Btfsc        = OP_TYPE_CJMP,
	.Btfss        = OP_TYPE_CJMP,
	.Call         = OP_TYPE_CALL,
	.Goto         = OP_TYPE_JMP,
	.Movlw        = OP_TYPE_LOAD,
	.Retlw        = OP_TYPE_RET,
	.Iorlw        = OP_TYPE_OR,
	.Andlw        = OP_TYPE_AND,
	.Xorlw        = OP_TYPE_XOR,
	.Sublw        = OP_TYPE_SUB,
	.Addlw        = OP_TYPE_ADD,
	.Reset        = OP_TYPE_JMP,
	.Callw        = OP_TYPE_UCALL,
	.Brw          = OP_TYPE_UJMP,
	.Moviw_Step   = OP_TYPE_MOV,
	.Movwi_Step   = OP_TYPE_MOV,
	.Movlb        = OP_TYPE_LOAD,
	.Lslf         = OP_TYPE_SHL,
	.Lsrf         = OP_TYPE_SHR,
	.Asrf         = OP_TYPE_SHR,
	.Subwfb       = OP_TYPE_SUB,
	.Addwfc       = OP_TYPE_ADD,
	.Addfsr       = OP_TYPE_ADD,
	.Movlp        = OP_TYPE_LOAD,
	.Bra          = OP_TYPE_JMP,
	.Moviw_Offset = OP_TYPE_MOV,
	.Movwi_Offset = OP_TYPE_MOV,
}

@(private = "file")
set_register :: proc "contextless" (reg: ^regs.Reg, name: cstring, value: u64) {
	if reg == nil {
		return
	}
	if item := regs.rz_reg_get(reg, name, c.int(regs.Register_Type.Gpr)); item != nil {
		regs.rz_reg_set_value(reg, item, value)
	}
}

@(private = "file")
map_memory :: proc "contextless" (analysis: ^Analysis, uri: cstring, address: u64) {
	// the functions are not set without a core, e.g. in rz-asm
	if analysis.iob.fd_get_name != nil {
		analysis.iob.open_at(analysis.iob.io, uri, io.PERM_RW, 0, address, nil)
	}
}

// The ESIL needs a data memory and a stack, which no file has.
@(private = "file")
prepare_memory :: proc "contextless" (analysis: ^Analysis) {
	state := (^Pic_State)(analysis.plugin_data)
	if state.has_memory {
		return
	}
	map_memory(analysis, SRAM_URI, SRAM_START)
	map_memory(analysis, STACK_URI, STACK_START)
	set_register(analysis.reg, "_sram", SRAM_START)
	set_register(analysis.reg, "_stack", STACK_START)
	set_register(analysis.reg, "stkptr", PIC_MIDRANGE_EMPTY_STACK)
	state.has_memory = true
}

@(private = "file")
set_targets :: proc "contextless" (op: ^Analysis_Op, instruction: ^Pic_Midrange_Instruction) {
	#partial switch instruction.opcode {
	case .Call, .Goto:
		// the page is only known at run time
		op.jump = u64(instruction.literal) * PIC_MIDRANGE_SIZE
	case .Bra:
		op.jump = pic_midrange_branch_target(instruction)
	case .Reset:
		op.jump = 0
	case .Btfsc, .Btfss, .Decfsz, .Incfsz:
		op.jump = pic_midrange_skip(instruction)
		op.fail = pic_midrange_next(instruction)
	}
}

pic_midrange_analyze :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	instruction: ^Pic_Midrange_Instruction,
	mask: c.uint,
) -> c.int {
	op.size = PIC_MIDRANGE_SIZE
	op.cycles = 1
	op.type = TYPES[instruction.opcode]
	set_targets(op, instruction)
	prepare_memory(analysis)
	pic_midrange_append_esil(&op.esil, instruction)
	if mask & OP_MASK_IL != 0 {
		op.il_op = pic_midrange_lift(instruction)
	}
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		pic_midrange_print(&text, instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	return op.size
}
