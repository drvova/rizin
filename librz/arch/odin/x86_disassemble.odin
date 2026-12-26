// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2018 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The disassembler of x86, which is Zydis, and the instructions of the virtual
// machines of Microsoft, which Zydis does not know.
package rz_arch

import "core:c"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

// The mode of the decoder for the bits of a plugin. The analysis uses the one of
// 64 bits for unusual numbers.
x86_machine_mode :: proc "contextless" (bits: c.int) -> (zydis.ZydisMachineMode, zydis.ZydisStackWidth) {
	switch bits {
	case 16:
		return zydis.ZYDIS_MACHINE_MODE_LONG_COMPAT_16, zydis.ZYDIS_STACK_WIDTH_16
	case 32:
		return zydis.ZYDIS_MACHINE_MODE_LONG_COMPAT_32, zydis.ZYDIS_STACK_WIDTH_32
	}
	return zydis.ZYDIS_MACHINE_MODE_LONG_64, zydis.ZYDIS_STACK_WIDTH_64
}

// The operands are only valid if this returns true.
x86_decode :: proc "contextless" (
	mode: zydis.ZydisMachineMode,
	width: zydis.ZydisStackWidth,
	data: [^]u8,
	length: c.int,
	instruction: ^zydis.ZydisDecodedInstruction,
	operands: ^[zydis.ZYDIS_MAX_OPERAND_COUNT]zydis.ZydisDecodedOperand,
) -> bool {
	decoder: zydis.ZydisDecoder = ---
	return(
		is_success(zydis.ZydisDecoderInit(&decoder, mode, width)) &&
		is_success(
			zydis.ZydisDecoderDecodeFull(
				&decoder,
				data,
				zydis.ZyanUSize(length),
				instruction,
				raw_data(operands[:]),
			),
		) \
	)
}

// The highest bit of a status says that it is an error.
@(private = "file")
is_success :: proc "contextless" (status: zydis.ZyanStatus) -> bool {
	return status & 0x80000000 == 0
}

// Set the text without the first "ptr ", which follows the size of an operand.
@(private = "file")
set_text :: proc "contextless" (op: ^Asm_Op, text: []u8) {
	POINTER :: "ptr "
	start := cstring(raw_data(text))
	found := util.strstr(start, POINTER)
	if found == nil {
		rz_asm_op_set_asm(op, start)
		return
	}
	at := int(uintptr(rawptr(found)) - uintptr(rawptr(start)))
	text[at] = 0
	util.rz_strbuf_set(&op.buf_asm, start)
	util.rz_strbuf_append(&op.buf_asm, cstring(raw_data(text[at + len(POINTER):])))
}

x86_disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(a != nil) {
		return 0
	}
	if op == nil {
		return 1
	}
	op.size = 1
	mode, width := x86_machine_mode(a.bits)
	instruction: zydis.ZydisDecodedInstruction = ---
	operands: [zydis.ZYDIS_MAX_OPERAND_COUNT]zydis.ZydisDecodedOperand = ---
	is_supported := a.bits == 16 || a.bits == 32 || a.bits == 64
	if !is_supported ||
	   !x86_decode(mode, width, data, length, &instruction, &operands) ||
	   instruction.length == 0 {
		disassemble_virtual_machine(a, op, data[:max(length, 0)])
		return op.size
	}
	op.size = c.int(instruction.length)

	style: zydis.ZydisFormatterStyle = zydis.ZYDIS_FORMATTER_STYLE_INTEL
	#partial switch Asm_Syntax(a.syntax) {
	case .Masm:
		style = zydis.ZYDIS_FORMATTER_STYLE_INTEL_MASM
	case .Att:
		style = zydis.ZYDIS_FORMATTER_STYLE_ATT
	}
	formatter: zydis.ZydisFormatter = ---
	zydis.ZydisFormatterInit(&formatter, style)
	zydis.ZydisFormatterSetProperty(&formatter, zydis.ZYDIS_FORMATTER_PROP_FORCE_SIZE, 1)
	zydis.ZydisFormatterSetProperty(&formatter, zydis.ZYDIS_FORMATTER_PROP_HEX_UPPERCASE, 0)
	zydis.ZydisFormatterSetProperty(&formatter, zydis.ZYDIS_FORMATTER_PROP_FORCE_RELATIVE_RIPREL, 1)
	zydis.ZydisFormatterSetProperty(
		&formatter,
		zydis.ZYDIS_FORMATTER_PROP_ADDR_PADDING_ABSOLUTE,
		zydis.ZYDIS_PADDING_DISABLED,
	)
	text: [256]u8
	zydis.ZydisFormatterFormatInstruction(
		&formatter,
		&instruction,
		raw_data(operands[:]),
		instruction.operand_count_visible,
		cstring(raw_data(text[:])),
		len(text),
		a.pc,
		nil,
	)
	set_text(op, text[:])
	return op.size
}

@(private = "file")
Virtual_Machine_Instruction :: struct {
	operands: [2]u8,
	name:     cstring,
}

// 0F C6 28 and two bytes
@(rodata, private = "file")
virtual_machine_instructions := [?]Virtual_Machine_Instruction {
	{{0, 0}, "vmgetinfo"},
	{{0, 1}, "vmsetinfo"},
	{{0, 2}, "vmdxdsbl"},
	{{0, 3}, "vmdxenbl"},
	{{1, 0}, "vmcpuid"},
	{{1, 1}, "vmhlt"},
	{{1, 2}, "vmsplaf"},
	{{2, 0}, "vmpushfd"},
	{{2, 1}, "vmpopfd"},
	{{2, 2}, "vmcli"},
	{{2, 3}, "vmsti"},
	{{2, 4}, "vmiretd"},
	{{3, 0}, "vmsgdt"},
	{{3, 1}, "vmsidt"},
	{{3, 2}, "vmsldt"},
	{{3, 3}, "vmstr"},
	{{4, 0}, "vmsdte"},
}

@(private = "file")
disassemble_virtual_machine :: proc "contextless" (a: ^Asm, op: ^Asm_Op, data: []u8) {
	if len(data) > 3 && data[0] == 0x0f && data[1] == 0x3f {
		switch data[2] {
		case 0x01, 0x05, 0x07, 0x0d, 0x10:
			if a.syntax == c.int(Asm_Syntax.Att) {
				rz_asm_op_setf_asm(op, "vpcext $0x%x, $0x%x", c.uint(data[3]), c.uint(data[2]))
			} else {
				rz_asm_op_setf_asm(op, "vpcext %xh, %xh", c.uint(data[2]), c.uint(data[3]))
			}
			op.size = 4
			return
		}
	}
	if len(data) > 4 && data[0] == 0x0f && data[1] == 0xc6 && data[2] == 0x28 {
		for &instruction in virtual_machine_instructions {
			if instruction.operands == {data[3], data[4]} {
				rz_asm_op_set_asm(op, instruction.name)
				op.size = 5
				return
			}
		}
	}
	rz_asm_op_set_asm(op, "invalid")
}

// The name of the mnemonic with this number, or of all of them if it is -1.
x86_get_mnemonics :: proc "c" (a: ^Asm, id: c.int, is_json: c.bool) -> cstring {
	if !util.precondition(a != nil && a.cur != nil) {
		return nil
	}
	if id != -1 {
		name := zydis.ZydisMnemonicGetString(zydis.ZydisMnemonic(id))
		if !is_json {
			return util.rz_str_dup(name)
		}
		return util.rz_str_newf("[\"%s\"]\n", name) if name != nil else nil
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	if is_json {
		util.rz_strbuf_append(&buffer, "[")
	}
	// The mnemonic 0 is the one of invalid instructions.
	name := zydis.ZydisMnemonicGetString(1)
	for id := zydis.ZydisMnemonic(2); name != nil; id += 1 {
		next := zydis.ZydisMnemonicGetString(id)
		format: cstring = "%s\n"
		if is_json {
			format = "\"%s\"," if next != nil else "\"%s\"]\n"
		}
		util.rz_strbuf_appendf(&buffer, format, name)
		name = next
	}
	return cstring(util.rz_strbuf_drain_nofree(&buffer))
}

// int3
x86_get_breakpoint :: proc "c" (a: ^Asm, address: u64, original, breakpoint: ^Asm_Op) -> c.bool {
	bytes := [1]u8{0xcc}
	rz_asm_op_set_buf(breakpoint, raw_data(bytes[:]), len(bytes))
	return true
}
