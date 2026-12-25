// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-FileCopyrightText: 2026 Arya-1-HR
// SPDX-License-Identifier: LGPL-3.0-only

// The assembly plugin for compiled Lua code: disassembler and description.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
constant_or_register :: proc "contextless" (value: i32) -> Luac_Piece {
	if value & LUAC_CONSTANT_BIT != 0 {
		return luac_constant_index(value)
	}
	return Luac_Register(value)
}

@(private = "file")
operand_text :: proc "contextless" (instruction: ^Luac_Instruction, operand: Luac_Operand) -> Luac_Piece {
	switch operand {
	case .None, .K_Suffix:
		return nil
	case .A:
		return instruction.a
	case .A_Reg:
		return Luac_Register(instruction.a)
	case .B:
		return instruction.b
	case .B_Reg:
		return Luac_Register(instruction.b)
	case .RK_B:
		return constant_or_register(instruction.b)
	case .B_Index:
		return luac_constant_index(instruction.b)
	case .B_Index_Reg:
		return Luac_Register(luac_constant_index(instruction.b))
	case .C:
		return instruction.c
	case .C_Reg:
		return Luac_Register(instruction.c)
	case .RK_C:
		return constant_or_register(instruction.c)
	case .C_Index:
		return luac_constant_index(instruction.c)
	case .C_Index_Reg:
		return Luac_Register(luac_constant_index(instruction.c))
	case .Bx:
		return instruction.bx
	case .Bx_Index: // -1 for the first constant
		return ~instruction.bx
	case .S_Bx:
		return instruction.s_bx
	case .Ax:
		return instruction.ax
	case .Ax_Index:
		return ~instruction.ax
	case .S_J:
		return instruction.ax - LUAC_JUMP_BIAS
	case .S_B:
		return instruction.b - LUAC_BYTE_BIAS
	case .S_C:
		return instruction.c - LUAC_BYTE_BIAS
	case .K_C:
		return instruction.c if instruction.k else Luac_Register(instruction.c)
	case .K:
		return i32(instruction.k)
	}
	return nil
}

@(private = "file")
disassemble_official :: proc "contextless" (op: ^Asm_Op, version: Luac_Version, word: u32) {
	instruction := luac_decode(version, word)
	text: Luac_Text = ---
	text.length = 0
	luac_write(&text, luac_mnemonic_names[instruction.mnemonic])
	for operand in instruction.operands {
		#partial switch operand {
		case .None:
		case .K_C:
			// The letter k follows the number.
			luac_write(&text, " ", operand_text(&instruction, operand), "k" if instruction.k else "")
		case .K_Suffix:
			luac_write(&text, " k" if instruction.k else "")
		case:
			luac_write(&text, " ", operand_text(&instruction, operand))
		}
	}
	util.rz_strbuf_append(&op.buf_asm, luac_cstring(&text))
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if a.cpu == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"disassembler: lua: no version info, specify it with `asm.cpu` option\n",
		)
		return -1
	}
	if length < 4 {
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"Cannot disassemble lua %s opcode (truncated).\n",
				a.cpu,
			)
		}
		return 0
	}
	op.size = 4
	if util.rz_str_startswith(a.cpu, "luajit") {
		luajit_disassemble(op, luajit_read_word(data, bool(a.big_endian)))
		return op.size
	}
	version, is_known := luac_version_of_cpu(a.cpu)
	if !is_known {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"disassembler: lua: version %s is not supported\n",
			a.cpu,
		)
		return -1
	}
	disassemble_official(op, version, luac_read_word(data))
	return op.size
}

@(private = "file")
Cpu_Description :: struct {
	name:        cstring,
	description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// nil is not a constant.
@(private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"5.0", "Official 5.0 Lua compiler"},
	{"5.1", "Official 5.1 Lua compiler"},
	{"5.2", "Official 5.2 Lua compiler"},
	{"5.3", "Official 5.3 Lua compiler"},
	{"5.4", "Official 5.4 Lua compiler"},
	{"5.5", "Official 5.5 Lua compiler"},
	{"openwrt-5.1", "5.1 version of Lua compiler, modified by OpenWRT project"},
	{"tp-link-5.1", "5.1 version of Lua compiler, modified by OpenWRT project and TP-Link vendor"},
	{},
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &cpu_descriptions[0].name
}

@(export)
rz_asm_plugin_luac: Asm_Plugin = {
	name         = "luac",
	arch         = "luac",
	license      = "LGPL3",
	bits         = 32,
	endian       = SYSTEM_ENDIAN_BI,
	desc         = "Lua bytecode (LUAC) disassembler",
	disassemble  = disassemble,
	assemble     = luac_assemble,
	cpus         = "5.0,5.1,5.2,5.3,5.4,5.5,openwrt-5.1,tp-link-5.1",
	get_cpu_desc = describe_cpus,
}
