// SPDX-FileCopyrightText: 2014-2018 fedor.sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2025 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Hitachi/Renesas H8/300 family.
package rz_arch

import "core:c"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
EXTENDED_PROFILE :: "=PC\tpc\n" +
	"=SP\ter7\n" +
	"=BP\ter6\n" +
	"=A0\tr0\n" +
	"gpr\ter0\t.32\t0\t0\n" +
	"gpr\te0\t.16\t0\t0\n" +
	"gpr\tr0\t.16\t2\t0\n" +
	"gpr\tr0h\t.8\t2\t0\n" +
	"gpr\tr0l\t.8\t3\t0\n" +
	"gpr\ter1\t.32\t4\t0\n" +
	"gpr\te1\t.16\t4\t0\n" +
	"gpr\tr1\t.16\t6\t0\n" +
	"gpr\tr1h\t.8\t6\t0\n" +
	"gpr\tr1l\t.8\t7\t0\n" +
	"gpr\ter2\t.32\t8\t0\n" +
	"gpr\te2\t.16\t8\t0\n" +
	"gpr\tr2\t.16\t10\t0\n" +
	"gpr\tr2h\t.8\t10\t0\n" +
	"gpr\tr2l\t.8\t11\t0\n" +
	"gpr\ter3\t.32\t12\t0\n" +
	"gpr\te3\t.16\t12\t0\n" +
	"gpr\tr3\t.16\t14\t0\n" +
	"gpr\tr3h\t.8\t14\t0\n" +
	"gpr\tr3l\t.8\t15\t0\n" +
	"gpr\ter4\t.32\t16\t0\n" +
	"gpr\te4\t.16\t16\t0\n" +
	"gpr\tr4\t.16\t18\t0\n" +
	"gpr\tr4h\t.8\t18\t0\n" +
	"gpr\tr4l\t.8\t19\t0\n" +
	"gpr\ter5\t.32\t20\t0\n" +
	"gpr\te5\t.16\t20\t0\n" +
	"gpr\tr5\t.16\t22\t0\n" +
	"gpr\tr5h\t.8\t22\t0\n" +
	"gpr\tr5l\t.8\t23\t0\n" +
	"gpr\ter6\t.32\t24\t0\n" +
	"gpr\te6\t.16\t24\t0\n" +
	"gpr\tr6\t.16\t26\t0\n" +
	"gpr\tr6h\t.8\t26\t0\n" +
	"gpr\tr6l\t.8\t27\t0\n" +
	"gpr\ter7\t.32\t28\t0\n" +
	"gpr\te7\t.16\t28\t0\n" +
	"gpr\tr7\t.16\t30\t0\n" +
	"gpr\tr7h\t.8\t30\t0\n" +
	"gpr\tr7l\t.8\t31\t0\n" +
	"gpr\tpc\t.24\t32\t0\n" +
	"gpr\tccr\t.8\t35\t0\n" +
	"gpr\tI\t.1\t.287\t0\n" +
	"gpr\tU1\t.1\t.286\t0\n" +
	"gpr\tH\t.1\t.285\t0\n" +
	"gpr\tU2\t.1\t.284\t0\n" +
	"gpr\tN\t.1\t.283\t0\n" +
	"gpr\tZ\t.1\t.282\t0\n" +
	"gpr\tV\t.1\t.281\t0\n" +
	"gpr\tC\t.1\t.280\t0\n"

@(private = "file")
PROFILE :: "=PC\tpc\n" +
	"=SP\tr7\n" +
	"=BP\tr6\n" +
	"=A0\tr0\n" +
	"gpr\tr0\t.16\t0\t0\n" +
	"gpr\tr0h\t.8\t0\t0\n" +
	"gpr\tr0l\t.8\t1\t0\n" +
	"gpr\tr1\t.16\t2\t0\n" +
	"gpr\tr1h\t.8\t2\t0\n" +
	"gpr\tr1l\t.8\t3\t0\n" +
	"gpr\tr2\t.16\t4\t0\n" +
	"gpr\tr2h\t.8\t4\t0\n" +
	"gpr\tr2l\t.8\t5\t0\n" +
	"gpr\tr3\t.16\t6\t0\n" +
	"gpr\tr3h\t.8\t6\t0\n" +
	"gpr\tr3l\t.8\t7\t0\n" +
	"gpr\tr4\t.16\t8\t0\n" +
	"gpr\tr4h\t.8\t8\t0\n" +
	"gpr\tr4l\t.8\t9\t0\n" +
	"gpr\tr5\t.16\t10\t0\n" +
	"gpr\tr5h\t.8\t10\t0\n" +
	"gpr\tr5l\t.8\t11\t0\n" +
	"gpr\tr6\t.16\t12\t0\n" +
	"gpr\tr6h\t.8\t12\t0\n" +
	"gpr\tr6l\t.8\t13\t0\n" +
	"gpr\tr7\t.16\t14\t0\n" +
	"gpr\tr7h\t.8\t14\t0\n" +
	"gpr\tr7l\t.8\t15\t0\n" +
	"gpr\tpc\t.16\t16\t0\n" +
	"gpr\tccr\t.8\t18\t0\n" +
	"gpr\tI\t.1\t.151\t0\n" +
	"gpr\tU1\t.1\t.150\t0\n" +
	"gpr\tH\t.1\t.149\t0\n" +
	"gpr\tU2\t.1\t.148\t0\n" +
	"gpr\tN\t.1\t.147\t0\n" +
	"gpr\tZ\t.1\t.146\t0\n" +
	"gpr\tV\t.1\t.145\t0\n" +
	"gpr\tC\t.1\t.144\t0\n"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = -1
	instruction, ok := h8300_decode(data[:max(length, 0)], a.pc, a.cpu)
	if !ok {
		return -1
	}
	h8300_print(&op.buf_asm, &instruction)
	op.size = c.int(instruction.size)
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(EXTENDED_PROFILE if h8300_is_extended_cpu(analysis.cpu) else PROFILE)
}

@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	keywords := util.rz_list_newf(auto_cast search.rz_search_keyword_free)
	if keywords != nil {
		// push.l er6
		util.rz_list_append(keywords, search.rz_search_keyword_new_hexmask("01006df6", nil))
	}
	return keywords
}

@(private = "file")
arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align:
		return 2
	case .Max_Op_Size:
		return 10
	case .Data_Align, .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(export)
rz_asm_plugin_h8300: Asm_Plugin = {
	name        = "h8300",
	license     = "LGPL3",
	desc        = "Hitachi/Renesas H8/300 disassembly plugin",
	arch        = "h8300",
	cpus        = "h8300h,h8300,h8300l",
	bits        = 16,
	endian      = SYSTEM_ENDIAN_BIG,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_h8300: Analysis_Plugin = {
	name            = "h8300",
	desc            = "H8300 code analysis plugin",
	license         = "LGPL3",
	arch            = "h8300",
	bits            = 16,
	op              = h8300_analyze,
	esil            = 1,
	get_reg_profile = get_register_profile,
	il_config       = h8300_il_config,
	preludes        = get_preludes,
	archinfo        = arch_info,
}
