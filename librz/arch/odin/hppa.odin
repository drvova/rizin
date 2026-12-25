// SPDX-FileCopyrightText: 2024-2025 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the HP PA-RISC, whose analysis is in hppa_analysis.odin.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import search "rz:search/odin"
import util "rz:util/odin"

hppa_mode :: proc "contextless" (cpu: cstring, is_big_endian: bool) -> cs.cs_mode {
	mode: cs.cs_mode = cs.CS_MODE_BIG_ENDIAN if is_big_endian else cs.CS_MODE_LITTLE_ENDIAN
	switch {
	case util.str_is_empty(cpu):
		return mode | cs.CS_MODE_HPPA_11
	case cpu == "hppa2.0":
		return mode | cs.CS_MODE_HPPA_20
	case cpu == "hppa2.0w":
		return mode | cs.CS_MODE_HPPA_20W
	}
	return mode | cs.CS_MODE_HPPA_11
}

@(rodata, private = "file")
TOKEN_PATTERNS := [?]Capstone_Token_Pattern {
	{.Meta, "(\\[|\\]|-)"},
	{.Meta, "(\\+[rc]?)"},
	{.Number, "(0x[[:digit:]abcdef]+)"},
	// Word boundaries keep register names such as "pc" from splitting "cmpclr".
	{
		.Register,
		"\\b(fr[[:digit:]]{1,2}[LR]?|[cdst]?r[[:digit:]]{1,2}|fpe[[:digit:]]|fpsr|" +
		"sp|psw|pc|rp|dp|ret0|ret1|rctr|pidr[1-4]|ccr|sar|iva|eiem|itmr|pcsq|pcoq|" +
		"iir|isr|ior|ipsw|eirr|flags)\\b",
	},
	// The name and its completers, which include conditions like "!?<=" or "*>>="
	{.Mnemonic, "^[[:alpha:]][[:alnum:]]*(,[^[:blank:],]+)*"},
	{.Separator, "([[:blank:]]+)|([,;\\(\\)\\{\\}:])"},
	{.Number, "([[:digit:]]+)"},
}

@(private = "file")
initialize :: proc "c" (user: ^rawptr) -> c.bool {
	return user != nil && capstone_tokenizer_init(user, TOKEN_PATTERNS[:])
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	return capstone_tokenizer_disassemble(a, op, data, length, cs.CS_ARCH_HPPA, hppa_mode(a.cpu, a.big_endian != 0))
}

@(private = "file")
REGISTER_ALIASES_64 :: "=PC	iaoq0\n" +
	"=SP	r30\n" +
	"=LR	r2\n" +
	"=A0	r26\n" +
	"=A1	r25\n" +
	"=A2	r24\n" +
	"=A3	r23\n" +
	"=A4	r22\n" +
	"=A5	r21\n" +
	"=A6	r20\n" +
	"=A7	r19\n" +
	"=R0	r28\n" +
	"=SN	r20\n"

@(private = "file")
REGISTER_ALIASES_32 :: "=PC	iaoq0\n" +
	"=SP	r30\n" +
	"=LR	r2\n" +
	"=A0	r26\n" +
	"=A1	r25\n" +
	"=A2	r24\n" +
	"=A3	r23\n" +
	"=R0	r28\n" +
	"=R1	r29\n" +
	"=SN	r20\n"

// What follows the general registers in the struct user_regs_struct of
// linux/arch/parisc/include/uapi/asm/ptrace.h
@(rodata, private = "file")
SPECIAL_REGISTERS := [32]cstring {
	"sr0", "sr1", "sr2", "sr3", "sr4", "sr5", "sr6", "sr7",
	"iaoq0", "iaoq1", "iasq0", "iasq1",
	// cr11, cr19, cr20, cr21 and cr22
	"sar", "iir", "isr", "ior", "ipsw",
	"cr0", "cr24", "cr25", "cr26", "cr27", "cr28", "cr29", "cr30", "cr31",
	"cr8", "cr9", "cr12", "cr13", "cr10", "cr15",
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	size: c.int = 8 if analysis.bits == 64 else 4
	profile := util.rz_strbuf_new(REGISTER_ALIASES_64 if analysis.bits == 64 else REGISTER_ALIASES_32)
	if profile == nil {
		return nil
	}
	add_register :: proc "contextless" (profile: ^util.String_Buffer, type, name: cstring, size, offset: c.int) {
		util.rz_strbuf_appendf(profile, "%s\t%s\t.%d\t%d\t0\n", type, name, size * 8, offset)
	}
	offset: c.int
	for name in hppa_gpr_names {
		add_register(profile, "gpr", name, size, offset)
		offset += size
	}
	for name in SPECIAL_REGISTERS {
		add_register(profile, "gpr", name, size, offset)
		offset += size
	}
	// The layout is the one of the struct user_fp_struct of Linux.
	for names, index in hppa_fpr_names {
		add_register(profile, "fpu", names.full, 8, c.int(index) * 8)
	}
	for names, index in hppa_fpr_names {
		add_register(profile, "fpu", names.left, 4, c.int(index) * 8)
		add_register(profile, "fpu", names.right, 4, c.int(index) * 8 + 4)
	}
	return cstring(util.rz_strbuf_drain(profile))
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size:
		return HPPA_INSTRUCTION_SIZE
	}
	return -1
}

@(private = "file")
Pattern :: struct {
	word, mask: u32be,
}

// Stores the return pointer into the frame marker: stw rp,-0x14(sp)
@(private = "file")
STORE_RETURN_POINTER :: Pattern{0x6bc23fd9, 0xffffffff}

// addil L%x,dp,r1
@(private = "file")
ADDIL_DP :: Pattern{0x2b600000, 0xffe00000}
// addil L%x,r19,r1
@(private = "file")
ADDIL_R19 :: Pattern{0x2a600000, 0xffe00000}
// ldil L%x,rT
@(private = "file")
LDIL :: Pattern{0x20000000, 0xfc000000}
// ldi i,rT
@(private = "file")
LDI :: Pattern{0x34000000, 0xffe00000}
// ldo d(rB),rT
@(private = "file")
LDO :: Pattern{0x34000000, 0xfc000000}
// ldw d(rB),rT
@(private = "file")
LDW :: Pattern{0x48000000, 0xfc000000}

// The instructions which GCC schedules before the store of rp, the longest first.
// An empty pattern ends each of them.
// "copy rS,rT" has a pattern for each bit of rS that is set, as nop is copy r0,r0.
@(rodata, private = "file")
PRELUDES := [?][3]Pattern {
	{LDIL, LDO, STORE_RETURN_POINTER},
	{LDIL, LDW, STORE_RETURN_POINTER},
	{LDI, LDI, STORE_RETURN_POINTER},
	{ADDIL_DP, LDW, STORE_RETURN_POINTER},
	{ADDIL_R19, LDW, STORE_RETURN_POINTER},
	{ADDIL_DP, LDI, STORE_RETURN_POINTER},
	{ADDIL_R19, LDI, STORE_RETURN_POINTER},
	{ADDIL_DP, STORE_RETURN_POINTER, {}},
	{ADDIL_R19, STORE_RETURN_POINTER, {}},
	{LDIL, STORE_RETURN_POINTER, {}},
	{LDI, STORE_RETURN_POINTER, {}},
	{{0x08010240, 0xffe1ffe0}, STORE_RETURN_POINTER, {}},
	{{0x08020240, 0xffe2ffe0}, STORE_RETURN_POINTER, {}},
	{{0x08040240, 0xffe4ffe0}, STORE_RETURN_POINTER, {}},
	{{0x08080240, 0xffe8ffe0}, STORE_RETURN_POINTER, {}},
	{{0x08100240, 0xfff0ffe0}, STORE_RETURN_POINTER, {}},
	{STORE_RETURN_POINTER, {}, {}},
}

@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	if analysis.bits != 32 || analysis.big_endian == 0 {
		return nil
	}
	keywords := util.rz_list_newf(auto_cast search.rz_search_keyword_free)
	if keywords == nil {
		return nil
	}
	for patterns in PRELUDES {
		words, masks: [3]u32be
		size: c.int
		for pattern, index in patterns {
			if pattern.mask == 0 {
				break
			}
			words[index] = pattern.word
			masks[index] = pattern.mask
			size += size_of(u32be)
		}
		keyword := search.rz_search_keyword_new(([^]u8)(&words), size, ([^]u8)(&masks), size, nil)
		util.rz_list_append(keywords, keyword)
	}
	return keywords
}

@(export)
rz_asm_plugin_hppa_cs: Asm_Plugin = {
	name        = "hppa",
	arch        = "hppa",
	author      = "xvilka",
	license     = "LGPL3",
	bits        = 32 | 64,
	endian      = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	cpus        = "hppa1.1,hppa2.0,hppa2.0w",
	desc        = "HP PA-RISC Capstone-based disassembler",
	init        = initialize,
	fini        = capstone_tokenizer_fini,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_hppa_cs: Analysis_Plugin = {
	name            = "hppa",
	desc            = "Capstone HP PA-RISC analysis plugin",
	author          = "xvilka",
	license         = "LGPL3",
	arch            = "hppa",
	bits            = 32 | 64,
	op              = hppa_analyze,
	init            = capstone_init,
	fini            = capstone_fini,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
	preludes        = get_preludes,
}
