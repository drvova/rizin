// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_arch.h>

// Odin cannot hide a symbol. The linker hides the plugins that are written in
// Odin, because they are hidden here.
#pragma GCC visibility push(hidden)
#include "rz_arch_plugins.h"

// The plugins that are written in Odin. They are put together here, because an
// Odin constant cannot contain the address of a variable.
#define ODIN_ASM_PLUGIN(name) \
	extern RzAsmPlugin rz_asm_plugin_##name; \
	RzArchPlugin rz_arch_plugin_##name = { &rz_asm_plugin_##name, NULL, NULL };
#define ODIN_PLUGIN(name) \
	extern RzAsmPlugin rz_asm_plugin_##name; \
	extern RzAnalysisPlugin rz_analysis_plugin_##name; \
	RzArchPlugin rz_arch_plugin_##name = { &rz_asm_plugin_##name, &rz_analysis_plugin_##name, NULL };
#define ODIN_PLUGIN_WITH_PARSER(name) \
	extern RzAsmPlugin rz_asm_plugin_##name; \
	extern RzAnalysisPlugin rz_analysis_plugin_##name; \
	extern RzParsePlugin rz_parse_plugin_##name##_pseudo; \
	RzArchPlugin rz_arch_plugin_##name = { &rz_asm_plugin_##name, &rz_analysis_plugin_##name, &rz_parse_plugin_##name##_pseudo };

ODIN_PLUGIN_WITH_PARSER(6502)
ODIN_PLUGIN(8051)
ODIN_PLUGIN(alpha_cs)
ODIN_PLUGIN(amd29k)
ODIN_ASM_PLUGIN(arm_as)
ODIN_PLUGIN_WITH_PARSER(arm_cs)
ODIN_PLUGIN_WITH_PARSER(avr)
ODIN_PLUGIN(bf)
ODIN_PLUGIN(bpf_cs)
ODIN_PLUGIN(c166)
ODIN_PLUGIN(cbpf_cs)
ODIN_PLUGIN_WITH_PARSER(chip8)
ODIN_PLUGIN(cil)
ODIN_PLUGIN(cr16)
ODIN_PLUGIN_WITH_PARSER(dalvik)
ODIN_ASM_PLUGIN(dcpu16)
ODIN_PLUGIN(ebc)
ODIN_PLUGIN(gb)
ODIN_PLUGIN(h8300)
ODIN_PLUGIN(h8500)
ODIN_PLUGIN(hexagon)
ODIN_PLUGIN(hppa_cs)
ODIN_PLUGIN(i4004)
ODIN_PLUGIN(i8080)
ODIN_PLUGIN(java)
ODIN_ASM_PLUGIN(lh5801)
ODIN_ASM_PLUGIN(lm32)
ODIN_PLUGIN(loongarch_cs)
ODIN_PLUGIN_WITH_PARSER(luac)
ODIN_PLUGIN(m680x_cs)
ODIN_PLUGIN_WITH_PARSER(m68k_cs)
ODIN_PLUGIN(malbolge)
ODIN_PLUGIN(mcore)
ODIN_PLUGIN(mcs96)
ODIN_PLUGIN(milstd1750)
ODIN_PLUGIN_WITH_PARSER(mips_cs)
ODIN_PLUGIN(msp430)
ODIN_PLUGIN(null)
ODIN_PLUGIN(or1k)
ODIN_PLUGIN(pic)
ODIN_ASM_PLUGIN(ppc_as)
ODIN_PLUGIN_WITH_PARSER(ppc_cs)
ODIN_PLUGIN(propeller)
ODIN_PLUGIN(pyc)
ODIN_PLUGIN(riscv_cs)
ODIN_PLUGIN(rl78)
ODIN_PLUGIN(rsp)
ODIN_PLUGIN(rx)
ODIN_PLUGIN_WITH_PARSER(sh)
ODIN_PLUGIN(snes)
ODIN_PLUGIN(sparc_cs)
ODIN_PLUGIN(spc700)
ODIN_PLUGIN(sysz)
ODIN_PLUGIN_WITH_PARSER(tms320)
ODIN_PLUGIN(tricore_cs)
ODIN_PLUGIN(v810)
ODIN_PLUGIN_WITH_PARSER(v850)
ODIN_PLUGIN(vax)
ODIN_PLUGIN_WITH_PARSER(wasm)
ODIN_ASM_PLUGIN(x86_as)
ODIN_ASM_PLUGIN(x86_nasm)
ODIN_ASM_PLUGIN(x86_nz)
ODIN_PLUGIN_WITH_PARSER(x86_zydis)
ODIN_PLUGIN(xap)
ODIN_PLUGIN(xcore_cs)
ODIN_PLUGIN(xtensa_cs)
#if WITH_GPL
ODIN_PLUGIN(arc_gnu)
ODIN_PLUGIN(cris_gnu)
ODIN_ASM_PLUGIN(lanai_gnu)
ODIN_PLUGIN_WITH_PARSER(z80_gnu)
#endif
#pragma GCC visibility pop

/**
 * \brief The configured plugins, for the Odin version. arch.c has its own table.
 */
RZ_IPI RzArchPlugin *const rz_arch_static_plugins[] = { RZ_ARCH_STATIC_PLUGINS };
RZ_IPI const size_t rz_arch_static_plugins_count = RZ_ARRAY_SIZE(rz_arch_static_plugins);
