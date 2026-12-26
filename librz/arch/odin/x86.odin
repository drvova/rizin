// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2018 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for x86 in 16, 32 and 64 bit mode, which uses Zydis.
package rz_arch

import "core:c"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
FEATURES :: "adox_adcx,aes,amd3dnow,amd3dnow_prefetch,amd_invlpgb,amx_bf16," +
	"amx_fp16,amx_int8,amx_tile,avx,avx2,avx2gather,avx512evex,avx512vex,avxaes," +
	"avx_ifma,avx_ne_convert,avx_vnni,avx_vnni_int16,avx_vnni_int8,base,bmi1,bmi2," +
	"cet,cldemote,clflushopt,clfsh,clwb,clzero,enqcmd,f16c,fma,fma4,fred,gfni," +
	"hreset,icache_prefetch,invpcid,keylocker,keylocker_wide,knc,knce,kncv,lkgs," +
	"longmode,lzcnt,mcommit,mmx,monitor,monitorx,movbe,movdir,mpx,msrlist,padlock," +
	"pause,pbndkb,pclmulqdq,pcommit,pconfig,pku,prefetchwt1,pt,rao_int,rdpid,rdpru," +
	"rdrand,rdseed,rdtscp,rdwrfsgs,rtm,serialize,sgx,sgx_enclv,sha,sha512,sm3,sm4," +
	"smap,smx,snp,sse,sse2,sse3,sse4,sse4a,ssse3,svm,tbm,tdx,tsx_ldtrk,uintr,vaes," +
	"vmfunc,vpclmulqdq,vtx,waitpkg,wrmsrns,x87,xop,xsave,xsavec,xsaveopt,xsaves"

@(private = "file")
get_architecture_info :: proc "c" (_: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return 16
	}
	return -1
}

@(rodata, private = "file")
preludes_32 := [?]string {
	"\x8b\xff\x55\x8b\xec",
	"\x55\x89\xe5",
	"\x55\x8b\xec",
	"\xf3\x0f\x1e\xfb", // endbr32
}

@(rodata, private = "file")
preludes_64 := [?]string {
	"\x55\x48\x89\xe5",
	"\x55\x48\x8b\xec",
	"\xf3\x0f\x1e\xfa", // endbr64
}

@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	preludes: []string
	switch analysis.bits {
	case 32:
		preludes = preludes_32[:]
	case 64:
		preludes = preludes_64[:]
	case:
		return nil
	}
	list := util.rz_list_newf(auto_cast search.rz_search_keyword_free)
	for prelude in preludes {
		keyword := search.rz_search_keyword_new(raw_data(prelude), c.int(len(prelude)), nil, 0, nil)
		util.rz_list_append(list, keyword)
	}
	return list
}

@(export)
rz_asm_plugin_x86_zydis: Asm_Plugin = {
	name          = "x86",
	desc          = "X86/X86_64 Zydis-based disassembler",
	license       = "MIT",
	arch          = "x86",
	bits          = 16 | 32 | 64,
	endian        = SYSTEM_ENDIAN_LITTLE,
	disassemble   = x86_disassemble,
	mnemonics     = x86_get_mnemonics,
	features      = FEATURES,
	sw_breakpoint = x86_get_breakpoint,
}

@(export)
rz_analysis_plugin_x86_zydis: Analysis_Plugin = {
	name            = "x86",
	desc            = "Zydis X86 analysis",
	license         = "MIT",
	esil            = 1,
	arch            = "x86",
	bits            = 16 | 32 | 64,
	op              = x86_analyze,
	preludes        = get_preludes,
	archinfo        = get_architecture_info,
	get_reg_profile = x86_get_register_profile,
	il_config       = rz_x86_il_config,
}
