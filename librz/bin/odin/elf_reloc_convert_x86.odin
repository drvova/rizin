// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The relocations of x86, ordered by type.
package rz_bin

@(rodata, private = "file")
x86_32_relocs := [?]Elf_Reloc_Description {
	{R_386_NONE, .Set, .None, .None, .Symbol, "R_386_NONE"},
	{R_386_32, .Add, .Bits_32, .None, .Symbol, "R_386_32"},
	{R_386_PC32, .Add, .Bits_32, .Minus_Place, .Symbol, "R_386_PC32"},
	{R_386_GOT32, .Add, .Bits_32, .Minus_Got, .Got_Symbol, "R_386_GOT32"},
	{R_386_PLT32, .Add, .Bits_32, .Minus_Place, .Plt_Symbol, "R_386_PLT32"},
	{R_386_COPY, .Add, .Bits_32, .None, .Unknown, "R_386_COPY"},
	{R_386_GLOB_DAT, .Set, .Bits_32, .None, .Symbol, "R_386_GLOB_DAT"},
	{R_386_JMP_SLOT, .Set, .Bits_32, .None, .Symbol, "R_386_JMP_SLOT"},
	{R_386_RELATIVE, .Add, .Bits_32, .None, .Base, "R_386_RELATIVE"},
	{R_386_GOTOFF, .Add, .Bits_32, .Minus_Got, .Symbol, "R_386_GOTOFF"},
	{R_386_GOTPC, .Add, .Bits_32, .Minus_Place, .Got, "R_386_GOTPC"},
	{R_386_32PLT, .Add, .Bits_32, .None, .Plt_Symbol, "R_386_32PLT"},
	{R_386_TLS_TPOFF, .Tls, .Bits_32, .None, .Unknown, "R_386_TLS_TPOFF"},
	{R_386_TLS_IE, .Unhandled, .None, .None, .Symbol, "R_386_TLS_IE"},
	{R_386_TLS_GOTIE, .Unhandled, .None, .None, .Symbol, "R_386_TLS_GOTIE"},
	{R_386_TLS_LE, .Unhandled, .None, .None, .Symbol, "R_386_TLS_LE"},
	{R_386_TLS_GD, .Unhandled, .None, .None, .Symbol, "R_386_TLS_GD"},
	{R_386_TLS_LDM, .Unhandled, .None, .None, .Symbol, "R_386_TLS_LDM"},
	{R_386_16, .Add, .Bits_16, .None, .Symbol, "R_386_16"},
	{R_386_PC16, .Add, .Bits_16, .Minus_Place, .Symbol, "R_386_PC16"},
	{R_386_8, .Add, .Bits_8, .None, .Symbol, "R_386_8"},
	{R_386_PC8, .Add, .Bits_8, .Minus_Place, .Symbol, "R_386_PC8"},
	{R_386_TLS_GD_32, .Unhandled, .None, .None, .Symbol, "R_386_TLS_GD_32"},
	{R_386_TLS_GD_PUSH, .Unhandled, .None, .None, .Symbol, "R_386_TLS_GD_PUSH"},
	{R_386_TLS_GD_CALL, .Unhandled, .None, .None, .Symbol, "R_386_TLS_GD_CALL"},
	{R_386_TLS_GD_POP, .Unhandled, .None, .None, .Symbol, "R_386_TLS_GD_POP"},
	{R_386_TLS_LDM_32, .Unhandled, .None, .None, .Symbol, "R_386_TLS_LDM_32"},
	{R_386_TLS_LDM_PUSH, .Unhandled, .None, .None, .Symbol, "R_386_TLS_LDM_PUSH"},
	{R_386_TLS_LDM_CALL, .Unhandled, .None, .None, .Symbol, "R_386_TLS_LDM_CALL"},
	{R_386_TLS_LDM_POP, .Unhandled, .None, .None, .Symbol, "R_386_TLS_LDM_POP"},
	{R_386_TLS_LDO_32, .Unhandled, .None, .None, .Symbol, "R_386_TLS_LDO_32"},
	{R_386_TLS_IE_32, .Unhandled, .None, .None, .Symbol, "R_386_TLS_IE_32"},
	{R_386_TLS_LE_32, .Unhandled, .None, .None, .Symbol, "R_386_TLS_LE_32"},
	{R_386_TLS_DTPMOD32, .Tls, .Bits_32, .None, .Unknown, "R_386_TLS_DTPMOD32"},
	{R_386_TLS_DTPOFF32, .Tls, .Bits_32, .None, .Unknown, "R_386_TLS_DTPOFF32"},
	{R_386_TLS_TPOFF32, .Unhandled, .None, .None, .Symbol, "R_386_TLS_TPOFF32"},
	{R_386_SIZE32, .Unhandled, .None, .None, .Symbol, "R_386_SIZE32"},
	{R_386_TLS_GOTDESC, .Unhandled, .None, .None, .Symbol, "R_386_TLS_GOTDESC"},
	{R_386_TLS_DESC_CALL, .Unhandled, .None, .None, .Symbol, "R_386_TLS_DESC_CALL"},
	{R_386_TLS_DESC, .Unhandled, .None, .None, .Symbol, "R_386_TLS_DESC"},
	{R_386_IRELATIVE, .Ifunc, .Bits_32, .None, .Symbol, "R_386_IRELATIVE"},
	{R_386_GOT32X, .Add, .Bits_32, .Minus_Got, .Got_Symbol, "R_386_GOT32X"},
}

elf_x86_32_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return x86_32_relocs[:]
}

@(rodata, private = "file")
x86_64_relocs := [?]Elf_Reloc_Description {
	{R_X86_64_NONE, .Set, .None, .None, .Symbol, "R_X86_64_NONE"},
	{R_X86_64_64, .Add, .Bits_64, .None, .Symbol, "R_X86_64_64"},
	{R_X86_64_PC32, .Add, .Bits_32, .Minus_Place, .Symbol, "R_X86_64_PC32"},
	{R_X86_64_GOT32, .Add, .Bits_32, .Minus_Got, .Got_Symbol, "R_X86_64_GOT32"},
	{R_X86_64_PLT32, .Add, .Bits_32, .Minus_Place, .Plt_Symbol, "R_X86_64_PLT32"},
	{R_X86_64_COPY, .Add, .Bits_64, .None, .Unknown, "R_X86_64_COPY"},
	{R_X86_64_GLOB_DAT, .Add, .Bits_64, .None, .Symbol, "R_X86_64_GLOB_DAT"},
	{R_X86_64_JUMP_SLOT, .Add, .Bits_64, .None, .Symbol, "R_X86_64_JUMP_SLOT"},
	{R_X86_64_RELATIVE, .Add, .Bits_64, .None, .Base, "R_X86_64_RELATIVE"},
	{R_X86_64_GOTPCREL, .Add, .Bits_32, .Minus_Place, .Got_Symbol, "R_X86_64_GOTPCREL"},
	{R_X86_64_32, .Add, .Bits_32, .None, .Symbol, "R_X86_64_32"},
	{R_X86_64_32S, .Add, .Bits_32, .None, .Symbol, "R_X86_64_32S"},
	{R_X86_64_16, .Add, .Bits_16, .None, .Symbol, "R_X86_64_16"},
	{R_X86_64_PC16, .Add, .Bits_16, .Minus_Place, .Symbol, "R_X86_64_PC16"},
	{R_X86_64_8, .Add, .Bits_8, .None, .Symbol, "R_X86_64_8"},
	{R_X86_64_PC8, .Add, .Bits_8, .Minus_Place, .Symbol, "R_X86_64_PC8"},
	{R_X86_64_DTPMOD64, .Tls, .Bits_64, .None, .Unknown, "R_X86_64_DTPMOD64"},
	{R_X86_64_DTPOFF64, .Tls, .Bits_64, .None, .Unknown, "R_X86_64_DTPOFF64"},
	{R_X86_64_TPOFF64, .Tls, .Bits_64, .None, .Unknown, "R_X86_64_TPOFF64"},
	{R_X86_64_TLSGD, .Unhandled, .None, .None, .Symbol, "R_X86_64_TLSGD"},
	{R_X86_64_TLSLD, .Unhandled, .None, .None, .Symbol, "R_X86_64_TLSLD"},
	{R_X86_64_DTPOFF32, .Unhandled, .None, .None, .Symbol, "R_X86_64_DTPOFF32"},
	{R_X86_64_GOTTPOFF, .Unhandled, .None, .None, .Symbol, "R_X86_64_GOTTPOFF"},
	{R_X86_64_TPOFF32, .Unhandled, .None, .None, .Symbol, "R_X86_64_TPOFF32"},
	{R_X86_64_PC64, .Add, .Bits_64, .Minus_Place, .Symbol, "R_X86_64_PC64"},
	{R_X86_64_GOTOFF64, .Add, .Bits_64, .Minus_Got, .Symbol, "R_X86_64_GOTOFF64"},
	{R_X86_64_GOTPC32, .Add, .Bits_32, .Minus_Place, .Got, "R_X86_64_GOTPC32"},
	{R_X86_64_GOT64, .Add, .Bits_64, .Minus_Got, .Got_Symbol, "R_X86_64_GOT64"},
	{R_X86_64_GOTPCREL64, .Add, .Bits_64, .Minus_Place, .Got_Symbol, "R_X86_64_GOTPCREL64"},
	{R_X86_64_GOTPC64, .Add, .Bits_64, .Minus_Place, .Got, "R_X86_64_GOTPC64"},
	{R_X86_64_GOTPLT64, .Add, .Bits_64, .None, .Got_Symbol, "R_X86_64_GOTPLT64"},
	{R_X86_64_PLTOFF64, .Add, .Bits_64, .Minus_Got, .Plt_Symbol, "R_X86_64_PLTOFF64"},
	{R_X86_64_SIZE32, .Unhandled, .None, .None, .Symbol, "R_X86_64_SIZE32"},
	{R_X86_64_SIZE64, .Unhandled, .None, .None, .Symbol, "R_X86_64_SIZE64"},
	{R_X86_64_GOTPC32_TLSDESC, .Unhandled, .None, .None, .Symbol, "R_X86_64_GOTPC32_TLSDESC"},
	{R_X86_64_TLSDESC_CALL, .Unhandled, .None, .None, .Symbol, "R_X86_64_TLSDESC_CALL"},
	{R_X86_64_TLSDESC, .Unhandled, .None, .None, .Symbol, "R_X86_64_TLSDESC"},
	{R_X86_64_IRELATIVE, .Ifunc, .Bits_64, .None, .Symbol, "R_X86_64_IRELATIVE"},
	{R_X86_64_RELATIVE64, .Add, .Bits_64, .None, .Base, "R_X86_64_RELATIVE64"},
	{R_X86_64_GOTPCRELX, .Add, .Bits_32, .Minus_Place, .Got_Symbol, "R_X86_64_GOTPCRELX"},
	{R_X86_64_REX_GOTPCRELX, .Add, .Bits_32, .Minus_Place, .Got_Symbol, "R_X86_64_REX_GOTPCRELX"},
	{R_X86_64_CODE_4_GOTPCRELX, .Add, .Bits_32, .Minus_Place, .Got_Symbol, "R_X86_64_CODE_4_GOTPCRELX"},
	{R_X86_64_CODE_4_GOTTPOFF, .Unhandled, .None, .None, .Symbol, "R_X86_64_CODE_4_GOTTPOFF"},
	{R_X86_64_CODE_4_GOTPC32_TLSDESC, .Unhandled, .None, .None, .Symbol, "R_X86_64_CODE_4_GOTPC32_TLSDESC"},
	{R_X86_64_CODE_5_GOTPCRELX, .Add, .Bits_32, .Minus_Place, .Got_Symbol, "R_X86_64_CODE_5_GOTPCRELX"},
	{R_X86_64_CODE_5_GOTTPOFF, .Unhandled, .None, .None, .Symbol, "R_X86_64_CODE_5_GOTTPOFF"},
	{R_X86_64_CODE_5_GOTPC32_TLSDESC, .Unhandled, .None, .None, .Symbol, "R_X86_64_CODE_5_GOTPC32_TLSDESC"},
	{R_X86_64_CODE_6_GOTPCRELX, .Add, .Bits_32, .Minus_Place, .Got_Symbol, "R_X86_64_CODE_6_GOTPCRELX"},
	{R_X86_64_CODE_6_GOTTPOFF, .Unhandled, .None, .None, .Symbol, "R_X86_64_CODE_6_GOTTPOFF"},
	{R_X86_64_CODE_6_GOTPC32_TLSDESC, .Unhandled, .None, .None, .Symbol, "R_X86_64_CODE_6_GOTPC32_TLSDESC"},
}

elf_x86_64_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return x86_64_relocs[:]
}
