// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The relocations of SPARC, ordered by type.
package rz_bin

@(rodata, private = "file")
sparc_relocs := [?]Elf_Reloc_Description {
	{R_SPARC_NONE, .Set, .None, .None, .Symbol, "R_SPARC_NONE"},
	{R_SPARC_8, .Add, .Bits_8, .None, .Symbol, "R_SPARC_8"},
	{R_SPARC_16, .Add, .Bits_16, .None, .Symbol, "R_SPARC_16"},
	{R_SPARC_32, .Add, .Bits_32, .None, .Symbol, "R_SPARC_32"},
	{R_SPARC_DISP8, .Add, .Bits_8, .Minus_Place, .Symbol, "R_SPARC_DISP8"},
	{R_SPARC_DISP16, .Add, .Bits_16, .Minus_Place, .Symbol, "R_SPARC_DISP16"},
	{R_SPARC_DISP32, .Add, .Bits_32, .Minus_Place, .Symbol, "R_SPARC_DISP32"},
	{R_SPARC_WDISP30, .Unhandled, .None, .None, .Symbol, "R_SPARC_WDISP30"},
	{R_SPARC_WDISP22, .Unhandled, .None, .None, .Symbol, "R_SPARC_WDISP22"},
	{R_SPARC_HI22, .Unhandled, .None, .None, .Symbol, "R_SPARC_HI22"},
	{R_SPARC_22, .Add, .Bits_32, .None, .Symbol, "R_SPARC_22"},
	{R_SPARC_13, .Add, .Bits_32, .None, .Symbol, "R_SPARC_13"},
	{R_SPARC_LO10, .Unhandled, .None, .None, .Symbol, "R_SPARC_LO10"},
	{R_SPARC_GOT10, .Unhandled, .None, .None, .Symbol, "R_SPARC_GOT10"},
	{R_SPARC_GOT13, .Unhandled, .None, .None, .Symbol, "R_SPARC_GOT13"},
	{R_SPARC_GOT22, .Unhandled, .None, .None, .Symbol, "R_SPARC_GOT22"},
	{R_SPARC_PC10, .Unhandled, .None, .None, .Symbol, "R_SPARC_PC10"},
	{R_SPARC_PC22, .Unhandled, .None, .None, .Symbol, "R_SPARC_PC22"},
	{R_SPARC_WPLT30, .Unhandled, .None, .None, .Symbol, "R_SPARC_WPLT30"},
	{R_SPARC_COPY, .Set, .Bits_32, .None, .Symbol, "R_SPARC_COPY"},
	{R_SPARC_GLOB_DAT, .Add, .Bits_32, .None, .Symbol, "R_SPARC_GLOB_DAT"},
	{R_SPARC_JMP_SLOT, .Set, .Bits_32, .None, .Symbol, "R_SPARC_JMP_SLOT"},
	{R_SPARC_RELATIVE, .Unhandled, .None, .None, .Symbol, "R_SPARC_RELATIVE"},
	{R_SPARC_UA32, .Add, .Bits_32, .None, .Symbol, "R_SPARC_UA32"},
	{R_SPARC_PLT32, .Add, .Bits_32, .None, .Plt_Symbol, "R_SPARC_PLT32"},
	{R_SPARC_HIPLT22, .Unhandled, .None, .None, .Symbol, "R_SPARC_HIPLT22"},
	{R_SPARC_LOPLT10, .Unhandled, .None, .None, .Symbol, "R_SPARC_LOPLT10"},
	{R_SPARC_PCPLT32, .Add, .Bits_32, .Minus_Place, .Plt_Symbol, "R_SPARC_PCPLT32"},
	{R_SPARC_PCPLT22, .Unhandled, .None, .None, .Symbol, "R_SPARC_PCPLT22"},
	{R_SPARC_PCPLT10, .Unhandled, .None, .None, .Symbol, "R_SPARC_PCPLT10"},
	{R_SPARC_10, .Add, .Bits_32, .None, .Symbol, "R_SPARC_10"},
	{R_SPARC_11, .Add, .Bits_32, .None, .Symbol, "R_SPARC_11"},
	{R_SPARC_64, .Add, .Bits_64, .None, .Symbol, "R_SPARC_64"},
	{R_SPARC_OLO10, .Unhandled, .None, .None, .Symbol, "R_SPARC_OLO10"},
	{R_SPARC_HH22, .Unhandled, .None, .None, .Symbol, "R_SPARC_HH22"},
	{R_SPARC_HM10, .Unhandled, .None, .None, .Symbol, "R_SPARC_HM10"},
	{R_SPARC_LM22, .Unhandled, .None, .None, .Symbol, "R_SPARC_LM22"},
	{R_SPARC_PC_HH22, .Unhandled, .None, .None, .Symbol, "R_SPARC_PC_HH22"},
	{R_SPARC_PC_HM10, .Unhandled, .None, .None, .Symbol, "R_SPARC_PC_HM10"},
	{R_SPARC_PC_LM22, .Unhandled, .None, .None, .Symbol, "R_SPARC_PC_LM22"},
	{R_SPARC_WDISP16, .Unhandled, .None, .None, .Symbol, "R_SPARC_WDISP16"},
	{R_SPARC_WDISP19, .Unhandled, .None, .None, .Symbol, "R_SPARC_WDISP19"},
	{R_SPARC_7, .Add, .Bits_32, .None, .Symbol, "R_SPARC_7"},
	{R_SPARC_5, .Add, .Bits_32, .None, .Symbol, "R_SPARC_5"},
	{R_SPARC_6, .Add, .Bits_32, .None, .Symbol, "R_SPARC_6"},
	{R_SPARC_DISP64, .Add, .Bits_64, .Minus_Place, .Symbol, "R_SPARC_DISP64"},
	{R_SPARC_PLT64, .Unhandled, .None, .None, .Symbol, "R_SPARC_PLT64"},
	{R_SPARC_HIX22, .Unhandled, .None, .None, .Symbol, "R_SPARC_HIX22"},
	{R_SPARC_LOX10, .Unhandled, .None, .None, .Symbol, "R_SPARC_LOX10"},
	{R_SPARC_H44, .Unhandled, .None, .None, .Symbol, "R_SPARC_H44"},
	{R_SPARC_M44, .Unhandled, .None, .None, .Symbol, "R_SPARC_M44"},
	{R_SPARC_L44, .Unhandled, .None, .None, .Symbol, "R_SPARC_L44"},
	{R_SPARC_REGISTER, .Add, .Bits_32, .None, .Symbol, "R_SPARC_REGISTER"},
	{R_SPARC_UA64, .Add, .Bits_64, .None, .Symbol, "R_SPARC_UA64"},
	{R_SPARC_UA16, .Add, .Bits_16, .None, .Symbol, "R_SPARC_UA16"},
	{R_SPARC_GOTDATA_HIX22, .Unhandled, .None, .None, .Symbol, "R_SPARC_GOTDATA_HIX22"},
	{R_SPARC_GOTDATA_LOX10, .Unhandled, .None, .None, .Symbol, "R_SPARC_GOTDATA_LOX10"},
	{R_SPARC_GOTDATA_OP_HIX22, .Unhandled, .None, .None, .Symbol, "R_SPARC_GOTDATA_OP_HIX22"},
	{R_SPARC_GOTDATA_OP_LOX10, .Unhandled, .None, .None, .Symbol, "R_SPARC_GOTDATA_OP_LOX10"},
	{R_SPARC_GOTDATA_OP, .Unhandled, .None, .None, .Symbol, "R_SPARC_GOTDATA_OP"},
	{R_SPARC_H34, .Unhandled, .None, .None, .Symbol, "R_SPARC_H34"},
	{R_SPARC_SIZE32, .Unhandled, .None, .None, .Symbol, "R_SPARC_SIZE32"},
	{R_SPARC_SIZE64, .Unhandled, .None, .None, .Symbol, "R_SPARC_SIZE64"},
	{R_SPARC_WDISP10, .Unhandled, .None, .None, .Symbol, "R_SPARC_WDISP10"},
}

elf_sparc_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return sparc_relocs[:]
}
