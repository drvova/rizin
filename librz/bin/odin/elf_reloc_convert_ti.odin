// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The relocations of the DSPs of Texas Instruments, ordered by type.
package rz_bin

// The numbers are from SPRAC71C, table 11-5. It lists ABS22_BR as 5, which is ABS22,
// but the assembler emits 20. If two spellings exist, those of table 11-5 are used.
@(rodata, private = "file")
c28x_relocs := [?]Elf_Reloc_Description {
	{R_C28X_NONE, .Set, .None, .None, .Symbol, "R_C28X_NONE"},
	{R_C28X_ABS8, .Add, .Bits_8, .None, .Symbol, "R_C28X_ABS8"},
	{R_C28X_ABS16, .Add, .Bits_16, .None, .Symbol, "R_C28X_ABS16"},
	{R_C28X_ABS32, .Add, .Bits_32, .None, .Symbol, "R_C28X_ABS32"},
	{R_C28X_ABSLO6, .Set, .Bits_16, .None, .Symbol, "R_C28X_ABSLO6"},
	{R_C28X_ABS22, .Set, .Bits_32, .None, .Symbol, "R_C28X_ABS22"},
	{R_C28X_HI6, .Set, .Bits_16, .None, .Symbol, "R_C28X_HI6"},
	{R_C28X_DP_HI10, .Add, .Bits_16, .Minus_Place, .Symbol, "R_C28X_DP_HI10"},
	{R_C28X_DP_HI16, .Set, .Bits_16, .None, .Symbol, "R_C28X_DP_HI16"},
	{R_C28X_PCREL16, .Add, .Bits_16, .Minus_Place, .Symbol, "R_C28X_PCREL16"},
	{R_C28X_PCREL8, .Add, .Bits_8, .Minus_Place, .Symbol, "R_C28X_PCREL8"},
	{R_C28X_HI16, .Set, .Bits_16, .None, .Symbol, "R_C28X_HI16"},
	{R_C28X_NEGWORD, .Set, .Bits_16, .None, .Symbol, "R_C28X_NEGWORD"},
	{R_C28X_NEGBYTE, .Set, .Bits_8, .None, .Symbol, "R_C28X_NEGBYTE"},
	{R_C28X_ABS8_HI, .Set, .Bits_8, .None, .Symbol, "R_C28X_ABS8_HI"},
	{R_C28X_ABS13_SE16, .Set, .Bits_16, .None, .Symbol, "R_C28X_ABS13_SE16"},
	{R_CLA_ABS16, .Set, .Bits_16, .None, .Symbol, "R_CLA_ABS16"},
	{R_C28X_ABSLO7, .Set, .Bits_16, .None, .Symbol, "R_C28X_ABSLO7"},
	{R_C28X_PREL31, .Add, .Bits_32, .Minus_Place, .Symbol, "R_C28X_PREL31"},
	{R_C28X_ABS22_BR, .Set, .Bits_32, .None, .Symbol, "R_C28X_ABS22_BR"},
}

elf_c28x_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return c28x_relocs[:]
}

// From SPRAB89B, tables 13-5 and 13-6. Relocations of data have a plain value. Those
// of instructions only have a size, ALIGN, FPHEAD and NOCMP change nothing.
@(rodata, private = "file")
c6000_relocs := [?]Elf_Reloc_Description {
	{R_C6000_NONE, .Set, .None, .None, .Symbol, "R_C6000_NONE"},
	{R_C6000_ABS32, .Add, .Bits_32, .None, .Symbol, "R_C6000_ABS32"},
	{R_C6000_ABS16, .Add, .Bits_16, .None, .Symbol, "R_C6000_ABS16"},
	{R_C6000_ABS8, .Add, .Bits_8, .None, .Symbol, "R_C6000_ABS8"},
	{R_C6000_PCR_S21, .Set, .Bits_32, .None, .Symbol, "R_C6000_PCR_S21"},
	{R_C6000_PCR_S12, .Set, .Bits_16, .None, .Symbol, "R_C6000_PCR_S12"},
	{R_C6000_PCR_S10, .Set, .Bits_16, .None, .Symbol, "R_C6000_PCR_S10"},
	{R_C6000_PCR_S7, .Set, .Bits_16, .None, .Symbol, "R_C6000_PCR_S7"},
	{R_C6000_ABS_S16, .Set, .Bits_16, .None, .Symbol, "R_C6000_ABS_S16"},
	{R_C6000_ABS_L16, .Set, .Bits_16, .None, .Symbol, "R_C6000_ABS_L16"},
	{R_C6000_ABS_H16, .Set, .Bits_16, .None, .Symbol, "R_C6000_ABS_H16"},
	{R_C6000_SBR_U15_B, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_U15_B"},
	{R_C6000_SBR_U15_H, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_U15_H"},
	{R_C6000_SBR_U15_W, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_U15_W"},
	{R_C6000_SBR_S16, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_S16"},
	{R_C6000_SBR_L16_B, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_L16_B"},
	{R_C6000_SBR_L16_H, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_L16_H"},
	{R_C6000_SBR_L16_W, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_L16_W"},
	{R_C6000_SBR_H16_B, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_H16_B"},
	{R_C6000_SBR_H16_H, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_H16_H"},
	{R_C6000_SBR_H16_W, .Add, .Bits_16, .None, .Symbol, "R_C6000_SBR_H16_W"},
	{R_C6000_SBR_GOT_U15_W, .Set, .Bits_16, .None, .Symbol, "R_C6000_SBR_GOT_U15_W"},
	{R_C6000_SBR_GOT_L16_W, .Set, .Bits_16, .None, .Symbol, "R_C6000_SBR_GOT_L16_W"},
	{R_C6000_SBR_GOT_H16_W, .Set, .Bits_16, .None, .Symbol, "R_C6000_SBR_GOT_H16_W"},
	{R_C6000_DSBT_INDEX, .Set, .Bits_16, .None, .Symbol, "R_C6000_DSBT_INDEX"},
	{R_C6000_PREL31, .Add, .Bits_32, .Minus_Place, .Symbol, "R_C6000_PREL31"},
	{R_C6000_COPY, .Add, .Bits_32, .None, .Unknown, "R_C6000_COPY"},
	{R_C6000_JUMP_SLOT, .Set, .Bits_32, .None, .Symbol, "R_C6000_JUMP_SLOT"},
	{R_C6000_EHTYPE, .Set, .Bits_32, .None, .Symbol, "R_C6000_EHTYPE"},
	{R_C6000_PCR_H16, .Set, .Bits_16, .None, .Symbol, "R_C6000_PCR_H16"},
	{R_C6000_PCR_L16, .Set, .Bits_16, .None, .Symbol, "R_C6000_PCR_L16"},
	{R_C6000_ALIGN, .Set, .None, .None, .Symbol, "R_C6000_ALIGN"},
	{R_C6000_FPHEAD, .Set, .None, .None, .Symbol, "R_C6000_FPHEAD"},
	{R_C6000_NOCMP, .Set, .None, .None, .Symbol, "R_C6000_NOCMP"},
}

elf_c6000_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return c6000_relocs[:]
}
