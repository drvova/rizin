// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The relocations of RISC-V, RX, Alpha, PA-RISC and AVR, ordered by type.
package rz_bin

@(rodata, private = "file")
riscv_relocs := [?]Elf_Reloc_Description {
	{R_RISCV_NONE, .Set, .None, .None, .Symbol, "R_RISCV_NONE"},
	{R_RISCV_32, .Add, .Bits_32, .None, .Symbol, "R_RISCV_32"},
	{R_RISCV_64, .Add, .Bits_64, .None, .Symbol, "R_RISCV_64"},
	{R_RISCV_RELATIVE, .Add, .Bits_64, .None, .Base, "R_RISCV_RELATIVE"},
	{R_RISCV_COPY, .Unhandled, .None, .None, .Symbol, "R_RISCV_COPY"},
	{R_RISCV_JUMP_SLOT, .Add, .Bits_64, .None, .Symbol, "R_RISCV_JUMP_SLOT"},
	{R_RISCV_TLS_DTPMOD32, .Unhandled, .None, .None, .Symbol, "R_RISCV_TLS_DTPMOD32"},
	{R_RISCV_TLS_DTPMOD64, .Unhandled, .None, .None, .Symbol, "R_RISCV_TLS_DTPMOD64"},
	{R_RISCV_TLS_DTPREL32, .Unhandled, .None, .None, .Symbol, "R_RISCV_TLS_DTPREL32"},
	{R_RISCV_TLS_DTPREL64, .Unhandled, .None, .None, .Symbol, "R_RISCV_TLS_DTPREL64"},
	{R_RISCV_TLS_TPREL32, .Unhandled, .None, .None, .Symbol, "R_RISCV_TLS_TPREL32"},
	{R_RISCV_TLS_TPREL64, .Unhandled, .None, .None, .Symbol, "R_RISCV_TLS_TPREL64"},
	{R_RISCV_BRANCH, .Unhandled, .None, .None, .Symbol, "R_RISCV_BRANCH"},
	{R_RISCV_JAL, .Unhandled, .None, .None, .Symbol, "R_RISCV_JAL"},
	{R_RISCV_CALL, .Unhandled, .None, .None, .Symbol, "R_RISCV_CALL"},
	{R_RISCV_CALL_PLT, .Unhandled, .None, .None, .Symbol, "R_RISCV_CALL_PLT"},
	{R_RISCV_GOT_HI20, .Unhandled, .None, .None, .Symbol, "R_RISCV_GOT_HI20"},
	{R_RISCV_TLS_GOT_HI20, .Unhandled, .None, .None, .Symbol, "R_RISCV_TLS_GOT_HI20"},
	{R_RISCV_TLS_GD_HI20, .Unhandled, .None, .None, .Symbol, "R_RISCV_TLS_GD_HI20"},
	{R_RISCV_PCREL_HI20, .Unhandled, .None, .None, .Symbol, "R_RISCV_PCREL_HI20"},
	{R_RISCV_PCREL_LO12_I, .Unhandled, .None, .None, .Symbol, "R_RISCV_PCREL_LO12_I"},
	{R_RISCV_PCREL_LO12_S, .Unhandled, .None, .None, .Symbol, "R_RISCV_PCREL_LO12_S"},
	{R_RISCV_HI20, .Unhandled, .None, .None, .Symbol, "R_RISCV_HI20"},
	{R_RISCV_LO12_I, .Unhandled, .None, .None, .Symbol, "R_RISCV_LO12_I"},
	{R_RISCV_LO12_S, .Unhandled, .None, .None, .Symbol, "R_RISCV_LO12_S"},
	{R_RISCV_TPREL_HI20, .Unhandled, .None, .None, .Symbol, "R_RISCV_TPREL_HI20"},
	{R_RISCV_TPREL_LO12_I, .Unhandled, .None, .None, .Symbol, "R_RISCV_TPREL_LO12_I"},
	{R_RISCV_TPREL_LO12_S, .Unhandled, .None, .None, .Symbol, "R_RISCV_TPREL_LO12_S"},
	{R_RISCV_TPREL_ADD, .Unhandled, .None, .None, .Symbol, "R_RISCV_TPREL_ADD"},
	{R_RISCV_ADD8, .Unhandled, .None, .None, .Symbol, "R_RISCV_ADD8"},
	{R_RISCV_ADD16, .Unhandled, .None, .None, .Symbol, "R_RISCV_ADD16"},
	{R_RISCV_ADD32, .Unhandled, .None, .None, .Symbol, "R_RISCV_ADD32"},
	{R_RISCV_ADD64, .Unhandled, .None, .None, .Symbol, "R_RISCV_ADD64"},
	{R_RISCV_SUB8, .Unhandled, .None, .None, .Symbol, "R_RISCV_SUB8"},
	{R_RISCV_SUB16, .Unhandled, .None, .None, .Symbol, "R_RISCV_SUB16"},
	{R_RISCV_SUB32, .Unhandled, .None, .None, .Symbol, "R_RISCV_SUB32"},
	{R_RISCV_SUB64, .Unhandled, .None, .None, .Symbol, "R_RISCV_SUB64"},
	{R_RISCV_GNU_VTINHERIT, .Unhandled, .None, .None, .Symbol, "R_RISCV_GNU_VTINHERIT"},
	{R_RISCV_GNU_VTENTRY, .Unhandled, .None, .None, .Symbol, "R_RISCV_GNU_VTENTRY"},
	{R_RISCV_ALIGN, .Unhandled, .None, .None, .Symbol, "R_RISCV_ALIGN"},
	{R_RISCV_RVC_BRANCH, .Unhandled, .None, .None, .Symbol, "R_RISCV_RVC_BRANCH"},
	{R_RISCV_RVC_JUMP, .Unhandled, .None, .None, .Symbol, "R_RISCV_RVC_JUMP"},
	{R_RISCV_RVC_LUI, .Unhandled, .None, .None, .Symbol, "R_RISCV_RVC_LUI"},
	{R_RISCV_GPREL_I, .Unhandled, .None, .None, .Symbol, "R_RISCV_GPREL_I"},
	{R_RISCV_GPREL_S, .Unhandled, .None, .None, .Symbol, "R_RISCV_GPREL_S"},
	{R_RISCV_TPREL_I, .Unhandled, .None, .None, .Symbol, "R_RISCV_TPREL_I"},
	{R_RISCV_TPREL_S, .Unhandled, .None, .None, .Symbol, "R_RISCV_TPREL_S"},
	{R_RISCV_RELAX, .Unhandled, .None, .None, .Symbol, "R_RISCV_RELAX"},
	{R_RISCV_SUB6, .Unhandled, .None, .None, .Symbol, "R_RISCV_SUB6"},
	{R_RISCV_SET6, .Unhandled, .None, .None, .Symbol, "R_RISCV_SET6"},
	{R_RISCV_SET8, .Unhandled, .None, .None, .Symbol, "R_RISCV_SET8"},
	{R_RISCV_SET16, .Unhandled, .None, .None, .Symbol, "R_RISCV_SET16"},
	{R_RISCV_SET32, .Unhandled, .None, .None, .Symbol, "R_RISCV_SET32"},
	{R_RISCV_32_PCREL, .Unhandled, .None, .None, .Symbol, "R_RISCV_32_PCREL"},
	{R_RISCV_IRELATIVE, .Unhandled, .None, .None, .Symbol, "R_RISCV_IRELATIVE"},
}

elf_riscv_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return riscv_relocs[:]
}

@(rodata, private = "file")
rx_relocs := [?]Elf_Reloc_Description {
	{R_RX_NONE, .Set, .None, .None, .Symbol, "R_RX_NONE"},
	{R_RX_DIR32, .Set, .Bits_32, .None, .Symbol, "RX_DIR32"},
	{R_RX_DIR24S_PCREL, .Add, .Bits_24, .Minus_Place, .Unknown, "RX_DIR24S_PCREL"},
}

elf_rx_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return rx_relocs[:]
}

@(rodata, private = "file")
alpha_relocs := [?]Elf_Reloc_Description {
	{R_ALPHA_NONE, .Set, .None, .None, .Symbol, "R_ALPHA_NONE"},
	{R_ALPHA_REFLONG, .Set, .Bits_32, .None, .Symbol, "R_ALPHA_REFLONG"},
	{R_ALPHA_REFQUAD, .Set, .Bits_64, .None, .Symbol, "R_ALPHA_REFQUAD"},
	{R_ALPHA_SREL16, .Add, .Bits_16, .Minus_Place, .Symbol, "R_ALPHA_SREL16"},
	{R_ALPHA_SREL32, .Add, .Bits_32, .Minus_Place, .Symbol, "R_ALPHA_SREL32"},
	{R_ALPHA_SREL64, .Add, .Bits_64, .Minus_Place, .Symbol, "R_ALPHA_SREL64"},
	{R_ALPHA_COPY, .Add, .Bits_32, .None, .Unknown, "R_ALPHA_COPY"},
	{R_ALPHA_GLOB_DAT, .Add, .Bits_32, .None, .Symbol, "R_ALPHA_GLOB_DAT"},
	{R_ALPHA_JMP_SLOT, .Add, .Bits_32, .None, .Symbol, "R_ALPHA_JMP_SLOT"},
}

elf_alpha_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return alpha_relocs[:]
}

@(rodata, private = "file")
parisc_relocs := [?]Elf_Reloc_Description {
	{R_PARISC_NONE, .Set, .None, .None, .Symbol, "R_PARISC_NONE"},
	{R_PARISC_DIR32, .Add, .Bits_32, .None, .Unknown, "R_PARISC_DIR32"},
	{R_PARISC_FPTR64, .Add, .Bits_64, .None, .Symbol, "R_PARISC_FPTR64"},
	{R_PARISC_PLABEL32, .Add, .Bits_32, .None, .Symbol, "R_PARISC_PLABEL32"},
	{R_PARISC_DIR64, .Add, .Bits_64, .None, .Unknown, "R_PARISC_DIR64"},
	{R_PARISC_COPY, .Add, .Bits_64, .None, .Unknown, "R_PARISC_COPY"},
	{R_PARISC_IPLT, .Add, .Bits_64, .None, .Plt_Symbol, "R_PARISC_IPLT"},
	{R_PARISC_EPLT, .Add, .Bits_64, .None, .Plt_Symbol, "R_PARISC_EPLT"},
	{R_PARISC_TPREL32, .Tls, .Bits_32, .None, .Unknown, "R_PARISC_TPREL32"},
	{R_PARISC_TLS_DTPMOD32, .Tls, .Bits_32, .None, .Unknown, "R_PARISC_TLS_DTPMOD32"},
	{R_PARISC_TLS_DTPOFF32, .Tls, .Bits_32, .None, .Unknown, "R_PARISC_TLS_DTPOFF32"},
}

elf_parisc_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return parisc_relocs[:]
}

@(rodata, private = "file")
avr_relocs := [?]Elf_Reloc_Description {
	{R_AVR_NONE, .Set, .None, .None, .Symbol, "R_AVR_NONE"},
	{R_AVR_32, .Set, .Bits_32, .None, .Symbol, "R_AVR_32"},
	{R_AVR_7_PCREL, .Set, .Bits_16, .None, .Symbol, "R_AVR_7_PCREL"},
	{R_AVR_13_PCREL, .Set, .Bits_16, .None, .Symbol, "R_AVR_13_PCREL"},
	{R_AVR_16, .Set, .Bits_16, .None, .Symbol, "R_AVR_16"},
	{R_AVR_16_PM, .Set, .Bits_16, .None, .Symbol, "R_AVR_16_PM"},
	{R_AVR_LO8_LDI, .Set, .Bits_16, .None, .Symbol, "R_AVR_LO8_LDI"},
	{R_AVR_HI8_LDI, .Set, .Bits_16, .None, .Symbol, "R_AVR_HI8_LDI"},
	{R_AVR_HH8_LDI, .Set, .Bits_16, .None, .Symbol, "R_AVR_HH8_LDI"},
	{R_AVR_LO8_LDI_NEG, .Set, .Bits_16, .None, .Symbol, "R_AVR_LO8_LDI_NEG"},
	{R_AVR_HI8_LDI_NEG, .Set, .Bits_16, .None, .Symbol, "R_AVR_HI8_LDI_NEG"},
	{R_AVR_HH8_LDI_NEG, .Set, .Bits_16, .None, .Symbol, "R_AVR_HH8_LDI_NEG"},
	{R_AVR_LO8_LDI_PM, .Set, .Bits_16, .None, .Symbol, "R_AVR_LO8_LDI_PM"},
	{R_AVR_HI8_LDI_PM, .Set, .Bits_16, .None, .Symbol, "R_AVR_HI8_LDI_PM"},
	{R_AVR_HH8_LDI_PM, .Set, .Bits_16, .None, .Symbol, "R_AVR_HH8_LDI_PM"},
	{R_AVR_LO8_LDI_PM_NEG, .Set, .Bits_16, .None, .Symbol, "R_AVR_LO8_LDI_PM_NEG"},
	{R_AVR_HI8_LDI_PM_NEG, .Set, .Bits_16, .None, .Symbol, "R_AVR_HI8_LDI_PM_NEG"},
	{R_AVR_HH8_LDI_PM_NEG, .Set, .Bits_16, .None, .Symbol, "R_AVR_HH8_LDI_PM_NEG"},
	{R_AVR_CALL, .Set, .Bits_32, .None, .Symbol, "R_AVR_CALL"},
	{R_AVR_LDI, .Set, .None, .None, .Symbol, "R_AVR_LDI"},
	{R_AVR_6, .Set, .Bits_16, .None, .Symbol, "R_AVR_6"},
	{R_AVR_6_ADIW, .Set, .Bits_16, .None, .Symbol, "R_AVR_6_ADIW"},
	{R_AVR_MS8_LDI, .Set, .Bits_16, .None, .Symbol, "R_AVR_MS8_LDI"},
	{R_AVR_MS8_LDI_NEG, .Set, .Bits_16, .None, .Symbol, "R_AVR_MS8_LDI_NEG"},
	{R_AVR_LO8_LDI_GS, .Set, .Bits_16, .None, .Symbol, "R_AVR_LO8_LDI_GS"},
	{R_AVR_HI8_LDI_GS, .Set, .Bits_16, .None, .Symbol, "R_AVR_HI8_LDI_GS"},
	{R_AVR_8, .Set, .Bits_8, .None, .Symbol, "R_AVR_8"},
	{R_AVR_8_LO8, .Set, .Bits_8, .None, .Symbol, "R_AVR_8_LO8"},
	{R_AVR_8_HI8, .Set, .Bits_8, .None, .Symbol, "R_AVR_8_HI8"},
	{R_AVR_8_HLO8, .Set, .Bits_8, .None, .Symbol, "R_AVR_8_HLO8"},
	{R_AVR_DIFF8, .Set, .Bits_8, .None, .Symbol, "R_AVR_DIFF8"},
	{R_AVR_DIFF16, .Set, .Bits_16, .None, .Symbol, "R_AVR_DIFF16"},
	{R_AVR_DIFF32, .Set, .Bits_32, .None, .Symbol, "R_AVR_DIFF32"},
	{R_AVR_LDS_STS_16, .Set, .Bits_16, .None, .Symbol, "R_AVR_LDS_STS_16"},
	{R_AVR_PORT6, .Set, .Bits_16, .None, .Symbol, "R_AVR_PORT6"},
	{R_AVR_PORT5, .Set, .Bits_16, .None, .Symbol, "R_AVR_PORT5"},
	{R_AVR_32_PCREL, .Set, .Bits_32, .None, .Symbol, "R_AVR_32_PCREL"},
}

elf_avr_reloc_descriptions :: #force_inline proc "contextless" () -> []Elf_Reloc_Description {
	return avr_relocs[:]
}
