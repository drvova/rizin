// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches relocations of PowerPC, Alpha, RX and AVR.
package rz_bin

elf_patch_ppc64 :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	S, A, P, B := values.S, values.A, values.P, values.B
	BRANCH_24_MASK :: 0x3fffffc
	BRANCH_14_MASK :: 0xfffc
	// Added to a value whose low half is added as a signed number.
	CARRY :: 0x8000
	target := S + A
	distance := target - P

	switch type {
	case R_PPC64_NONE:
	case R_PPC64_ADDR64:
		elf_write_field(place, 8, target)
	case R_PPC64_RELATIVE:
		elf_write_field(place, 8, B + A)
	case R_PPC64_REL32:
		elf_write_field(place, 4, distance)
	case R_PPC64_ADDR16_LO:
		elf_write_field(place, 2, target)
	case R_PPC64_ADDR16_HI:
		elf_write_field(place, 2, target >> 16)
	case R_PPC64_ADDR16_HA:
		elf_write_field(place, 2, (target + CARRY) >> 16)
	case R_PPC64_REL16_LO:
		elf_write_field(place, 2, distance)
	case R_PPC64_REL16_HA:
		elf_write_field(place, 2, (distance + CARRY) >> 16)
	case R_PPC64_ADDR24:
		elf_patch_bits(place, 4, BRANCH_24_MASK, target >> 2)
	case R_PPC64_REL24:
		elf_patch_bits(place, 4, BRANCH_24_MASK, distance >> 2)
	case R_PPC64_REL14:
		elf_patch_bits(place, 4, BRANCH_14_MASK, distance >> 2)
	case:
		elf_log_unhandled_patch("PowerPC 64", type)
	}
}

elf_patch_alpha :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	target := values.S + values.A

	switch type {
	case R_ALPHA_NONE:
	case R_ALPHA_REFLONG:
		elf_write_field(place, 4, target)
	case R_ALPHA_REFQUAD:
		elf_write_field(place, 8, target)
	case R_ALPHA_SREL16:
		elf_write_field(place, 2, target - values.P)
	case R_ALPHA_SREL32:
		elf_write_field(place, 4, target - values.P)
	case:
		elf_log_unhandled_patch("Alpha", type)
	}
}

// There are no dynamic files, so only the types in objects are needed.
elf_patch_rx :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	target := values.S + values.A

	switch type {
	case R_RX_NONE:
	case R_RX_DIR32:
		elf_write_field(place, 4, target)
	case R_RX_DIR24S_PCREL:
		elf_write_field(place, 3, target - values.P + 1)
	case:
		elf_log_unhandled_patch("Renesas RX", type)
	}
}

// The program memory is addressed in words, so code addresses are halved.
elf_patch_avr :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	// The immediate of LDI and similar instructions.
	LDI_MASK :: 0xf0f
	target := values.S + values.A
	// The PC is behind the instruction.
	distance := target - values.P - 2

	switch type {
	case R_AVR_NONE, R_AVR_DIFF8, R_AVR_DIFF16, R_AVR_DIFF32:
		// The assembler already wrote the difference.

	case R_AVR_32:
		elf_write_field(place, 4, target)
	case R_AVR_32_PCREL:
		elf_write_field(place, 4, target - values.P)
	case R_AVR_16:
		elf_write_field(place, 2, target)
	case R_AVR_16_PM:
		elf_write_field(place, 2, target >> 1)
	case R_AVR_8, R_AVR_8_LO8:
		elf_write_field(place, 1, target)
	case R_AVR_8_HI8:
		elf_write_field(place, 1, target >> 8)
	case R_AVR_8_HLO8:
		elf_write_field(place, 1, target >> 16)

	case R_AVR_CALL:
		// The upper 6 bits are in the opcode, the others follow it.
		elf_patch_bits(place, 2, 0x1f1, target >> 17)
		elf_write_field(elf_place_after(place, 2), 2, target >> 1)
	case R_AVR_7_PCREL:
		elf_patch_bits(place, 2, 0x3f8, distance >> 1)
	case R_AVR_13_PCREL:
		elf_patch_bits(place, 2, 0xfff, distance >> 1)

	case R_AVR_LDI, R_AVR_LO8_LDI:
		elf_patch_bits(place, 2, LDI_MASK, target)
	case R_AVR_HI8_LDI:
		elf_patch_bits(place, 2, LDI_MASK, target >> 8)
	case R_AVR_HH8_LDI:
		elf_patch_bits(place, 2, LDI_MASK, target >> 16)
	case R_AVR_MS8_LDI:
		elf_patch_bits(place, 2, LDI_MASK, target >> 24)
	case R_AVR_LO8_LDI_NEG:
		elf_patch_bits(place, 2, LDI_MASK, -target)
	case R_AVR_HI8_LDI_NEG:
		elf_patch_bits(place, 2, LDI_MASK, -target >> 8)
	case R_AVR_HH8_LDI_NEG:
		elf_patch_bits(place, 2, LDI_MASK, -target >> 16)
	case R_AVR_MS8_LDI_NEG:
		elf_patch_bits(place, 2, LDI_MASK, -target >> 24)
	case R_AVR_LO8_LDI_PM, R_AVR_LO8_LDI_GS:
		elf_patch_bits(place, 2, LDI_MASK, target >> 1)
	case R_AVR_HI8_LDI_PM, R_AVR_HI8_LDI_GS:
		elf_patch_bits(place, 2, LDI_MASK, target >> 9)
	case R_AVR_HH8_LDI_PM:
		elf_patch_bits(place, 2, LDI_MASK, target >> 17)
	case R_AVR_LO8_LDI_PM_NEG:
		elf_patch_bits(place, 2, LDI_MASK, -target >> 1)
	case R_AVR_HI8_LDI_PM_NEG:
		elf_patch_bits(place, 2, LDI_MASK, -target >> 9)
	case R_AVR_HH8_LDI_PM_NEG:
		elf_patch_bits(place, 2, LDI_MASK, -target >> 17)

	case R_AVR_6:
		elf_patch_bits(place, 2, 0x2c07, target)
	case R_AVR_6_ADIW:
		elf_patch_bits(place, 2, 0xcf, target)
	case R_AVR_PORT6:
		elf_patch_bits(place, 2, 0x60f, target)
	case R_AVR_PORT5:
		elf_patch_bits(place, 2, 0xf8, target)
	case R_AVR_LDS_STS_16:
		// The bits of the address are not in order: 6, 5:4, 3:0
		elf_patch_bits(place, 2, 0x70f, elf_bits(target, 4, 2) << 5 | elf_bits(target, 6, 1) << 4 | elf_bits(target, 0, 4))
	case:
		elf_log_unhandled_patch("AVR", type)
	}
}
