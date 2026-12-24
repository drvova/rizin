// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches MIPS relocations.
package rz_bin

import util "rz:util/odin"

// The bits of the immediate of an extended MIPS16 instruction, see mips16_immediate_bits().
@(private = "file")
EXTENDED_MASK :: 0x07ff001f

@(private = "file")
mips16_immediate_bits :: proc "contextless" (immediate: u64) -> u64 {
	return elf_bits(immediate, 11, 5) << 16 | elf_bits(immediate, 5, 6) << 21 | elf_bits(immediate, 0, 5)
}

@(private = "file")
mips16_jump_bits :: proc "contextless" (target: u64) -> u64 {
	return elf_bits(target, 21, 5) << 16 | elf_bits(target, 16, 5) << 21 | elf_bits(target, 0, 16)
}

// Fields relative to GP, of the GOT and of TLS are kept, because an object has no layout for them yet.
elf_patch_mips :: proc "contextless" (place: Elf_Reloc_Place, type: u32, has_symbol: bool, values: ^Elf_Reloc_Values) {
	S, A, P, B := values.S, values.A, values.P, values.B
	// Added to a value whose low half is added as a signed number.
	CARRY :: 0x8000
	target := S + A
	distance := target - P

	switch type {
	case R_MIPS_NONE, R_MIPS_JALR, R_MICROMIPS_JALR:
		// R_MIPS_JALR only allows to replace the call by a direct branch.

	case R_MIPS_16:
		elf_write_field(place, 2, target)
	case R_MIPS_32:
		elf_write_field(place, 4, target)
	case R_MIPS_PC32:
		elf_write_field(place, 4, distance)
	case R_MIPS_REL32:
		// Without a symbol the word moves with the image.
		elf_write_field(place, 4, target if has_symbol else B + A)
	case ELF_MIPS_REL32_64:
		elf_write_field(place, 8, target if has_symbol else B + A)

	case R_MIPS_26:
		// The upper bits come from the address of the delay slot.
		elf_patch_bits(place, 4, 0x3ffffff, target >> 2)
	case R_MIPS_HI16:
		elf_patch_bits(place, 4, 0xffff, (target + CARRY) >> 16)
	case R_MIPS_LO16:
		elf_patch_bits(place, 4, 0xffff, target)
	case R_MIPS_PCHI16:
		elf_patch_bits(place, 4, 0xffff, (distance + CARRY) >> 16)
	case R_MIPS_PCLO16:
		elf_patch_bits(place, 4, 0xffff, distance)
	case R_MIPS_PC16:
		elf_patch_bits(place, 4, 0xffff, distance >> 2)
	case R_MIPS_PC21_S2:
		elf_patch_bits(place, 4, 0x1fffff, distance >> 2)
	case R_MIPS_PC26_S2:
		elf_patch_bits(place, 4, 0x3ffffff, distance >> 2)
	case R_MIPS_PC19_S2:
		elf_patch_bits(place, 4, 0x7ffff, distance >> 2)
	case R_MIPS_PC18_S3:
		// LDPC loads from the PC aligned to a doubleword.
		elf_patch_bits(place, 4, 0x3ffff, (target - P &~ 7) >> 3)

	case R_MICROMIPS_26_S1:
		elf_replace_halfword_bits(place, 0x3ffffff, target >> 1)
	case R_MICROMIPS_HI16:
		elf_replace_halfword_bits(place, 0xffff, (target + CARRY) >> 16)
	case R_MICROMIPS_LO16:
		elf_replace_halfword_bits(place, 0xffff, target)
	case R_MICROMIPS_PC16_S1:
		elf_replace_halfword_bits(place, 0xffff, distance >> 1)
	case R_MICROMIPS_PC23_S2:
		// ADDIUPC adds to the PC aligned to a word.
		elf_replace_halfword_bits(place, 0x7fffff, (target - P &~ 3) >> 2)
	case R_MICROMIPS_PC7_S1:
		elf_patch_bits(place, 2, 0x7f, distance >> 1)
	case R_MICROMIPS_PC10_S1:
		elf_patch_bits(place, 2, 0x3ff, distance >> 1)

	case R_MIPS16_26:
		elf_replace_halfword_bits(place, 0x3ffffff, mips16_jump_bits(target >> 2))
	case R_MIPS16_HI16:
		elf_replace_halfword_bits(place, EXTENDED_MASK, mips16_immediate_bits((target + CARRY) >> 16))
	case R_MIPS16_LO16:
		elf_replace_halfword_bits(place, EXTENDED_MASK, mips16_immediate_bits(target))
	case R_MIPS16_PC16_S1:
		elf_replace_halfword_bits(place, EXTENDED_MASK, mips16_immediate_bits(distance >> 1))

	case:
		if known := elf_find_number(elf_mips_reloc_descriptions(), type); known != nil {
			util.rz_log("rz_bin_elf_patch_relocation", #file, #line, .Warn, nil, "Unhandled %s reloc\n", known.name)
		} else {
			elf_log_unhandled_patch("MIPS", type)
		}
	}
}
