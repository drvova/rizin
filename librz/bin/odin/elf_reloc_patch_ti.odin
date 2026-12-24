// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches relocations of the TMS320C6000, see SPRAB89, tables 13-5 and 13-6, and the TMS320C28x.
package rz_bin

// Those of the GOT, the DSBT and thread local storage need a dynamic loader and are kept.
elf_patch_c6000 :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	S, A, P, B := values.S, values.A, values.P, values.B
	// Branches are relative to the packet of instructions which is fetched at once.
	FETCH_PACKET_SIZE :: 32
	// The field of most instructions.
	MASK_16 :: 0xffff << 7
	// The field of loads and stores relative to the base.
	MASK_15 :: 0x7fff << 8

	target := S + A
	distance := target - P
	branch := target - P &~ (FETCH_PACKET_SIZE - 1)
	from_base := target - B

	switch type {
	case R_C6000_ABS32, R_C6000_JUMP_SLOT:
		elf_write_field(place, 4, target)
	case R_C6000_EHTYPE:
		elf_write_field(place, 4, from_base)
	case R_C6000_ABS16:
		elf_write_field(place, 2, target)
	case R_C6000_ABS8:
		elf_write_field(place, 1, target)
	case R_C6000_PREL31:
		elf_patch_bits(place, 4, 0x7fffffff, distance >> 1)
	case R_C6000_PCR_S21:
		elf_patch_bits(place, 4, 0x1fffff << 7, branch >> 2)
	case R_C6000_PCR_S12:
		elf_patch_bits(place, 4, 0xfff << 16, branch >> 2)
	case R_C6000_PCR_S10:
		elf_patch_bits(place, 4, 0x3ff << 13, branch >> 2)
	case R_C6000_PCR_S7:
		elf_patch_bits(place, 4, 0x7f << 16, branch >> 2)
	case R_C6000_ABS_S16, R_C6000_ABS_L16:
		elf_patch_bits(place, 4, MASK_16, target)
	case R_C6000_ABS_H16:
		elf_patch_bits(place, 4, MASK_16, target >> 16)
	case R_C6000_PCR_L16:
		elf_patch_bits(place, 4, MASK_16, distance)
	case R_C6000_PCR_H16:
		elf_patch_bits(place, 4, MASK_16, distance >> 16)
	case R_C6000_SBR_S16, R_C6000_SBR_L16_B:
		elf_patch_bits(place, 4, MASK_16, from_base)
	case R_C6000_SBR_L16_H:
		elf_patch_bits(place, 4, MASK_16, from_base >> 1)
	case R_C6000_SBR_L16_W:
		elf_patch_bits(place, 4, MASK_16, from_base >> 2)
	case R_C6000_SBR_H16_B, R_C6000_SBR_H16_H, R_C6000_SBR_H16_W:
		elf_patch_bits(place, 4, MASK_16, from_base >> 16)
	case R_C6000_SBR_U15_B:
		elf_patch_bits(place, 4, MASK_15, from_base)
	case R_C6000_SBR_U15_H:
		elf_patch_bits(place, 4, MASK_15, from_base >> 1)
	case R_C6000_SBR_U15_W:
		elf_patch_bits(place, 4, MASK_15, from_base >> 2)
	}
}

// SPRAC71C, table 11-6 only has some types and not the scale of DP, so the fields were
// measured: link a file with an external symbol at a known address with lnk2000 and
// compare it with the object. NEGWORD, NEGBYTE and ABS13_SE16 have other formulas and are kept.
elf_patch_c28x :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	target := values.S + values.A
	distance := target - values.P

	switch type {
	case R_C28X_ABS32:
		elf_write_field(place, 4, target)
	case R_C28X_ABS16:
		elf_write_field(place, 2, target)
	case R_C28X_ABS8:
		elf_patch_bits(place, 2, 0xff, target)
	case R_C28X_ABSLO6:
		elf_patch_bits(place, 2, 0x3f, target)
	case R_C28X_ABSLO7:
		elf_patch_bits(place, 2, 0x7f, target)
	case R_C28X_ABS22, R_C28X_ABS22_BR:
		// The lower 16 bits follow in the next word.
		if elf_patch_bits(place, 2, 0x3f, target >> 16) {
			elf_write_field(elf_place_after(place, 2), 2, target)
		}
	case R_C28X_DP_HI16:
		// DP is a page, the instructions have the lower 6 bits of an address.
		elf_write_field(place, 2, target >> 6)
	case R_C28X_PCREL16:
		elf_write_field(place, 2, distance)
	case R_C28X_PCREL8:
		elf_patch_bits(place, 2, 0xff, distance)
	}
}
