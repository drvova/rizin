// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches AArch64 relocations, as AAELF64 defines them.
package rz_bin

// The immediates of instructions.
@(private = "file")
MOVE_MASK :: 0xffff << 5
@(private = "file")
OFFSET_12_MASK :: 0xfff << 10
@(private = "file")
BRANCH_26_MASK :: 0x3ffffff
@(private = "file")
BRANCH_19_MASK :: 0x7ffff << 5
@(private = "file")
BRANCH_14_MASK :: 0x3fff << 5

@(private = "file")
page_of :: #force_inline proc "contextless" (address: u64) -> u64 {
	return address &~ 0xfff
}

// ADR and ADRP have the first 2 bits of the immediate above the others.
@(private = "file")
patch_address :: proc "contextless" (code: Elf_Reloc_Place, value: u64) {
	elf_replace_bits(code, 4, 3 << 29 | BRANCH_19_MASK, elf_bits(value, 0, 2) << 29 | elf_bits(value, 2, 19) << 5)
}

// Changes the instruction to MOVZ, or for a negative value to MOVN with inverted bits.
@(private = "file")
patch_signed_move :: proc "contextless" (code: Elf_Reloc_Place, value: u64, shift: uint) {
	is_negative := i64(value) < 0
	bits := elf_bits(~value if is_negative else value, shift, 16) << 5
	elf_replace_bits(code, 4, 3 << 29 | MOVE_MASK, bits if is_negative else bits | 2 << 29)
}

// Instructions are always little endian, data has the byte order of the file.
elf_patch_aarch64 :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	S, A, P, B, G, GOT := values.S, values.A, values.P, values.B, values.G, values.GOT
	code := Elf_Reloc_Place{place.buffer, place.address, false}
	target := S + A
	distance := target - P
	// The address of the entry of the symbol in the GOT.
	entry := G + GOT

	if G == max(u64) {
		switch type {
		case R_AARCH64_ADR_GOT_PAGE, R_AARCH64_P32_ADR_GOT_PAGE, R_AARCH64_LD64_GOT_LO12_NC,
		     R_AARCH64_MOVW_GOTOFF_G0, R_AARCH64_MOVW_GOTOFF_G0_NC, R_AARCH64_MOVW_GOTOFF_G1, R_AARCH64_MOVW_GOTOFF_G1_NC,
		     R_AARCH64_MOVW_GOTOFF_G2, R_AARCH64_MOVW_GOTOFF_G2_NC, R_AARCH64_MOVW_GOTOFF_G3,
		     R_AARCH64_GOT_LD_PREL19, R_AARCH64_P32_GOT_LD_PREL19, R_AARCH64_LD64_GOTOFF_LO15,
		     R_AARCH64_P32_LD32_GOT_LO12_NC, R_AARCH64_LD64_GOTPAGE_LO15, R_AARCH64_P32_LD32_GOTPAGE_LO14:
			return
		}
	}
	switch type {
	case R_AARCH64_NONE, R_AARCH64_COPY, R_AARCH64_P32_COPY,
	     R_AARCH64_TLSDESC, R_AARCH64_P32_TLSDESC,
	     R_AARCH64_TLS_IMPDEF1, R_AARCH64_P32_TLS_IMPDEF1, R_AARCH64_TLS_IMPDEF2, R_AARCH64_P32_TLS_IMPDEF2:
		// The dynamic linker handles them.

	case R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT:
		elf_write_field(place, 8, target)
	case R_AARCH64_ABS32, R_AARCH64_P32_ABS32, R_AARCH64_P32_GLOB_DAT, R_AARCH64_P32_JUMP_SLOT:
		elf_write_field(place, 4, target)
	case R_AARCH64_ABS16, R_AARCH64_P32_ABS16:
		elf_write_field(place, 2, target)
	case R_AARCH64_PREL64:
		elf_write_field(place, 8, distance)
	case R_AARCH64_PREL32, R_AARCH64_P32_PREL32, R_AARCH64_PLT32, R_AARCH64_P32_PLT32:
		elf_write_field(place, 4, distance)
	case R_AARCH64_PREL16, R_AARCH64_P32_PREL16:
		elf_write_field(place, 2, distance)
	case R_AARCH64_GOTREL64:
		elf_write_field(place, 8, target - GOT)
	case R_AARCH64_GOTREL32:
		elf_write_field(place, 4, target - GOT)
	case R_AARCH64_RELATIVE, R_AARCH64_IRELATIVE:
		elf_write_field(place, 8, B + A)
	case R_AARCH64_P32_RELATIVE, R_AARCH64_P32_IRELATIVE:
		elf_write_field(place, 4, B + A)
	case R_AARCH64_TLS_TPREL:
		// The offset from the thread pointer is not known.
		elf_write_field(place, 8, 0)
	case R_AARCH64_P32_TLS_TPREL:
		elf_write_field(place, 4, 0)

	case R_AARCH64_MOVW_UABS_G0, R_AARCH64_P32_MOVW_UABS_G0, R_AARCH64_MOVW_UABS_G0_NC, R_AARCH64_P32_MOVW_UABS_G0_NC:
		elf_patch_bits(code, 4, MOVE_MASK, target)
	case R_AARCH64_MOVW_UABS_G1, R_AARCH64_P32_MOVW_UABS_G1, R_AARCH64_MOVW_UABS_G1_NC:
		elf_patch_bits(code, 4, MOVE_MASK, target >> 16)
	case R_AARCH64_MOVW_UABS_G2, R_AARCH64_MOVW_UABS_G2_NC:
		elf_patch_bits(code, 4, MOVE_MASK, target >> 32)
	case R_AARCH64_MOVW_UABS_G3:
		elf_patch_bits(code, 4, MOVE_MASK, target >> 48)
	case R_AARCH64_MOVW_SABS_G0, R_AARCH64_P32_MOVW_SABS_G0:
		patch_signed_move(code, target, 0)
	case R_AARCH64_MOVW_SABS_G1:
		patch_signed_move(code, target, 16)
	case R_AARCH64_MOVW_SABS_G2:
		patch_signed_move(code, target, 32)
	case R_AARCH64_MOVW_PREL_G0, R_AARCH64_P32_MOVW_PREL_G0:
		patch_signed_move(code, distance, 0)
	case R_AARCH64_MOVW_PREL_G1, R_AARCH64_P32_MOVW_PREL_G1:
		patch_signed_move(code, distance, 16)
	case R_AARCH64_MOVW_PREL_G2:
		patch_signed_move(code, distance, 32)
	case R_AARCH64_MOVW_PREL_G3:
		patch_signed_move(code, distance, 48)
	case R_AARCH64_MOVW_PREL_G0_NC, R_AARCH64_P32_MOVW_PREL_G0_NC:
		elf_patch_bits(code, 4, MOVE_MASK, distance)
	case R_AARCH64_MOVW_PREL_G1_NC:
		elf_patch_bits(code, 4, MOVE_MASK, distance >> 16)
	case R_AARCH64_MOVW_PREL_G2_NC:
		elf_patch_bits(code, 4, MOVE_MASK, distance >> 32)
	case R_AARCH64_MOVW_GOTOFF_G0:
		patch_signed_move(code, G, 0)
	case R_AARCH64_MOVW_GOTOFF_G1:
		patch_signed_move(code, G, 16)
	case R_AARCH64_MOVW_GOTOFF_G2:
		patch_signed_move(code, G, 32)
	case R_AARCH64_MOVW_GOTOFF_G3:
		patch_signed_move(code, G, 48)
	case R_AARCH64_MOVW_GOTOFF_G0_NC:
		elf_patch_bits(code, 4, MOVE_MASK, G)
	case R_AARCH64_MOVW_GOTOFF_G1_NC:
		elf_patch_bits(code, 4, MOVE_MASK, G >> 16)
	case R_AARCH64_MOVW_GOTOFF_G2_NC:
		elf_patch_bits(code, 4, MOVE_MASK, G >> 32)

	case R_AARCH64_ADR_PREL_LO21, R_AARCH64_P32_ADR_PREL_LO21:
		patch_address(code, distance)
	case R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_P32_ADR_PREL_PG_HI21, R_AARCH64_ADR_PREL_PG_HI21_NC:
		patch_address(code, (page_of(target) - page_of(P)) >> 12)
	case R_AARCH64_ADR_GOT_PAGE, R_AARCH64_P32_ADR_GOT_PAGE:
		patch_address(code, (page_of(entry) - page_of(P)) >> 12)

	case R_AARCH64_LD_PREL_LO19, R_AARCH64_P32_LD_PREL_LO19, R_AARCH64_CONDBR19, R_AARCH64_P32_CONDBR19:
		elf_patch_bits(code, 4, BRANCH_19_MASK, distance >> 2)
	case R_AARCH64_GOT_LD_PREL19, R_AARCH64_P32_GOT_LD_PREL19:
		elf_patch_bits(code, 4, BRANCH_19_MASK, (entry - P) >> 2)
	case R_AARCH64_TSTBR14, R_AARCH64_P32_TSTBR14:
		elf_patch_bits(code, 4, BRANCH_14_MASK, distance >> 2)
	case R_AARCH64_JUMP26, R_AARCH64_P32_JUMP26, R_AARCH64_CALL26, R_AARCH64_P32_CALL26:
		elf_patch_bits(code, 4, BRANCH_26_MASK, distance >> 2)

	case R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_P32_ADD_ABS_LO12_NC, R_AARCH64_LDST8_ABS_LO12_NC, R_AARCH64_P32_LDST8_ABS_LO12_NC:
		elf_patch_bits(code, 4, OFFSET_12_MASK, elf_bits(target, 0, 12))
	case R_AARCH64_LDST16_ABS_LO12_NC, R_AARCH64_P32_LDST16_ABS_LO12_NC:
		elf_patch_bits(code, 4, OFFSET_12_MASK, elf_bits(target, 1, 11))
	case R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_P32_LDST32_ABS_LO12_NC:
		elf_patch_bits(code, 4, OFFSET_12_MASK, elf_bits(target, 2, 10))
	case R_AARCH64_LDST64_ABS_LO12_NC, R_AARCH64_P32_LDST64_ABS_LO12_NC:
		elf_patch_bits(code, 4, OFFSET_12_MASK, elf_bits(target, 3, 9))
	case R_AARCH64_LDST128_ABS_LO12_NC, R_AARCH64_P32_LDST128_ABS_LO12_NC:
		elf_patch_bits(code, 4, OFFSET_12_MASK, elf_bits(target, 4, 8))
	case R_AARCH64_LD64_GOT_LO12_NC:
		elf_patch_bits(code, 4, OFFSET_12_MASK, elf_bits(entry, 3, 9))
	case R_AARCH64_P32_LD32_GOT_LO12_NC:
		elf_patch_bits(code, 4, OFFSET_12_MASK, elf_bits(entry, 2, 10))
	case R_AARCH64_LD64_GOTOFF_LO15:
		elf_patch_bits(code, 4, OFFSET_12_MASK, G >> 3)
	case R_AARCH64_LD64_GOTPAGE_LO15:
		elf_patch_bits(code, 4, OFFSET_12_MASK, (entry - page_of(GOT)) >> 3)
	case R_AARCH64_P32_LD32_GOTPAGE_LO14:
		elf_patch_bits(code, 4, OFFSET_12_MASK, (entry - page_of(GOT)) >> 2)

	case:
		elf_log_unhandled_patch("AARCH 64", type)
	}
}
