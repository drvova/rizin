// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches Arm relocations, as AAELF32 defines them.
package rz_bin

import "base:intrinsics"

// imm4:imm12 of MOVW and MOVT.
@(private = "file")
MOVE_MASK :: 0x000f0fff

@(private = "file")
magnitude :: #force_inline proc "contextless" (value: u64) -> (absolute: u64, is_negative: bool) {
	is_negative = i64(value) < 0
	return -value if is_negative else value, is_negative
}

// The groups n of an address split it into parts of 8 bits at an even position, from
// the highest bit on. Returns what the groups before n leave and the position of group n.
@(private = "file")
split_group :: proc "contextless" (value: u64, group: int) -> (rest: u32, shift: uint) {
	rest = u32(value)
	for index := 0; ; index += 1 {
		// Rounded up, because the rotation of an immediate is even.
		shift = uint(max(24 - int(intrinsics.count_leading_zeros(rest)), 0) + 1) &~ 1
		if index == group {
			return
		}
		rest &~= 0xff << shift
	}
}

// ADD or SUB with an immediate of 8 bits, which is rotated right by twice the 4 bits above it.
@(private = "file")
patch_add_group :: proc "contextless" (place: Elf_Reloc_Place, value: u64, group: int) {
	absolute, is_negative := magnitude(value)
	rest, shift := split_group(absolute, group)
	immediate := rest >> shift & 0xff | u32((32 - shift) / 2 & 0xf) << 8
	elf_replace_bits(place, 4, 0x00f00fff, u64(immediate | (0x00400000 if is_negative else 0x00800000)))
}

// Loads and stores have the sign in bit 23. The mask of the offset is that of the instruction,
// its first bits are not stored in it.
@(private = "file")
patch_load_group :: proc "contextless" (place: Elf_Reloc_Place, value: u64, group: int, mask: u64, scale: uint) {
	absolute, is_negative := magnitude(value)
	rest, _ := split_group(absolute, group)
	SIGN :: 1 << 23
	elf_patch_bits(place, 4, mask | SIGN, u64(rest) >> scale & (1 << uint(intrinsics.count_ones(mask)) - 1) | (0 if is_negative else 1 << uint(intrinsics.count_ones(mask))))
}

@(private = "file")
LOAD_WORD_MASK :: 0xfff
@(private = "file")
LOAD_SMALL_MASK :: 0xf0f
@(private = "file")
LOAD_COPROCESSOR_MASK :: 0xff

// imm4:i:imm3:imm8 of MOVW and MOVT in Thumb code.
@(private = "file")
patch_thumb_move :: proc "contextless" (place: Elf_Reloc_Place, value: u64) {
	bits := elf_bits(value, 12, 4) << 16 | elf_bits(value, 11, 1) << 26 | elf_bits(value, 8, 3) << 12 | elf_bits(value, 0, 8)
	elf_replace_halfword_bits(place, 0x040f70ff, bits)
}

// B, BL or BLX to an address with 25 bits.
@(private = "file")
patch_thumb_call :: proc "contextless" (place: Elf_Reloc_Place, is_call, to_thumb, to_arm: bool, target, address: u64) {
	WITHOUT_EXCHANGE :: 1 << 12

	code, ok := elf_read_halfwords(place)
	if !ok {
		return
	}
	if is_call && to_thumb {
		code |= WITHOUT_EXCHANGE
	} else if is_call && to_arm {
		code &~= WITHOUT_EXCHANGE
	}
	// BLX is relative to the PC aligned to a word.
	value := (target | u64(to_thumb)) - address if code & WITHOUT_EXCHANGE != 0 else target - address &~ 3
	sign := elf_bits(value, 24, 1)
	j1 := elf_bits(value, 23, 1) ~ sign ~ 1
	j2 := elf_bits(value, 22, 1) ~ sign ~ 1
	bits := sign << 26 | elf_bits(value, 12, 10) << 16 | j1 << 13 | j2 << 11 | elf_bits(value, 1, 11)
	elf_write_halfwords(place, code &~ 0x07ff2fff | bits)
}

@(private = "file")
patch_call :: proc "contextless" (place: Elf_Reloc_Place, is_call, to_thumb, to_arm: bool, value: u64) {
	code, ok := elf_read_field(place, 4)
	if !ok {
		return
	}
	if is_call && to_arm {
		code = 0xeb000000 // BL
	} else if code >> 28 == 0xf || is_call && to_thumb {
		// BLX, which has bit 1 of the offset as H.
		code = 0xfa000000 | elf_bits(value, 1, 1) << 24
	} else {
		code &= 0xff000000
	}
	elf_write_field(place, 4, code | elf_bits(value, 2, 24))
}

// Branch future instructions of Armv8.1-M. The first halfword ends with bits 12 and
// above of the value, the second one has bit 1 above bits 11:2.
@(private = "file")
patch_branch_future :: proc "contextless" (place: Elf_Reloc_Place, value: u64, high_width: uint) {
	mask := (u64(1) << high_width - 1) << 16 | 0xffe
	elf_replace_halfword_bits(place, mask, value >> 12 << 16 | elf_bits(value, 1, 1) << 11 | elf_bits(value, 2, 10) << 1)
}

// to_thumb and to_arm: the target is known to be a function in Thumb or Arm code.
elf_patch_arm :: proc "contextless" (place: Elf_Reloc_Place, type: u32, to_thumb, to_arm: bool, values: ^Elf_Reloc_Values) {
	S, A, P, B, G, GOT := values.S, values.A, values.P, values.B, values.G, values.GOT
	target := S + A
	// The address with the bit for Thumb code.
	entry := target | u64(to_thumb)
	aligned_place := P & 0xfffffffc

	if G == max(u64) {
		switch type {
		case R_ARM_GOT_BREL, R_ARM_GOT_PREL, R_ARM_GOT_ABS, R_ARM_GOT_BREL12, R_ARM_THM_GOT_BREL12,
		     R_ARM_TLS_GD32, R_ARM_TLS_LDM32, R_ARM_TLS_IE32, R_ARM_TLS_IE12GP:
			return
		}
	}
	switch type {
	case R_ARM_NONE, R_ARM_V4BX:

	case R_ARM_ABS32, R_ARM_TARGET1:
		elf_write_field(place, 4, entry)
	case R_ARM_ABS16:
		elf_write_field(place, 2, target)
	case R_ARM_ABS8:
		elf_write_field(place, 1, target)
	case R_ARM_REL32:
		elf_write_field(place, 4, entry - P)
	case R_ARM_REL32_NOI:
		elf_write_field(place, 4, target - P)
	case R_ARM_SBREL32:
		elf_write_field(place, 4, entry - B)
	case R_ARM_PREL31:
		elf_patch_bits(place, 4, 0x7fffffff, entry - P)
	case R_ARM_BASE_ABS:
		elf_write_field(place, 4, B + A)
	case R_ARM_BASE_PREL:
		elf_write_field(place, 4, B + A - P)
	case R_ARM_GOTOFF32:
		elf_write_field(place, 4, entry - GOT)
	case R_ARM_GOT_BREL:
		elf_write_field(place, 4, G + A)
	case R_ARM_GOT_ABS:
		elf_write_field(place, 4, G + GOT + A)
	case R_ARM_GOT_PREL, R_ARM_TLS_GD32, R_ARM_TLS_LDM32, R_ARM_TLS_IE32:
		elf_write_field(place, 4, G + GOT + A - P)

	case R_ARM_PC24, R_ARM_PLT32, R_ARM_CALL, R_ARM_JUMP24:
		patch_call(place, type == R_ARM_CALL, to_thumb, to_arm, entry - P)
	case R_ARM_MOVW_ABS_NC:
		elf_patch_bits(place, 4, MOVE_MASK, entry)
	case R_ARM_MOVT_ABS:
		elf_patch_bits(place, 4, MOVE_MASK, target >> 16)
	case R_ARM_MOVW_PREL_NC:
		elf_patch_bits(place, 4, MOVE_MASK, entry - P)
	case R_ARM_MOVT_PREL:
		elf_patch_bits(place, 4, MOVE_MASK, (target - P) >> 16)
	case R_ARM_MOVW_BREL, R_ARM_MOVW_BREL_NC:
		elf_patch_bits(place, 4, MOVE_MASK, entry - B)
	case R_ARM_MOVT_BREL:
		elf_patch_bits(place, 4, MOVE_MASK, (target - B) >> 16)
	case R_ARM_ABS12:
		elf_patch_bits(place, 4, 0xfff, target)
	case R_ARM_GOT_BREL12, R_ARM_TLS_IE12GP:
		elf_patch_bits(place, 4, 0xfff, G + A)
	case R_ARM_GOTOFF12:
		elf_patch_bits(place, 4, 0xfff, target - GOT)

	case R_ARM_ALU_PC_G0, R_ARM_ALU_PC_G0_NC:
		patch_add_group(place, entry - P, 0)
	case R_ARM_ALU_PC_G1, R_ARM_ALU_PC_G1_NC:
		patch_add_group(place, entry - P, 1)
	case R_ARM_ALU_PC_G2:
		patch_add_group(place, entry - P, 2)
	case R_ARM_ALU_SB_G0, R_ARM_ALU_SB_G0_NC:
		patch_add_group(place, entry - B, 0)
	case R_ARM_ALU_SB_G1, R_ARM_ALU_SB_G1_NC:
		patch_add_group(place, entry - B, 1)
	case R_ARM_ALU_SB_G2:
		patch_add_group(place, entry - B, 2)
	case R_ARM_LDR_PC_G0:
		patch_load_group(place, target - P, 0, LOAD_WORD_MASK, 0)
	case R_ARM_LDR_PC_G1:
		patch_load_group(place, target - P, 1, LOAD_WORD_MASK, 0)
	case R_ARM_LDR_PC_G2:
		patch_load_group(place, target - P, 2, LOAD_WORD_MASK, 0)
	case R_ARM_LDR_SB_G0:
		patch_load_group(place, target - B, 0, LOAD_WORD_MASK, 0)
	case R_ARM_LDR_SB_G1:
		patch_load_group(place, target - B, 1, LOAD_WORD_MASK, 0)
	case R_ARM_LDR_SB_G2:
		patch_load_group(place, target - B, 2, LOAD_WORD_MASK, 0)
	case R_ARM_LDRS_PC_G0:
		patch_load_group(place, target - P, 0, LOAD_SMALL_MASK, 0)
	case R_ARM_LDRS_PC_G1:
		patch_load_group(place, target - P, 1, LOAD_SMALL_MASK, 0)
	case R_ARM_LDRS_PC_G2:
		patch_load_group(place, target - P, 2, LOAD_SMALL_MASK, 0)
	case R_ARM_LDRS_SB_G0:
		patch_load_group(place, target - B, 0, LOAD_SMALL_MASK, 0)
	case R_ARM_LDRS_SB_G1:
		patch_load_group(place, target - B, 1, LOAD_SMALL_MASK, 0)
	case R_ARM_LDRS_SB_G2:
		patch_load_group(place, target - B, 2, LOAD_SMALL_MASK, 0)
	case R_ARM_LDC_PC_G0:
		patch_load_group(place, target - P, 0, LOAD_COPROCESSOR_MASK, 2)
	case R_ARM_LDC_PC_G1:
		patch_load_group(place, target - P, 1, LOAD_COPROCESSOR_MASK, 2)
	case R_ARM_LDC_PC_G2:
		patch_load_group(place, target - P, 2, LOAD_COPROCESSOR_MASK, 2)
	case R_ARM_LDC_SB_G0:
		patch_load_group(place, target - B, 0, LOAD_COPROCESSOR_MASK, 2)
	case R_ARM_LDC_SB_G1:
		patch_load_group(place, target - B, 1, LOAD_COPROCESSOR_MASK, 2)
	case R_ARM_LDC_SB_G2:
		patch_load_group(place, target - B, 2, LOAD_COPROCESSOR_MASK, 2)

	case R_ARM_THM_CALL, R_ARM_THM_JUMP24:
		patch_thumb_call(place, type == R_ARM_THM_CALL, to_thumb, to_arm, target, P)
	case R_ARM_THM_JUMP19:
		value := entry - P
		bits := elf_bits(value, 20, 1) << 26 | elf_bits(value, 12, 6) << 16 | elf_bits(value, 18, 1) << 13 | elf_bits(value, 19, 1) << 11
		elf_replace_halfword_bits(place, 0x047f2fff, bits | elf_bits(value, 1, 11))
	case R_ARM_THM_MOVW_ABS_NC:
		patch_thumb_move(place, entry)
	case R_ARM_THM_MOVT_ABS:
		patch_thumb_move(place, target >> 16)
	case R_ARM_THM_MOVW_PREL_NC:
		patch_thumb_move(place, entry - P)
	case R_ARM_THM_MOVT_PREL:
		patch_thumb_move(place, (target - P) >> 16)
	case R_ARM_THM_MOVW_BREL, R_ARM_THM_MOVW_BREL_NC:
		patch_thumb_move(place, entry - B)
	case R_ARM_THM_MOVT_BREL:
		patch_thumb_move(place, (target - B) >> 16)
	case R_ARM_THM_ALU_PREL_11_0:
		// ADDW or SUBW with i:imm3:imm8. Only the destination is kept.
		absolute, is_negative := magnitude(entry - aligned_place)
		bits := elf_bits(absolute, 11, 1) << 26 | elf_bits(absolute, 8, 3) << 12 | elf_bits(absolute, 0, 8)
		elf_replace_halfword_bits(place, 0xfffff0ff, bits | (0xf2af0000 if is_negative else 0xf20f0000))
	case R_ARM_THM_PC12:
		absolute, is_negative := magnitude(target - aligned_place)
		elf_replace_halfword_bits(place, 0x00800fff, elf_bits(absolute, 0, 12) | (0 if is_negative else 0x00800000))
	case R_ARM_THM_GOT_BREL12:
		elf_patch_bits(elf_place_after(place, 2), 2, 0xfff, G + A)
	case R_ARM_THM_BF16:
		patch_branch_future(place, target - P, 5)
	case R_ARM_THM_BF12:
		patch_branch_future(place, target - P, 1)
	case R_ARM_THM_BF18:
		patch_branch_future(place, target - P, 7)

	case R_ARM_THM_ABS5:
		elf_patch_bits(place, 2, 0x07c0, target >> 2)
	case R_ARM_THM_PC8:
		elf_patch_bits(place, 2, 0x00ff, (target - aligned_place) >> 2)
	case R_ARM_THM_JUMP6:
		// i:imm5
		elf_patch_bits(place, 2, 0x02f8, (target - P) >> 1)
	case R_ARM_THM_JUMP8:
		elf_patch_bits(place, 2, 0x00ff, (target - P) >> 1)
	case R_ARM_THM_JUMP11:
		elf_patch_bits(place, 2, 0x07ff, (target - P) >> 1)
	case R_ARM_THM_ALU_ABS_G0_NC:
		elf_patch_bits(place, 2, 0x00ff, entry)
	case R_ARM_THM_ALU_ABS_G1_NC:
		elf_patch_bits(place, 2, 0x00ff, target >> 8)
	case R_ARM_THM_ALU_ABS_G2_NC:
		elf_patch_bits(place, 2, 0x00ff, target >> 16)
	case R_ARM_THM_ALU_ABS_G3:
		elf_patch_bits(place, 2, 0x00ff, target >> 24)

	case:
		// R_ARM_ABS32_NOI and the dynamic relocations of an address.
		elf_write_field(place, 4, target)
	}
}
