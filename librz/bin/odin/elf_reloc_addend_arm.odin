// SPDX-FileCopyrightText: 2025 well-mannered-goat <takshformal@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Implicit addends of Arm relocations, as AAELF32 defines them.
package rz_bin

@(private = "file")
with_sign :: #force_inline proc "contextless" (value: u64, positive: bool) -> i64 {
	return i64(value) if positive else -i64(value)
}

// A Thumb instruction with 4 bytes has the first halfword in the high bits.
// MOVW and MOVT both hold a signed addend of 16 bits, not the half which they calculate.
elf_read_arm_addend :: proc "contextless" (place: Elf_Reloc_Place, type: u32) -> (addend: i64, ok: bool) {
	switch type {
	case R_ARM_NONE, R_ARM_V4BX, R_ARM_COPY, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT, R_ARM_TLS_DTPMOD32:
		return 0, true

	case R_ARM_ABS8:
		return elf_sign_extend(elf_read_field(place, 1) or_return, 8), true
	case R_ARM_ABS16:
		return elf_sign_extend(elf_read_field(place, 2) or_return, 16), true
	case R_ARM_ABS32, R_ARM_REL32, R_ARM_SBREL32, R_ARM_TLS_DTPOFF32, R_ARM_TLS_TPOFF32, R_ARM_RELATIVE,
	     R_ARM_GOTOFF32, R_ARM_BASE_PREL, R_ARM_GOT_BREL, R_ARM_BASE_ABS, R_ARM_TARGET1, R_ARM_TARGET2,
	     R_ARM_ABS32_NOI, R_ARM_REL32_NOI, R_ARM_TLS_GOTDESC, R_ARM_PLT32_ABS, R_ARM_GOT_ABS, R_ARM_GOT_PREL,
	     R_ARM_TLS_GD32, R_ARM_TLS_LDM32, R_ARM_TLS_LDO32, R_ARM_TLS_IE32, R_ARM_TLS_LE32:
		return elf_sign_extend(elf_read_field(place, 4) or_return, 32), true
	case R_ARM_PREL31:
		return elf_sign_extend(elf_read_field(place, 4) or_return, 31), true

	case R_ARM_PC24, R_ARM_PLT32, R_ARM_CALL, R_ARM_JUMP24:
		code := elf_read_field(place, 4) or_return
		return elf_sign_extend(elf_bits(code, 0, 24) << 2, 26), true
	case R_ARM_MOVW_ABS_NC, R_ARM_MOVT_ABS, R_ARM_MOVW_PREL_NC, R_ARM_MOVT_PREL,
	     R_ARM_MOVW_BREL_NC, R_ARM_MOVT_BREL, R_ARM_MOVW_BREL:
		// imm4:imm12
		code := elf_read_field(place, 4) or_return
		return elf_sign_extend(elf_bits(code, 16, 4) << 12 | elf_bits(code, 0, 12), 16), true
	case R_ARM_ALU_PC_G0_NC, R_ARM_ALU_PC_G0, R_ARM_ALU_PC_G1_NC, R_ARM_ALU_PC_G1, R_ARM_ALU_PC_G2,
	     R_ARM_ALU_SB_G0_NC, R_ARM_ALU_SB_G0, R_ARM_ALU_SB_G1_NC, R_ARM_ALU_SB_G1, R_ARM_ALU_SB_G2:
		// imm8 rotated right by twice rot, a SUB subtracts it.
		code := elf_read_field(place, 4) or_return
		rotation := uint(elf_bits(code, 8, 4)) * 2
		immediate := elf_bits(code, 0, 8) << 32 >> rotation
		return with_sign(immediate >> 32 | immediate & 0xffffffff, elf_bits(code, 21, 4) != 0x2), true
	case R_ARM_LDR_PC_G0, R_ARM_LDR_PC_G1, R_ARM_LDR_PC_G2, R_ARM_LDR_SB_G0, R_ARM_LDR_SB_G1, R_ARM_LDR_SB_G2,
	     R_ARM_ABS12, R_ARM_LDR_SBREL_11_0_NC, R_ARM_GOT_BREL12, R_ARM_GOTOFF12,
	     R_ARM_TLS_LDO12, R_ARM_TLS_LE12, R_ARM_TLS_IE12GP:
		code := elf_read_field(place, 4) or_return
		return with_sign(elf_bits(code, 0, 12), elf_bits(code, 23, 1) != 0), true
	case R_ARM_LDRS_PC_G0, R_ARM_LDRS_PC_G1, R_ARM_LDRS_PC_G2, R_ARM_LDRS_SB_G0, R_ARM_LDRS_SB_G1, R_ARM_LDRS_SB_G2:
		// imm4H:imm4L
		code := elf_read_field(place, 4) or_return
		return with_sign(elf_bits(code, 8, 4) << 4 | elf_bits(code, 0, 4), elf_bits(code, 23, 1) != 0), true
	case R_ARM_LDC_PC_G0, R_ARM_LDC_PC_G1, R_ARM_LDC_PC_G2, R_ARM_LDC_SB_G0, R_ARM_LDC_SB_G1, R_ARM_LDC_SB_G2:
		code := elf_read_field(place, 4) or_return
		return with_sign(elf_bits(code, 0, 8) << 2, elf_bits(code, 23, 1) != 0), true

	case R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVT_ABS, R_ARM_THM_MOVW_PREL_NC, R_ARM_THM_MOVT_PREL,
	     R_ARM_THM_MOVW_BREL_NC, R_ARM_THM_MOVT_BREL, R_ARM_THM_MOVW_BREL:
		// imm4:i:imm3:imm8
		code := elf_read_halfwords(place) or_return
		immediate := elf_bits(code, 16, 4) << 12 | elf_bits(code, 26, 1) << 11 | elf_bits(code, 12, 3) << 8 | elf_bits(code, 0, 8)
		return elf_sign_extend(immediate, 16), true
	case R_ARM_THM_CALL, R_ARM_THM_JUMP24:
		// S:I1:I2:imm10:imm11:'0', where In = NOT(Jn XOR S)
		code := elf_read_halfwords(place) or_return
		sign := elf_bits(code, 26, 1)
		i1 := elf_bits(code, 13, 1) ~ sign ~ 1
		i2 := elf_bits(code, 11, 1) ~ sign ~ 1
		return elf_sign_extend(sign << 24 | i1 << 23 | i2 << 22 | elf_bits(code, 16, 10) << 12 | elf_bits(code, 0, 11) << 1, 25), true
	case R_ARM_THM_JUMP19:
		// S:J2:J1:imm6:imm11:'0'
		code := elf_read_halfwords(place) or_return
		high := elf_bits(code, 26, 1) << 20 | elf_bits(code, 11, 1) << 19 | elf_bits(code, 13, 1) << 18
		return elf_sign_extend(high | elf_bits(code, 16, 6) << 12 | elf_bits(code, 0, 11) << 1, 21), true
	case R_ARM_THM_ALU_PREL_11_0:
		// i:imm3:imm8, of a SUBW from the PC if bit 23 is set and of an ADDW otherwise.
		code := elf_read_halfwords(place) or_return
		immediate := elf_bits(code, 26, 1) << 11 | elf_bits(code, 12, 3) << 8 | elf_bits(code, 0, 8)
		return with_sign(immediate, elf_bits(code, 23, 1) == 0), true
	case R_ARM_THM_PC12:
		code := elf_read_halfwords(place) or_return
		return with_sign(elf_bits(code, 0, 12), elf_bits(code, 23, 1) != 0), true
	case R_ARM_THM_GOT_BREL12:
		return i64(elf_bits(elf_read_halfwords(place) or_return, 0, 12)), true

	case R_ARM_THM_ALU_ABS_G0_NC, R_ARM_THM_ALU_ABS_G1_NC, R_ARM_THM_ALU_ABS_G2_NC, R_ARM_THM_ALU_ABS_G3:
		return i64(elf_bits(elf_read_field(place, 2) or_return, 0, 8)), true
	case R_ARM_THM_ABS5:
		return i64(elf_bits(elf_read_field(place, 2) or_return, 6, 5) << 2), true
	case R_ARM_THM_PC8:
		// The field is unsigned, so it holds the usual -4 modulo 1024.
		code := elf_read_field(place, 2) or_return
		return i64((elf_bits(code, 0, 8) << 2 + 4) & 0x3ff) - 4, true
	case R_ARM_THM_JUMP6:
		// i:imm5:'0', unsigned like the field of R_ARM_THM_PC8.
		code := elf_read_field(place, 2) or_return
		return i64((elf_bits(code, 9, 1) << 6 + elf_bits(code, 3, 5) << 1 + 4) & 0x7f) - 4, true
	case R_ARM_THM_JUMP8:
		return elf_sign_extend(elf_bits(elf_read_field(place, 2) or_return, 0, 8) << 1, 9), true
	case R_ARM_THM_JUMP11:
		return elf_sign_extend(elf_bits(elf_read_field(place, 2) or_return, 0, 11) << 1, 12), true
	}
	return
}
