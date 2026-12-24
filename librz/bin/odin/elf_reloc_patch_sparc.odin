// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches SPARC relocations.
package rz_bin

// The displacements which have their upper 2 bits apart from the others, imm10 of CBcond and d16 of BPr.
@(private = "file")
SPLIT_10_MASK :: 0x181fe0
@(private = "file")
SPLIT_16_MASK :: 0x303fff

// address_size is the size of an address in the file, 4 or 8.
elf_patch_sparc :: proc "contextless" (place: Elf_Reloc_Place, type: u32, address_size: uint, values: ^Elf_Reloc_Values) {
	S, A, P, B, G, GOT, L, Z, O := values.S, values.A, values.P, values.B, values.G, values.GOT, values.L, values.Z, values.O
	target := S + A
	distance := target - P
	plt := L + A
	plt_distance := plt - P

	if G == max(u64) {
		switch type {
		case R_SPARC_GOT10, R_SPARC_GOT13, R_SPARC_GOT22, R_SPARC_GOTDATA_OP_HIX22, R_SPARC_GOTDATA_OP_LOX10:
			return
		}
	}
	switch type {
	case R_SPARC_NONE, R_SPARC_GOTDATA_OP, R_SPARC_REGISTER:
		// GOTDATA_OP only marks an instruction which the linker can replace.
		// The offset of REGISTER is the number of a register, not a place in the file.

	case R_SPARC_JMP_SLOT, R_SPARC_COPY:
		// The dynamic linker writes instructions to the PLT, and copies data from a library.
		elf_log_unhandled_patch("Sparc", type)

	case R_SPARC_8:
		elf_write_field(place, 1, target)
	case R_SPARC_16, R_SPARC_UA16:
		elf_write_field(place, 2, target)
	case R_SPARC_32, R_SPARC_UA32:
		elf_write_field(place, 4, target)
	case R_SPARC_64, R_SPARC_UA64:
		elf_write_field(place, 8, target)
	case R_SPARC_DISP8:
		elf_write_field(place, 1, distance)
	case R_SPARC_DISP16:
		elf_write_field(place, 2, distance)
	case R_SPARC_DISP32:
		elf_write_field(place, 4, distance)
	case R_SPARC_DISP64:
		elf_write_field(place, 8, distance)
	case R_SPARC_GLOB_DAT:
		elf_write_field(place, address_size, target)
	case R_SPARC_RELATIVE:
		elf_write_field(place, address_size, B + A)
	case R_SPARC_PLT32:
		elf_write_field(place, 4, plt)
	case R_SPARC_PLT64:
		elf_write_field(place, 8, plt)
	case R_SPARC_PCPLT32:
		elf_write_field(place, 4, plt_distance)
	case R_SPARC_SIZE32:
		elf_write_field(place, 4, Z + A)
	case R_SPARC_SIZE64:
		elf_write_field(place, 8, Z + A)

	case R_SPARC_WDISP30:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_DISP30, distance >> 2)
	case R_SPARC_WPLT30:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_DISP30, plt_distance >> 2)
	case R_SPARC_WDISP22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_DISP22, distance >> 2)
	case R_SPARC_WDISP19:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_DISP19, distance >> 2)
	case R_SPARC_WDISP16:
		elf_patch_bits(place, 4, SPLIT_16_MASK, distance >> 2)
	case R_SPARC_WDISP10:
		elf_patch_bits(place, 4, SPLIT_10_MASK, distance >> 2)

	case R_SPARC_22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, target)
	case R_SPARC_HI22, R_SPARC_LM22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, target >> 10)
	case R_SPARC_H34:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, target >> 12)
	case R_SPARC_H44:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, target >> 22)
	case R_SPARC_HH22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, target >> 42)
	case R_SPARC_HIX22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, ~target >> 10)
	case R_SPARC_PC22, R_SPARC_PC_LM22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, distance >> 10)
	case R_SPARC_PC_HH22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, distance >> 42)
	case R_SPARC_HIPLT22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, plt >> 10)
	case R_SPARC_PCPLT22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, plt_distance >> 10)
	case R_SPARC_GOT22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, G >> 10)
	case R_SPARC_GOTDATA_HIX22:
		value := target - GOT
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, value >> 10 ~ value >> 31)
	case R_SPARC_GOTDATA_OP_HIX22:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM22, G >> 10 ~ G >> 31)

	case R_SPARC_13:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, target)
	case R_SPARC_LO10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, target & 0x3ff)
	case R_SPARC_OLO10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, target & 0x3ff + O)
	case R_SPARC_HM10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, target >> 32 & 0x3ff)
	case R_SPARC_LOX10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, target & 0x3ff | 0x1c00)
	case R_SPARC_L44:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, target & 0xfff)
	case R_SPARC_PC10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, distance & 0x3ff)
	case R_SPARC_PC_HM10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, distance >> 32 & 0x3ff)
	case R_SPARC_LOPLT10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, plt & 0x3ff)
	case R_SPARC_PCPLT10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, plt_distance & 0x3ff)
	case R_SPARC_GOT13:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, G)
	case R_SPARC_GOT10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, G & 0x3ff)
	case R_SPARC_GOTDATA_LOX10:
		value := target - GOT
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, value & 0x3ff | value >> 31 & 0x1c00)
	case R_SPARC_GOTDATA_OP_LOX10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM13, G & 0x3ff | G >> 31 & 0x1c00)

	case R_SPARC_11:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM11, target)
	case R_SPARC_10:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM10, target)
	case R_SPARC_M44:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_SIMM10, target >> 12)
	case R_SPARC_7:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM7, target)
	case R_SPARC_6:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM6, target)
	case R_SPARC_5:
		elf_patch_bits(place, 4, R_SPARC_BITMASK_IMM5, target)

	case:
		elf_log_unhandled_patch("Sparc", type)
	}
}
