// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches Hexagon relocations. The place of an immediate depends on the instruction.
package rz_bin

import util "rz:util/odin"

@(private = "file")
Instruction_Mask :: struct {
	// The upper 8 bits of the instruction.
	opcode: u8,
	mask:   u32,
}

@(rodata, private = "file")
masks_6 := [?]Instruction_Mask {
	{0x38, 0x0000201f}, {0x39, 0x0000201f},
	{0x3e, 0x00001f80}, {0x3f, 0x00001f80},
	{0x40, 0x000020f8}, {0x41, 0x000007e0},
	{0x42, 0x000020f8}, {0x43, 0x000007e0},
	{0x44, 0x000020f8}, {0x45, 0x000007e0},
	{0x46, 0x000020f8}, {0x47, 0x000007e0},
	{0x6a, 0x00001f80}, {0x7c, 0x001f2000},
	{0x9a, 0x00000f60}, {0x9b, 0x00000f60},
	{0x9c, 0x00000f60}, {0x9d, 0x00000f60},
	{0x9f, 0x001f0100}, {0xab, 0x0000003f},
	{0xad, 0x0000003f}, {0xaf, 0x00030078},
	{0xd7, 0x006020e0}, {0xd8, 0x006020e0},
	{0xdb, 0x006020e0}, {0xdf, 0x006020e0},
}

// The mask of the first instructions which R_HEX_6_X and R_HEX_16_X have in common.
// name is that of the relocation for the message.
@(private = "file")
find_mask :: proc "contextless" (instruction: u32, name: cstring) -> u64 {
	DUPLEX_MASK :: 0x03f00000
	if instruction & 0xc000 == 0 {
		return DUPLEX_MASK
	}
	for &entry in masks_6 {
		if u32(entry.opcode) == instruction >> 24 {
			return u64(entry.mask)
		}
	}
	util.rz_log("hexagon_get_bitmask", #file, #line, .Error, nil, "Unrecognized instruction for %s relocation: 0x%x\n", name, instruction)
	return 0
}

@(private = "file")
mask_of_6 :: proc "contextless" (place: Elf_Reloc_Place) -> u64 {
	return find_mask(read_instruction(place), "6_X")
}

@(private = "file")
mask_of_8 :: proc "contextless" (place: Elf_Reloc_Place) -> u64 {
	switch read_instruction(place) >> 24 {
	case 0xde:
		return 0x00e020e8
	case 0x3c:
		return 0x0000207f
	}
	return 0x00001fe0
}

@(private = "file")
mask_of_11 :: proc "contextless" (place: Elf_Reloc_Place) -> u64 {
	return 0x060020ff if read_instruction(place) >> 24 == 0xa1 else 0x06003fe0
}

@(private = "file")
mask_of_16 :: proc "contextless" (place: Elf_Reloc_Place) -> u64 {
	instruction := read_instruction(place)
	switch instruction >> 24 {
	case 0x48:
		return 0x061f20ff
	case 0x49:
		return 0x061f3fe0
	case 0x78:
		return 0x00df3fe0
	case 0xb0:
		return 0x0fe03fe0
	}
	return find_mask(instruction, "16_X")
}

// Bytes behind the end of the buffer have its overflow byte.
@(private = "file")
read_instruction :: proc "contextless" (place: Elf_Reloc_Place) -> u32 {
	data: [4]u8
	util.rz_buf_read_at(place.buffer, place.address, &data[0], 4)
	return u32(transmute(u32le)data)
}

// Thread local storage has no known address, it is handled like 0. For the types which are
// missing see lld/ELF/Arch/Hexagon.cpp of LLVM.
elf_patch_hexagon :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	S, A, P, B, GOT, L := values.S, values.A, values.P, values.B, values.GOT, values.L
	place := place
	place.big_endian = false
	target := S + A
	distance := target - P

	switch type {
	case R_HEX_NONE:

	case R_HEX_GLOB_DAT, R_HEX_JMP_SLOT, R_HEX_32:
		elf_write_field(place, 4, target)
	case R_HEX_RELATIVE:
		elf_write_field(place, 4, B + A)
	case R_HEX_32_PCREL:
		elf_write_field(place, 4, distance)
	case R_HEX_GOTREL_32:
		elf_write_field(place, 4, target - GOT)
	case R_HEX_16:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD16, target)
	case R_HEX_8:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD8, target)

	case R_HEX_LO16:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_LO, target)
	case R_HEX_HI16:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_HL, target >> 16)
	case R_HEX_HL16:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_HL, target)
		elf_patch_bits(elf_place_after(place, 4), 4, R_HEX_BITMASK_WORD32_HL, target >> 32)
	case R_HEX_GOTREL_LO16:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_LO, target - GOT)
	case R_HEX_GOTREL_HI16:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_HL, (target - GOT) >> 16)

	case R_HEX_B22_PCREL:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B22, distance >> 2)
	case R_HEX_PLT_B22_PCREL, R_HEX_LD_PLT_B22_PCREL, R_HEX_GD_PLT_B22_PCREL:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B22, (L + A - P) >> 2)
	case R_HEX_B15_PCREL:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B15, distance >> 2)
	case R_HEX_B13_PCREL:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B13, distance >> 2)
	case R_HEX_B9_PCREL:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B9, distance >> 2)
	case R_HEX_B7_PCREL:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B7, distance >> 2)

	// An extender has the bits from 6 on, the extended instruction the first 6 bits.
	case R_HEX_B32_PCREL_X, R_HEX_GD_PLT_B32_PCREL_X, R_HEX_LD_PLT_B32_PCREL_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_X26, distance >> 6)
	case R_HEX_32_6_X, R_HEX_DTPREL_32_6_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_X26, target >> 6)
	case R_HEX_GOTREL_32_6_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_X26, (target - GOT) >> 6)
	case R_HEX_B22_PCREL_X, R_HEX_GD_PLT_B22_PCREL_X, R_HEX_LD_PLT_B22_PCREL_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B22, distance & 0x3f)
	case R_HEX_B15_PCREL_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B15, distance & 0x3f)
	case R_HEX_B13_PCREL_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B13, distance & 0x3f)
	case R_HEX_B9_PCREL_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B9, distance & 0x3f)
	case R_HEX_B7_PCREL_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_B7, distance & 0x3f)
	case R_HEX_16_X:
		elf_patch_bits(place, 4, mask_of_16(place), target & 0x3f)
	case R_HEX_12_X:
		elf_patch_bits(place, 4, R_HEX_BITMASK_WORD32_R6, target)
	case R_HEX_11_X:
		elf_patch_bits(place, 4, mask_of_11(place), target & 0x3f)
	case R_HEX_10_X:
		elf_patch_bits(place, 4, 0x00203fe0, target & 0x3f)
	case R_HEX_9_X:
		elf_patch_bits(place, 4, 0x00003fe0, target & 0x3f)
	case R_HEX_8_X:
		elf_patch_bits(place, 4, mask_of_8(place), target)
	case R_HEX_6_X:
		elf_patch_bits(place, 4, mask_of_6(place), target)
	case R_HEX_6_PCREL_X:
		elf_patch_bits(place, 4, mask_of_6(place), distance)
	case R_HEX_GOTREL_16_X:
		elf_patch_bits(place, 4, mask_of_16(place), target - GOT)
	case R_HEX_GOTREL_11_X:
		elf_patch_bits(place, 4, mask_of_11(place), target - GOT)
	case R_HEX_DTPREL_16_X:
		elf_patch_bits(place, 4, mask_of_16(place), target)
	case R_HEX_DTPREL_11_X:
		elf_patch_bits(place, 4, mask_of_11(place), target)

	case:
		elf_log_unhandled_patch("Hexagon", type)
	}
}
