// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches x86 relocations. Files are always little endian.
package rz_bin

@(private = "file")
write_little :: #force_inline proc "contextless" (place: Elf_Reloc_Place, size: uint, value: u64) {
	elf_write_field({place.buffer, place.address, false}, size, value)
}

// COPY and IRELATIVE need the runtime loader.
elf_patch_x86_32 :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	S, A, P, B, G, GOT, L := values.S, values.A, values.P, values.B, values.G, values.GOT, values.L
	switch type {
	case R_386_NONE, R_386_COPY, R_386_IRELATIVE:
	case R_386_32:
		write_little(place, 4, S + A)
	case R_386_16:
		write_little(place, 2, S + A)
	case R_386_8:
		write_little(place, 1, S + A)
	case R_386_PC32:
		write_little(place, 4, S + A - P)
	case R_386_PC16:
		write_little(place, 2, S + A - P)
	case R_386_PC8:
		write_little(place, 1, S + A - P)
	case R_386_GOT32, R_386_GOT32X:
		if G != max(u64) {
			write_little(place, 4, G + A)
		}
	case R_386_PLT32:
		write_little(place, 4, L + A - P)
	case R_386_GLOB_DAT, R_386_JMP_SLOT:
		write_little(place, 4, S)
	case R_386_RELATIVE:
		write_little(place, 4, B + A)
	case R_386_GOTOFF:
		write_little(place, 4, S + A - GOT)
	case R_386_GOTPC:
		write_little(place, 4, GOT + A - P)
	case:
		elf_log_unhandled_patch("x86_32", type)
	}
}

elf_patch_x86_64 :: proc "contextless" (place: Elf_Reloc_Place, type: u32, values: ^Elf_Reloc_Values) {
	S, A, P, B, G, GOT, L := values.S, values.A, values.P, values.B, values.G, values.GOT, values.L
	if G == max(u64) {
		switch type {
		case R_X86_64_GOT32, R_X86_64_GOT64, R_X86_64_GOTPCREL64, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX,
		     R_X86_64_CODE_4_GOTPCRELX, R_X86_64_CODE_5_GOTPCRELX, R_X86_64_CODE_6_GOTPCRELX:
			return
		}
	}
	switch type {
	case R_X86_64_NONE, R_X86_64_COPY, R_X86_64_IRELATIVE:
	case R_X86_64_8:
		write_little(place, 1, S + A)
	case R_X86_64_16:
		write_little(place, 2, S + A)
	case R_X86_64_32, R_X86_64_32S:
		write_little(place, 4, S + A)
	case R_X86_64_64:
		write_little(place, 8, S + A)
	case R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT:
		write_little(place, 8, S)
	case R_X86_64_PC8:
		write_little(place, 1, S + A - P)
	case R_X86_64_PC16:
		write_little(place, 2, S + A - P)
	case R_X86_64_PC32:
		write_little(place, 4, S + A - P)
	case R_X86_64_PC64:
		write_little(place, 8, S + A - P)
	case R_X86_64_PLT32:
		write_little(place, 4, L + A - P)
	case R_X86_64_RELATIVE, R_X86_64_RELATIVE64:
		write_little(place, 8, B + A)
	case R_X86_64_GOT32:
		write_little(place, 4, G + A)
	case R_X86_64_GOT64:
		write_little(place, 8, G + A)
	case R_X86_64_GOTPCREL64:
		write_little(place, 8, G + GOT + A - P)
	case R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX,
	     R_X86_64_CODE_4_GOTPCRELX, R_X86_64_CODE_5_GOTPCRELX, R_X86_64_CODE_6_GOTPCRELX:
		write_little(place, 4, G + GOT + A - P)
	case R_X86_64_GOTOFF64:
		write_little(place, 8, S + A - GOT)
	case R_X86_64_GOTPC32:
		write_little(place, 4, GOT + A - P)
	case R_X86_64_GOTPC64:
		write_little(place, 8, GOT + A - P)
	case R_X86_64_PLTOFF64:
		write_little(place, 8, L - GOT + A)
	case:
		elf_log_unhandled_patch("x86_64", type)
	}
}
