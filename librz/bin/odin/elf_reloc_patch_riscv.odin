// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Patches RISC-V relocations.
package rz_bin

import "core:c"
import util "rz:util/odin"

// The immediates of instructions with 32 bits. Those of branches and jumps are not in order.
@(private = "file")
U_MASK :: 0xfffff000
@(private = "file")
I_MASK :: 0xfff00000
@(private = "file")
S_MASK :: 0xfe000f80
@(private = "file")
B_MASK :: 0xfe000f80
@(private = "file")
J_MASK :: 0xfffff000
// Those of compressed instructions.
@(private = "file")
CI_MASK :: 0x107c
@(private = "file")
CB_MASK :: 0x1c7c
@(private = "file")
CJ_MASK :: 0x1ffc

// The upper 20 bits, rounded because the lower 12 bits are added as a signed number.
@(private = "file")
upper_part :: #force_inline proc "contextless" (value: u64) -> u64 {
	return (value + 0x800) >> 12
}

// Logs an error if ok is false.
@(private = "file")
check_access :: proc "contextless" (ok: bool, name: cstring, place: Elf_Reloc_Place, values: ^Elf_Reloc_Values) -> bool {
	if !ok {
		util.rz_log(
			"patch_reloc_riscv", #file, #line, .Error, nil,
			"Failed to successfully patch a %s reloc at %llx (S: %llx, A: %llx, B: %llx, P: %llx)",
			name, place.address, values.S, values.A, values.B, values.P,
		)
	}
	return ok
}

@(private = "file")
write_checked :: proc "contextless" (place: Elf_Reloc_Place, size: uint, value: u64, name: cstring, values: ^Elf_Reloc_Values) {
	check_access(elf_write_field(place, size, value), name, place, values)
}

// Adds difference to the number at the place.
@(private = "file")
add_checked :: proc "contextless" (
	place: Elf_Reloc_Place,
	size: uint,
	difference: u64,
	read_name, write_name: cstring,
	values: ^Elf_Reloc_Values,
) {
	old, ok := elf_read_field(place, size)
	if check_access(ok, read_name, place, values) {
		write_checked(place, size, old + difference, write_name, values)
	}
}

@(private = "file")
report_missing_tls :: proc "contextless" (type: u32, name: cstring) {
	elf_log_unhandled_patch("RISCV", type)
	log_text(.Warn, "RISCV Relocations: %s UNIMPLEMENTED", name, "patch_reloc_riscv")
}

@(private = "file")
report_bits :: proc "contextless" (name: cstring, bits: int) {
	util.rz_log(
		"patch_reloc_riscv", #file, #line, .Warn, nil,
		"Unsupported number of bits for %s: %d, only 32 bits and 64 bits are supported", name, c.int(bits),
	)
}

elf_patch_riscv :: proc "contextless" (place: Elf_Reloc_Place, type: u32, bits: int, original: ^Elf_Reloc_Values) {
	narrowed := original^
	if bits == 32 {
		narrowed.S, narrowed.A = u64(u32(narrowed.S)), u64(u32(narrowed.A))
		narrowed.B, narrowed.P = u64(u32(narrowed.B)), u64(u32(narrowed.P))
	}
	values := &narrowed
	S, A, P, B, G, GOT := narrowed.S, narrowed.A, narrowed.P, narrowed.B, narrowed.G, narrowed.GOT
	target := S + A
	distance := target - P

	switch type {
	case R_RISCV_NONE:

	case R_RISCV_32:
		write_checked(place, 4, target, "R_RISCV_32", values)
	case R_RISCV_64:
		write_checked(place, 8, target, "R_RISCV_64", values)
	case R_RISCV_32_PCREL:
		write_checked(place, 4, distance, "R_RISCV_32_PCREL", values)
	case R_RISCV_RELATIVE:
		switch bits {
		case 32:
			write_checked(place, 4, B + A, "R_RISCV_RELATIVE 32", values)
		case 64:
			write_checked(place, 8, B + A, "R_RISCV_RELATIVE 64", values)
		case:
			report_bits("R_RISCV_RELATIVE", bits)
		}
	case R_RISCV_JUMP_SLOT:
		switch bits {
		case 32:
			write_checked(place, 4, S, "R_RISCV_JUMP_SLOT 32", values)
		case 64:
			write_checked(place, 8, S, "R_RISCV_JUMP_SLOT 64", values)
		case:
			report_bits("R_RISCV_JUMP_SLOT", bits)
		}

	case R_RISCV_BRANCH:
		immediate := elf_bits(distance, 12, 1) << 31 | elf_bits(distance, 5, 6) << 25 | elf_bits(distance, 1, 4) << 8 | elf_bits(distance, 11, 1) << 7
		elf_replace_bits(place, 4, B_MASK, immediate)
	case R_RISCV_JAL:
		immediate := elf_bits(distance, 20, 1) << 31 | elf_bits(distance, 1, 10) << 21 | elf_bits(distance, 11, 1) << 20 | elf_bits(distance, 12, 8) << 12
		elf_replace_bits(place, 4, J_MASK, immediate)
	case R_RISCV_CALL, R_RISCV_CALL_PLT:
		// AUIPC and JALR.
		elf_patch_bits(place, 4, U_MASK, upper_part(distance))
		elf_patch_bits(elf_place_after(place, 4), 4, I_MASK, distance)
	case R_RISCV_GOT_HI20:
		if G != max(u64) {
			elf_patch_bits(place, 4, U_MASK, upper_part(G + GOT + A - P))
		}
	case R_RISCV_PCREL_HI20:
		elf_patch_bits(place, 4, U_MASK, upper_part(distance))
	case R_RISCV_PCREL_LO12_I:
		elf_patch_bits(place, 4, I_MASK, distance)
	case R_RISCV_PCREL_LO12_S:
		elf_patch_bits(place, 4, S_MASK, distance)
	case R_RISCV_HI20:
		elf_patch_bits(place, 4, U_MASK, upper_part(target))
	case R_RISCV_LO12_I:
		elf_patch_bits(place, 4, I_MASK, target)
	case R_RISCV_LO12_S:
		elf_patch_bits(place, 4, S_MASK, target)

	case R_RISCV_RVC_BRANCH:
		immediate := elf_bits(distance, 8, 1) << 12 | elf_bits(distance, 3, 2) << 10 | elf_bits(distance, 6, 2) << 5
		immediate |= elf_bits(distance, 1, 2) << 3 | elf_bits(distance, 5, 1) << 2
		elf_replace_bits(place, 2, CB_MASK, immediate)
	case R_RISCV_RVC_JUMP:
		immediate := elf_bits(distance, 11, 1) << 12 | elf_bits(distance, 4, 1) << 11 | elf_bits(distance, 8, 2) << 9 | elf_bits(distance, 10, 1) << 8
		immediate |= elf_bits(distance, 6, 1) << 7 | elf_bits(distance, 7, 1) << 6 | elf_bits(distance, 1, 3) << 3 | elf_bits(distance, 5, 1) << 2
		elf_replace_bits(place, 2, CJ_MASK, immediate)
	case R_RISCV_RVC_LUI:
		elf_patch_bits(place, 2, CI_MASK, upper_part(target))

	case R_RISCV_ADD8:
		add_checked(place, 1, target, "R_RISCV_ADD8", "R_RISCV_ADD8", values)
	case R_RISCV_ADD16:
		add_checked(place, 2, target, "R_RISCV_ADD16 [r]", "R_RISCV_ADD16 [w]", values)
	case R_RISCV_ADD32:
		add_checked(place, 4, target, "R_RISCV_ADD32 [r]", "R_RISCV_ADD32 [w]", values)
	case R_RISCV_ADD64:
		add_checked(place, 8, target, "R_RISCV_ADD64 [r]", "R_RISCV_ADD64 [w]", values)
	case R_RISCV_SUB8:
		add_checked(place, 1, -target, "R_RISCV_SUB8 [r]", "R_RISCV_SUB8 [w]", values)
	case R_RISCV_SUB16:
		add_checked(place, 2, -target, "R_RISCV_SUB16 [r]", "R_RISCV_SUB16 [w]", values)
	case R_RISCV_SUB32:
		add_checked(place, 4, -target, "R_RISCV_SUB32 [r]", "R_RISCV_SUB32 [w]", values)
	case R_RISCV_SUB64:
		add_checked(place, 8, -target, "R_RISCV_SUB64 [r]", "R_RISCV_SUB64 [w]", values)
	case R_RISCV_SET8:
		write_checked(place, 1, target, "R_RISCV_SET8", values)
	case R_RISCV_SET16:
		write_checked(place, 2, target, "R_RISCV_SET16", values)
	case R_RISCV_SET32:
		write_checked(place, 4, target, "R_RISCV_SET32", values)
	case R_RISCV_SET6, R_RISCV_SUB6:
		// The upper 2 bits are kept.
		is_set := type == R_RISCV_SET6
		old, ok := elf_read_field(place, 1)
		if check_access(ok, "R_RISCV_SET6 [r]" if is_set else "R_RISCV_SUB6 [r]", place, values) {
			value := target if is_set else old - target
			write_checked(place, 1, old & 0xc0 | value & 0x3f, "R_RISCV_SET6 [w]" if is_set else "R_RISCV_SUB6 [w]", values)
		}

	case R_RISCV_TLS_DTPMOD32:
		report_missing_tls(type, "TLS_DTPMOD32")
	case R_RISCV_TLS_DTPMOD64:
		report_missing_tls(type, "TLS_DTPMOD64")
	case R_RISCV_TLS_DTPREL32:
		report_missing_tls(type, "TLS_DTPREL32")
	case R_RISCV_TLS_DTPREL64:
		report_missing_tls(type, "TLS_DTPREL64")
	case R_RISCV_TLS_TPREL32:
		report_missing_tls(type, "TLS_TPREL32")
	case R_RISCV_TLS_TPREL64:
		report_missing_tls(type, "TLS_TPREL64")
	case R_RISCV_TLS_GD_HI20:
		report_missing_tls(type, "TLS_GD_HI20")
	case R_RISCV_TLS_GOT_HI20:
		report_missing_tls(type, "TLS_GOT_HI20")
	case:
		elf_log_unhandled_patch("RISC-V", type)
	}
}
