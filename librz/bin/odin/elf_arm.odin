// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The mapping symbols of ARM, and addresses of Thumb code whose lowest bit is set.
package rz_bin

import "core:c"
import util "rz:util/odin"

// Whether the name is a prefix like $a. with a suffix.
@(private = "file")
is_mapping_symbol :: proc "contextless" (name: cstring, kind: u8) -> bool {
	bytes := ([^]u8)(name)
	return bytes[0] == '$' && bytes[1] == kind && bytes[2] == '.' && bytes[3] != 0
}

elf_is_thumb_address :: #force_inline proc "contextless" (address: u64) -> bool {
	return address != max(u64) && address & 1 != 0
}

// Sets the number of bits of the code at the address, and removes the bit for Thumb.
elf_fix_thumb_address :: proc "contextless" (paddr, vaddr: ^u64, bits: ^c.int) {
	bits^ = 32
	if elf_is_thumb_address(paddr^) {
		paddr^ -= 1
		bits^ = 16
	}
	if elf_is_thumb_address(vaddr^) {
		vaddr^ -= 1
		bits^ = 16
	}
}

// $a, $t and $d mark the start of code for ARM, code for Thumb and data.
@(private = "file")
fix_symbol :: proc "contextless" (symbol: ^Bin_Symbol) {
	if !util.precondition(symbol != nil && symbol.name != nil) {
		return
	}
	if is_mapping_symbol(symbol.name, 'a') {
		symbol.bits = 32
	} else if !is_mapping_symbol(symbol.name, 'd') {
		elf_fix_thumb_address(&symbol.paddr, &symbol.vaddr, &symbol.bits)
	}
}

@(export)
Elf32_rz_bin_elf_fix_arm_thumb_symbol :: proc "c" (symbol: ^Bin_Symbol) {
	fix_symbol(symbol)
}

@(export)
Elf64_rz_bin_elf_fix_arm_thumb_symbol :: proc "c" (symbol: ^Bin_Symbol) {
	fix_symbol(symbol)
}

@(export)
Elf32_rz_bin_elf_is_arm_binary_supporting_thumb :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && object.ehdr.e_machine == EM_ARM
}

@(export)
Elf64_rz_bin_elf_is_arm_binary_supporting_thumb :: proc "c" (object: ^Elf64_Object) -> c.bool {
	return util.precondition(object != nil) && object.ehdr.e_machine == EM_ARM
}
