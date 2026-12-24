// SPDX-FileCopyrightText: 2025 well-mannered-goat <takshformal@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads the implicit addends of REL relocations from the fields which they change.
package rz_bin

import util "rz:util/odin"

// R_386_JMP_SLOT holds the address for lazy binding and R_386_TLS_DESC_CALL marks
// an instruction, so neither has an addend.
@(private = "file")
read_x86_32_addend :: proc "contextless" (place: Elf_Reloc_Place, type: u32) -> (addend: i64, ok: bool) {
	size: uint
	switch type {
	case R_386_NONE, R_386_COPY, R_386_GLOB_DAT, R_386_JMP_SLOT, R_386_TLS_DTPMOD32, R_386_TLS_DESC_CALL:
		return 0, true
	case R_386_8, R_386_PC8:
		size = 1
	case R_386_16, R_386_PC16:
		size = 2
	case R_386_32, R_386_PC32, R_386_GOT32, R_386_PLT32, R_386_RELATIVE, R_386_GOTOFF, R_386_GOTPC,
	     R_386_TLS_TPOFF, R_386_TLS_IE, R_386_TLS_GOTIE, R_386_TLS_LE, R_386_TLS_GD, R_386_TLS_LDM,
	     R_386_TLS_LDO_32, R_386_TLS_IE_32, R_386_TLS_LE_32, R_386_TLS_DTPOFF32, R_386_TLS_TPOFF32,
	     R_386_SIZE32, R_386_TLS_GOTDESC, R_386_IRELATIVE, R_386_GOT32X:
		size = 4
	case:
		return
	}
	field := elf_read_field({place.buffer, place.address, false}, size) or_return
	return elf_sign_extend(field, size * 8), true
}

@(private = "file")
is_mips :: proc "contextless" (machine: u16) -> bool {
	return machine == EM_MIPS || machine == EM_MIPS_X || machine == EM_MIPS_RS3_LE
}

@(private = "file")
read_implicit_addend :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> bool {
	place := Elf_Reloc_Place {
		buffer     = object.b,
		address    = reloc.paddr if reloc.paddr != max(u64) else elf_object_v2p(object, reloc.vaddr),
		big_endian = object.big_endian,
	}
	switch machine := object.ehdr.e_machine; {
	case machine == EM_ARM:
		reloc.addend = elf_read_arm_addend(place, u32(reloc.type)) or_return
	case machine == EM_386:
		reloc.addend = read_x86_32_addend(place, u32(reloc.type)) or_return
	case is_mips(machine):
		reloc.addend = elf_read_mips_addend(object, reloc, place) or_return
	case:
		return false
	}
	return true
}

// The fields are read from the file without patches, so the addends do not depend
// on the relocations which are patched already.
@(private = "file")
read_addends :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) {
	if !util.precondition(object != nil) {
		return
	}
	for &reloc in elf_relocs_of(object) {
		if reloc.mode == DT_REL && !read_implicit_addend(object, &reloc) {
			util.rz_log(
				"rz_bin_elf_relocs_read_addends", #file, #line, .Info, nil,
				"Immediate value extraction not implemented for %x\n", reloc.type,
			)
		}
	}
	if is_mips(object.ehdr.e_machine) {
		elf_pair_mips_addends(object)
	}
}

@(export)
Elf32_rz_bin_elf_relocs_read_addends :: proc "c" (object: ^Elf32_Object) {
	read_addends(object)
}

@(export)
Elf64_rz_bin_elf_relocs_read_addends :: proc "c" (object: ^Elf64_Object) {
	read_addends(object)
}
