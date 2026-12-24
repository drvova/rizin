// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Writes the values of relocations to the patched version of an ELF file.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	Elf32_rz_bin_get_reloc_sym_offset_in_got :: proc(object: ^Elf32_Object, symbol: u64) -> u64 ---
	Elf64_rz_bin_get_reloc_sym_offset_in_got :: proc(object: ^Elf64_Object, symbol: u64) -> u64 ---
	Elf32_rz_bin_elf_parisc64_entry_word :: proc(object: ^Elf32_Object, descriptor: u64) -> u64 ---
	Elf64_rz_bin_elf_parisc64_entry_word :: proc(object: ^Elf64_Object, descriptor: u64) -> u64 ---
}

@(private = "file")
got_offset_of :: proc{Elf32_rz_bin_get_reloc_sym_offset_in_got, Elf64_rz_bin_get_reloc_sym_offset_in_got}
@(private = "file")
parisc_entry_word :: proc{Elf32_rz_bin_elf_parisc64_entry_word, Elf64_rz_bin_elf_parisc64_entry_word}

// The values in the formulas of the ABI documents, with their names.
Elf_Reloc_Values :: struct {
	// Addend.
	A:   u64,
	// Base address.
	B:   u64,
	// Offset of the entry of the symbol in the GOT, or max(u64) if it has none.
	G:   u64,
	// Address of the GOT.
	GOT: u64,
	// Address of the entry of the symbol in the PLT.
	L:   u64,
	// Address of the place which is patched.
	P:   u64,
	// Value of the symbol.
	S:   u64,
	// Size of the symbol.
	Z:   u64,
	// Secondary addend of SPARC V9.
	O:   u64,
}

elf_log_unhandled_patch :: proc "contextless" (machine: cstring, type: u32) {
	util.rz_log(
		"rz_bin_elf_patch_relocation", #file, #line, .Warn, nil,
		"%s: Unhandled patching case for relocation %d.\n", machine, c.int(type),
	)
}

// Relocations of thread local storage on x86. Returns whether the type is one of them.
//
// The number of a module and offsets from the thread pointer depend on the loader, so
// these fields are kept. The same applies to imported symbols, their made-up addresses
// are not valid here, and to ET_REL, where the sections are not yet a module.
@(private = "file")
patch_x86_tls :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc, place: Elf_Reloc_Place) -> bool {
	is_64 := object.ehdr.e_machine == EM_X86_64
	type := u32(reloc.type)
	if is_64 {
		if type == R_X86_64_DTPMOD64 || type == R_X86_64_TPOFF64 {
			return true
		}
		if type != R_X86_64_DTPOFF64 {
			return false
		}
	} else {
		if object.ehdr.e_machine != EM_386 {
			return false
		}
		if type == R_386_TLS_DTPMOD32 || type == R_386_TLS_TPOFF {
			return true
		}
		if type != R_386_TLS_DTPOFF32 {
			return false
		}
	}
	if object.ehdr.e_type != ET_DYN {
		return true
	}
	symbol := elf_object_symbol(object, u32(reloc.sym))
	if symbol == nil || symbol.type == nil || symbol.type != BIN_TYPE_TLS_STR || symbol.vaddr == max(u64) {
		return true
	}
	place := place
	place.big_endian = false
	if is_64 {
		elf_write_field(place, 8, symbol.vaddr + u64(reloc.addend))
	} else {
		elf_write_field(place, 4, symbol.vaddr)
	}
	return true
}

// Data and linkage relocations of PA-RISC whose targets are known in this file.
@(private = "file")
patch_parisc :: proc "contextless" (object: ^Elf_Object($A, $P, $S), type: u32, place: Elf_Reloc_Place, values: ^Elf_Reloc_Values) {
	target := values.S + values.A
	switch type {
	case R_PARISC_NONE, R_PARISC_COPY, R_PARISC_TPREL32, R_PARISC_TLS_DTPMOD32, R_PARISC_TLS_DTPOFF32:
		// Those of thread local storage depend on its layout at runtime.
	case R_PARISC_DIR32, R_PARISC_PLABEL32:
		// PLABEL32 has the function itself, not a descriptor of it.
		elf_write_field(place, 4, target)
	case R_PARISC_FPTR64:
		// The dynamic linker has the descriptor of an imported function.
		if parisc_entry_word(object, target) != max(u64) {
			elf_write_field(place, 8, target)
		}
	case R_PARISC_IPLT, R_PARISC_EPLT:
		// The address of the code in a slot of the linker. Its gp is kept.
		place := place
		if type == R_PARISC_EPLT && size_of(A) == 8 {
			place.address = parisc_entry_word(object, values.P)
			if place.address == max(u64) {
				return
			}
		}
		elf_write_field(place, size_of(A), target)
	case R_PARISC_DIR64:
		elf_write_field(place, 8, target)
	case:
		elf_log_unhandled_patch("PARISC", type)
	}
}

// Whether the target is a function in Arm code of this file. An import can be both.
@(private = "file")
is_arm_function :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> bool {
	if reloc.thumb || elf_object_import(object, u32(reloc.sym)) != nil {
		return false
	}
	symbol := elf_object_symbol(object, u32(reloc.sym))
	return symbol != nil && symbol.type != nil && symbol.type == BIN_TYPE_FUNC_STR
}

@(private = "file")
patch_relocation :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc, symbol, size, base, plt, got: u64) {
	PROCEDURE :: "rz_bin_elf_patch_relocation"

	if !util.precondition(object != nil && reloc != nil) {
		return
	}
	values := Elf_Reloc_Values {
		A   = u64(reloc.addend),
		B   = base,
		G   = got_offset_of(object, reloc.sym),
		GOT = got,
		L   = plt,
		P   = reloc.vaddr,
		S   = symbol,
		Z   = size,
		O   = reloc.sparc_secondary_addend,
	}
	place := Elf_Reloc_Place {
		buffer     = object.buf_patched,
		address    = reloc.paddr if reloc.paddr != max(u64) else elf_object_v2p(object, reloc.vaddr),
		big_endian = object.big_endian,
	}
	type := u32(reloc.type)
	if patch_x86_tls(object, reloc, place) {
		return
	}
	switch machine := object.ehdr.e_machine; machine {
	case EM_386:
		elf_patch_x86_32(place, type, &values)
	case EM_X86_64:
		elf_patch_x86_64(place, type, &values)
	case EM_ARM:
		elf_patch_arm(place, type, reloc.thumb, is_arm_function(object, reloc), &values)
	case EM_AARCH64:
		elf_patch_aarch64(place, type, &values)
	case EM_RISCV:
		elf_patch_riscv(place, type, int(object.bits), &values)
	case EM_MIPS, EM_MIPS_X, EM_MIPS_RS3_LE:
		elf_patch_mips(place, type, reloc.sym != 0, &values)
	case EM_PPC64:
		elf_patch_ppc64(place, type, &values)
	case EM_SPARC, EM_SPARC32PLUS, EM_SPARCV9:
		elf_patch_sparc(place, type, size_of(A), &values)
	case EM_PARISC:
		patch_parisc(object, type, place, &values)
	case EM_ALPHA:
		elf_patch_alpha(place, type, &values)
	case EM_RX:
		elf_patch_rx(place, type, &values)
	case EM_AVR:
		elf_patch_avr(place, type, &values)
	case EM_QDSP6:
		elf_patch_hexagon(place, type, &values)
	case EM_TI_C6000:
		elf_patch_c6000(place, type, &values)
	case EM_TI_C2000:
		elf_patch_c28x(place, type, &values)
	case:
		if name := elf_unsupported_machine_name(machine); name != nil {
			log_text(.Warn, "Relocation patching for %s is not implemented.\n", name, PROCEDURE)
		} else {
			util.rz_log(PROCEDURE, #file, #line, .Info, nil, "Relocation patching for machine %d is not implemented.\n", c.int(machine))
		}
	}
}

// Changes buf_patched. The parameters after reloc are the values S, Z, B, L and GOT of the formulas.
@(export)
Elf32_rz_bin_elf_patch_relocation :: proc "c" (object: ^Elf32_Object, reloc: ^Elf_Reloc, symbol, size, base, plt, got: u64) {
	patch_relocation(object, reloc, symbol, size, base, plt, got)
}

@(export)
Elf64_rz_bin_elf_patch_relocation :: proc "c" (object: ^Elf64_Object, reloc: ^Elf_Reloc, symbol, size, base, plt, got: u64) {
	patch_relocation(object, reloc, symbol, size, base, plt, got)
}
