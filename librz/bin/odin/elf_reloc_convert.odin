// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Converts symbols, imports and relocations of ELF files to those of rz_bin.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	Elf32_rz_bin_elf_is_arm_binary_supporting_thumb :: proc(object: ^Elf32_Object) -> c.bool ---
	Elf64_rz_bin_elf_is_arm_binary_supporting_thumb :: proc(object: ^Elf64_Object) -> c.bool ---
	Elf32_rz_bin_elf_fix_arm_thumb_symbol :: proc(symbol: ^Bin_Symbol) ---
	Elf64_rz_bin_elf_fix_arm_thumb_symbol :: proc(symbol: ^Bin_Symbol) ---
}

@(private = "file")
supports_thumb :: proc{Elf32_rz_bin_elf_is_arm_binary_supporting_thumb, Elf64_rz_bin_elf_is_arm_binary_supporting_thumb}

// What the conversion does with a type.
Elf_Reloc_Action :: enum u8 {
	// The addend is kept.
	Set,
	Add,
	// Same as Add, but bit 0 of the addend is set if the target is Thumb code.
	Add_Thumb,
	// The addend is the address of a function which returns the address.
	Ifunc,
	// An offset in the block of a module, not an address.
	Tls,
	// Logs a warning.
	Unhandled,
}

// What is added to the addend.
Elf_Reloc_Offset :: enum u8 {
	None,
	Minus_Place,
	// The place without its last 2 bits, and without those above bit 31.
	Minus_Aligned_Place,
	Minus_Base,
	Minus_Got,
	Plus_Got,
}

Elf_Reloc_Description :: struct {
	number: u32,
	action: Elf_Reloc_Action,
	bits:   Bin_Reloc_Type,
	offset: Elf_Reloc_Offset,
	base:   Bin_Reloc_Base,
	name:   cstring,
}

// The entry with this number in a table ordered by number, or nil.
elf_find_number :: proc "contextless" (table: []$T, number: u32) -> ^T {
	// Most tables have no gaps at the start.
	if int(number) < len(table) && table[number].number == number {
		return &table[number]
	}
	low, high := 0, len(table)
	for low < high {
		middle := (low + high) / 2
		if table[middle].number < number {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return &table[low] if low < len(table) && table[low].number == number else nil
}

@(private = "file")
convert_symbol :: proc "contextless" (object: ^Elf_Object($A, $P, $S), elf_symbol: ^Elf_Symbol) -> ^Bin_Symbol {
	if !util.precondition(object != nil && elf_symbol != nil) {
		return nil
	}
	symbol := (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
	if symbol == nil {
		return nil
	}
	symbol.paddr = elf_symbol.paddr
	symbol.vaddr = elf_symbol.vaddr
	if util.str_is_empty(elf_symbol.name) {
		symbol.name = util.rz_str_newf("unknown_%u", elf_symbol.ordinal)
	} else {
		symbol.name = util.rz_str_dup(elf_symbol.name)
	}
	symbol.forwarder = "NONE"
	symbol.bind = elf_symbol.bind
	symbol.type = elf_symbol.type
	symbol.size = u32(elf_symbol.size)
	symbol.ordinal = elf_symbol.ordinal
	symbol.bits = object.bits
	if supports_thumb(object) {
		when size_of(A) == 8 {
			Elf64_rz_bin_elf_fix_arm_thumb_symbol(symbol)
		} else {
			Elf32_rz_bin_elf_fix_arm_thumb_symbol(symbol)
		}
	}
	return symbol
}

@(private = "file")
convert_import :: proc "contextless" (elf_symbol: ^Elf_Symbol) -> ^Bin_Import {
	if !util.precondition(elf_symbol != nil) {
		return nil
	}
	result := (^Bin_Import)(util.calloc(1, size_of(Bin_Import)))
	if result == nil {
		return nil
	}
	result.name = util.rz_str_dup(elf_symbol.name)
	result.bind = elf_symbol.bind
	result.type = elf_symbol.type
	result.ordinal = elf_symbol.ordinal
	return result
}

// Converts everything which does not depend on the type.
@(private = "file")
new_reloc :: proc "contextless" (object: ^Elf_Object($A, $P, $S), elf_reloc: ^Elf_Reloc) -> ^Bin_Reloc {
	reloc := (^Bin_Reloc)(util.calloc(1, size_of(Bin_Reloc)))
	if reloc == nil {
		return nil
	}
	reloc.addend = elf_reloc.addend
	if elf_reloc.sym != 0 {
		if symbol := elf_object_import(object, u32(elf_reloc.sym)); symbol != nil {
			reloc.import_ = convert_import(symbol)
		}
		if reloc.import_ == nil {
			if symbol := elf_object_symbol(object, u32(elf_reloc.sym)); symbol != nil {
				reloc.symbol = convert_symbol(object, symbol)
			}
		}
	}
	reloc.vaddr = elf_reloc.vaddr
	reloc.paddr = elf_reloc.paddr
	reloc.target_vaddr = elf_reloc.target_vaddr
	if elf_reloc.section != 0 {
		if section := elf_object_section(object, elf_reloc.section); section != nil {
			reloc.section_vaddr = section.rva
		}
	}
	return reloc
}

@(private = "file")
offset_of_reloc :: proc "contextless" (offset: Elf_Reloc_Offset, place, base, got: u64) -> u64 {
	switch offset {
	case .Minus_Place:
		return -place
	case .Minus_Aligned_Place:
		return -(place & 0xfffffffc)
	case .Minus_Base:
		return -base
	case .Minus_Got:
		return -got
	case .Plus_Got:
		return got
	case .None:
	}
	return 0
}

// The table of a machine, its name in messages, and the description of the types
// which are not in the table. Without the latter they are converted with a warning.
@(private = "file")
Machine :: struct {
	table:    []Elf_Reloc_Description,
	name:     cstring,
	fallback: Elf_Reloc_Description,
}

@(private = "file")
find_machine :: proc "contextless" (number: u16) -> (machine: Machine, ok: bool) {
	ok = true
	switch number {
	case EM_386:
		machine = {elf_x86_32_reloc_descriptions(), "X86_32", {}}
	case EM_X86_64:
		machine = {elf_x86_64_reloc_descriptions(), "X86_64", {}}
	case EM_ARM:
		machine = {elf_arm_reloc_descriptions(), nil, {0, .Add, .Bits_32, .Plus_Got, .Unknown, "ARM REG RELOC"}}
	case EM_AARCH64:
		machine = {elf_aarch64_reloc_descriptions(), "AArch64", {}}
	case EM_RISCV:
		machine = {elf_riscv_reloc_descriptions(), nil, {0, .Add, .Bits_64, .Plus_Got, .Unknown, "RISC-V REG RELOC"}}
	case EM_PPC:
		machine = {elf_ppc_reloc_descriptions(), "PPC", {}}
	case EM_PPC64:
		machine = {elf_ppc64_reloc_descriptions(), "PPC64", {}}
	case EM_RX:
		machine = {elf_rx_reloc_descriptions(), "RX", {}}
	case EM_ALPHA:
		machine = {elf_alpha_reloc_descriptions(), "ALPHA", {}}
	case EM_QDSP6:
		machine = {elf_hexagon_reloc_descriptions(), "Hexagon", {}}
	case EM_SPARC, EM_SPARC32PLUS, EM_SPARCV9:
		machine = {elf_sparc_reloc_descriptions(), "Sparc", {}}
	case EM_MIPS, EM_MIPS_X, EM_MIPS_RS3_LE:
		machine = {elf_mips_reloc_descriptions(), "MIPS", {}}
	case EM_IMG1:
		machine = {elf_nanomips_reloc_descriptions(), "nanoMIPS", {}}
	case EM_AVR:
		machine = {elf_avr_reloc_descriptions(), "AVR", {}}
	case EM_PARISC:
		machine = {elf_parisc_reloc_descriptions(), "PARISC", {}}
	case EM_TI_C6000:
		machine = {elf_c6000_reloc_descriptions(), "C6000", {}}
	case EM_TI_C2000:
		machine = {elf_c28x_reloc_descriptions(), nil, {0, .Unhandled, .None, .None, .Symbol, "R_C28X_UNKNOWN"}}
	case:
		ok = false
	}
	return
}

// The description of the relocation with those members which do not only depend on
// the type. The name is nil if the type is not known.
@(private = "file")
describe :: proc "contextless" (object: ^Elf_Object($A, $P, $S), elf_reloc: ^Elf_Reloc, machine: Machine) -> Elf_Reloc_Description {
	type := u32(elf_reloc.type)
	number := object.ehdr.e_machine
	is_mips := number == EM_MIPS || number == EM_MIPS_X || number == EM_MIPS_RS3_LE
	is_composed := is_mips && object.ehdr.e_ident[EI_CLASS] == ELFCLASS64
	if is_composed {
		type &= 0xff
	}
	entry := elf_find_number(machine.table, type)
	if entry == nil {
		description := machine.fallback
		description.number = type
		return description
	}
	description := entry^
	switch {
	case is_mips && type == R_MIPS_REL32:
		if elf_bits(u64(u32(elf_reloc.type)), 8, 8) == R_MIPS_64 {
			description.bits = .Bits_64
		}
		if elf_reloc.sym == 0 {
			description.base = .Base
		}
	case number == EM_PARISC && type == R_PARISC_IPLT && elf_reloc.sym == 0:
		// The slot belongs to a local function.
		description.base = .Base
	case size_of(A) == 8 && type == R_SPARC_GLOB_DAT && (number == EM_SPARC || number == EM_SPARC32PLUS || number == EM_SPARCV9):
		description.bits = .Bits_64
	}
	return description
}

@(private = "file")
convert_relocation :: proc "contextless" (object: ^Elf_Object($A, $P, $S), elf_reloc: ^Elf_Reloc, got: u64) -> ^Bin_Reloc {
	PROCEDURE :: "rz_bin_elf_convert_relocation"

	if !util.precondition(object != nil && elf_reloc != nil) {
		return nil
	}
	number := object.ehdr.e_machine
	machine, is_supported := find_machine(number)
	if !is_supported {
		if name := elf_unsupported_machine_name(number); name != nil {
			log_text(.Warn, "Relocation conversion for %s is not implemented.\n", name, PROCEDURE)
		} else {
			util.rz_log(PROCEDURE, #file, #line, .Info, nil, "Relocation conversion for machine %d is not implemented.\n", c.int(number))
		}
		return nil
	}
	if number == EM_ARM {
		elf_reloc.thumb = elf_is_thumb_function(elf_object_symbol(object, u32(elf_reloc.sym)))
	}
	description := describe(object, elf_reloc, machine)
	if description.name == nil {
		util.rz_log(
			PROCEDURE, #file, #line, .Warn, nil,
			"%s: Unsupported conversion of ELF reloc %u (0x%x)\n", machine.name, description.number, description.number,
		)
		return new_reloc(object, elf_reloc)
	}
	if description.action == .Unhandled {
		util.rz_log(PROCEDURE, #file, #line, .Warn, nil, "Unhandled conversion of ELF reloc %d (%s)\n", elf_reloc.type, description.name)
	}
	reloc := new_reloc(object, elf_reloc)
	if reloc == nil {
		return nil
	}
	reloc.type = description.bits
	reloc.print_name = description.name
	reloc.reloc_base = description.base
	reloc.is_ifunc = description.action == .Ifunc
	if description.action == .Tls {
		reloc.target_vaddr = max(u64)
	}
	addend := u64(reloc.addend)
	if description.action == .Add_Thumb {
		addend |= u64(elf_reloc.thumb)
	}
	reloc.addend = i64(addend + offset_of_reloc(description.offset, elf_reloc.vaddr, object.baddr, got))
	return reloc
}

@(export)
Elf32_rz_bin_elf_convert_symbol :: proc "c" (object: ^Elf32_Object, symbol: ^Elf_Symbol) -> ^Bin_Symbol {
	return convert_symbol(object, symbol)
}

@(export)
Elf64_rz_bin_elf_convert_symbol :: proc "c" (object: ^Elf64_Object, symbol: ^Elf_Symbol) -> ^Bin_Symbol {
	return convert_symbol(object, symbol)
}

@(export)
Elf32_rz_bin_elf_convert_import :: proc "c" (symbol: ^Elf_Symbol) -> ^Bin_Import {
	return convert_import(symbol)
}

@(export)
Elf64_rz_bin_elf_convert_import :: proc "c" (symbol: ^Elf_Symbol) -> ^Bin_Import {
	return convert_import(symbol)
}

// Returns nil if the machine is not supported.
@(export)
Elf32_rz_bin_elf_convert_relocation :: proc "c" (object: ^Elf32_Object, reloc: ^Elf_Reloc, got: u64) -> ^Bin_Reloc {
	return convert_relocation(object, reloc, got)
}

@(export)
Elf64_rz_bin_elf_convert_relocation :: proc "c" (object: ^Elf64_Object, reloc: ^Elf_Reloc, got: u64) -> ^Bin_Reloc {
	return convert_relocation(object, reloc, got)
}
