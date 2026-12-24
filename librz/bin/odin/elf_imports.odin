// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the addresses of the stubs which call the imports of an ELF file.
package rz_bin

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	Elf32_rz_bin_elf_get_num_relocs_dynamic_plt :: proc(object: ^Elf32_Object) -> u64 ---
	Elf64_rz_bin_elf_get_num_relocs_dynamic_plt :: proc(object: ^Elf64_Object) -> u64 ---
}

@(private = "file")
count_plt_relocs :: proc{Elf32_rz_bin_elf_get_num_relocs_dynamic_plt, Elf64_rz_bin_elf_get_num_relocs_dynamic_plt}

// The index of the relocated entry in the GOT, whose first entries are reserved.
@(private = "file")
got_index :: #force_inline proc "contextless" (reloc: ^Elf_Reloc, got: $A, reserved: u64) -> u64 {
	return (reloc.vaddr - u64(got) - reserved * size_of(A)) / size_of(A)
}

// The number in the relocated entry of the GOT. Before the import is resolved, it
// is an address in the PLT. Not ok if it is 0 or max(u64).
@(private = "file")
read_got_entry :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> (address: u64, ok: bool) {
	if reloc.paddr == max(u64) {
		return
	}
	value := elf_read(object, reloc.paddr, A) or_return
	return u64(value), value != 0 && u64(value) != max(u64)
}

// The number in the entry of the GOT and its index, for a file with DT_PLTGOT.
@(private = "file")
locate_got_entry :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	reloc: ^Elf_Reloc,
	reserved: u64,
) -> (
	plt, index: u64,
	ok: bool,
) {
	if object.elfctx.got_addr == max(A) {
		return
	}
	plt = read_got_entry(object, reloc) or_return
	return plt, got_index(reloc, object.elfctx.got_addr, reserved), true
}

@(private = "file")
report_unhandled :: proc "contextless" (format: cstring, type: i32, procedure: cstring) -> u64 {
	util.rz_log(procedure, #file, #line, .Warn, nil, format, type)
	return max(u64)
}

@(private = "file")
locate_arm :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	plt, index, ok := locate_got_entry(object, reloc, 3)
	if !ok {
		return max(u64)
	}
	switch reloc.type {
	case R_ARM_JUMP_SLOT:
		address := plt + index * 12 + 20
		return address - 1 if elf_is_thumb_address(address) else address
	case R_ARM_GLOB_DAT, R_ARM_ABS32, R_ARM_REL32, R_ARM_COPY:
		return reloc.vaddr
	}
	return report_unhandled("ARM: Unhandled ELF relocation for import %d\n", reloc.type, "get_import_addr_arm")
}

@(private = "file")
locate_aarch64 :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	plt, index, ok := locate_got_entry(object, reloc, 3)
	if !ok {
		return max(u64)
	}
	switch reloc.type {
	case R_ARM_JUMP_SLOT:
		// AArch64 supports the relocations of ARM.
		address := plt + index * 12 + 20
		return address - 1 if elf_is_thumb_address(address) else address
	case R_AARCH64_IRELATIVE:
		address := plt + index * 16 + 32
		return address + u64(reloc.addend) if u64(reloc.addend) > plt else address
	case R_AARCH64_JUMP_SLOT:
		return plt + index * 16 + 32
	}
	return report_unhandled("AArch64: Unhandled ELF relocation for import %d\n", reloc.type, "get_import_addr_aarch64")
}

@(private = "file")
locate_alpha :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	if reloc.type != R_ALPHA_JMP_SLOT {
		return report_unhandled("Alpha: Unhandled ELF relocation for import %d\n", reloc.type, "get_import_addr_alpha")
	}
	plt, index, ok := locate_got_entry(object, reloc, 3)
	return plt + index * 16 + 32 if ok else max(u64)
}

@(private = "file")
locate_hexagon :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	plt, index, ok := locate_got_entry(object, reloc, 3)
	if !ok {
		return max(u64)
	}
	if reloc.type != R_HEX_JMP_SLOT {
		return report_unhandled("Hexagon: Unhandled ELF relocation for import %d\n", reloc.type, "get_import_addr_hexagon")
	}
	return plt + index * 16 + 32
}

// Entries of 16 bytes follow a header of 32 bytes in the PLT of RISC-V and LoongArch.
@(private = "file")
locate_riscv :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	plt, index, ok := locate_got_entry(object, reloc, 2)
	return plt + index * 16 + 32 if ok else max(u64)
}

@(private = "file")
locate_sparc :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	if reloc.type != R_SPARC_JMP_SLOT {
		return report_unhandled("SPARC: Unhandled ELF relocation for import %d\n", reloc.type, "get_import_addr_sparc")
	}
	plt, ok := read_got_entry(object, reloc)
	return plt - 6 if ok else max(u64)
}

@(private = "file")
locate_mips :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	LUI_T7 :: "\x3c\x0f\x00"

	elf := object.elfctx
	if elf.mips_got_addr == max(A) || elf.jmprel == max(A) || elf.pltrelsz == max(A) {
		return max(u64)
	}
	// The PLT follows the relocations.
	plt := u64(elf.jmprel + elf.pltrelsz)
	code: [1024]u8
	if !elf_read_bytes(object, elf_address_to_offset(object, plt), code[:]) {
		return max(u64)
	}
	// The first instruction of an entry. This only finds the one in big endian.
	needle := LUI_T7
	entry := util.rz_mem_mem_aligned(raw_data(code[:]), len(code), raw_data(needle), len(LUI_T7), 4)
	header_size := u64(uintptr(entry) - uintptr(raw_data(code[:]))) if entry != nil else 0x28
	return plt + header_size + got_index(reloc, elf.mips_got_addr, 2) * 16
}

@(private = "file")
locate_ppc :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	got := object.elfctx.got_addr
	if got == max(A) {
		return max(u64)
	}
	offset := elf_address_to_offset(object, u64(got))
	if offset == max(u64) {
		return max(u64)
	}
	glink, ok := elf_read(object, offset, u32)
	if !ok {
		return max(u64)
	}
	count := count_plt_relocs(object)
	index := got_index(reloc, got, 0)
	if object.big_endian {
		return u64(glink) - count * 16 + index * 16
	}
	return u64(glink) - (count * 12 + 20) + index * 8
}

// With full RELRO the GOT does not point to the PLT. This finds the entry of .plt.got
// which jumps to the address in the relocated entry of the GOT:
//     ff253a152000    jmp qword [rip + 0x20153a]
//     6690            nop
@(private = "file")
locate_x86_plt_got :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	OPCODE_SIZE :: 2
	JUMP_SIZE :: 6
	ENTRY_SIZE :: 8

	elf := object.elfctx
	if elf.got_addr == max(A) || elf_address_to_offset(object, u64(elf.got_addr)) == max(u64) {
		return max(u64)
	}
	section := elf.plt_got
	if section == nil || elf_relro(object) == ELF_NO_RELRO {
		return max(u64)
	}
	for entry := section.offset; entry + JUMP_SIZE < section.offset + section.size; entry += ENTRY_SIZE {
		operand, ok := elf_read(object, entry + OPCODE_SIZE, u32)
		if !ok {
			break
		}
		distance := elf_address_to_offset(object, u64(operand))
		if distance == max(u64) {
			distance = u64(operand)
		}
		if entry + JUMP_SIZE + distance == reloc.vaddr || u64(operand) == reloc.vaddr {
			return entry
		}
	}
	return max(u64)
}

@(private = "file")
locate_x86 :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	ENTRY_SIZE :: 16
	JUMP_SIZE :: 6

	plt, ok := read_got_entry(object, reloc)
	if !ok {
		return locate_x86_plt_got(object, reloc)
	}
	if section := object.elfctx.plt_sec; section != nil {
		got := object.elfctx.got_addr
		return section.rva + got_index(reloc, got, 3) * ENTRY_SIZE if got != max(A) else max(u64)
	}
	// The address of the instruction after the first jump.
	return plt - JUMP_SIZE
}

// The address of the stub which uses the relocation, or max(u64).
@(private = "file")
locate_stub :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc) -> u64 {
	switch object.ehdr.e_machine {
	case EM_ARM:
		return locate_arm(object, reloc)
	case EM_AARCH64:
		return locate_aarch64(object, reloc)
	case EM_ALPHA:
		return locate_alpha(object, reloc)
	case EM_MIPS, EM_MIPS_RS3_LE, EM_MIPS_X, EM_IMG1:
		return locate_mips(object, reloc)
	case EM_PARISC:
		return elf_locate_parisc_stub(object, reloc)
	case EM_RISCV, EM_LOONGARCH:
		return locate_riscv(object, reloc)
	case EM_SPARC, EM_SPARCV9, EM_SPARC32PLUS:
		return locate_sparc(object, reloc)
	case EM_PPC, EM_PPC64:
		return locate_ppc(object, reloc)
	case EM_386, EM_X86_64:
		return locate_x86(object, reloc)
	case EM_QDSP6:
		return locate_hexagon(object, reloc)
	}
	util.rz_log(
		"get_import_addr_aux",
		#file,
		#line,
		.Warn,
		nil,
		"Unsupported relocs type %llu for arch %d\n",
		u64(reloc.type),
		i32(object.ehdr.e_machine),
	)
	return max(u64)
}

// The relocations of each symbol in the order of the file.
@(private = "file")
Reloc_Index :: struct {
	relocs: []Elf_Reloc,
	// Index of the first relocation + 1 by symbol, or 0.
	first:  []u32,
	// Index of the next relocation of the same symbol + 1, or 0.
	next:   []u32,
}

@(private = "file")
init_index :: proc "contextless" (index: ^Reloc_Index, relocs: []Elf_Reloc, symbol_count: int) -> bool {
	first := ([^]u32)(util.calloc(uint(symbol_count), size_of(u32)))
	next := ([^]u32)(util.malloc(uint(len(relocs)) * size_of(u32)))
	if first == nil || next == nil {
		util.free(first)
		util.free(next)
		return false
	}
	index^ = {relocs, first[:symbol_count], next[:len(relocs)]}
	#reverse for &reloc, i in relocs {
		if reloc.sym < u64(symbol_count) {
			index.next[i] = index.first[reloc.sym]
			index.first[reloc.sym] = u32(i) + 1
		}
	}
	return true
}

@(private = "file")
free_index :: proc "contextless" (index: ^Reloc_Index) {
	util.free(raw_data(index.first))
	util.free(raw_data(index.next))
}

@(private = "file")
locate_import :: proc "contextless" (object: ^Elf_Object($A, $P, $S), index: ^Reloc_Index, ordinal: u32) -> u64 {
	if len(index.first) == 0 {
		return max(u64)
	}
	for i := index.first[ordinal]; i != 0; i = index.next[i - 1] {
		if address := locate_stub(object, &index.relocs[i - 1]); address != max(u64) {
			return address
		}
	}
	return max(u64)
}

// Sets the addresses of the imports which have none to the ones of their stubs.
elf_locate_imports :: proc "contextless" (object: ^Elf_Object($A, $P, $S), imports: []Elf_Symbol) {
	index: Reloc_Index
	if object.dt_dynamic != nil && object.relocs != nil && object.relocs.len != 0 {
		highest := u32(0)
		for &symbol in imports {
			highest = max(highest, symbol.ordinal)
		}
		if !init_index(&index, vector_elements(object.relocs, Elf_Reloc), int(highest) + 1) {
			return
		}
	}
	defer free_index(&index)
	for &symbol in imports {
		has_address := symbol.vaddr != 0 && symbol.vaddr != max(u64)
		// An import of HP-UX can have the address of a descriptor in the data.
		has_descriptor := size_of(A) == 8 && object.ehdr.e_machine == EM_PARISC && symbol.type == BIN_TYPE_FUNC_STR
		if has_address && !has_descriptor {
			continue
		}
		address := locate_import(object, &index, symbol.ordinal)
		if address != max(u64) {
			symbol.vaddr = address
			symbol.size = 12 if has_descriptor else 16
			symbol.paddr = elf_address_to_offset(object, address)
		} else if !has_address {
			symbol.vaddr = max(u64)
		}
	}
}
