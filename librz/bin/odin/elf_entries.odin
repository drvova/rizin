// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The entry points of an ELF file, and the functions behind the function
// descriptors of PA-RISC.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
new_address :: proc "contextless" (object: ^Elf_Object($A, $P, $S), paddr, vaddr: u64) -> ^Bin_Addr {
	address := elf_allocate(Bin_Addr)
	if address == nil {
		return nil
	}
	address.paddr = paddr
	address.vaddr = vaddr
	address.bits = object.bits
	if object.ehdr.e_machine == EM_ARM {
		elf_fix_thumb_address(&address.paddr, &address.vaddr, &address.bits)
	}
	return address
}

// The address is the offset if this part of the file is not loaded.
@(private = "file")
new_address_of_offset :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> ^Bin_Addr {
	address := elf_offset_to_address(object, offset)
	return new_address(object, offset, address if address != max(u64) else offset)
}

elf_new_special_address :: proc "contextless" (object: ^Elf_Object($A, $P, $S), symbol: Bin_Special_Symbol) -> ^Bin_Addr {
	offset := max(u64)
	switch symbol {
	case .Entry:
		offset = elf_entry_offset(object)
	case .Main:
		offset = elf_main_offset(object)
	case .Init:
		offset = elf_dynamic_function_offset(object, DT_INIT)
	case .Fini:
		offset = elf_dynamic_function_offset(object, DT_FINI)
	}
	return new_address_of_offset(object, offset) if offset != max(u64) else nil
}

@(private = "file")
is_in_code :: proc "contextless" (object: ^Elf_Object($A, $P, $S), address: u64) -> bool {
	for &section in elf_sections_of(object) {
		if section.is_valid && section.flags & SHF_EXECINSTR != 0 && elf_contains(section.rva, section.size, address) {
			return true
		}
	}
	return false
}

// The address of the code for a function descriptor of PA-RISC with 64 bits. Returns
// other addresses unchanged.
elf_parisc64_function_address :: proc "contextless" (object: ^Elf_Object($A, $P, $S), address: u64) -> u64 {
	offset := elf_parisc64_entry_offset(object, address)
	if offset == max(u64) {
		return address
	}
	entry, ok := elf_read(object, offset, A)
	return u64(entry) if ok && is_in_code(object, u64(entry)) else address
}

// The code for a pointer in an array of constructors or destructors, max(u64) if it is
// in another file. Pointers of PA-RISC with 32 bits use bit 1 to mark descriptors.
// Libraries can fill the first word of these with the addend or a defined symbol.
@(private = "file")
parisc_function_address :: proc "contextless" (object: ^Elf_Object($A, $P, $S), pointer: u64) -> u64 {
	DESCRIPTOR_BIT :: 2

	when size_of(A) == 8 {
		return elf_parisc64_function_address(object, pointer)
	} else {
		if pointer & DESCRIPTOR_BIT == 0 {
			return pointer
		}
		descriptor := pointer &~ 3
		if object.relocs != nil {
			for &reloc in vector_elements(object.relocs, Elf_Reloc) {
				if reloc.vaddr != descriptor || reloc.type != R_PARISC_IPLT {
					continue
				}
				if reloc.sym == 0 {
					return u64(reloc.addend)
				}
				if elf_find_symbol(elf_imports_of(object), u32(reloc.sym)) == nil {
					symbol := elf_find_symbol(elf_symbols_of(object), u32(reloc.sym))
					if symbol != nil && symbol.vaddr != max(u64) {
						return u64(u32(symbol.vaddr + u64(reloc.addend)))
					}
				}
				return max(u64)
			}
		}
		offset := elf_address_to_offset(object, descriptor)
		if offset == max(u64) {
			return pointer
		}
		target, ok := elf_read(object, offset, A)
		return u64(target) if ok && target != 0 else pointer
	}
}

@(private = "file")
add_parisc_function :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	known: ^util.Integer_Set,
	address: u64,
	symbols: ^util.Pointer_Vector,
) {
	if util.rz_set_u_contains(known, address) || !is_in_code(object, address) {
		return
	}
	symbol := elf_allocate(Bin_Symbol)
	if symbol == nil {
		return
	}
	symbol^ = {
		name      = util.rz_str_newf("func.%08llx", address),
		vaddr     = address,
		paddr     = elf_address_to_offset(object, address),
		forwarder = "NONE",
		bind      = BIN_BIND_LOCAL_STR,
		type      = BIN_TYPE_FUNC_STR,
		ordinal   = u32(vector_length(symbols)),
		bits      = object.bits,
	}
	if symbol.name == nil || !append_pointer(symbols, symbol) {
		rz_bin_symbol_free(symbol)
		return
	}
	util.rz_set_u_add(known, address)
}

// Adds symbols for the local functions of PA-RISC with 32 bits which have a descriptor, because
// code may only reach them through it. The descriptors with a function and the global
// pointer are at the start of .plt. The linker writes them for programs, libraries
// have relocations without a symbol.
elf_add_parisc_functions :: proc "contextless" (object: ^Elf_Object($A, $P, $S), symbols: ^util.Pointer_Vector) {
	DESCRIPTOR_SIZE :: 2 * size_of(A)

	if object.ehdr.e_machine != EM_PARISC || size_of(A) != 4 {
		return
	}
	known := util.rz_set_u_new()
	if known == nil {
		return
	}
	defer util.rz_set_u_free(known)
	for symbol in elements(symbols, Bin_Symbol) {
		util.rz_set_u_add(known, symbol.vaddr)
	}
	if object.relocs != nil {
		for &reloc in vector_elements(object.relocs, Elf_Reloc) {
			if reloc.type == R_PARISC_IPLT && reloc.sym == 0 {
				add_parisc_function(object, known, u64(reloc.addend), symbols)
			}
		}
	}
	plt := elf_find_section(object, ".plt")
	if plt == nil || !plt.is_valid || object.elfctx == nil || object.elfctx.got_addr == max(A) {
		return
	}
	for position := u64(0); position + DESCRIPTOR_SIZE <= plt.size; position += DESCRIPTOR_SIZE {
		offset := plt.offset + position
		function, has_function := elf_read_next(object, &offset, A)
		if !has_function {
			break
		}
		global_pointer, has_global_pointer := elf_read(object, offset, A)
		if !has_global_pointer {
			break
		}
		if global_pointer == object.elfctx.got_addr {
			add_parisc_function(object, known, u64(function), symbols)
		}
	}
}

@(private = "file")
add_array :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	entries: ^util.Pointer_Vector,
	address_tag, size_tag: u64,
	type: Bin_Entry_Type,
) {
	start, has_start := elf_find_dynamic(object, address_tag)
	size, has_size := elf_find_dynamic(object, size_tag)
	if !has_start || !has_size {
		return
	}
	start_offset := elf_address_to_offset(object, start)
	if start_offset == max(u64) {
		return
	}
	is_parisc := object.ehdr.e_machine == EM_PARISC
	for position := u64(0); position < size; position += size_of(A) {
		pointer, ok := elf_read(object, start_offset + position, A)
		if !ok {
			break
		}
		if pointer == 0 {
			continue
		}
		target := parisc_function_address(object, u64(pointer)) if is_parisc else u64(pointer)
		if target == max(u64) {
			continue
		}
		entry := new_address(object, elf_address_to_offset(object, target), target)
		if entry == nil {
			break
		}
		entry.hpaddr = start_offset + position
		entry.hvaddr = start + position
		entry.type = c.int(type)
		if !append_pointer(entries, entry) {
			util.free(entry)
			break
		}
	}
}

@(private = "file")
add_program_entry :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entries: ^util.Pointer_Vector) {
	offset := elf_entry_offset(object)
	if offset == max(u64) {
		return
	}
	entry := new_address_of_offset(object, offset)
	if entry == nil {
		return
	}
	entry.hpaddr = u64(offset_of(Elf_Ehdr(A), e_entry))
	entry.hvaddr = object.baddr + entry.hpaddr
	expected := u64(object.ehdr.e_entry)
	if object.ehdr.e_machine == EM_ARM && elf_is_thumb_address(expected) {
		expected -= 1
	}
	if entry.vaddr != expected {
		elf_log_number(.Error, "Cannot determine entrypoint, using 0x%08llx.\n", entry.vaddr, "add_entry_offset")
	}
	if !append_pointer(entries, entry) {
		util.free(entry)
	}
}

// Adds the first function which initializes a library for Java.
@(private = "file")
add_java_entry :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entries: ^util.Pointer_Vector) {
	for &symbol in elf_symbols_of(object) {
		if symbol.name == nil ||
		   !util.rz_str_startswith(symbol.name, "Java") ||
		   !util.rz_str_endswith(symbol.name, "_init") {
			continue
		}
		if entry := new_address_of_offset(object, symbol.paddr); entry != nil {
			entry.type = c.int(Bin_Entry_Type.Init)
			if !append_pointer(entries, entry) {
				util.free(entry)
			}
		}
		return
	}
}

// A new vector of ^Bin_Addr.
elf_new_entries :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Pointer_Vector {
	entries := util.rz_pvector_new(util.free)
	if entries == nil {
		return nil
	}
	add_program_entry(object, entries)
	add_java_entry(object, entries)
	add_array(object, entries, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, .Preinit)
	add_array(object, entries, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, .Init)
	add_array(object, entries, DT_FINI_ARRAY, DT_FINI_ARRAYSZ, .Fini)
	return entries
}

// Used for the segments of MDT files.
@(export)
elf_addr_new_from_paddr :: proc "c" (object: ^Elf32_Object, paddr: u64) -> ^Bin_Addr {
	return new_address_of_offset(object, paddr)
}
