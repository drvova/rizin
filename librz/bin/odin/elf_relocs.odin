// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads the relocations of an ELF file.
package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The functions of the object for both classes.
// A table of relocations in the file.
@(private = "file")
Reloc_Table :: struct {
	offset:     u64,
	size:       u64,
	entry_size: u64,
	// DT_REL or DT_RELA.
	mode:       u64,
}

// The relocations of the object, none if there are no relocations.
elf_relocs_of :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> []Elf_Reloc {
	return vector_elements(object.relocs, Elf_Reloc) if object.relocs != nil else nil
}

// Whether the symbol is a function in Thumb code.
elf_is_thumb_function :: proc "contextless" (symbol: ^Elf_Symbol) -> bool {
	return symbol != nil && symbol.type != nil && symbol.type == BIN_TYPE_FUNC_STR && symbol.vaddr & 1 != 0
}

@(private = "file")
entry_size_of :: proc "contextless" ($A: typeid, mode: u64) -> u64 {
	return size_of(Elf_Rel(A)) + (size_of(A) if mode != DT_REL else 0)
}

@(private = "file")
read_entry :: proc "contextless" (object: ^Elf_Object($A, $P, $S), table: ^Reloc_Table, start: u64) -> (reloc: Elf_Reloc, ok: bool) {
	Addend :: i64 when size_of(A) == 8 else i32

	offset := start
	addend: Addend
	has_addend := true
	place, has_place := elf_read_next(object, &offset, A)
	raw_info, has_info := elf_read_next(object, &offset, A)
	if table.mode != DT_REL {
		addend, has_addend = elf_read_next(object, &offset, Addend)
	}
	if !has_place || !has_info || !has_addend {
		util.rz_log("read_reloc_entry", #file, #line, .Warn, nil, "Failed to read reloc at 0x%llx.\n", start)
		return
	}
	info := u64(raw_info)
	header := &object.ehdr
	if header.e_machine == EM_MIPS && header.e_ident[EI_CLASS] == ELFCLASS64 && header.e_ident[EI_DATA] != ELFDATA2MSB {
		// The index of the symbol has 32 bits in little endian, the type and the other fields follow as bytes.
		info = info << 32 | u64(intrinsics.byte_swap(u32(info >> 32)))
	}
	reloc.mode = table.mode
	reloc.offset = u64(place) * u64(elf_address_scale(object))
	when size_of(A) == 8 {
		reloc.sym = info >> 32
		// SPARC V9 has the secondary addend in the upper 24 bits of the type.
		reloc.type = c.int(u32(info) & 0xff if header.e_machine == EM_SPARCV9 else u32(info))
	} else {
		info = u64(u32(info))
		reloc.sym = info >> 8
		reloc.type = c.int(info & 0xff)
	}
	reloc.addend = i64(addend)
	reloc.info = info
	reloc.sparc_secondary_addend = info << 32 >> 40
	reloc.thumb = header.e_machine == EM_ARM && elf_is_thumb_function(elf_find_symbol(elf_symbols_of(object), u32(reloc.sym)))
	return reloc, true
}

// Sets the addresses of the place which is relocated. section is the one with the
// table, or nil if the table was found with the dynamic section.
@(private = "file")
locate :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc, section: ^Elf_Section) {
	if section != nil && elf_is_relocatable(object) {
		if target := elf_section_at(object, u16(section.info)); target != nil {
			reloc.paddr = target.offset + reloc.offset
			reloc.vaddr = elf_offset_to_address(object, reloc.paddr)
			reloc.section = u16(section.info)
		} else {
			reloc.paddr = max(u64)
			reloc.vaddr = reloc.offset
		}
		return
	}
	reloc.paddr = elf_address_to_offset(object, reloc.offset)
	if reloc.paddr == max(u64) {
		reloc.paddr = reloc.offset
	}
	reloc.vaddr = reloc.offset
}

// Adds the entries of the table whose offsets are not in seen yet.
@(private = "file")
read_table :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	section: ^Elf_Section,
	table: Reloc_Table,
	relocs: ^util.Vector,
	seen: ^util.HtUU,
) -> bool {
	table := table
	if table.entry_size == 0 {
		return false
	}
	for position := u64(0); position < table.size; position += table.entry_size {
		offset := table.offset + position
		found: c.bool
		util.ht_uu_find(seen, offset, &found)
		if found {
			continue
		}
		if !util.ht_uu_insert(seen, offset, offset) {
			return false
		}
		reloc := read_entry(object, &table, offset) or_return
		locate(object, &reloc, section)
		if util.rz_vector_push(relocs, &reloc) == nil {
			return false
		}
	}
	return true
}

// Reads the table whose address and size are in the dynamic section, if it has them.
@(private = "file")
read_dynamic_table :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	address_key, size_key, entry_size, mode: u64,
	relocs: ^util.Vector,
	seen: ^util.HtUU,
) -> bool {
	address, has_address := elf_find_dynamic(object, address_key)
	size, has_size := elf_find_dynamic(object, size_key)
	if !has_address || !has_size {
		return true
	}
	offset := elf_address_to_offset(object, address)
	return offset != max(u64) && read_table(object, nil, {offset, size, entry_size, mode}, relocs, seen)
}

@(private = "file")
read_dynamic_tables :: proc "contextless" (object: ^Elf_Object($A, $P, $S), relocs: ^util.Vector, seen: ^util.HtUU) -> bool {
	if object.dt_dynamic == nil {
		return true
	}
	if value, ok := elf_find_dynamic(object, DT_PLTREL); ok {
		read_dynamic_table(object, DT_JMPREL, DT_PLTRELSZ, entry_size_of(A, value), value, relocs, seen) or_return
	}
	if value, ok := elf_find_dynamic(object, DT_RELENT); ok {
		if value == 0 {
			return false
		}
		read_dynamic_table(object, DT_REL, DT_RELSZ, value, DT_REL, relocs, seen) or_return
	}
	if value, ok := elf_find_dynamic(object, DT_RELAENT); ok {
		if value == 0 {
			return false
		}
		read_dynamic_table(object, DT_RELA, DT_RELASZ, value, DT_RELA, relocs, seen) or_return
	}
	return true
}

@(private = "file")
read_section_tables :: proc "contextless" (object: ^Elf_Object($A, $P, $S), relocs: ^util.Vector, seen: ^util.HtUU) -> bool {
	for &section in elf_sections_of(object) {
		if !section.is_valid || section.type != SHT_REL && section.type != SHT_RELA {
			continue
		}
		mode := u64(DT_REL if section.type == SHT_REL else DT_RELA)
		read_table(object, &section, {section.offset, section.size, entry_size_of(A, mode), mode}, relocs, seen) or_return
	}
	return true
}

// Returns a vector of Elf_Reloc, or nil if there are none or a table can't be read.
elf_read_relocs :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Vector {
	seen := util.ht_uu_new()
	if seen == nil {
		return nil
	}
	defer util.ht_uu_free(seen)
	relocs := util.rz_vector_new(size_of(Elf_Reloc), nil, nil)
	if relocs == nil {
		return nil
	}
	if !read_dynamic_tables(object, relocs, seen) || !read_section_tables(object, relocs, seen) || relocs.len == 0 {
		util.rz_vector_free(relocs)
		return nil
	}
	return relocs
}

// The number of relocations of the PLT according to the dynamic section.
elf_count_plt_relocs :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	mode, has_mode := elf_find_dynamic(object, DT_PLTREL)
	size, has_size := elf_find_dynamic(object, DT_PLTRELSZ)
	if !has_mode || !has_size {
		return 0
	}
	return size / entry_size_of(A, mode)
}

@(export)
Elf32_rz_bin_elf_has_relocs :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && len(elf_relocs_of(object)) > 0
}
