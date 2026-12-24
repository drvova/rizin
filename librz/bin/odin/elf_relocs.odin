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

@(private = "file", default_calling_convention = "c")
foreign _ {
	Elf32_rz_bin_elf_get_section :: proc(object: ^Elf32_Object, index: u16) -> ^Elf_Section ---
	Elf64_rz_bin_elf_get_section :: proc(object: ^Elf64_Object, index: u16) -> ^Elf_Section ---
	Elf32_rz_bin_elf_get_symbol :: proc(object: ^Elf32_Object, ordinal: u32) -> ^Elf_Symbol ---
	Elf64_rz_bin_elf_get_symbol :: proc(object: ^Elf64_Object, ordinal: u32) -> ^Elf_Symbol ---
	Elf32_rz_bin_elf_get_import :: proc(object: ^Elf32_Object, ordinal: u32) -> ^Elf_Symbol ---
	Elf64_rz_bin_elf_get_import :: proc(object: ^Elf64_Object, ordinal: u32) -> ^Elf_Symbol ---
	Elf32_rz_bin_elf_p2v :: proc(object: ^Elf32_Object, paddr: u64) -> u64 ---
	Elf64_rz_bin_elf_p2v :: proc(object: ^Elf64_Object, paddr: u64) -> u64 ---
	Elf32_rz_bin_elf_v2p :: proc(object: ^Elf32_Object, vaddr: u64) -> u64 ---
	Elf64_rz_bin_elf_v2p :: proc(object: ^Elf64_Object, vaddr: u64) -> u64 ---
	Elf32_rz_bin_elf_is_relocatable :: proc(object: ^Elf32_Object) -> c.bool ---
	Elf64_rz_bin_elf_is_relocatable :: proc(object: ^Elf64_Object) -> c.bool ---
	Elf32_rz_bin_elf_addr_scale :: proc(object: ^Elf32_Object) -> u32 ---
	Elf64_rz_bin_elf_addr_scale :: proc(object: ^Elf64_Object) -> u32 ---
	Elf32_rz_bin_elf_has_sections :: proc(object: ^Elf32_Object) -> c.bool ---
	Elf64_rz_bin_elf_has_sections :: proc(object: ^Elf64_Object) -> c.bool ---
	Elf32_rz_bin_elf_has_dt_dynamic :: proc(object: ^Elf32_Object) -> c.bool ---
	Elf64_rz_bin_elf_has_dt_dynamic :: proc(object: ^Elf64_Object) -> c.bool ---
	Elf32_rz_bin_elf_get_dt_info :: proc(object: ^Elf32_Object, key: u64, info: ^u64) -> c.bool ---
	Elf64_rz_bin_elf_get_dt_info :: proc(object: ^Elf64_Object, key: u64, info: ^u64) -> c.bool ---
	Elf32_rz_bin_elf_read_addr :: proc(object: ^Elf32_Object, offset: ^u64, result: ^u32) -> c.bool ---
	Elf64_rz_bin_elf_read_addr :: proc(object: ^Elf64_Object, offset: ^u64, result: ^u64) -> c.bool ---
	Elf32_rz_bin_elf_read_word_xword :: proc(object: ^Elf32_Object, offset: ^u64, result: ^u32) -> c.bool ---
	Elf64_rz_bin_elf_read_word_xword :: proc(object: ^Elf64_Object, offset: ^u64, result: ^u64) -> c.bool ---
	Elf32_rz_bin_elf_read_sword_sxword :: proc(object: ^Elf32_Object, offset: ^u64, result: ^i32) -> c.bool ---
	Elf64_rz_bin_elf_read_sword_sxword :: proc(object: ^Elf64_Object, offset: ^u64, result: ^i64) -> c.bool ---
}

// The functions of the object for both classes.
elf_object_section :: proc{Elf32_rz_bin_elf_get_section, Elf64_rz_bin_elf_get_section}
elf_object_symbol :: proc{Elf32_rz_bin_elf_get_symbol, Elf64_rz_bin_elf_get_symbol}
elf_object_import :: proc{Elf32_rz_bin_elf_get_import, Elf64_rz_bin_elf_get_import}
elf_object_v2p :: proc{Elf32_rz_bin_elf_v2p, Elf64_rz_bin_elf_v2p}
@(private = "file")
object_p2v :: proc{Elf32_rz_bin_elf_p2v, Elf64_rz_bin_elf_p2v}
@(private = "file")
is_relocatable :: proc{Elf32_rz_bin_elf_is_relocatable, Elf64_rz_bin_elf_is_relocatable}
@(private = "file")
address_scale :: proc{Elf32_rz_bin_elf_addr_scale, Elf64_rz_bin_elf_addr_scale}
@(private = "file")
has_sections :: proc{Elf32_rz_bin_elf_has_sections, Elf64_rz_bin_elf_has_sections}
@(private = "file")
has_dynamic :: proc{Elf32_rz_bin_elf_has_dt_dynamic, Elf64_rz_bin_elf_has_dt_dynamic}
@(private = "file")
get_dynamic :: proc{Elf32_rz_bin_elf_get_dt_info, Elf64_rz_bin_elf_get_dt_info}
@(private = "file")
read_address :: proc{Elf32_rz_bin_elf_read_addr, Elf64_rz_bin_elf_read_addr}
@(private = "file")
read_info :: proc{Elf32_rz_bin_elf_read_word_xword, Elf64_rz_bin_elf_read_word_xword}
@(private = "file")
read_addend :: proc{Elf32_rz_bin_elf_read_sword_sxword, Elf64_rz_bin_elf_read_sword_sxword}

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
	place, raw_info: A
	addend: Addend
	if !read_address(object, &offset, &place) ||
	   !read_info(object, &offset, &raw_info) ||
	   table.mode != DT_REL && !read_addend(object, &offset, &addend) {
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
	reloc.offset = u64(place) * u64(address_scale(object))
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
	reloc.thumb = header.e_machine == EM_ARM && elf_is_thumb_function(elf_object_symbol(object, u32(reloc.sym)))
	return reloc, true
}

// Sets the addresses of the place which is relocated. section is the one with the
// table, or nil if the table was found with the dynamic section.
@(private = "file")
locate :: proc "contextless" (object: ^Elf_Object($A, $P, $S), reloc: ^Elf_Reloc, section: ^Elf_Section) {
	if section != nil && is_relocatable(object) {
		if target := elf_object_section(object, u16(section.info)); target != nil {
			reloc.paddr = target.offset + reloc.offset
			reloc.vaddr = object_p2v(object, reloc.paddr)
			reloc.section = u16(section.info)
		} else {
			reloc.paddr = max(u64)
			reloc.vaddr = reloc.offset
		}
		return
	}
	reloc.paddr = elf_object_v2p(object, reloc.offset)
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
	address, size: u64
	if !get_dynamic(object, address_key, &address) || !get_dynamic(object, size_key, &size) {
		return true
	}
	offset := elf_object_v2p(object, address)
	return offset != max(u64) && read_table(object, nil, {offset, size, entry_size, mode}, relocs, seen)
}

@(private = "file")
read_dynamic_tables :: proc "contextless" (object: ^Elf_Object($A, $P, $S), relocs: ^util.Vector, seen: ^util.HtUU) -> bool {
	if !has_dynamic(object) {
		return true
	}
	value: u64
	if get_dynamic(object, DT_PLTREL, &value) {
		read_dynamic_table(object, DT_JMPREL, DT_PLTRELSZ, entry_size_of(A, value), value, relocs, seen) or_return
	}
	if get_dynamic(object, DT_RELENT, &value) {
		if value == 0 {
			return false
		}
		read_dynamic_table(object, DT_REL, DT_RELSZ, value, DT_REL, relocs, seen) or_return
	}
	if get_dynamic(object, DT_RELAENT, &value) {
		if value == 0 {
			return false
		}
		read_dynamic_table(object, DT_RELA, DT_RELASZ, value, DT_RELA, relocs, seen) or_return
	}
	return true
}

@(private = "file")
read_section_tables :: proc "contextless" (object: ^Elf_Object($A, $P, $S), relocs: ^util.Vector, seen: ^util.HtUU) -> bool {
	if !has_sections(object) {
		return true
	}
	for &section in vector_elements(object.sections, Elf_Section) {
		if !section.is_valid || section.type != SHT_REL && section.type != SHT_RELA {
			continue
		}
		mode := u64(DT_REL if section.type == SHT_REL else DT_RELA)
		read_table(object, &section, {section.offset, section.size, entry_size_of(A, mode), mode}, relocs, seen) or_return
	}
	return true
}

@(private = "file")
relocs_new :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Vector {
	if !util.precondition(object != nil) {
		return nil
	}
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
@(private = "file")
count_plt_relocs :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	mode, size: u64
	if !util.precondition(object != nil) || !get_dynamic(object, DT_PLTREL, &mode) || !get_dynamic(object, DT_PLTRELSZ, &size) {
		return 0
	}
	return size / entry_size_of(A, mode)
}

// Returns a vector of Elf_Reloc, or nil if there are none or a table can't be read.
@(export)
Elf32_rz_bin_elf_relocs_new :: proc "c" (object: ^Elf32_Object) -> ^util.Vector {
	return relocs_new(object)
}

@(export)
Elf64_rz_bin_elf_relocs_new :: proc "c" (object: ^Elf64_Object) -> ^util.Vector {
	return relocs_new(object)
}

@(export)
Elf32_rz_bin_elf_has_relocs :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && len(elf_relocs_of(object)) > 0
}

@(export)
Elf64_rz_bin_elf_has_relocs :: proc "c" (object: ^Elf64_Object) -> c.bool {
	return util.precondition(object != nil) && len(elf_relocs_of(object)) > 0
}

@(export)
Elf32_rz_bin_elf_get_relocs_count :: proc "c" (object: ^Elf32_Object) -> c.size_t {
	return len(elf_relocs_of(object)) if util.precondition(object != nil) else 0
}

@(export)
Elf64_rz_bin_elf_get_relocs_count :: proc "c" (object: ^Elf64_Object) -> c.size_t {
	return len(elf_relocs_of(object)) if util.precondition(object != nil) else 0
}

@(export)
Elf32_rz_bin_elf_get_num_relocs_dynamic_plt :: proc "c" (object: ^Elf32_Object) -> u64 {
	return count_plt_relocs(object)
}

@(export)
Elf64_rz_bin_elf_get_num_relocs_dynamic_plt :: proc "c" (object: ^Elf64_Object) -> u64 {
	return count_plt_relocs(object)
}
