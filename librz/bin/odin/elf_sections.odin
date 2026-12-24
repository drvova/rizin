// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The section header of an ELF file.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
Number_Name :: struct {
	number: u64,
	name:   cstring,
}

@(rodata, private = "file")
TYPE_NAMES := [?]Number_Name {
	{SHT_NULL, "NULL"},
	{SHT_PROGBITS, "PROGBITS"},
	{SHT_SYMTAB, "SYMTAB"},
	{SHT_STRTAB, "STRTAB"},
	{SHT_RELA, "RELA"},
	{SHT_HASH, "HASH"},
	{SHT_DYNAMIC, "DYNAMIC"},
	{SHT_NOTE, "NOTE"},
	{SHT_NOBITS, "NOBITS"},
	{SHT_REL, "REL"},
	{SHT_SHLIB, "SHLIB"},
	{SHT_DYNSYM, "DYNSYM"},
	{SHT_INIT_ARRAY, "INIT_ARRAY"},
	{SHT_FINI_ARRAY, "FINI_ARRAY"},
	{SHT_PREINIT_ARRAY, "PREINIT_ARRAY"},
	{SHT_GROUP, "GROUP"},
	{SHT_SYMTAB_SHNDX, "SYMTAB_SHNDX"},
	{SHT_NUM, "NUM"},
	{SHT_LOOS, "LOOS"},
	{SHT_GNU_ATTRIBUTES, "GNU_ATTRIBUTES"},
	{SHT_GNU_HASH, "GNU_HASH"},
	{SHT_GNU_LIBLIST, "GNU_LIBLIST"},
	{SHT_CHECKSUM, "CHECKSUM"},
	{SHT_SUNW_move, "MOVE"},
	{SHT_SUNW_COMDAT, "COMDAT"},
	{SHT_SUNW_syminfo, "SYMINFO"},
	{SHT_GNU_verdef, "VERDEF"},
	{SHT_GNU_verneed, "VERNEED"},
	{SHT_GNU_versym, "VERSYM"},
	{ELF_SECTION_TYPE_PLT, "PLT"},
}

@(rodata, private = "file")
FLAG_NAMES := [?]Number_Name {
	{SHF_WRITE, "write"},
	{SHF_ALLOC, "alloc"},
	{SHF_EXECINSTR, "execute"},
	{SHF_MERGE, "merge"},
	{SHF_STRINGS, "strings"},
	{SHF_INFO_LINK, "info"},
	{SHF_LINK_ORDER, "link_order"},
	{SHF_OS_NONCONFORMING, "extra_os_processing_reqd"},
	{SHF_GROUP, "group"},
	{SHF_TLS, "TLS"},
	{SHF_EXCLUDE, "exclude"},
	{SHF_COMPRESSED, "compressed"},
}

// The sections of the object, none if there is no section header.
elf_sections_of :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> []Elf_Section {
	return vector_elements(object.sections, Elf_Section) if object.sections != nil else nil
}

elf_section_at :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S), index: u16) -> ^Elf_Section {
	sections := elf_sections_of(object)
	return &sections[index] if int(index) < len(sections) else nil
}

// The first valid section with this name, or nil.
elf_find_section :: proc "contextless" (object: ^Elf_Object($A, $P, $S), name: cstring) -> ^Elf_Section {
	for &section in elf_sections_of(object) {
		if section.is_valid && section.name != nil && util.strcmp(section.name, name) == 0 {
			return &section
		}
	}
	return nil
}

// A new string.
elf_section_type_text :: proc "c" (type: u64) -> cstring {
	for &entry in TYPE_NAMES {
		if entry.number == type {
			return cstring(util.rz_str_dup(entry.name))
		}
	}
	switch type {
	case SHT_LOPROC ..= SHT_HIPROC:
		return util.rz_str_newf("LOPROC+0x%08llx", type - SHT_LOPROC)
	case SHT_LOUSER ..= SHT_HIUSER:
		return util.rz_str_newf("LOUSER+0x%08llx", type - SHT_LOUSER)
	}
	return util.rz_str_newf("0x%llx", type)
}

// A new list of borrowed strings.
elf_section_flag_names :: proc "c" (flags: u64) -> ^util.List {
	names := util.rz_list_new()
	if names == nil {
		return nil
	}
	for &entry in FLAG_NAMES {
		if flags & entry.number != 0 && util.rz_list_append(names, rawptr(entry.name)) == nil {
			util.rz_list_free(names)
			return nil
		}
	}
	return names
}

@(private = "file")
read_entry :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> (entry: Elf_Shdr(A), ok: bool) {
	storage: [size_of(Elf_Shdr(A))]u8
	record := elf_read_record(object, offset, storage[:]) or_return
	entry.sh_name = elf_next(&record, u32)
	entry.sh_type = elf_next(&record, u32)
	entry.sh_flags = elf_next(&record, A)
	entry.sh_addr = elf_next(&record, A)
	entry.sh_offset = elf_next(&record, A)
	entry.sh_size = elf_next(&record, A)
	entry.sh_link = elf_next(&record, u32)
	entry.sh_info = elf_next(&record, u32)
	entry.sh_addralign = elf_next(&record, A)
	entry.sh_entsize = elf_next(&record, A)
	return entry, true
}

// Reads the entries of the section header, elements are of type Elf_Shdr(A).
elf_read_section_header :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Vector {
	PROCEDURE :: "rz_bin_elf_sections_new"

	count := object.ehdr.e_shnum
	if count == 0 {
		elf_log(.Warn, "Number of sections is 0.\n", PROCEDURE)
	} else if !elf_is_array_in_file(object, object.ehdr.e_shoff, A(count), size_of(P)) {
		elf_log(.Warn, "Invalid section header (check array failed).\n", PROCEDURE)
		return nil
	}
	entries := util.rz_vector_new(size_of(Elf_Shdr(A)), nil, nil)
	if entries == nil {
		return nil
	}
	offset := u64(object.ehdr.e_shoff)
	for _ in 0 ..< count {
		entry, ok := read_entry(object, offset)
		if !ok {
			elf_log_number(.Warn, "Failed to read section entry at 0x%llx.\n", offset, "get_shdr_entry")
		}
		if !ok || util.rz_vector_push(entries, &entry) == nil {
			util.rz_vector_free(entries)
			return nil
		}
		offset += size_of(Elf_Shdr(A))
	}
	return entries
}

@(private = "file")
free_section :: proc "c" (element, user: rawptr) {
	elf_free_text((^Elf_Section)(element).name)
}

// Sets the name of the section, which is nil for the first one. Returns whether it is valid.
@(private = "file")
set_name :: proc "contextless" (object: ^Elf_Object($A, $P, $S), section: ^Elf_Section, entry: ^Elf_Shdr(A), index: int) -> bool {
	if object.shstrtab == nil || c.size_t(entry.sh_name) >= object.shstrtab.size {
		section.name = util.rz_str_newf("invalid%zu", uint(index))
		return false
	}
	if entry.sh_type == SHT_NULL {
		return true
	}
	section.name = elf_copy_string_at(object.shstrtab, u64(entry.sh_name))
	return section.name != nil
}

@(private = "file")
is_valid_entry :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entry: ^Elf_Shdr(A)) -> bool {
	if entry.sh_link != SHT_SUNW_COMDAT && entry.sh_link >= u32(object.ehdr.e_shnum) {
		return false
	}
	end := elf_add(entry.sh_offset, entry.sh_size) or_return
	if entry.sh_type != SHT_NOBITS && u64(end) > object.size {
		return false
	}
	_ = elf_add(entry.sh_addr, entry.sh_size) or_return
	return true
}

@(private = "file")
convert_entry :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	options: ^Bin_Object_Load_Options,
	entry: ^Elf_Shdr(A),
	index: int,
) -> Elf_Section {
	section := Elf_Section {
		flags  = u32(entry.sh_flags),
		info   = entry.sh_info,
		link   = entry.sh_link,
		type   = entry.sh_type,
		align  = u64(entry.sh_addralign),
		offset = u64(entry.sh_offset),
		rva    = max(u64),
		size   = u64(entry.sh_size),
	}
	if elf_is_relocatable(object) {
		section.rva = object.baddr + section.offset
	} else if entry.sh_flags & SHF_ALLOC != 0 {
		section.rva = u64(entry.sh_addr) * u64(elf_address_scale(object))
	}
	has_name := set_name(object, &section, entry, index)
	section.is_valid = !options.elf_checks_sections || has_name && is_valid_entry(object, entry)
	if !section.is_valid {
		util.rz_log(
			"convert_elf_section",
			#file,
			#line,
			.Warn,
			nil,
			"The section %zu at 0x%llx seems to be invalid.\n",
			uint(index),
			section.offset,
		)
	}
	return section
}

@(private = "file")
convert_entries :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	options: ^Bin_Object_Load_Options,
	entries: ^util.Vector,
) -> ^util.Vector {
	sections := util.rz_vector_new(size_of(Elf_Section), free_section, nil)
	if sections == nil {
		return nil
	}
	util.rz_vector_reserve(sections, entries.len)
	for &entry, i in vector_elements(entries, Elf_Shdr(A)) {
		section := convert_entry(object, options, &entry, i)
		if util.rz_vector_push(sections, &section) == nil {
			free_section(&section, nil)
			util.rz_vector_free(sections)
			return nil
		}
	}
	return sections
}

// Adds a section for a table whose address is in the dynamic section.
@(private = "file")
add_dynamic_section :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	sections: ^util.Vector,
	name: cstring,
	address, size: u64,
) -> bool {
	section := Elf_Section {
		offset = elf_address_to_offset(object, address),
		rva    = address,
		size   = size,
	}
	if section.offset == max(u64) {
		elf_log(.Warn, "Failed to convert section virtual address to physical address.\n", "create_section_from_phdr")
		return false
	}
	section.name = cstring(util.rz_str_dup(name))
	if section.name == nil {
		return false
	}
	if util.rz_vector_push(sections, &section) == nil {
		free_section(&section, nil)
		return false
	}
	return true
}

// Adds a section if the dynamic section has the address and the size of the table.
@(private = "file")
add_dynamic_table :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	sections: ^util.Vector,
	name: cstring,
	address_tag, size_tag: u64,
) -> bool {
	address, has_address := elf_find_dynamic(object, address_tag)
	size, has_size := elf_find_dynamic(object, size_tag)
	return !has_address || !has_size || add_dynamic_section(object, sections, name, address, size)
}

@(private = "file")
add_dynamic_sections :: proc "contextless" (object: ^Elf_Object($A, $P, $S), sections: ^util.Vector) -> bool {
	// The size of the GOT is unknown.
	if address, ok := elf_find_dynamic(object, DT_PLTGOT); ok {
		add_dynamic_section(object, sections, ".got.plt", address, 0) or_return
	}
	add_dynamic_table(object, sections, ".rel.dyn", DT_REL, DT_RELSZ) or_return
	add_dynamic_table(object, sections, ".rela.dyn", DT_RELA, DT_RELASZ) or_return
	if type, ok := elf_find_dynamic(object, DT_PLTREL); ok {
		name: cstring = ".rel.plt" if type == DT_REL else ".rela.plt"
		add_dynamic_table(object, sections, name, DT_JMPREL, DT_PLTRELSZ) or_return
	}
	return true
}

// Creates the sections from the entries of the section header. Without them it
// uses the dynamic section.
elf_convert_sections :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	options: ^Bin_Object_Load_Options,
	entries: ^util.Vector,
) -> ^util.Vector {
	if entries != nil {
		if sections := convert_entries(object, options, entries); sections != nil {
			return sections
		}
	}
	if object.segments == nil {
		return nil
	}
	sections := util.rz_vector_new(size_of(Elf_Section), free_section, nil)
	if sections != nil && (!add_dynamic_sections(object, sections) || sections.len == 0) {
		util.rz_vector_free(sections)
		return nil
	}
	return sections
}

// Offset of the address of the code in a procedure descriptor of 64 bit PA-RISC,
// or max(u64). The first two doublewords of a descriptor are reserved, the last
// two have the entry point and the global pointer. Descriptors can overlap.
elf_parisc64_entry_offset :: proc "contextless" (object: ^Elf_Object($A, $P, $S), descriptor: u64) -> u64 {
	section := object.elfctx.parisc_opd if object.elfctx != nil else nil
	if section == nil || !section.is_valid || section.type != SHT_PROGBITS || descriptor < section.rva {
		return max(u64)
	}
	delta := descriptor - section.rva
	if delta & 7 != 0 || delta > section.size || section.size - delta < 32 {
		return max(u64)
	}
	return section.offset + delta + 16
}

@(export)
Elf32_rz_bin_elf_get_section :: proc "c" (object: ^Elf32_Object, index: u16) -> ^Elf_Section {
	return elf_section_at(object, index) if util.precondition(object != nil) else nil
}

@(export)
Elf64_rz_bin_elf_get_section :: proc "c" (object: ^Elf64_Object, index: u16) -> ^Elf_Section {
	return elf_section_at(object, index) if util.precondition(object != nil) else nil
}

@(export)
Elf32_rz_bin_elf_has_sections :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && object.sections != nil
}

@(export)
Elf64_rz_bin_elf_has_sections :: proc "c" (object: ^Elf64_Object) -> c.bool {
	return util.precondition(object != nil) && object.sections != nil
}

@(export)
Elf32_rz_bin_elf_parisc64_entry_word :: proc "c" (object: ^Elf32_Object, descriptor: u64) -> u64 {
	return elf_parisc64_entry_offset(object, descriptor)
}

@(export)
Elf64_rz_bin_elf_parisc64_entry_word :: proc "c" (object: ^Elf64_Object, descriptor: u64) -> u64 {
	return elf_parisc64_entry_offset(object, descriptor)
}
