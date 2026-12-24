// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Converts the content of an ELF file to the records of rz_bin.
package rz_bin

import "core:c"
import util "rz:util/odin"
import io "rz:io/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	Elf32_rz_bin_elf_convert_symbol :: proc(object: ^Elf32_Object, symbol: ^Elf_Symbol) -> ^Bin_Symbol ---
	Elf64_rz_bin_elf_convert_symbol :: proc(object: ^Elf64_Object, symbol: ^Elf_Symbol) -> ^Bin_Symbol ---
	Elf32_rz_bin_elf_convert_import :: proc(symbol: ^Elf_Symbol) -> ^Bin_Import ---
	Elf32_rz_bin_elf_convert_relocation :: proc(object: ^Elf32_Object, reloc: ^Elf_Reloc, GOT: u64) -> ^Bin_Reloc ---
	Elf64_rz_bin_elf_convert_relocation :: proc(object: ^Elf64_Object, reloc: ^Elf_Reloc, GOT: u64) -> ^Bin_Reloc ---
}

@(private = "file")
convert_symbol :: proc{Elf32_rz_bin_elf_convert_symbol, Elf64_rz_bin_elf_convert_symbol}

elf_convert_reloc :: proc{Elf32_rz_bin_elf_convert_relocation, Elf64_rz_bin_elf_convert_relocation}

// Mirrors RZ_META_TYPE_DATA of rz_analysis.h.
@(private = "file")
META_TYPE_DATA :: 1

// The size from which the cookies in .openbsd.randomdata are for retguard, which has
// one with 8 bytes for each instruction which returns from a function.
@(private = "file")
RETGUARD_SIZE :: 48

// Sections with an array of addresses.
@(private = "file")
has_addresses :: proc "contextless" (name: cstring) -> bool {
	switch string(name) {
	case ".init_array", ".fini_array", ".data.rel.ro", ".dynamic", ".got":
		return true
	}
	return util.strstr(name, ".rela.") != nil
}

// Sections with the stubs of the procedure linkage table, not its addresses.
@(private = "file")
has_stubs :: proc "contextless" (name: cstring) -> bool {
	switch string(name) {
	case ".plt", ".plt.got", ".plt.sec", ".iplt", ".MIPS.stubs":
		return true
	}
	return false
}

@(private = "file")
is_data_section :: proc "contextless" (name: cstring) -> bool {
	if util.strstr(name, "data") != nil && util.strstr(name, "rel") == nil && util.strstr(name, "pydata") == nil {
		return true
	}
	return string(name) == "C"
}

@(private = "file")
new_section :: proc "contextless" (section: ^Elf_Section, $A: typeid) -> ^Bin_Section {
	result := elf_allocate(Bin_Section)
	if result == nil {
		return nil
	}
	name := cstring(util.rz_str_dup(section.name if section.name != nil else ""))
	is_code := section.flags & SHF_EXECINSTR != 0
	result^ = {
		name        = name,
		size        = section.size if section.type != SHT_NOBITS else 0,
		vsize       = section.size,
		paddr       = section.offset,
		vaddr       = section.rva,
		type        = ELF_SECTION_TYPE_PLT if is_code && has_stubs(name) else u64(section.type),
		flags       = u64(section.flags),
		perm        = elf_section_permissions(section.flags),
		is_data     = c.bool(is_data_section(name)),
		// The strings of loaded sections are shown as strings, not as code.
		has_strings = section.flags & SHF_ALLOC != 0 && (section.type == SHT_STRTAB || section.flags & SHF_STRINGS != 0),
	}
	if has_addresses(name) {
		result.layout = {
			type         = META_TYPE_DATA,
			element_size = size_of(A),
			count        = c.size_t(section.size / size_of(A)),
		}
	}
	return result
}

// The name of a segment which is not PT_LOAD.
@(private = "file")
segment_name :: proc "contextless" (machine: u16, type: u32, is_empty: bool) -> cstring {
	switch type {
	case PT_DYNAMIC:
		return "DYNAMIC"
	case PT_INTERP:
		return "INTERP"
	case PT_GNU_STACK:
		return "GNU_STACK"
	case PT_GNU_RELRO:
		return "GNU_RELRO"
	case PT_GNU_EH_FRAME:
		return "GNU_EH_FRAME"
	case PT_PHDR:
		return "PHDR"
	case PT_TLS:
		return "TLS"
	case PT_NOTE:
		return "NOTE"
	case PT_OPENBSD_RANDOMIZE:
		return "OPENBSD_RANDOMIZE"
	case PT_OPENBSD_WXNEEDED:
		return "OPENBSD_WXNEEDED"
	case PT_OPENBSD_BOOTDATA:
		return "OPENBSD_BOOTDATA"
	case PT_OPENBSD_NOBTCFI:
		return "OPENBSD_NOBTCFI"
	}
	if is_empty {
		return "NONE"
	}
	switch machine {
	case EM_ARM:
		if type == SHT_ARM_EXIDX {
			return "EXIDX"
		}
	case EM_MIPS:
		if type == PT_MIPS_ABIFLAGS {
			return "ABIFLAGS"
		}
		if type == PT_MIPS_REGINFO {
			return "REGINFO"
		}
	}
	return "UNKNOWN"
}

// number counts the segments with PT_LOAD.
@(private = "file")
new_segment :: proc "contextless" (data: ^$P, machine: u16, number: ^c.size_t) -> ^Bin_Section {
	result := elf_allocate(Bin_Section)
	if result == nil {
		return nil
	}
	result^ = {
		size       = u64(data.p_filesz),
		vsize      = u64(data.p_memsz),
		paddr      = u64(data.p_offset),
		vaddr      = u64(data.p_vaddr),
		perm       = data.p_flags,
		align      = u64(data.p_align),
		is_segment = true,
	}
	if data.p_type == PT_LOAD {
		result.name = util.rz_str_newf("LOAD%zu", number^)
		result.perm |= io.PERM_R
		number^ += 1
	} else {
		is_empty := data.p_filesz == 0 && data.p_memsz == 0
		result.name = cstring(util.rz_str_dup(segment_name(machine, data.p_type, is_empty)))
	}
	return result
}

@(private = "file")
new_header_section :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file_size: u64) -> ^Bin_Section {
	result := elf_allocate(Bin_Section)
	if result == nil {
		return nil
	}
	size := min(file_size, size_of(object.ehdr))
	result^ = {
		name       = cstring(util.rz_str_dup("ehdr")),
		vaddr      = object.baddr,
		size       = size,
		vsize      = size,
		perm       = io.PERM_R | io.PERM_W,
		is_segment = true,
	}
	// The entry point of prelinked files can be the start of the file. The analysis must not
	// disassemble the header then.
	if size > 0 && elf_entry_offset(object) == 0 {
		result.layout = {
			type         = META_TYPE_DATA,
			element_size = size,
			count        = 1,
		}
	}
	return result
}

@(private = "file")
add_section :: proc "contextless" (sections: ^util.Pointer_Vector, section: ^Bin_Section) -> bool {
	if section == nil {
		return false
	}
	if !append_pointer(sections, section) {
		rz_bin_section_free(section)
		return false
	}
	return true
}

// A new vector of ^Bin_Section with the sections, the segments and the header.
elf_new_sections :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file_size: u64) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	if result == nil {
		return nil
	}
	for &section in elf_sections_of(object) {
		add_section(result, new_section(&section, A)) or_break
	}
	number: c.size_t
	for &segment in elf_segments_of(object) {
		if !add_section(result, new_segment(&segment.data, object.ehdr.e_machine, &number)) {
			return result
		}
	}
	add_section(result, new_header_section(object, file_size))
	return result
}

// The offset behind the last section, whose list this loads. 0 if the list has been
// loaded before.
elf_file_size :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file: ^Bin_File) -> u64 {
	if file.o.sections != nil {
		return 0
	}
	file.o.sections = elf_new_sections(object, u64(file.size))
	offset, size: u64
	for section in elements(file.o.sections, Bin_Section) {
		if section.paddr > offset {
			offset = section.paddr
			size = section.size
		}
	}
	return offset + size
}

// A new vector of ^Bin_Symbol with the symbols and the imports. Hot loop.
elf_new_symbols :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_symbol_free))
	if result == nil {
		return nil
	}
	symbols := elf_symbols_of(object)
	imports := elf_imports_of(object)
	util.rz_vector_reserve(&result.v, c.size_t(len(symbols) + len(imports)))
	has_descriptors := size_of(A) == 8 && object.ehdr.e_machine == EM_PARISC
	for &symbol in symbols {
		converted := convert_symbol(object, &symbol)
		if converted == nil || !append_pointer(result, converted) {
			rz_bin_symbol_free(converted)
			util.rz_pvector_free(result)
			return nil
		}
		if has_descriptors && converted.type == BIN_TYPE_FUNC_STR {
			if entry := elf_parisc64_function_address(object, converted.vaddr); entry != converted.vaddr {
				converted.vaddr = entry
				converted.paddr = elf_address_to_offset(object, entry)
			}
		}
	}
	for &symbol in imports {
		converted := convert_symbol(object, &symbol)
		if converted == nil || !append_pointer(result, converted) {
			rz_bin_symbol_free(converted)
			util.rz_pvector_free(result)
			return nil
		}
		converted.is_imported = true
	}
	elf_add_parisc_functions(object, result)
	return result
}

// A new vector of ^Bin_Import, or nil if there are none.
elf_new_imports :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Pointer_Vector {
	if object.imports == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_import_free))
	if result == nil {
		return nil
	}
	for &symbol in elf_imports_of(object) {
		// This is the same for both classes.
		converted := Elf32_rz_bin_elf_convert_import(&symbol)
		if converted == nil || !append_pointer(result, converted) {
			rz_bin_import_free(converted)
			util.rz_pvector_free(result)
			return nil
		}
	}
	return result
}

// The language of the program if it has a symbol which only this one uses.
@(private = "file")
find_language :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> (language: cstring) {
	for symbols in ([2][]Elf_Symbol{elf_symbols_of(object), elf_imports_of(object)}) {
		for &symbol in symbols {
			// Avoids the comparison for most names.
			if symbol.name == nil || ([^]u8)(symbol.name)[0] != '_' {
				continue
			}
			if util.strcmp(symbol.name, "_NSConcreteGlobalBlock") == 0 {
				language = "c blocks ext."
			} else if util.strcmp(symbol.name, "__rust_oom") == 0 {
				return "rust"
			}
		}
	}
	return
}

@(private = "file")
has_retguard :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> bool {
	for &section in elf_sections_of(object) {
		if section.name != nil && util.strcmp(section.name, ".openbsd.randomdata") == 0 {
			return section.type != SHT_NOBITS && section.size >= RETGUARD_SIZE
		}
	}
	return false
}

elf_new_info :: proc "contextless" (object: ^Elf_Object($A, $P, $S), file: ^Bin_File) -> ^Bin_Info {
	info := elf_allocate(Bin_Info)
	if info == nil {
		return nil
	}
	rpath := elf_rpath_text(object)
	features := elf_abi_text(object)
	info^ = {
		file        = cstring(util.rz_str_dup(file.file)),
		rpath       = rpath if rpath != nil else cstring(util.rz_str_dup("NONE")),
		type        = elf_file_type_text(object),
		bclass      = elf_class_text(object),
		os          = elf_system_text(object),
		subsystem   = elf_system_text(object),
		machine     = elf_machine_text(object),
		head_flag   = elf_flags_text(object),
		arch        = elf_architecture_text(object),
		cpu         = elf_cpu_text(object),
		features    = features,
		rclass      = cstring(util.rz_str_dup("elf")),
		bits        = object.bits if object.ehdr.e_machine != EM_AVR else 16,
		big_endian  = c.bool(elf_is_big_endian(object)),
		has_va      = true,
		// The flags of MIPS also have this information.
		has_pie     = object.ehdr.e_type == ET_DYN || features != nil && util.strstr(features, "pic ") != nil,
		has_nx      = c.bool(elf_has_nx(object)),
		has_nobtcfi = c.bool(elf_has_nobtcfi(object)),
		has_retguard = c.bool(has_retguard(object)),
		intrp       = elf_interpreter_text(object),
		compiler    = elf_compiler_text(object),
		dbg_info    = BIN_DBG_STRIPPED if elf_is_stripped(object) else BIN_DBG_LINENUMS | BIN_DBG_SYMS | BIN_DBG_RELOCS,
		lang        = find_language(object),
	}
	if elf_is_static(object) {
		info.dbg_info |= BIN_DBG_STATIC
	}
	return info
}

@(private = "file")
add_field :: proc "contextless" (
	fields: ^util.Pointer_Vector,
	offset: uintptr,
	size: c.int,
	name, format: cstring,
	value_format: cstring,
	value: $T,
) -> bool {
	text: [32]u8
	util.snprintf(raw_data(text[:]), len(text), value_format, value)
	return add_text_field(fields, offset, size, name, format, cstring(raw_data(text[:])))
}

@(private = "file")
add_text_field :: proc "contextless" (
	fields: ^util.Pointer_Vector,
	offset: uintptr,
	size: c.int,
	name, format, value: cstring,
) -> bool {
	field := rz_bin_field_new(u64(offset), u64(offset), size, name, value, format, false)
	if field == nil {
		return false
	}
	if !append_pointer(fields, field) {
		rz_bin_field_free(field)
		return false
	}
	return true
}

@(private = "file")
add_fields :: proc "contextless" (object: ^Elf_Object($A, $P, $S), fields: ^util.Pointer_Vector) -> bool {
	Header :: Elf_Ehdr(A)
	NUMBER :: "%d"
	ADDRESS :: "0x%08llx"

	header := &object.ehdr
	address_size: c.int = 8 if header.e_ident[EI_CLASS] == ELFCLASS64 else 4
	identification := elf_identification_text(object)
	defer elf_free_text(identification)
	return(
		identification != nil &&
		add_text_field(fields, offset_of(Header, e_ident), 16, "MAGIC", "x", identification) &&
		add_field(fields, offset_of(Header, e_type), 2, "Type", "x", "0x%04x", u32(header.e_type)) &&
		add_field(fields, offset_of(Header, e_machine), 2, "Machine", "x", "0x%04x", u32(header.e_machine)) &&
		add_field(fields, offset_of(Header, e_version), 4, "Version", "x", "0x%08x", header.e_version) &&
		add_field(fields, offset_of(Header, e_entry), address_size, "Entrypoint", "x", ADDRESS, u64(header.e_entry)) &&
		add_field(fields, offset_of(Header, e_phoff), address_size, "PhOff", "x", ADDRESS, u64(header.e_phoff)) &&
		add_field(fields, offset_of(Header, e_shoff), address_size, "ShOff", "x", ADDRESS, u64(header.e_shoff)) &&
		add_field(fields, offset_of(Header, e_flags), 4, "Flags", "x", "0x%04x", header.e_flags) &&
		add_field(fields, offset_of(Header, e_ehsize), 2, "EhSize", "x", NUMBER, i32(header.e_ehsize)) &&
		add_field(fields, offset_of(Header, e_phentsize), 2, "PhentSize", "d", NUMBER, i32(header.e_phentsize)) &&
		add_field(fields, offset_of(Header, e_phnum), 2, "PhNum", "d", NUMBER, i32(header.e_phnum)) &&
		add_field(fields, offset_of(Header, e_shentsize), 2, "ShentSize", "d", NUMBER, i32(header.e_shentsize)) &&
		add_field(fields, offset_of(Header, e_shnum), 2, "ShNum", "d", NUMBER, i32(header.e_shnum)) &&
		add_field(fields, offset_of(Header, e_shstrndx), 2, "ShStrndx", "d", NUMBER, i32(header.e_shstrndx)) \
	)
}

// A new vector of ^Bin_Field with the fields of the header.
elf_new_fields :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Pointer_Vector {
	fields := util.rz_pvector_new(util.Pointer_Free(rz_bin_field_free))
	if fields == nil {
		return nil
	}
	if !add_fields(object, fields) {
		util.rz_pvector_free(fields)
		return nil
	}
	return fields
}

// The registers in the first note which has some, as hexadecimal text.
elf_registers_text :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> cstring {
	if object.notes != nil {
		for &notes in vector_elements(object.notes, util.Vector) {
			for &note in vector_elements(&notes, Elf_Note(A)) {
				switch note.type {
				case NT_PRSTATUS, NT_FPREGSET, NT_OPENBSD_REGS, NT_OPENBSD_FPREGS, NT_OPENBSD_XFPREGS:
					return cstring(util.rz_hex_bin2strdup(note.prstatus.regstate, c.int(note.prstatus.regstate_size)))
				}
			}
		}
	}
	name := elf_machine_text(object)
	log_text(.Error, "Cannot retrieve regstate on: %s (not yet supported)\n", name, "regstate")
	elf_free_text(name)
	return nil
}

// The next ones are used for the segments of MDT files.

@(export)
elf_symbols_obj :: proc "c" (object: ^Elf32_Object) -> ^util.Pointer_Vector {
	return elf_new_symbols(object)
}

@(export)
elf_sections_obj :: proc "c" (object: ^Elf32_Object, size: c.size_t) -> ^util.Pointer_Vector {
	return elf_new_sections(object, u64(size)) if object != nil else nil
}
