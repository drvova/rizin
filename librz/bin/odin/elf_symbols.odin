// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The symbols and imports of an ELF file, from the dynamic section, the section
// header and the embedded debug data.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
LZMA_BLOCK_SIZE :: 1 << 13

// A table of symbols in the file.
@(private = "file")
Symbol_Table :: struct {
	offset:     u64,
	count:      u64,
	entry_size: u64,
	is_dynamic: bool,
	// Borrowed, or nil.
	strings:    ^Elf_Strtab,
}

// The symbols of the object, none if they were not read.
elf_symbols_of :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> []Elf_Symbol {
	return vector_elements(object.symbols, Elf_Symbol) if object.symbols != nil else nil
}

elf_imports_of :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> []Elf_Symbol {
	return vector_elements(object.imports, Elf_Symbol) if object.imports != nil else nil
}

@(private = "file")
read_entry :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64) -> (entry: S, ok: bool) {
	storage: [size_of(S)]u8
	record := elf_read_record(object, offset, storage[:]) or_return
	entry.st_name = elf_next(&record, u32)
	when size_of(A) == 8 {
		entry.st_info = elf_next(&record, u8)
		entry.st_other = elf_next(&record, u8)
		entry.st_shndx = elf_next(&record, u16)
		entry.st_value = elf_next(&record, A)
		entry.st_size = elf_next(&record, A)
	} else {
		entry.st_value = elf_next(&record, A)
		entry.st_size = elf_next(&record, A)
		entry.st_info = elf_next(&record, u8)
		entry.st_other = elf_next(&record, u8)
		entry.st_shndx = elf_next(&record, u16)
	}
	return entry, true
}

@(private = "file")
bind_text :: proc "contextless" (info: u8) -> cstring {
	switch info >> 4 {
	case STB_LOCAL:
		return BIN_BIND_LOCAL_STR
	case STB_GLOBAL:
		return BIN_BIND_GLOBAL_STR
	case STB_WEAK:
		return BIN_BIND_WEAK_STR
	case STB_NUM:
		return BIN_BIND_NUM_STR
	case STB_LOOS:
		return BIN_BIND_LOOS_STR
	case STB_HIOS:
		return BIN_BIND_HIOS_STR
	case STB_LOPROC:
		return BIN_BIND_LOPROC_STR
	case STB_HIPROC:
		return BIN_BIND_HIPROC_STR
	}
	return BIN_BIND_UNKNOWN_STR
}

// Whether the symbol is a local one like $t or $d.suffix, which marks code and
// data of ARM. The type should be STT_NOTYPE, but some toolchains use others.
@(private = "file")
is_mapping_symbol :: proc "contextless" (machine: u16, info: u8, name: cstring) -> bool {
	if machine != EM_ARM && machine != EM_AARCH64 || info >> 4 != STB_LOCAL {
		return false
	}
	bytes := ([^]u8)(name)
	return bytes[0] == '$' && bytes[1] != 0 && (bytes[2] == 0 || bytes[2] == '.')
}

@(private = "file")
type_text :: proc "contextless" (machine: u16, info: u8, name: cstring) -> cstring {
	if is_mapping_symbol(machine, info, name) {
		return BIN_TYPE_SPECIAL_SYM_STR
	}
	switch info & 0xf {
	case STT_NOTYPE:
		return BIN_TYPE_NOTYPE_STR
	case STT_OBJECT:
		return BIN_TYPE_OBJECT_STR
	case STT_FUNC:
		return BIN_TYPE_FUNC_STR
	case STT_SECTION:
		return BIN_TYPE_SECTION_STR
	case STT_FILE:
		return BIN_TYPE_FILE_STR
	case STT_COMMON:
		return BIN_TYPE_COMMON_STR
	case STT_TLS:
		return BIN_TYPE_TLS_STR
	case STT_NUM:
		return BIN_TYPE_NUM_STR
	case STT_LOOS:
		return BIN_TYPE_LOOS_STR
	case STT_HIOS:
		return BIN_TYPE_HIOS_STR
	case STT_LOPROC:
		// STT_PARISC_MILLICODE, functions which return with r31.
		return BIN_TYPE_FUNC_STR if machine == EM_PARISC else BIN_TYPE_LOPROC_STR
	case STT_HIPROC:
		return BIN_TYPE_HIPROC_STR
	}
	return BIN_TYPE_UNKNOWN_STR
}

// A new name. The symbols of sections use the name of their section.
@(private = "file")
name_of :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	table: ^Symbol_Table,
	entry: ^S,
	section: ^Elf_Section,
) -> cstring {
	if section != nil &&
	   entry.st_name == 0 &&
	   entry.st_info == STB_LOCAL << 4 | STT_SECTION &&
	   entry.st_shndx < object.ehdr.e_shnum {
		return cstring(util.rz_str_dup(section.name))
	}
	return elf_copy_string_at(table.strings, u64(entry.st_name)) if table.strings != nil else nil
}

// Not ok if the symbol has no valid name.
@(private = "file")
convert_entry :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	table: ^Symbol_Table,
	entry: ^S,
	ordinal: u32,
) -> (
	symbol: Elf_Symbol,
	ok: bool,
) {
	section := elf_section_at(object, entry.st_shndx)
	symbol.name = name_of(object, table, entry, section)
	if symbol.name == nil {
		return
	}
	symbol.bind = bind_text(entry.st_info)
	symbol.type = type_text(object.ehdr.e_machine, entry.st_info, symbol.name)
	symbol.ordinal = ordinal
	symbol.size = u64(entry.st_size)
	value := u64(entry.st_value) * u64(elf_address_scale(object))
	if entry.st_size == 0 && entry.st_shndx == SHN_UNDEF && entry.st_value == 0 {
		symbol.paddr = max(u64)
		symbol.vaddr = max(u64)
	} else if elf_is_relocatable(object) && section != nil {
		symbol.paddr = section.offset + value
		symbol.vaddr = elf_offset_to_address(object, symbol.paddr)
	} else {
		symbol.vaddr = value
		symbol.paddr = elf_address_to_offset(object, value)
	}
	return symbol, true
}

@(private = "file")
free_symbol :: proc "c" (element, user: rawptr) {
	elf_free_text((^Elf_Symbol)(element).name)
}

// Adds the symbols of the table, or only the undefined ones if IMPORTS is set. The
// offsets of the tables which were read are in seen. Hot loop.
@(private = "file")
read_table :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	table: ^Symbol_Table,
	symbols: ^util.Vector,
	seen: ^util.HtUU,
	$IMPORTS: bool,
) -> bool {
	found: c.bool
	util.ht_uu_find(seen, table.offset, &found)
	if found {
		return true
	}
	if !util.ht_uu_insert(seen, table.offset, 1) {
		return false
	}
	has_undefined := !IMPORTS || table.is_dynamic || elf_is_relocatable(object)
	offset := table.offset
	for i := u64(1); i < table.count; i += 1 {
		offset += table.entry_size
		entry, is_read := read_entry(object, offset)
		if !is_read {
			elf_log_number(.Warn, "Failed to read symbol entry at 0x%llx.\n", offset, "get_symbol_entry")
			return false
		}
		if (entry.st_shndx == SHN_UNDEF) != IMPORTS || !has_undefined {
			continue
		}
		symbol := convert_entry(object, table, &entry, u32(i)) or_return
		if util.rz_vector_push(symbols, &symbol) == nil {
			free_symbol(&symbol, nil)
			return false
		}
	}
	return true
}

@(private = "file")
read_dynamic_symbols :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	symbols: ^util.Vector,
	seen: ^util.HtUU,
	$IMPORTS: bool,
) -> bool {
	if !elf_is_executable(object) {
		return true
	}
	address, has_address := elf_find_dynamic(object, DT_SYMTAB)
	entry_size, has_size := elf_find_dynamic(object, DT_SYMENT)
	if !has_address || !has_size || entry_size == 0 {
		return true
	}
	offset := elf_address_to_offset(object, address)
	if offset == max(u64) {
		return true
	}
	count := elf_count_dynamic_symbols(object)
	if count == 0 {
		return true
	}
	table := Symbol_Table{offset, u64(count), entry_size, true, object.dynstr}
	return read_table(object, &table, symbols, seen, IMPORTS)
}

@(private = "file")
read_section_symbols :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
	symbols: ^util.Vector,
	seen: ^util.HtUU,
	$IMPORTS: bool,
) -> bool {
	for &section, i in elf_sections_of(object) {
		if !section.is_valid || section.type != SHT_SYMTAB && section.type != SHT_DYNSYM {
			continue
		}
		if section.link == 0 {
			elf_log_number(.Warn, "The section %llu has a null link.\n", u64(i), "get_section_elf_symbols")
			continue
		}
		strings_section := elf_section_at(object, u16(section.link))
		if strings_section == nil {
			continue
		}
		strings := elf_read_strings(object, strings_section.offset, strings_section.size)
		if strings == nil {
			continue
		}
		defer elf_free_strings(strings)
		table := Symbol_Table{section.offset, section.size / size_of(S), size_of(S), false, strings}
		read_table(object, &table, symbols, seen, IMPORTS) or_return
	}
	return true
}

// Adds the symbols whose names are not in symbols yet.
@(private = "file")
merge_symbols :: proc "contextless" (symbols, others: ^util.Vector) {
	names := util.ht_sp_new(.Constant, nil, nil)
	if names == nil {
		return
	}
	defer util.ht_sp_free(names)
	for &symbol in vector_elements(symbols, Elf_Symbol) {
		util.ht_sp_insert(names, symbol.name, &symbol)
	}
	for symbol in vector_elements(others, Elf_Symbol) {
		found: c.bool
		util.ht_sp_find(names, symbol.name, &found)
		if found {
			continue
		}
		symbol := symbol
		symbol.name = cstring(util.rz_str_dup(symbol.name))
		if util.rz_vector_push(symbols, &symbol) == nil {
			free_symbol(&symbol, nil)
		}
	}
}

// Adds the symbols of the compressed ELF file in .gnu_debugdata, if there is a valid one:
// https://sourceware.org/gdb/onlinedocs/gdb/MiniDebugInfo.html
@(private = "file")
read_debug_data_symbols :: proc "contextless" (object: ^Elf_Object($A, $P, $S), symbols: ^util.Vector, $IMPORTS: bool) {
	if object.is_gnu_debugdata {
		return
	}
	section := elf_find_section(object, ".gnu_debugdata")
	if section == nil {
		return
	}
	compressed := util.rz_buf_new_slice(object.b, section.offset, section.size)
	if compressed == nil {
		return
	}
	defer util.rz_buf_free(compressed)
	data := util.rz_buf_new_empty(0)
	if data == nil {
		return
	}
	defer util.rz_buf_free(data)
	if !util.rz_lzma_dec_buf(compressed, data, LZMA_BLOCK_SIZE, nil) {
		return
	}
	options := Bin_Object_Load_Options {
		baseaddr          = max(u64),
		elf_load_sections = true,
	}
	debug_object := elf_new(Elf_Object(A, P, S), data, &options, true)
	if debug_object == nil {
		return
	}
	defer elf_free(debug_object)
	if debug_symbols := read_symbols(debug_object, IMPORTS); debug_symbols != nil {
		merge_symbols(symbols, debug_symbols)
		util.rz_vector_free(debug_symbols)
	}
}

// Reads all defined symbols, or all undefined ones if IMPORTS is set. Returns nil
// if there are none, and if any entry of a table can not be read.
@(private = "file")
read_symbols :: proc "contextless" (object: ^Elf_Object($A, $P, $S), $IMPORTS: bool) -> ^util.Vector {
	symbols := util.rz_vector_new(size_of(Elf_Symbol), free_symbol, nil)
	if symbols == nil {
		return nil
	}
	seen := util.ht_uu_new()
	is_valid :=
		seen != nil &&
		read_dynamic_symbols(object, symbols, seen, IMPORTS) &&
		read_section_symbols(object, symbols, seen, IMPORTS)
	util.ht_uu_free(seen)
	if is_valid {
		read_debug_data_symbols(object, symbols, IMPORTS)
	}
	if !is_valid || symbols.len == 0 {
		util.rz_vector_free(symbols)
		return nil
	}
	return symbols
}

elf_read_symbols :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Vector {
	return read_symbols(object, false)
}

// Reads the imports and finds the addresses of their stubs. The relocations must
// have been read before.
elf_read_imports :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^util.Vector {
	imports := read_symbols(object, true)
	if imports != nil {
		elf_locate_imports(object, vector_elements(imports, Elf_Symbol))
	}
	return imports
}

// The first symbol with this index in its table, or nil.
elf_find_symbol :: proc "contextless" (symbols: []Elf_Symbol, ordinal: u32) -> ^Elf_Symbol {
	for &symbol in symbols {
		if symbol.ordinal == ordinal {
			return &symbol
		}
	}
	return nil
}

@(export)
Elf32_rz_bin_elf_get_symbol :: proc "c" (object: ^Elf32_Object, ordinal: u32) -> ^Elf_Symbol {
	return elf_find_symbol(elf_symbols_of(object), ordinal) if util.precondition(object != nil) else nil
}

@(export)
Elf64_rz_bin_elf_get_symbol :: proc "c" (object: ^Elf64_Object, ordinal: u32) -> ^Elf_Symbol {
	return elf_find_symbol(elf_symbols_of(object), ordinal) if util.precondition(object != nil) else nil
}

@(export)
Elf32_rz_bin_elf_get_import :: proc "c" (object: ^Elf32_Object, ordinal: u32) -> ^Elf_Symbol {
	return elf_find_symbol(elf_imports_of(object), ordinal) if util.precondition(object != nil) else nil
}

@(export)
Elf64_rz_bin_elf_get_import :: proc "c" (object: ^Elf64_Object, ordinal: u32) -> ^Elf_Symbol {
	return elf_find_symbol(elf_imports_of(object), ordinal) if util.precondition(object != nil) else nil
}

@(export)
Elf32_rz_bin_elf_has_symbols :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && object.symbols != nil
}
