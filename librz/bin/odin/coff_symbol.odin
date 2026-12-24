// SPDX-FileCopyrightText: 2019-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2014-2019 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
is_function_type :: #force_inline proc "contextless" (type: u16) -> bool {
	DERIVED_FUNCTION :: 2
	return type >> 4 & 3 == DERIVED_FUNCTION
}

@(private = "file")
is_import :: #force_inline proc "contextless" (symbol: ^Coff_Symbol) -> bool {
	return symbol.section_number == COFF_SECTION_NUMBER_UNDEFINED && symbol.class == COFF_CLASS_EXTERNAL
}

// Sets the addresses of a symbol which is defined in the section with the index.
@(private = "file")
set_address :: proc "contextless" (object: ^Coff_Object, result: ^Bin_Symbol, value: u32, index: int) {
	section := &coff_section_headers(object)[index]
	data_offset := u64(section.data_offset)
	scale := coff_section_scale(object, section)
	if !coff_is_executable(object) {
		offset := u64(value) * scale
		result.paddr = data_offset + offset
		result.vaddr = object.section_vaddrs[index] + offset
	} else if section.flags & COFF_SECTION_LOADABLE != 0 {
		// The value is the address, not the offset in the section.
		result.vaddr = u64(value) * scale
		result.paddr = data_offset + u64(value - section.vaddr) * scale
	} else {
		// The value is no address in the memory of the target. TI has the addresses
		// of source lines in .debug_line for example, where symbols would split the
		// instructions.
		result.paddr = data_offset + u64(value)
	}
}

// Sets the members which depend on the class of the symbol. The section is nil if
// the symbol is not in one.
@(private = "file")
set_type :: proc "contextless" (
	bin: ^Bin,
	result: ^Bin_Symbol,
	symbol: ^Coff_Symbol,
	section: ^Coff_Section_Header,
) {
	switch symbol.class {
	case COFF_CLASS_FUNCTION:
		result.type = BIN_TYPE_FUNC_STR
	case COFF_CLASS_FILE:
		result.type = BIN_TYPE_FILE_STR
	case COFF_CLASS_SECTION:
		result.type = BIN_TYPE_SECTION_STR
	case COFF_CLASS_EXTERNAL:
		if symbol.section_number == COFF_SECTION_NUMBER_UNDEFINED {
			result.paddr = max(u64)
			result.bind = "NONE"
		} else {
			result.bind = BIN_BIND_GLOBAL_STR
		}
		// Assemblers often do not set the type of functions, so global symbols in a
		// section with code count as functions too.
		is_function :=
			is_function_type(symbol.type) ||
			section != nil && section.flags & COFF_SECTION_CODE != 0 ||
			string(result.name) == "main"
		result.type = BIN_TYPE_FUNC_STR if is_function else BIN_TYPE_UNKNOWN_STR
	case COFF_CLASS_STATIC:
		if symbol.section_number == COFF_SECTION_NUMBER_ABSOLUTE {
			result.type = "ABS"
			result.paddr = max(u64)
			if name := util.rz_str_newf("%s-0x%08x", result.name, symbol.value); name != nil {
				util.free(rawptr(result.name))
				result.name = name
			}
		} else if section != nil && section.name == symbol.name {
			result.type = BIN_TYPE_SECTION_STR
		} else {
			result.type = BIN_TYPE_FUNC_STR if is_function_type(symbol.type) else BIN_TYPE_UNKNOWN_STR
		}
	case COFF_CLASS_LABEL:
		result.type = "LABEL"
		result.size = 0
	case:
		text: [8]u8 = ---
		util.snprintf(raw_data(text[:]), len(text), "%i", c.int(symbol.class))
		result.type = util.rz_str_constpool_get(&bin.constpool, cstring(raw_data(text[:])))
	}
}

@(private = "file")
new_symbol :: proc "contextless" (bin: ^Bin, object: ^Coff_Object, index: int) -> ^Bin_Symbol {
	symbol := &coff_symbols(object)[index]
	result := (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
	if result == nil {
		return nil
	}
	result.name = rz_coff_symbol_name(object, raw_data(symbol.name[:]))
	if result.name == nil {
		util.free(result)
		return nil
	}
	result.size = 4
	result.forwarder = "NONE"
	result.bind = BIN_BIND_LOCAL_STR
	result.vaddr = max(u64)
	section: ^Coff_Section_Header
	sections := coff_section_headers(object)
	if number := int(symbol.section_number); number >= 1 && number <= len(sections) {
		section = &sections[number - 1]
		set_address(object, result, symbol.value, number - 1)
	}
	if is_import(symbol) {
		result.is_imported = true
		is_found: c.bool
		target := util.ht_uu_find(object.import_indices, u64(index), &is_found)
		if is_found {
			result.vaddr = rz_coff_import_index_addr(object, target)
		}
	}
	set_type(bin, result, symbol, section)
	return result
}

@(private = "file")
new_import :: proc "contextless" (object: ^Coff_Object, symbol: ^Coff_Symbol, ordinal: u32) -> ^Bin_Import {
	result := (^Bin_Import)(util.calloc(1, size_of(Bin_Import)))
	if result == nil {
		return nil
	}
	result.name = rz_coff_symbol_name(object, raw_data(symbol.name[:]))
	if result.name == nil {
		util.free(result)
		return nil
	}
	result.bind = "NONE"
	result.type = BIN_TYPE_FUNC_STR if is_function_type(symbol.type) else BIN_TYPE_UNKNOWN_STR
	result.ordinal = ordinal
	return result
}

@(private = "file")
create_imports :: proc "contextless" (object: ^Coff_Object) {
	if util.ht_uu_size(object.import_indices) != 0 {
		return
	}
	symbols := coff_symbols(object)
	ordinal: u32
	for i := 0; i < len(symbols); i += 1 + int(symbols[i].aux_count) {
		if !is_import(&symbols[i]) {
			continue
		}
		if result := new_import(object, &symbols[i], ordinal); result != nil {
			util.ht_up_insert(object.bin_imports, u64(i), result)
			util.ht_uu_insert(object.import_indices, u64(i), u64(ordinal))
			ordinal += 1
		}
	}
}

// Creates the symbols and imports, on which the relocations depend, unless this
// was done before.
coff_create_symbols :: proc "contextless" (bin: ^Bin, object: ^Coff_Object) {
	if util.ht_up_size(object.bin_symbols) != 0 {
		return
	}
	create_imports(object)
	symbols := coff_symbols(object)
	for i := 0; i < len(symbols); i += 1 + int(symbols[i].aux_count) {
		if result := new_symbol(bin, object, i); result != nil {
			util.ht_up_insert(object.bin_symbols, u64(i), result)
		}
	}
}

// Appends the values in the order of the symbols.
@(private = "file")
append_values :: proc "contextless" (result: ^util.Pointer_Vector, object: ^Coff_Object, table: ^util.HtUP) {
	symbols := coff_symbols(object)
	for i := 0; i < len(symbols); i += 1 + int(symbols[i].aux_count) {
		if value := util.ht_up_find(table, u64(i), nil); value != nil {
			append_pointer(result, value)
		}
	}
}

// Returns a vector which takes the ownership of the symbols.
coff_new_symbols :: proc "contextless" (bin: ^Bin, object: ^Coff_Object) -> ^util.Pointer_Vector {
	symbols := util.rz_pvector_new(util.Pointer_Free(rz_bin_symbol_free))
	if symbols != nil {
		coff_create_symbols(bin, object)
		append_values(symbols, object, object.bin_symbols)
	}
	return symbols
}

// Returns a vector which takes the ownership of the imports.
coff_new_imports :: proc "contextless" (object: ^Coff_Object) -> ^util.Pointer_Vector {
	imports := util.rz_pvector_new(util.Pointer_Free(rz_bin_import_free))
	if imports != nil {
		create_imports(object)
		append_values(imports, object, object.bin_imports)
	}
	return imports
}
