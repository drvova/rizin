// SPDX-FileCopyrightText: 2025-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// Returns the offset of the address in the file, or all bits set if it is not in
// a section.
ecoff_find_offset :: proc "contextless" (object: ^Ecoff_Object, vaddr: u64) -> u64 {
	end_offset := max(u64)
	is_end := false
	for &section in vector_elements(&object.sections, Ecoff_Section) {
		offset := vaddr - section.vaddr
		if vaddr < section.vaddr || offset > section.size {
			continue
		}
		if offset < section.size {
			return section.data_offset + offset
		}
		// The end of a section only counts if no other section starts there.
		if !is_end {
			is_end = true
			end_offset = section.data_offset + offset
		}
	}
	return end_offset
}

ecoff_is_procedure :: #force_inline proc "contextless" (type: u32) -> bool {
	return type == ECOFF_SYMBOL_PROCEDURE || type == ECOFF_SYMBOL_STATIC_PROCEDURE
}

// Returns a symbol without address. It borrows the type and binding and takes the
// ownership of the name.
@(private = "file")
new_symbol :: proc "contextless" (name, type, bind: cstring) -> ^Bin_Symbol {
	result := (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
	if result == nil {
		util.free(rawptr(name))
		return nil
	}
	result.name = name
	result.type = type
	result.bind = bind
	result.forwarder = "NONE"
	result.is_imported = string(bind) == BIN_BIND_IMPORT_STR
	result.vaddr = max(u64)
	result.paddr = max(u64)
	return result
}

@(private = "file")
set_address :: #force_inline proc "contextless" (object: ^Ecoff_Object, symbol: ^Bin_Symbol, vaddr: u64) {
	symbol.vaddr = vaddr
	symbol.paddr = ecoff_find_offset(object, vaddr)
}

@(private = "file")
append_symbol :: proc "contextless" (
	object: ^Ecoff_Object,
	symbols: ^util.Pointer_Vector,
	symbol: ^Ecoff_Symbol,
	is_import: bool,
) -> bool {
	type := ecoff_symbol_type(symbol)
	class := Ecoff_Storage_Class(ecoff_symbol_class(symbol))
	kind := &ecoff_symbol_kinds[type]
	bind: cstring = BIN_BIND_LOCAL_STR
	if is_import {
		bind = BIN_BIND_IMPORT_STR
	} else if ecoff_is_procedure(type) {
		bind = BIN_BIND_GLOBAL_STR
	}
	result := new_symbol(util.rz_str_dup(symbol.name), kind.type if kind.type != nil else BIN_TYPE_NOTYPE_STR, bind)
	if result == nil {
		return false
	}
	if class in kind.sizes {
		result.size = u32(symbol.value)
	}
	if symbol.value != 0 && class in kind.addresses {
		set_address(object, result, symbol.value)
	}
	return append_pointer(symbols, result)
}

// Returns the index of the symbol of each procedure, or -1 if it has none.
@(private = "file")
new_procedure_symbols :: proc "contextless" (object: ^Ecoff_Object) -> []int {
	procedures := vector_elements(&object.procedures, Ecoff_Procedure)
	memory := ([^]int)(util.calloc(uint(max(len(procedures), 1)), size_of(int)))
	if memory == nil {
		return nil
	}
	indices := memory[:len(procedures)]
	for &index in indices {
		index = -1
	}
	for &file in vector_elements(&object.files, Ecoff_File) {
		if file.procedures_base < 0 || file.procedure_count < 1 || file.symbols_base < 0 {
			continue
		}
		first := int(file.procedures_base)
		// Files do not share procedures.
		for i := first; i < min(first + int(file.procedure_count), len(indices)) && indices[i] < 0; i += 1 {
			if symbol := procedures[i].symbol; symbol >= 0 && symbol < file.symbol_count {
				indices[i] = int(file.symbols_base) + int(symbol)
			}
		}
	}
	return indices
}

// Appends the procedures which have no symbol. Those with one get the address of
// the procedure. The local symbols start at the index in the vector.
@(private = "file")
append_procedures :: proc "contextless" (object: ^Ecoff_Object, symbols: ^util.Pointer_Vector, first_symbol: int) {
	no_address := max(u64) if object.machine.is_64 else u64(max(u32))
	indices := new_procedure_symbols(object)
	if raw_data(indices) == nil {
		return
	}
	defer util.free(raw_data(indices))
	symbol_count := vector_length(symbols) - first_symbol
	for &procedure, i in vector_elements(&object.procedures, Ecoff_Procedure) {
		if procedure.address == no_address {
			continue
		}
		if index := indices[i]; index >= 0 && index < symbol_count {
			symbol := elements(symbols, Bin_Symbol)[first_symbol + index]
			if symbol.vaddr == max(u64) {
				set_address(object, symbol, procedure.address)
			}
			symbol.type = BIN_TYPE_FUNC_STR
			continue
		}
		name := util.rz_str_newf("fcn.%08llx", procedure.address)
		symbol := new_symbol(name, BIN_TYPE_FUNC_STR, BIN_BIND_GLOBAL_STR)
		if symbol == nil {
			return
		}
		set_address(object, symbol, procedure.address)
		append_pointer(symbols, symbol)
	}
}

// The derived type of a symbol of the old format, ECOFF_SYMBOL_OLD_DERIVED_TYPE_*.
@(private = "file")
Derived_Type :: enum u16 {
	None     = 0,
	Pointer  = 1,
	Function = 2,
	Array    = 3,
}

@(private = "file")
append_old_symbol :: proc "contextless" (
	object: ^Ecoff_Object,
	symbols: ^util.Pointer_Vector,
	symbol: ^Ecoff_Old_Symbol,
) -> bool {
	BASE_TYPE_MASK :: 0xf
	// Of the values of ECOFF_SYMBOL_OLD_BASE_TYPE_*, 0 if it is unknown.
	@(static, rodata)
	SIZES := [BASE_TYPE_MASK + 1]u8{0, 0, 1, 2, 4, 8, 4, 8, 0, 0, 4, 0, 1, 2, 4, 8}
	derived := Derived_Type(symbol.type >> 4)
	type: cstring = BIN_TYPE_NOTYPE_STR
	#partial switch derived {
	case .Pointer:
		type = BIN_TYPE_OBJECT_STR
	case .Function:
		type = BIN_TYPE_FUNC_STR
	case .Array:
		type = BIN_TYPE_STATIC_STR
	}
	bind: cstring = BIN_BIND_LOCAL_STR
	// The value of common symbols is their size.
	if symbol.section_number == COFF_SECTION_NUMBER_UNDEFINED &&
	   symbol.class == COFF_CLASS_EXTERNAL &&
	   symbol.value == 0 {
		bind = BIN_BIND_IMPORT_STR
	} else if derived == .None || derived == .Function {
		bind = BIN_BIND_GLOBAL_STR
	}
	result := new_symbol(util.rz_str_dup(symbol.text), type, bind)
	if result == nil {
		return false
	}
	result.size = u32(SIZES[symbol.type & BASE_TYPE_MASK])
	if symbol.value != 0 && (derived == .None || derived == .Pointer || derived == .Function) {
		set_address(object, result, u64(symbol.value))
	}
	return append_pointer(symbols, result)
}

// Appends the value of the register gp, with which the analysis resolves values,
// pointers and functions.
@(private = "file")
append_gp :: proc "contextless" (object: ^Ecoff_Object, symbols: ^util.Pointer_Vector) {
	value := object.optional_header.gp_value
	if value == 0 {
		return
	}
	if symbol := new_symbol(util.rz_str_dup("_gp"), BIN_TYPE_NOTYPE_STR, BIN_BIND_LOCAL_STR); symbol != nil {
		set_address(object, symbol, value)
		append_pointer(symbols, symbol)
	}
}

ecoff_new_symbols :: proc "contextless" (object: ^Ecoff_Object) -> ^util.Pointer_Vector {
	symbols := util.rz_pvector_new(util.Pointer_Free(rz_bin_symbol_free))
	if symbols == nil {
		return nil
	}
	append_gp(object, symbols)
	for &symbol in vector_elements(&object.old_symbols, Ecoff_Old_Symbol) {
		append_old_symbol(object, symbols, &symbol) or_break
	}
	for &symbol in vector_elements(&object.externals, Ecoff_Symbol) {
		if !append_symbol(object, symbols, &symbol, true) {
			return symbols
		}
	}
	first_symbol := vector_length(symbols)
	for &symbol in vector_elements(&object.symbols, Ecoff_Symbol) {
		if !append_symbol(object, symbols, &symbol, false) {
			return symbols
		}
	}
	append_procedures(object, symbols, first_symbol)
	return symbols
}

// Returns the address of the function main, or 0 if it is unknown.
ecoff_main_address :: proc "contextless" (object: ^Ecoff_Object) -> u64 {
	for &symbol in vector_elements(&object.symbols, Ecoff_Symbol) {
		if ecoff_is_procedure(ecoff_symbol_type(&symbol)) && string(symbol.name) == "main" {
			return symbol.value
		}
	}
	for &symbol in vector_elements(&object.old_symbols, Ecoff_Old_Symbol) {
		if string(symbol.text) == "main" {
			return u64(symbol.value)
		}
	}
	return 0
}
