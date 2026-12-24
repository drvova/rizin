// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

pe_init_exports :: proc "contextless" (bin: ^Pe_Object($A)) {
	address := pe_rva_to_paddr(bin, A(bin.data_directory[.Export].virtual_address))
	if address == 0 {
		return
	}
	directory := (^Pe_Export_Directory)(util.malloc(size_of(Pe_Export_Directory)))
	if directory == nil {
		return
	}
	if !pe_read_partly(bin.b, u64(address), directory) {
		pe_log(.Info, "read (export directory)\n")
		util.free(directory)
		return
	}
	bin.export_directory = directory
}

// Reads bytes up to the size of a name, those after the end of the file are 0xff.
@(private = "file")
read_name :: proc "contextless" (bin: ^Pe_Object($A), rva: u32, name: ^Pe_Name) -> bool {
	address := u64(pe_rva_to_paddr(bin, A(rva)))
	name[PE_NAME_LENGTH] = 0
	return util.rz_buf_read_at(bin.b, address, raw_data(name), PE_NAME_LENGTH) >= 1
}

// Returns an array of count elements at the address, owned by the caller, or nil if
// it is not completely in the file.
@(private = "file")
new_array :: proc "contextless" (bin: ^Pe_Object($A), rva, count: u32, $T: typeid) -> [^]T {
	size := u64(count) * size_of(T)
	if size > bin.size {
		return nil
	}
	array := ([^]T)(util.malloc(c.size_t(max(size, 1))))
	if array == nil {
		return nil
	}
	address := u64(u32(pe_rva_to_paddr(bin, A(rva))))
	if util.rz_buf_read_at(bin.b, address, ([^]u8)(array), size) != i64(size) {
		util.free(array)
		return nil
	}
	return array
}

@(private = "file")
NO_NAME :: max(u32)

// Returns the index of the first name for each function, or NO_NAME.
@(private = "file")
new_name_indices :: proc "contextless" (ordinals: []u16, count: u32, big_endian: bool) -> [^]u32 {
	indices := ([^]u32)(util.malloc(c.size_t(max(count, 1)) * size_of(u32)))
	if indices == nil {
		return nil
	}
	for &index in indices[:count] {
		index = NO_NAME
	}
	for ordinal, i in ordinals {
		function := u32(pe_byte_order(ordinal, big_endian))
		if function < count && indices[function] == NO_NAME {
			indices[function] = u32(i)
		}
	}
	return indices
}

@(private = "file")
Result :: enum {
	Complete,
	// The file has less data than it claims, the exports before that are valid.
	Incomplete,
	Malformed,
}

// The array has space for all functions of the directory and one more element.
@(private = "file")
read_exports :: proc "contextless" (bin: ^Pe_Object($A), exports: [^]Pe_Export) -> Result {
	directory := bin.export_directory
	big_endian := bin.big_endian != 0
	area := &bin.data_directory[.Export]
	library: Pe_Name
	if !read_name(bin, directory.name, &library) {
		// The functions are still valid.
		pe_log(.Info, "read (dll name)\n")
		library = {}
	}
	ordinals := new_array(bin, directory.address_of_ordinals, directory.number_of_names, u16)
	defer util.free(ordinals)
	functions := new_array(bin, directory.address_of_functions, directory.number_of_functions, u32)
	defer util.free(functions)
	if ordinals == nil || functions == nil {
		return .Malformed
	}
	name_indices := new_name_indices(
		ordinals[:directory.number_of_names],
		directory.number_of_functions,
		big_endian,
	)
	defer util.free(name_indices)
	if name_indices == nil {
		return .Malformed
	}
	names := u64(u32(pe_rva_to_paddr(bin, A(directory.address_of_names))))
	for function, i in functions[:directory.number_of_functions] {
		export := &exports[i]
		export^ = {}
		rva := pe_byte_order(function, big_endian)
		name: u32
		if index := name_indices[i]; index != NO_NAME {
			if !buffer_read(bin.b, names + u64(index) * size_of(u32), &name) {
				return .Malformed
			}
		}
		if name == 0 {
			util.snprintf(raw_data(&export.name), PE_NAME_LENGTH, "Ordinal_%i", c.int(u32(i) + directory.base))
		} else if !read_name(bin, name, &export.name) {
			pe_log(.Info, "read (function name)\n")
			export.last = 1
			return .Incomplete
		}
		if rva >= area.virtual_address && rva - area.virtual_address < area.size {
			// The name of a function in another library is here instead of code.
			if !read_name(bin, rva, &export.forwarder) {
				export.last = 1
				return .Incomplete
			}
		} else {
			util.snprintf(raw_data(&export.forwarder), PE_NAME_LENGTH, "NONE")
		}
		export.libname = library
		export.vaddr = u64(pe_rva_to_va(bin, A(rva)))
		export.paddr = u64(pe_rva_to_paddr(bin, A(rva)))
		export.ordinal = u64(u32(i) + directory.base)
	}
	exports[directory.number_of_functions] = {
		last = 1,
	}
	return .Complete
}

// A record of the COFF symbol table.
@(private = "file")
Symbol :: struct #packed {
	// The last 4 bytes are the offset of the name if the first one is 0.
	name:            struct #raw_union {
		short: [8]u8,
		long:  struct #packed {
			zero:   u32,
			offset: u32,
		},
	},
	value:           u32,
	section:         u16,
	type:            u16,
	storage_class:   u8,
	auxiliary_count: u8,
}

#assert(size_of(Symbol) == PE_SYMBOL_SIZE)

@(private = "file")
SYMBOL_TYPE_FUNCTION :: 0x20

@(private = "file")
set_symbol_name :: proc "contextless" (
	bin: ^Pe_Object($A),
	export: ^Pe_Export,
	symbol: ^Symbol,
	strings: u64,
	index: int,
) {
	if symbol.name.short[0] != 0 {
		short := symbol.name.short
		for char, i in short {
			export.name[i] = char
		}
		export.name[len(short)] = 0
		return
	}
	name: [128]u8
	length := util.rz_buf_read_at(bin.b, strings + u64(symbol.name.long.offset), raw_data(&name), len(name) - 1)
	if length > 0 {
		name[length] = 0
		util.rz_str_ncpy(raw_data(&export.name), cstring(raw_data(&name)), len(export.name))
	} else {
		util.snprintf(raw_data(&export.name), len(export.name), "unk_%zu", c.size_t(index))
	}
}

// Appends the functions of the symbol table which are in the section .text. Returns
// the array at its new address, or the one which was passed if there is no table.
@(private = "file")
append_symbols :: proc "contextless" (bin: ^Pe_Object($A), exports: [^]Pe_Export, count: int) -> [^]Pe_Export {
	symbol_count := u64(bin.nt_headers.file_header.number_of_symbols)
	address := u64(bin.nt_headers.file_header.pointer_to_symbol_table)
	size := symbol_count * size_of(Symbol)
	if symbol_count == 0 || address > bin.size || size > bin.size - address {
		return exports
	}
	symbols := ([^]Symbol)(util.calloc(c.size_t(symbol_count), size_of(Symbol)))
	if symbols == nil {
		return exports
	}
	defer util.free(symbols)
	result := ([^]Pe_Export)(util.realloc(exports, (uint(count) + uint(symbol_count) + 1) * size_of(Pe_Export)))
	if result == nil {
		return exports
	}
	text_index: u16
	text_rva: u32
	text_paddr: u64
	for i in 0 ..< int(bin.num_sections) {
		section := &bin.sections[i]
		if util.strcmp(cstring(raw_data(&section.name)), ".text") == 0 {
			text_index = u16(i + 1)
			text_rva = u32(section.vaddr)
			text_paddr = section.paddr
		}
	}
	read := util.rz_buf_read_at(bin.b, address, ([^]u8)(symbols), size)
	used := 0
	for &symbol in symbols[:max(read, 0) / size_of(Symbol)] {
		if symbol.section != text_index || symbol.type != SYMBOL_TYPE_FUNCTION {
			continue
		}
		export := &result[count + used]
		set_symbol_name(bin, export, &symbol, address + size, used)
		export.libname[0] = 0
		export.forwarder[0] = 0
		export.vaddr = u64(pe_rva_to_va(bin, A(text_rva) + A(symbol.value)))
		export.paddr = text_paddr + u64(symbol.value)
		export.ordinal = u64(used)
		export.last = 0
		used += 1
	}
	result[count + used].last = 1
	return result
}

// Returns the exported functions and one element with the member last, owned by the
// caller, or nil if there are none.
pe_new_exports :: proc "contextless" (bin: ^Pe_Object($A)) -> [^]Pe_Export {
	MAX_FUNCTIONS :: 0xfffe
	if !util.precondition(bin != nil) || bin.data_directory == nil {
		return nil
	}
	if bin.export_directory == nil {
		return append_symbols(bin, nil, 0)
	}
	count := bin.export_directory.number_of_functions
	if count > MAX_FUNCTIONS {
		return nil
	}
	exports := ([^]Pe_Export)(util.malloc(uint(count + 1) * size_of(Pe_Export)))
	if exports == nil {
		return nil
	}
	switch read_exports(bin, exports) {
	case .Complete:
		return append_symbols(bin, exports, int(count))
	case .Incomplete:
		return exports
	case .Malformed:
		util.free(exports)
	}
	return nil
}
