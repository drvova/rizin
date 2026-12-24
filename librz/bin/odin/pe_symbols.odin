// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 alvarofe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import util "rz:util/odin"

@(private = "file")
section_name :: proc "contextless" (section: ^Pe_Section) -> cstring {
	return cstring(&section.name[0])
}

@(private = "file")
is_thumb :: proc "contextless" (bin: ^Pe_Object($A), address: u64) -> bool {
	switch bin.nt_headers.file_header.machine {
	case PE_MACHINE_ARM, PE_MACHINE_ARMNT:
		return address & 1 != 0
	}
	return false
}

// Returns whether these 8 bytes are the header of a function table of Go.
@(private = "file")
is_go_table :: #force_inline proc "contextless" (header: [^]u8) -> bool {
	quantum, pointer_size := header[6], header[7]
	if (quantum != 1 && quantum != 2 && quantum != 4) || (pointer_size != 4 && pointer_size != 8) {
		return false
	}
	// Go 1.2, 1.16, 1.18 and 1.20, in both byte orders.
	switch intrinsics.unaligned_load((^u32)(header)) {
	case 0xfffffffb, 0xfffffffa, 0xfffffff0, 0xfffffff1, 0xfbffffff, 0xfaffffff, 0xf0ffffff, 0xf1ffffff:
		return header[4] == 0 && header[5] == 0
	}
	return false
}

// The words after the first 8 bytes of the header, for Go 1.18 and later.
@(private = "file")
Go_Table_Header :: struct {
	function_count:       u64,
	file_count:           u64,
	text_start:           u64,
	// Relative to the header, in this order.
	function_name_offset: u64,
	unit_offset:          u64,
	file_table_offset:    u64,
	pc_table_offset:      u64,
	function_offset:      u64,
}

// Obfuscators such as garble (https://github.com/burrowers/garble, >= v0.9.0)
// randomize the magic number, but keep the layout and the offsets of the parts. So
// this checks the other values. available is the size up to the end of the section.
@(private = "file")
is_obfuscated_go_table :: proc "contextless" (
	header: [^]u8,
	available: u64,
	pointer_size: u32,
	text_address: u64,
) -> bool {
	MAX_FUNCTIONS :: 0x100000
	quantum := header[6]
	if header[4] != 0 ||
	   header[5] != 0 ||
	   (quantum != 1 && quantum != 2 && quantum != 4) ||
	   u32(header[7]) != pointer_size {
		return false
	}
	size := go_header_size(pointer_size)
	table: Go_Table_Header
	if pointer_size == size_of(u64) {
		table = intrinsics.unaligned_load((^Go_Table_Header)(header[8:]))
	} else {
		words := intrinsics.unaligned_load((^[8]u32)(header[8:]))
		table = transmute(Go_Table_Header)[8]u64 {
			u64(words[0]),
			u64(words[1]),
			u64(words[2]),
			u64(words[3]),
			u64(words[4]),
			u64(words[5]),
			u64(words[6]),
			u64(words[7]),
		}
	}
	if table.function_count == 0 ||
	   table.function_count > MAX_FUNCTIONS ||
	   table.text_start != text_address ||
	   table.function_name_offset < u64(size) ||
	   table.function_name_offset > table.unit_offset ||
	   table.unit_offset > table.file_table_offset ||
	   table.file_table_offset > table.pc_table_offset ||
	   table.pc_table_offset > table.function_offset ||
	   table.function_offset >= available {
		return false
	}
	// Pairs of offsets and one for the end.
	functions_size := (table.function_count * 2 + 1) * size_of(u32)
	return functions_size <= available - table.function_offset
}

@(private = "file")
go_header_size :: proc "contextless" (pointer_size: u32) -> u32 {
	return 8 + 8 * pointer_size
}

@(private = "file")
Go_Search :: struct {
	buffer:       ^util.Buffer,
	// CHUNK_SIZE + the maximum size of a header
	chunk:        [^]u8,
	// 0 to search only for headers with a known magic number.
	text_address: u64,
	pointer_size: u32,
}

@(private = "file")
CHUNK_SIZE :: 0x10000

// Returns the offset of the table in the section.
@(private = "file")
find_in_section :: proc "contextless" (search: ^Go_Search, section: ^Pe_Section) -> (position: u32, ok: bool) {
	ALIGNMENT :: 8
	is_obfuscated := search.text_address != 0
	section_size := u32(section.size)
	// Tables need this size in the section, but some of them less in the file.
	min_size: u32 = go_header_size(search.pointer_size) if is_obfuscated else 16
	min_read: u32 = min_size if is_obfuscated else 8
	for base: u64 = 0; base < u64(section_size); base += CHUNK_SIZE {
		left := section_size - u32(base)
		size := min(left, CHUNK_SIZE + min_size)
		read := util.rz_buf_read_at(search.buffer, section.paddr + base, search.chunk, u64(size))
		if read < i64(min_read) {
			break
		}
		// Hot path, sections can have many MB.
		limit := min(CHUNK_SIZE, u32(read) - min_read + 1)
		for offset: u32 = 0; offset < limit && left - offset >= min_size; offset += ALIGNMENT {
			header := search.chunk[offset:]
			if is_obfuscated {
				is_obfuscated_go_table(
					header,
					u64(left - offset),
					search.pointer_size,
					search.text_address,
				) or_continue
			} else {
				is_go_table(header) or_continue
			}
			return u32(base) + offset, true
		}
		if u32(read) < size {
			break
		}
	}
	return
}

// Finds the table with the functions of Go programs, the runtime.pclntab.
@(private = "file")
find_go_table :: proc "contextless" (
	bin: ^Pe_Object($A),
	buffer: ^util.Buffer,
) -> (
	section: ^Pe_Section,
	position: u32,
	ok: bool,
) {
	MAX_HEADER_SIZE :: 8 + 8 * size_of(u64)
	if bin.sections == nil {
		return
	}
	search := Go_Search {
		buffer       = buffer,
		chunk        = ([^]u8)(util.malloc(CHUNK_SIZE + MAX_HEADER_SIZE)),
		pointer_size = 8 if pe_bits(bin) == 64 else 4,
	}
	if search.chunk == nil {
		return
	}
	defer util.free(search.chunk)
	base := pe_image_base(bin)
	text_address: u64
	for i := 0; bin.sections[i].last == 0; i += 1 {
		section = &bin.sections[i]
		if text_address == 0 && util.strcmp(section_name(section), ".text") == 0 {
			text_address = base + section.vaddr
		}
		if util.strstr(section_name(section), "data") != nil {
			position, ok = find_in_section(&search, section)
			if ok {
				return
			}
		}
	}
	if text_address == 0 {
		return
	}
	search.text_address = text_address
	for i := 0; bin.sections[i].last == 0; i += 1 {
		section = &bin.sections[i]
		if section.size >= u64(go_header_size(search.pointer_size)) &&
		   util.strstr(section_name(section), "data") != nil {
			position, ok = find_in_section(&search, section)
			if ok {
				return
			}
		}
	}
	return
}

@(private = "file")
append_exports :: proc "contextless" (
	bin: ^Pe_Object($A),
	pool: ^util.String_Const_Pool,
	symbols: ^util.Pointer_Vector,
) {
	exports := pe_new_exports(bin)
	if exports == nil {
		return
	}
	defer util.free(exports)
	bits := pe_bits(bin)
	for i := 0; exports[i].last == 0; i += 1 {
		export := &exports[i]
		symbol := (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
		if symbol == nil {
			return
		}
		symbol.name = util.rz_str_dup(cstring(&export.name[0]))
		if export.libname[0] != 0 {
			symbol.libname = util.rz_str_dup(cstring(&export.libname[0]))
		}
		symbol.forwarder = util.rz_str_constpool_get(pool, cstring(&export.forwarder[0]))
		symbol.bind = BIN_BIND_GLOBAL_STR
		symbol.type = BIN_TYPE_FUNC_STR
		symbol.bits = bits
		symbol.vaddr = export.vaddr
		symbol.paddr = export.paddr
		if is_thumb(bin, export.vaddr) {
			symbol.bits = 16
			symbol.vaddr -= 1
			symbol.paddr -= 1
		}
		symbol.ordinal = u32(export.ordinal)
		append_pointer(symbols, symbol)
	}
}

@(private = "file")
append_imports :: proc "contextless" (bin: ^Pe_Object($A), symbols: ^util.Pointer_Vector) {
	imports := pe_new_imports(bin)
	if imports == nil {
		return
	}
	defer util.free(imports)
	for i := 0; imports[i].last == 0; i += 1 {
		import_ := &imports[i]
		symbol := (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
		if symbol == nil {
			return
		}
		symbol.name = util.rz_str_dup(cstring(&import_.name[0]))
		symbol.libname = util.rz_str_dup(cstring(&import_.libname[0]))
		symbol.is_imported = true
		symbol.bind = "NONE"
		symbol.type = BIN_TYPE_FUNC_STR
		symbol.vaddr = import_.vaddr
		symbol.paddr = import_.paddr
		symbol.ordinal = u32(import_.ordinal)
		append_pointer(symbols, symbol)
	}
}

// Returns the exports, the function table of Go, the imports and the methods of
// .NET. The database of the file gets the address of the overlay.
pe_new_symbols :: proc "contextless" (bin: ^Pe_Object($A), file: ^Bin_File) -> ^util.Pointer_Vector {
	symbols := util.rz_pvector_new(util.Pointer_Free(rz_bin_symbol_free))
	if symbols == nil {
		return nil
	}
	append_exports(bin, &file.rbin.constpool, symbols)
	if section, position, ok := find_go_table(bin, file.buf); ok && section.paddr + u64(position) != 0 {
		symbol := (^Bin_Symbol)(util.calloc(1, size_of(Bin_Symbol)))
		if symbol == nil {
			return symbols
		}
		symbol.name = util.rz_str_dup("gopclntab")
		symbol.bind = BIN_BIND_GLOBAL_STR
		symbol.type = BIN_TYPE_NOTYPE_STR
		symbol.size = u32(section.size) - position
		symbol.bits = pe_bits(bin)
		symbol.vaddr = pe_image_base(bin) + section.vaddr + u64(position)
		symbol.paddr = section.paddr + u64(position)
		append_pointer(symbols, symbol)
	}
	append_imports(bin, symbols)
	pe_append_clr_symbols(bin, symbols)
	if offset, size := pe_overlay(bin); offset != 0 {
		util.sdb_num_set(file.sdb, "pe_overlay.offset", offset)
		util.sdb_num_set(file.sdb, "pe_overlay.size", size)
	}
	return symbols
}

// Returns a vector of ^Bin_Import. Names end at the first character which is not
// printable.
pe_new_bin_imports :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	FIRST_CHARACTER :: 30
	LAST_CHARACTER :: 0x7e
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_import_free))
	if result == nil {
		return nil
	}
	imports := pe_new_imports(bin)
	if imports == nil {
		return result
	}
	defer util.free(imports)
	for i := 0; imports[i].last == 0; i += 1 {
		pe_import := &imports[i]
		import_ := (^Bin_Import)(util.calloc(1, size_of(Bin_Import)))
		if import_ == nil {
			break
		}
		for &character in pe_import.name {
			if character < FIRST_CHARACTER || character > LAST_CHARACTER {
				character = 0
				break
			}
		}
		import_.name = util.rz_str_dup(cstring(&pe_import.name[0]))
		import_.libname = util.rz_str_dup(cstring(&pe_import.libname[0]))
		import_.bind = "NONE"
		import_.type = "FUNC"
		import_.ordinal = u32(pe_import.ordinal)
		append_pointer(result, import_)
	}
	return result
}
