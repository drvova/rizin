// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// The exception directory of x64 has a sorted array of functions. Each one refers to
// its unwind information, which can have an exception handler. That of C has a table
// with the scopes of the __try blocks.

// The limit of Windows, it protects against data that refers to itself.
@(private = "file")
CHAIN_LIMIT :: 32

@(private = "file")
UNWIND_CODE_SIZE :: 2

@(private = "file")
UNWIND_VERSION :: 1

@(private = "file")
Unwind_Reader :: struct {
	bin:          ^Pe_Object(u64),
	size:         u64,
	// The section of the exception directory.
	functions:    ^Pe_Section,
	// The one where the last unwind information was found, or nil.
	section:      ^Pe_Section,
	base_address: u64,
	// Every scope belongs to one function, so there are not more than fit into the
	// file. Otherwise many functions could use the same large table.
	scopes_left:  u64,
}

@(private = "file")
section_paddr :: proc "contextless" (section: ^Pe_Section, rva: u32) -> u64 {
	return section.paddr + (u64(rva) - section.vaddr)
}

@(private = "file")
find_section :: proc "contextless" (bin: ^Pe_Object(u64), size: u64, rva: u32) -> ^Pe_Section {
	address := u64(rva)
	for i in 0 ..< bin.num_sections {
		section := &bin.sections[i]
		if address >= section.vaddr && address - section.vaddr < section.vsize {
			return section if section.paddr <= size else nil
		}
	}
	return nil
}

// Hot path, most functions have their data in the same section.
@(private = "file")
select_section :: proc "contextless" (reader: ^Unwind_Reader, rva: u32) -> bool {
	section := reader.section
	if section == nil || u64(rva) < section.vaddr || u64(rva) > section.vaddr + section.vsize {
		reader.section = find_section(reader.bin, reader.size, rva)
	}
	return reader.section != nil
}

@(private = "file")
read_words :: proc "contextless" (reader: ^Unwind_Reader, offset: u64, words: ^$T/[$N]u32) -> bool {
	buffer_read(reader.bin.b, offset, words) or_return
	for &word in words {
		word = pe_byte_order(word, reader.bin.big_endian != 0)
	}
	return true
}

@(private = "file")
read_function :: proc "contextless" (
	reader: ^Unwind_Reader,
	offset: u64,
) -> (
	function: Pe_Runtime_Function,
	ok: bool,
) {
	words: [3]u32
	read_words(reader, offset, &words) or_return
	return transmute(Pe_Runtime_Function)words, true
}

// Fails if the first byte is after the end of the file. The next ones are 0xff then.
@(private = "file")
read_unwind_info :: proc "contextless" (reader: ^Unwind_Reader, offset: u64) -> (info: Pe_Unwind_Info, ok: bool) {
	ok = util.rz_buf_read_at(reader.bin.b, offset, ([^]u8)(&info), size_of(info)) != 0
	return
}

// Returns the offset of the handler or of the next function of the chain, after the
// unwind codes. Their number is always even.
@(private = "file")
end_of_codes :: proc "contextless" (offset: u64, info: Pe_Unwind_Info) -> u64 {
	count := (u64(info.count_of_codes) + 1) &~ 1
	return offset + size_of(Pe_Unwind_Info) + count * UNWIND_CODE_SIZE
}

// Follows the chain which starts at offset. Returns the offset of the handler.
@(private = "file")
follow_chain :: proc "contextless" (
	reader: ^Unwind_Reader,
	offset: u64,
	flags: u8,
) -> (
	handler: u64,
	ok: bool,
) {
	handler = offset
	flags := flags
	for depth := 0; flags & PE_UNWIND_CHAIN_INFO != 0; depth += 1 {
		if depth >= CHAIN_LIMIT {
			return 0, false
		}
		// If the chain is not complete, the last valid part of it can have a handler.
		function := read_function(reader, handler) or_break
		if !select_section(reader, function.unwind_info_address) {
			return 0, false
		}
		unwind := section_paddr(reader.section, function.unwind_info_address)
		info := read_unwind_info(reader, unwind) or_break
		flags = info.flags
		is_valid := info.version == UNWIND_VERSION
		for indirections := 0; is_valid && unwind & 1 != 0; indirections += 1 {
			if indirections >= CHAIN_LIMIT {
				is_valid = false
				break
			}
			function, is_valid = read_function(reader, unwind &~ 1)
			unwind = section_paddr(reader.section, function.unwind_info_address)
		}
		if !is_valid {
			break
		}
		handler = end_of_codes(unwind, info)
	}
	return handler, flags & PE_UNWIND_EXCEPTION_HANDLER != 0
}

// Returns the offset of the handler of a function. Its address and the scopes are
// there.
@(private = "file")
find_handler :: proc "contextless" (
	reader: ^Unwind_Reader,
	function: Pe_Runtime_Function,
) -> (
	handler: u64,
	ok: bool,
) {
	// Functions can have the unwind information of another one.
	function := function
	for depth := 0; function.unwind_info_address & 1 != 0; depth += 1 {
		if depth >= CHAIN_LIMIT {
			return 0, false
		}
		offset := section_paddr(reader.functions, function.unwind_info_address &~ 1)
		function = read_function(reader, offset) or_return
	}
	select_section(reader, function.unwind_info_address) or_return
	unwind := section_paddr(reader.section, function.unwind_info_address)
	if unwind > reader.section.paddr + reader.section.size {
		return 0, false
	}
	info := read_unwind_info(reader, unwind) or_return
	if info.version != UNWIND_VERSION {
		return 0, false
	}
	handler = end_of_codes(unwind, info)
	if info.flags & PE_UNWIND_CHAIN_INFO != 0 {
		return follow_chain(reader, handler, info.flags)
	}
	return handler, info.flags & PE_UNWIND_EXCEPTION_HANDLER != 0
}

@(private = "file")
append_scopes :: proc "contextless" (
	reader: ^Unwind_Reader,
	function: Pe_Runtime_Function,
	handler: u64,
	blocks: ^util.Pointer_Vector,
) {
	Table_Header :: struct {
		handler: u32,
		count:   u32,
	}
	// The value of handler_address for the exceptions which __except(1) handles.
	EXECUTE_HANDLER :: 1
	words: [2]u32
	if !read_words(reader, handler, &words) {
		return
	}
	header := transmute(Table_Header)words
	offset := handler + size_of(Table_Header)
	end := min(reader.size, reader.section.paddr + reader.section.size)
	base := reader.base_address
	for i: u32 = 0; i < header.count && offset + size_of(Pe_Scope_Record) <= end; i += 1 {
		if reader.scopes_left == 0 {
			return
		}
		reader.scopes_left -= 1
		record: [4]u32
		if !read_words(reader, offset, &record) {
			return
		}
		offset += size_of(Pe_Scope_Record)
		scope := transmute(Pe_Scope_Record)record
		if scope.begin_address > scope.end_address || scope.begin_address == 0 || scope.end_address == max(u32) {
			return
		}
		if scope.begin_address < function.begin_address - 1 ||
		   scope.begin_address >= function.end_address ||
		   scope.end_address > function.end_address + 1 ||
		   scope.end_address <= function.begin_address {
			continue
		}
		target, filter := scope.jump_target, scope.handler_address
		if target == 0 {
			// A __finally block
			target, filter = filter, EXECUTE_HANDLER
		}
		block := rz_bin_trycatch_new(
			u64(function.begin_address) + base,
			u64(scope.begin_address) + base,
			u64(scope.end_address) + base,
			u64(target) + base,
			0 if filter == EXECUTE_HANDLER else u64(filter) + base,
		)
		append_pointer(blocks, block)
	}
}

// Returns the __try blocks, or nil if there is no exception directory.
pe_new_trycatch :: proc "contextless" (bin: ^Pe_Object(u64), base_address: u64) -> ^util.Pointer_Vector {
	directory := bin.data_directory[.Exception]
	if bin.optional_header.number_of_rva_and_sizes < u32(Pe_Directory.Exception) ||
	   directory.virtual_address == 0 ||
	   directory.size == 0 {
		return nil
	}
	size := util.rz_buf_size(bin.b)
	section := find_section(bin, size, directory.virtual_address)
	if section == nil {
		return nil
	}
	start := section_paddr(section, directory.virtual_address)
	if start > size {
		return nil
	}
	blocks := util.rz_pvector_new(util.Pointer_Free(rz_bin_trycatch_free))
	if blocks == nil {
		return nil
	}
	reader := Unwind_Reader {
		bin          = bin,
		size         = size,
		functions    = section,
		base_address = base_address,
		scopes_left  = size / size_of(Pe_Scope_Record),
	}
	end := min(size, section.paddr + section.size)
	for offset := start; offset < end; offset += size_of(Pe_Runtime_Function) {
		function := read_function(&reader, offset) or_break
		if function.begin_address == 0 {
			break
		}
		handler := find_handler(&reader, function) or_continue
		append_scopes(&reader, function, handler, blocks)
	}
	return blocks
}
