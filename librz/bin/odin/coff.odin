// SPDX-FileCopyrightText: 2019-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// None if the object has no sections. The slice is valid as long as the object.
coff_section_headers :: #force_inline proc "contextless" (object: ^Coff_Object) -> []Coff_Section_Header {
	vector := object.section_headers
	return ([^]Coff_Section_Header)(vector.a)[:vector.len] if vector != nil else nil
}

// Like coff_section_headers().
coff_symbols :: #force_inline proc "contextless" (object: ^Coff_Object) -> []Coff_Symbol {
	vector := object.symbols
	return ([^]Coff_Symbol)(vector.a)[:vector.len] if vector != nil else nil
}

@(private = "file")
is_ti_format :: #force_inline proc "contextless" (header: ^Coff_Header) -> bool {
	return header.magic == COFF_MACHINE_TI_1 || header.magic == COFF_MACHINE_TI_2
}

coff_is_executable :: #force_inline proc "contextless" (object: ^Coff_Object) -> bool {
	return object.header.flags & COFF_FLAG_EXECUTABLE != 0
}

// Finds out the byte order with the magic number.
@(private = "file")
guess_byte_order :: proc "contextless" (buffer: ^util.Buffer) -> (big_endian: bool, ok: bool) {
	magic: u16
	if !buffer_read(buffer, 0, &magic) {
		return false, false
	}
	if coff_is_known_magic(magic) {
		return false, true
	}
	return true, coff_is_known_magic(intrinsics.byte_swap(magic))
}

@(export)
rz_coff_supported_arch :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	_, ok := guess_byte_order(buffer)
	return c.bool(ok)
}

// Returns the number of bytes of an address, which is 2 for the DSPs of TI that
// address words of 16 bits. The sizes of their loaded sections and all addresses
// in the file count words, but rizin has an address for each byte. The C55x
// addresses the memory of the program by bytes.
@(export)
rz_coff_addr_scale :: proc "c" (object: ^Coff_Object) -> u32 {
	if !util.precondition(object != nil) {
		return 1
	}
	switch object.target {
	case COFF_TARGET_C1X_C2X_C5X, COFF_TARGET_C5400, COFF_TARGET_C2800:
		return 2
	}
	return 1
}

// Returns rz_coff_addr_scale() for the size of the section and the offsets in it.
// The sections with debug information are bytes for all targets.
coff_section_scale :: #force_inline proc "contextless" (object: ^Coff_Object, section: ^Coff_Section_Header) -> u64 {
	return u64(rz_coff_addr_scale(object)) if section.flags & COFF_SECTION_LOADABLE != 0 else 1
}

// Returns the number of bytes from the start of the section to the address.
// Symbols and relocations have addresses which include the one of their section,
// which is not always 0 in relocatable objects.
coff_section_offset :: proc "contextless" (
	object: ^Coff_Object,
	section: ^Coff_Section_Header,
	address: u32,
) -> u64 {
	return u64(address - section.vaddr) * coff_section_scale(object, section)
}

@(export)
rz_coff_perms_from_section_flags :: proc "c" (flags: u32) -> u64 {
	perm: u64
	if flags & COFF_SECTION_READ != 0 {
		perm |= io.PERM_R
	}
	if flags & COFF_SECTION_WRITE != 0 {
		perm |= io.PERM_W
	}
	if flags & COFF_SECTION_EXECUTE != 0 {
		perm |= io.PERM_X
	}
	if flags & COFF_SECTION_SHARED != 0 {
		perm |= io.PERM_SHAR
	}
	return perm
}

// Returns the text of a name with 8 bytes. It is an offset after the symbols if
// the first 4 bytes are 0. The result is empty if the name is nil or outside of
// the file, and always owned by the caller.
@(export)
rz_coff_symbol_name :: proc "c" (object: ^Coff_Object, name: [^]u8) -> cstring {
	NAME_SIZE :: size_of(Coff_Symbol{}.name)
	MAX_LENGTH :: 255
	if !util.precondition(object != nil) {
		return nil
	}
	if name == nil {
		return util.rz_str_dup("")
	}
	parts := intrinsics.unaligned_load((^[2]u32)(name))
	if parts[0] != 0 {
		return util.rz_str_ndup(name, NAME_SIZE)
	}
	offset := u64(pe_byte_order(parts[1], bool(object.big_endian)))
	header := &object.header
	address := u64(header.symbols_offset) + u64(header.symbol_count) * COFF_SYMBOL_SIZE + offset
	if address > u64(object.size) {
		return util.rz_str_dup("")
	}
	text: [MAX_LENGTH + 1]u8
	if util.rz_buf_read_at(object.buffer, address, raw_data(text[:]), MAX_LENGTH) < 1 {
		return util.rz_str_dup("")
	}
	return util.rz_str_dup(cstring(raw_data(text[:])))
}

// Compares a name, which can have an underscore as prefix.
@(private = "file")
is_named :: proc "contextless" (symbol: ^Coff_Symbol, expected: string) -> bool {
	name := mach0_fixed_text(&symbol.name)
	if len(name) != 0 && name[0] == '_' {
		name = name[1:]
	}
	return name == expected
}

// Returns the entry point in the optional header, or else that of a symbol whose
// name is common for it, see
// http://ftp.gnu.org/old-gnu/Manuals/ld-2.9.1/html_mono/ld.html#SEC24
@(export)
rz_coff_get_entry :: proc "c" (object: ^Coff_Object) -> ^Bin_Addr {
	symbols := coff_symbols(object)
	if len(symbols) == 0 {
		return nil
	}
	paddr: u64
	if object.header.optional_size >= size_of(Coff_Optional_Header) {
		paddr = u64(object.optional_header.entry)
	} else {
		sections := coff_section_headers(object)
		is_found := false
		for &symbol in symbols {
			number := int(symbol.section_number)
			if number >= 1 && number <= len(sections) && (is_named(&symbol, "start") || is_named(&symbol, "main")) {
				section := &sections[number - 1]
				paddr = u64(section.data_offset) + coff_section_offset(object, section, symbol.value)
				is_found = true
				break
			}
		}
		if !is_found {
			return nil
		}
	}
	entry := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if entry != nil {
		entry.paddr = paddr
	}
	return entry
}

@(private = "file")
read_header :: proc "contextless" (object: ^Coff_Object, source: Mach0_Source, offset: ^u64) -> bool {
	header := &object.header
	mach0_read(source, offset, header, Mach0_Run{2, 2}, Mach0_Run{4, 3}, Mach0_Run{2, 2}) or_return
	if is_ti_format(header) {
		return mach0_read(source, offset, &object.target, Mach0_Run{2, 1})
	}
	if header.magic == COFF_TARGET_C1X_C2X_C5X {
		object.target = header.magic
	}
	return true
}

// The section headers start after the size in the file header, which can be
// smaller or larger than the known members.
@(private = "file")
read_optional_header :: proc "contextless" (object: ^Coff_Object, source: Mach0_Source, offset: ^u64) -> bool {
	start := offset^
	size := object.header.optional_size
	offset^ += u64(size)
	if size < size_of(Coff_Optional_Header) {
		return true
	}
	return mach0_read(source, &start, &object.optional_header, Mach0_Run{2, 2}, Mach0_Run{4, 6})
}

// The section header after the name in the second version of the format of TI, see
// "Common Object File Format" (SPRAAO8). The counts have 32 bits.
@(private = "file")
Ti_Section_Members :: struct {
	paddr:         u32,
	vaddr:         u32,
	size:          u32,
	data_offset:   u32,
	relocs_offset: u32,
	lines_offset:  u32,
	reloc_count:   u32,
	line_count:    u32,
	flags:         u32,
	reserved:      u16,
	memory_page:   u16,
}

#assert(size_of(Ti_Section_Members) == 40)

// Reads the name, which has no byte order, and moves on to the member after it.
@(private = "file")
read_name :: proc "contextless" (source: Mach0_Source, offset: ^u64, name: ^[8]u8) -> bool {
	buffer_read(source.buffer, offset^, name) or_return
	offset^ += size_of(name^)
	return true
}

@(private = "file")
read_section_header :: proc "contextless" (
	source: Mach0_Source,
	offset: ^u64,
	section: ^Coff_Section_Header,
	is_ti_2: bool,
) -> bool {
	read_name(source, offset, &section.name) or_return
	if !is_ti_2 {
		return mach0_read(source, offset, &section.members, Mach0_Run{4, 6}, Mach0_Run{2, 2}, Mach0_Run{4, 1})
	}
	ti: Ti_Section_Members
	mach0_read(source, offset, &ti, Mach0_Run{4, 9}, Mach0_Run{2, 2}) or_return
	section.members = {
		paddr         = ti.paddr,
		vaddr         = ti.vaddr,
		size          = ti.size,
		data_offset   = ti.data_offset,
		relocs_offset = ti.relocs_offset,
		lines_offset  = ti.lines_offset,
		reloc_count   = u16(min(ti.reloc_count, u32(max(u16)))),
		line_count    = u16(min(ti.line_count, u32(max(u16)))),
		flags         = ti.flags,
	}
	return true
}

@(private = "file")
read_section_headers :: proc "contextless" (object: ^Coff_Object, source: Mach0_Source, offset: ^u64) -> bool {
	object.section_headers = util.rz_vector_new(size_of(Coff_Section_Header), nil, nil)
	if object.section_headers == nil {
		return false
	}
	is_ti_2 := object.header.magic == COFF_MACHINE_TI_2
	for _ in 0 ..< object.header.section_count {
		section: Coff_Section_Header
		read_section_header(source, offset, &section, is_ti_2) or_return
		if util.rz_vector_push(object.section_headers, &section) == nil {
			return false
		}
	}
	return true
}

// An executable has the addresses of the sections. Other files usually do not, so
// their sections are placed one after another.
@(private = "file")
assign_addresses :: proc "contextless" (object: ^Coff_Object) -> bool {
	ALIGNMENT :: 16
	sections := coff_section_headers(object)
	object.section_vaddrs = ([^]u64)(util.calloc(uint(max(len(sections), 1)), size_of(u64)))
	if object.section_vaddrs == nil {
		return false
	}
	is_executable := coff_is_executable(object)
	next: u64
	for &section, i in sections {
		if is_executable {
			object.section_vaddrs[i] = u64(section.vaddr) * u64(rz_coff_addr_scale(object))
			continue
		}
		object.section_vaddrs[i] = next
		// An empty section also gets its own address.
		size := u64(section.size) * coff_section_scale(object, &section)
		next = (next + max(size, 1) + ALIGNMENT - 1) &~ (ALIGNMENT - 1)
	}
	return true
}

// Reads the symbol at the offset and moves on to the next one.
coff_read_symbol :: proc "contextless" (source: Mach0_Source, offset: ^u64, symbol: ^Coff_Symbol) -> bool {
	read_name(source, offset, &symbol.name) or_return
	return mach0_read(source, offset, &symbol.members, Mach0_Run{4, 1}, Mach0_Run{2, 2}, Mach0_Run{1, 2})
}

@(private = "file")
read_symbols :: proc "contextless" (object: ^Coff_Object, source: Mach0_Source) -> bool {
	MAX_COUNT :: 0xffff
	count := object.header.symbol_count
	if count >= MAX_COUNT {
		return false
	}
	object.symbols = util.rz_vector_new(size_of(Coff_Symbol), nil, nil)
	if object.symbols == nil {
		return false
	}
	offset := u64(object.header.symbols_offset)
	for _ in 0 ..< count {
		symbol: Coff_Symbol
		coff_read_symbol(source, &offset, &symbol) or_return
		if util.rz_vector_push(object.symbols, &symbol) == nil {
			return false
		}
	}
	return true
}

// Returns the message for the first part which is malformed, or nil.
@(private = "file")
read_object :: proc "contextless" (object: ^Coff_Object) -> (error: cstring) {
	big_endian, ok := guess_byte_order(object.buffer)
	if !ok {
		return "failed to guess magic & endianness\n"
	}
	object.big_endian = c.bool(big_endian)
	source := Mach0_Source{object.buffer, big_endian}
	offset: u64
	if !read_header(object, source, &offset) {
		return "failed to init hdr\n"
	}
	if !read_optional_header(object, source, &offset) {
		return "failed to init optional hdr\n"
	}
	if !read_section_headers(object, source, &offset) {
		return "failed to init section header\n"
	}
	if !assign_addresses(object) {
		return "failed to init section VA table\n"
	}
	if !read_symbols(object, source) {
		return "failed to init symtable\n"
	}
	return nil
}

// Returns nil if the file is malformed. The object shares the buffer.
@(export)
rz_bin_coff_new_buf :: proc "c" (buffer: ^util.Buffer) -> ^Coff_Object {
	object := (^Coff_Object)(util.calloc(1, size_of(Coff_Object)))
	if object == nil {
		return nil
	}
	object.buffer = util.rz_buf_ref(buffer)
	object.size = c.size_t(util.rz_buf_size(buffer))
	object.bin_symbols = util.ht_up_new(nil, nil)
	object.bin_imports = util.ht_up_new(nil, nil)
	object.import_indices = util.ht_uu_new()
	if error := read_object(object); error != nil {
		log_error(error, "rz_bin_coff_new_buf")
		rz_bin_coff_free(object)
		return nil
	}
	return object
}

@(export)
rz_bin_coff_free :: proc "c" (object: ^Coff_Object) {
	if object == nil {
		return
	}
	util.ht_up_free(object.bin_symbols)
	util.ht_up_free(object.bin_imports)
	util.ht_uu_free(object.import_indices)
	util.free(object.section_vaddrs)
	util.rz_vector_free(object.section_headers)
	util.rz_vector_free(object.symbols)
	util.rz_buf_free(object.patched_buffer)
	util.rz_buf_free(object.buffer)
	util.free(object)
}
