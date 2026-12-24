// SPDX-FileCopyrightText: 2020 mrmacete <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The types of coresymbolication.h, the content of a cache of CoreSymbolication.
// test_coresym_layout checks the C side of the layouts.

// Mirrors RzCoreSymCacheElementHdr, which has the layout of the file.
Coresym_Header :: struct {
	version:         u32,
	// The size of the element, all offsets are relative to its start.
	size:            u32,
	n_segments:      u32,
	n_sections:      u32,
	n_symbols:       u32,
	n_lined_symbols: u32,
	n_line_info:     u32,
	f:               u32,
	g:               u32,
	h:               u32,
	file_name_off:   u32,
	version_off:     u32,
	k:               u32,
	uuid:            [16]u8,
	cputype:         u32,
	cpusubtype:      u32,
	o:               u32,
	strings_off:     u32,
	p:               u32,
}

// Mirrors RzCoreSymCacheElementSegment.
Coresym_Segment :: struct {
	paddr: u64,
	vaddr: u64,
	size:  u64,
	vsize: u64,
	name:  cstring,
}

// Mirrors RzCoreSymCacheElementSection.
Coresym_Section :: struct {
	paddr: u64,
	vaddr: u64,
	size:  u64,
	name:  cstring,
}

// Mirrors RzCoreSymCacheElementFLC, a position in the source.
Coresym_Position :: struct {
	file: cstring,
	line: u32,
	col:  u32,
}

// Mirrors RzCoreSymCacheElementLineInfo.
Coresym_Line_Info :: struct {
	paddr: u32,
	size:  u32,
	flc:   Coresym_Position,
}

// Mirrors RzCoreSymCacheElementSymbol.
Coresym_Symbol :: struct {
	paddr:        u32,
	size:         u32,
	unk1:         u32,
	name:         cstring,
	mangled_name: cstring,
	unk2:         i32,
}

// Mirrors RzCoreSymCacheElementLinedSymbol.
Coresym_Lined_Symbol :: struct {
	sym: Coresym_Symbol,
	flc: Coresym_Position,
}

// Mirrors RzCoreSymCacheElement. The counts of the arrays are in the header.
Coresym_Element :: struct {
	hdr:            ^Coresym_Header,
	file_name:      cstring,
	binary_version: cstring,
	segments:       [^]Coresym_Segment,
	sections:       [^]Coresym_Section,
	symbols:        [^]Coresym_Symbol,
	lined_symbols:  [^]Coresym_Lined_Symbol,
	line_info:      [^]Coresym_Line_Info,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Coresym_Header, uuid) == 52)
	#assert(offset_of(Coresym_Header, strings_off) == 80)
	#assert(size_of(Coresym_Header) == 88)
	#assert(offset_of(Coresym_Segment, name) == 32)
	#assert(size_of(Coresym_Segment) == 40)
	#assert(offset_of(Coresym_Section, name) == 24)
	#assert(size_of(Coresym_Section) == 32)
	#assert(size_of(Coresym_Position) == 16)
	#assert(offset_of(Coresym_Line_Info, flc) == 8)
	#assert(size_of(Coresym_Line_Info) == 24)
	#assert(offset_of(Coresym_Symbol, name) == 16)
	#assert(offset_of(Coresym_Symbol, unk2) == 32)
	#assert(size_of(Coresym_Symbol) == 40)
	#assert(offset_of(Coresym_Lined_Symbol, flc) == 40)
	#assert(size_of(Coresym_Lined_Symbol) == 56)
	#assert(offset_of(Coresym_Element, segments) == 24)
	#assert(offset_of(Coresym_Element, line_info) == 56)
	#assert(size_of(Coresym_Element) == 64)
}

// The entries of the arrays in the file, which follow the header in this order.

@(private = "file")
Segment_Entry :: struct {
	address: u64,
	size:    u64,
	// Not terminated if all bytes are used.
	name:    [16]u8,
}

// There is unused space at the end for W = u32.
@(private = "file")
Section_Entry :: struct($W: typeid) {
	address: W,
	size:    W,
	name:    W,
}

@(private = "file")
Symbol_Entry :: struct {
	address:      u32,
	size:         u32,
	unknown_1:    u32,
	name:         u32,
	mangled_name: u32,
	unknown_2:    i32,
}

@(private = "file")
Lined_Symbol_Entry :: struct {
	symbol: Symbol_Entry,
	file:   u32,
	line:   u32,
	column: u32,
}

@(private = "file")
Line_Entry :: struct {
	address: u32,
	size:    u32,
	file:    u32,
	line:    u32,
	column:  u32,
}

@(private = "file")
SECTION_SIZE_32 :: 16
@(private = "file")
SECTION_SIZE_64 :: 24
// Of two arrays with an element for each symbol, whose meaning is not known.
@(private = "file")
UNKNOWN_PAIR_SIZE :: 8

#assert(size_of(Segment_Entry) == 32)
#assert(size_of(Section_Entry(u64)) == SECTION_SIZE_64)
#assert(size_of(Symbol_Entry) == 24)
#assert(size_of(Lined_Symbol_Entry) == 36)
#assert(size_of(Line_Entry) == 20)

@(private = "file")
Parser :: struct {
	using element:          ^Coresym_Element,
	data:                   []u8,
	// Offsets of the arrays, can be after the end.
	sections_at:            u64,
	symbols_at:             u64,
	lined_symbols_at:       u64,
	line_info_at:           u64,
	strings_at:             u64,
	// The offsets of names are relative to the strings, else to their entry.
	is_relative_to_strings: bool,
	page_zero_size:         u64,
}

@(export)
rz_coresym_cache_element_free :: proc "c" (element: ^Coresym_Element) {
	if element == nil {
		return
	}
	header := element.hdr
	if element.segments != nil {
		for segment in element.segments[:header.n_segments] {
			util.free(rawptr(segment.name))
		}
	}
	if element.sections != nil {
		for section in element.sections[:header.n_sections] {
			util.free(rawptr(section.name))
		}
	}
	if element.symbols != nil {
		for &symbol in element.symbols[:header.n_symbols] {
			free_names(&symbol)
		}
	}
	if element.lined_symbols != nil {
		for &symbol in element.lined_symbols[:header.n_lined_symbols] {
			free_names(&symbol.sym)
			util.free(rawptr(symbol.flc.file))
		}
	}
	if element.line_info != nil {
		for line in element.line_info[:header.n_line_info] {
			util.free(rawptr(line.flc.file))
		}
	}
	util.free(element.segments)
	util.free(element.sections)
	util.free(element.symbols)
	util.free(element.lined_symbols)
	util.free(element.line_info)
	util.free(header)
	util.free(rawptr(element.file_name))
	util.free(rawptr(element.binary_version))
	util.free(element)
}

@(private = "file")
free_names :: proc "contextless" (symbol: ^Coresym_Symbol) {
	util.free(rawptr(symbol.name))
	util.free(rawptr(symbol.mangled_name))
}

// Returns the address itself if it is not in a segment. The start of a segment is
// not in it. Hot: called for every symbol and line.
@(export)
rz_coresym_cache_element_pa2va :: proc "c" (element: ^Coresym_Element, paddr: u64) -> u64 {
	for &segment in element.segments[:element.hdr.n_segments] {
		if segment.size != 0 && segment.paddr < paddr && paddr - segment.paddr < segment.size {
			return paddr - segment.paddr + segment.vaddr
		}
	}
	return paddr
}

// Returns the string at an offset, which ends at the latest at the end of the
// data, to be released with free(). It is nil if the offset is invalid.
@(private = "file")
new_string :: proc "contextless" (data: []u8, origin, offset: u64) -> cstring {
	size := u64(len(data))
	if origin >= size || offset >= size - origin {
		return nil
	}
	rest := data[origin + offset:]
	return util.rz_str_ndup(raw_data(rest), len(rest))
}

// Returns the string of an entry at an offset.
@(private = "file")
new_name :: #force_inline proc "contextless" (p: ^Parser, entry_at: u64, offset: u32) -> cstring {
	return new_string(p.data, p.strings_at if p.is_relative_to_strings else entry_at, u64(offset))
}

// Limit a count to the number of entries that fit into the data.
@(private = "file")
limit_count :: proc "contextless" (p: ^Parser, count: ^u32, start, entry_size: u64) {
	size := u64(len(p.data))
	count^ = u32(min(u64(count^), (size - start) / entry_size)) if start < size else 0
}

// Compute the offsets of the arrays, and limit their counts.
@(private = "file")
locate_arrays :: proc "contextless" (p: ^Parser, section_size: u64) {
	SEGMENTS_AT :: size_of(Coresym_Header)
	header := p.hdr
	p.sections_at = SEGMENTS_AT + u64(header.n_segments) * size_of(Segment_Entry)
	p.symbols_at = p.sections_at + u64(header.n_sections) * section_size
	p.lined_symbols_at = p.symbols_at + u64(header.n_symbols) * size_of(Symbol_Entry)
	p.line_info_at = p.lined_symbols_at + u64(header.n_lined_symbols) * size_of(Lined_Symbol_Entry)
	p.strings_at = p.line_info_at + u64(header.n_line_info) * size_of(Line_Entry) + u64(header.n_symbols) * UNKNOWN_PAIR_SIZE
	limit_count(p, &header.n_segments, SEGMENTS_AT, size_of(Segment_Entry))
	limit_count(p, &header.n_sections, p.sections_at, section_size)
	limit_count(p, &header.n_symbols, p.symbols_at, size_of(Symbol_Entry))
	limit_count(p, &header.n_lined_symbols, p.lined_symbols_at, size_of(Lined_Symbol_Entry))
	limit_count(p, &header.n_line_info, p.line_info_at, size_of(Line_Entry))
}

@(private = "file")
read_segments :: proc "contextless" (p: ^Parser) -> bool {
	count := p.hdr.n_segments
	if count == 0 {
		return true
	}
	p.segments = new_zeroed_array(Coresym_Segment, u64(count))
	if p.segments == nil {
		return false
	}
	page_zero: ^Coresym_Segment
	for &segment, i in p.segments[:count] {
		at := size_of(Coresym_Header) + i * size_of(Segment_Entry)
		if at + size_of(Segment_Entry) >= len(p.data) {
			// Something has to follow, at least the strings.
			return false
		}
		entry := load_value(p.data[at:], Segment_Entry)
		segment.name = util.rz_str_ndup(&entry.name[0], size_of(entry.name))
		if segment.name == nil {
			return false
		}
		segment.vsize = entry.size
		if util.strcmp(segment.name, "__PAGEZERO") == 0 {
			p.page_zero_size = entry.size
			page_zero = &segment
			continue
		}
		segment.paddr = entry.address
		segment.vaddr = entry.address
		segment.size = entry.size
	}
	for &segment in p.segments[:count] {
		if &segment != page_zero && segment.vaddr < p.page_zero_size {
			segment.vaddr += p.page_zero_size
		}
	}
	return true
}

@(private = "file")
read_sections :: proc "contextless" (p: ^Parser, $W: typeid, entry_size: u64) -> bool {
	count := p.hdr.n_sections
	if count == 0 {
		return true
	}
	p.sections = new_zeroed_array(Coresym_Section, u64(count))
	if p.sections == nil {
		return false
	}
	for &section, i in p.sections[:count] {
		at := p.sections_at + u64(i) * entry_size
		if at + size_of(Section_Entry(W)) >= u64(len(p.data)) {
			return false
		}
		entry := load_value(p.data[at:], Section_Entry(W))
		if i == 0 && entry.name == 0 {
			p.is_relative_to_strings = true
		}
		section.paddr = u64(entry.address)
		section.vaddr = section.paddr
		if section.vaddr < p.page_zero_size {
			section.vaddr += p.page_zero_size
		}
		section.size = u64(entry.size)
		section.name = new_string(p.data, p.strings_at if p.is_relative_to_strings else at, u64(entry.name))
		if section.name == nil {
			return false
		}
	}
	return true
}

@(private = "file")
fill_symbol :: proc "contextless" (p: ^Parser, symbol: ^Coresym_Symbol, entry: Symbol_Entry, at: u64) -> bool {
	symbol.paddr = entry.address
	symbol.size = entry.size
	symbol.unk1 = entry.unknown_1
	symbol.unk2 = entry.unknown_2
	symbol.name = new_name(p, at, entry.name)
	if symbol.name == nil {
		return false
	}
	symbol.mangled_name = new_name(p, at, entry.mangled_name)
	return symbol.mangled_name != nil
}

@(private = "file")
read_symbols :: proc "contextless" (p: ^Parser) -> bool {
	count := p.hdr.n_symbols
	if count == 0 {
		return true
	}
	p.symbols = new_zeroed_array(Coresym_Symbol, u64(count))
	if p.symbols == nil {
		return false
	}
	for &symbol, i in p.symbols[:count] {
		at := p.symbols_at + u64(i) * size_of(Symbol_Entry)
		fill_symbol(p, &symbol, load_value(p.data[at:], Symbol_Entry), at) or_return
	}
	return true
}

@(private = "file")
read_lined_symbols :: proc "contextless" (p: ^Parser) -> bool {
	count := p.hdr.n_lined_symbols
	if count == 0 {
		return true
	}
	p.lined_symbols = new_zeroed_array(Coresym_Lined_Symbol, u64(count))
	if p.lined_symbols == nil {
		return false
	}
	for &symbol, i in p.lined_symbols[:count] {
		at := p.lined_symbols_at + u64(i) * size_of(Lined_Symbol_Entry)
		entry := load_value(p.data[at:], Lined_Symbol_Entry)
		fill_symbol(p, &symbol.sym, entry.symbol, at) or_return
		symbol.flc = {new_name(p, at, entry.file), entry.line, entry.column}
		if symbol.flc.file == nil {
			return false
		}
	}
	return true
}

@(private = "file")
read_line_info :: proc "contextless" (p: ^Parser) -> bool {
	count := p.hdr.n_line_info
	if count == 0 {
		return true
	}
	p.line_info = new_zeroed_array(Coresym_Line_Info, u64(count))
	if p.line_info == nil {
		return false
	}
	for &line, i in p.line_info[:count] {
		at := p.line_info_at + u64(i) * size_of(Line_Entry)
		entry := load_value(p.data[at:], Line_Entry)
		line = {
			paddr = entry.address,
			size  = entry.size,
			flc   = {new_name(p, at, entry.file), entry.line, entry.column},
		}
		if line.flc.file == nil {
			return false
		}
	}
	return true
}

@(private = "file")
read_element :: proc "contextless" (p: ^Parser, bits: c.int, file_name: cstring) -> bool {
	header := p.hdr
	if file_name != nil {
		p.file_name = util.rz_str_dup(file_name)
	} else if header.file_name_off != 0 {
		p.file_name = new_string(p.data, 0, u64(header.file_name_off))
	}
	if header.version_off != 0 {
		p.binary_version = new_string(p.data, 0, u64(header.version_off))
	}
	section_size := u64(SECTION_SIZE_32 if bits == 32 else SECTION_SIZE_64)
	locate_arrays(p, section_size)
	read_segments(p) or_return
	(read_sections(p, u32, section_size) if bits == 32 else read_sections(p, u64, section_size)) or_return
	return read_symbols(p) && read_lined_symbols(p) && read_line_info(p)
}

// Returns an element without content, or nil.
@(private = "file")
read_header :: proc "contextless" (buffer: ^util.Buffer, offset: u64) -> ^Coresym_Element {
	header: Coresym_Header
	if !buffer_read(buffer, offset, &header) {
		return nil
	}
	if header.version != 1 {
		util.rz_log(
			"read_header",
			#file,
			#line,
			.Error,
			nil,
			"Unsupported CoreSymbolication cache version (%d)\n",
			header.version,
		)
		return nil
	}
	if header.size == 0 || u64(header.size) > util.rz_buf_size(buffer) - offset {
		util.rz_log(
			"read_header",
			#file,
			#line,
			.Error,
			nil,
			"Corrupted CoreSymbolication header: size out of bounds (0x%x)\n",
			header.size,
		)
		return nil
	}
	element := new_zeroed(Coresym_Element)
	if element == nil {
		return nil
	}
	element.hdr = new_zeroed(Coresym_Header)
	if element.hdr == nil {
		util.free(element)
		return nil
	}
	element.hdr^ = header
	return element
}

// Parse the element at an offset. bits is the size of an address, 32 or 64. The
// name of the file is taken from the element if file_name is nil. Returns nil if
// it is invalid, otherwise the caller has to release it with
// rz_coresym_cache_element_free().
@(export)
rz_coresym_cache_element_new :: proc "c" (
	file: ^Bin_File,
	buffer: ^util.Buffer,
	offset: u64,
	bits: c.int,
	file_name: cstring,
) -> ^Coresym_Element {
	element := read_header(buffer, offset)
	if element == nil {
		return nil
	}
	size := element.hdr.size
	data := ([^]u8)(util.malloc(c.size_t(size)))
	defer util.free(data)
	p := Parser {
		element = element,
		data    = data[:size],
	}
	if data == nil || !buffer_read_slice(buffer, offset, p.data) || !read_element(&p, bits, file_name) {
		rz_coresym_cache_element_free(element)
		return nil
	}
	return element
}
