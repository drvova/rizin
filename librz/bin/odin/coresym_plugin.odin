// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// A file consists of a header, the metadata with the segments and the name of the
// binary, and an element of a cache of CoreSymbolication.

@(private = "file")
FILE_MAGIC :: 0xff01ff02
@(private = "file")
METADATA_OFFSET :: 0x40
@(private = "file")
SEGMENT_SIZE :: 32
@(private = "file")
ELEMENT_MAGIC :: 0xa1b22b1a
@(private = "file")
ELEMENT_OFFSET :: 16

// The start of the metadata, the name follows.
@(private = "file")
Metadata_Header :: struct {
	cputype:        u32,
	cpusubtype:     u32,
	segments_count: u32,
	name_length:    u32,
}

@(private = "file")
Metadata :: struct {
	using header: Metadata_Header,
	// Offset of the first magic number of the element.
	end:          u64,
	arch:         cstring,
	bits:         c.int,
}

@(private = "file")
element_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Coresym_Element {
	return (^Coresym_Element)(file.o.bin_obj)
}

@(private = "file")
read_metadata :: proc "contextless" (buffer: ^util.Buffer) -> (metadata: Metadata, ok: bool) {
	if !buffer_read(buffer, METADATA_OFFSET, &metadata.header) {
		log_error("bin_sym: cannot read symbols_metadata_t.\n", "read_metadata")
		return
	}
	if u64(metadata.name_length) >= util.rz_buf_size(buffer) {
		log_error("bin_sym: detected symbols_metadata_t name length overflow.\n", "read_metadata")
		return
	}
	#partial switch Mach0_Cpu_Type(metadata.cputype) {
	case .Arm:
		metadata.arch, metadata.bits = "arm", 32
	case .Arm64, .Arm64_32:
		metadata.arch, metadata.bits = "arm", 64
	case:
		metadata.arch, metadata.bits = "x86", 32
	}
	metadata.end =
		METADATA_OFFSET +
		u64(metadata.segments_count) * SEGMENT_SIZE +
		u64(metadata.name_length + size_of(Metadata_Header))
	// There are two magic numbers, but some files have 8 bytes less before them.
	magic: u32
	buffer_read(buffer, metadata.end + 8, &magic) or_return
	if magic != ELEMENT_MAGIC {
		metadata.end -= 8
	}
	return metadata, true
}

@(private = "file")
has_element_magic :: proc "contextless" (buffer: ^util.Buffer, offset: u64) -> bool {
	magic: u32
	return buffer_read(buffer, offset, &magic) && magic == ELEMENT_MAGIC
}

// Load the element whose magic numbers are at an offset, or 8 bytes before it.
@(private = "file")
load_element :: proc "contextless" (file: ^Bin_File, buffer: ^util.Buffer, start: i32, bits: c.int, name: cstring) -> ^Coresym_Element {
	// Negative offsets are larger than all files.
	offset := u64(start)
	if offset >= util.rz_buf_size(buffer) {
		return nil
	}
	if !has_element_magic(buffer, offset) || !has_element_magic(buffer, offset + 8) {
		if offset < 8 {
			log_text(.Warn, "%s", "bin: symbols: rz_buf_read_at failed\n", "load_element")
			return nil
		}
		if has_element_magic(buffer, offset - 8) {
			offset -= 8
		} else {
			util.rz_log(
				"load_element",
				#file,
				#line,
				.Error,
				nil,
				"bin: symbols: 0x%08x  parsing error: invalid magic retry\n",
				start,
			)
		}
	}
	return rz_coresym_cache_element_new(file, buffer, offset + ELEMENT_OFFSET, bits, name)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !check_buffer(buffer) {
		log_error("bin_sym: invalid headers\n", "load_buffer")
		return false
	}
	metadata := read_metadata(buffer) or_return
	name: [^]u8
	defer util.free(name)
	if length := metadata.name_length; length != 0 {
		name = new_zeroed_array(u8, u64(length) + 1)
		if name == nil || !buffer_read_slice(buffer, METADATA_OFFSET + size_of(Metadata_Header), name[:length]) {
			return false
		}
	}
	object.bin_obj = load_element(file, buffer, i32(metadata.end), metadata.bits, cstring(name))
	return object.bin_obj != nil
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: u32
	return buffer_read(buffer, 0, &magic) && magic == FILE_MAGIC
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	rz_coresym_cache_element_free(element_of(file))
}

// The name must not be nil, only its first characters up to max_length are used.
@(private = "file")
new_section :: proc "contextless" (name: cstring, max_length: int) -> ^Bin_Section {
	section := new_zeroed(Bin_Section)
	if section == nil {
		return nil
	}
	section.name = util.rz_str_ndup(([^]u8)(name), max_length)
	section.perm = io.PERM_R
	if util.strstr(section.name, "TEXT") != nil {
		section.perm |= io.PERM_X
	}
	return section
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	MAX_SEGMENT_NAME :: 16
	MAX_SECTION_NAME :: 256
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if !util.precondition(result != nil && file.o != nil && file.o.bin_obj != nil) {
		return result
	}
	element := element_of(file)
	for &segment in element.segments[:element.hdr.n_segments] {
		if section := new_section(segment.name, MAX_SEGMENT_NAME); section != nil {
			section.size = segment.size
			section.vsize = segment.vsize
			section.paddr = segment.paddr
			section.vaddr = segment.vaddr
			section.is_segment = true
			append_pointer(result, section)
		}
	}
	for &source in element.sections[:element.hdr.n_sections] {
		if section := new_section(source.name, MAX_SECTION_NAME); section != nil {
			section.size = source.size
			section.vsize = source.size
			section.paddr = source.paddr
			section.vaddr = source.vaddr
			append_pointer(result, section)
		}
	}
	return result
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

// The size of the binary is not known.
@(private = "file")
size :: proc "c" (file: ^Bin_File) -> u64 {
	return max(u64)
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	metadata, ok := read_metadata(file.buf)
	if !ok {
		return nil
	}
	result := new_zeroed(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.bclass = util.rz_str_dup("symbols")
	result.os = util.rz_str_dup("unknown")
	result.arch = util.rz_str_dup(metadata.arch)
	result.bits = metadata.bits
	result.type = util.rz_str_dup("Symbols file")
	result.subsystem = util.rz_str_dup("llvm")
	result.has_va = true
	return result
}

@(private = "file")
add_symbol :: proc "contextless" (result: ^util.Pointer_Vector, element: ^Coresym_Element, source: ^Coresym_Symbol) -> bool {
	symbol := new_zeroed(Bin_Symbol)
	if symbol == nil {
		return false
	}
	symbol.dname = util.rz_str_dup(source.name)
	symbol.name = util.rz_str_dup(source.mangled_name)
	symbol.paddr = u64(source.paddr)
	symbol.vaddr = rz_coresym_cache_element_pa2va(element, symbol.paddr)
	symbol.size = source.size
	symbol.type = BIN_TYPE_FUNC_STR
	symbol.bind = "NONE"
	append_pointer(result, symbol)
	return true
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if !util.precondition(result != nil && file.o != nil && file.o.bin_obj != nil) {
		return result
	}
	element := element_of(file)
	known := util.rz_set_u_new()
	if known == nil {
		return result
	}
	defer util.rz_set_u_free(known)
	for &symbol in element.lined_symbols[:element.hdr.n_lined_symbols] {
		address := u64(symbol.sym.paddr)
		if !util.rz_set_u_contains(known, address) && add_symbol(result, element, &symbol.sym) {
			util.rz_set_u_add(known, address)
		}
	}
	// Symbols without lines can share an address.
	for &symbol in element.symbols[:element.hdr.n_symbols] {
		if !util.rz_set_u_contains(known, u64(symbol.paddr)) {
			add_symbol(result, element, &symbol)
		}
	}
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	add :: util.rz_structured_data_map_add_unsigned
	add_string :: util.rz_structured_data_map_add_string
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	element := element_of(file)
	header := element.hdr
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	output := util.rz_structured_data_map_add_map(root, "symbols")
	if output == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	add(output, "cs_version", u64(header.version), false)
	add(output, "size", u64(header.size), false)
	binary := util.rz_structured_data_map_add_map(output, "binary")
	if binary == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	add_string(binary, "name", element.file_name if element.file_name != nil else "")
	add_string(binary, "version", element.binary_version if element.binary_version != nil else "")

	uuid: [2 * size_of(header.uuid) + 1]u8
	util.rz_hex_bin2str(&header.uuid[0], size_of(header.uuid), &uuid[0])
	add_string(output, "uuid", cstring(&uuid[0]))
	add(output, "n_segments", u64(header.n_segments), false)
	add(output, "n_sections", u64(header.n_sections), false)
	add(output, "n_symbols", u64(header.n_symbols), false)
	add(output, "n_lined_symbols", u64(header.n_lined_symbols), false)
	add(output, "n_line_info", u64(header.n_line_info), false)
	return root
}

// Add the position of an address range, which has at least one byte.
@(private = "file")
add_line :: proc "contextless" (
	builder: ^Bin_Source_Line_Info_Builder,
	element: ^Coresym_Element,
	paddr, size: u32,
	position: Coresym_Position,
) {
	address := rz_coresym_cache_element_pa2va(element, u64(paddr))
	rz_bin_source_line_info_builder_push_sample(builder, address, position.line, position.col, position.file)
	rz_bin_source_line_info_builder_push_sample(builder, address + u64(max(size, 1)), 0, 0, nil)
}

@(private = "file")
lines :: proc "c" (file: ^Bin_File) -> ^Bin_Source_Line_Info {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	element := element_of(file)
	if element == nil || element.hdr == nil {
		return nil
	}
	builder: Bin_Source_Line_Info_Builder
	rz_bin_source_line_info_builder_init(&builder)
	for &symbol in element.lined_symbols[:element.hdr.n_lined_symbols] {
		add_line(&builder, element, symbol.sym.paddr, symbol.sym.size, symbol.flc)
	}
	for &line in element.line_info[:element.hdr.n_line_info] {
		add_line(&builder, element, line.paddr, line.size, line.flc)
	}
	return rz_bin_source_line_info_builder_build_and_fini(&builder)
}

@(export)
rz_bin_plugin_symbols: Bin_Plugin = {
	name          = "symbols",
	desc          = "Apple Symbols file",
	license       = "MIT",
	author        = "pancake",
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	symbols       = symbols,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	size          = size,
	baddr         = baddr,
	info          = info,
	bin_structure = structure,
	destroy       = destroy,
	lines         = lines,
}
