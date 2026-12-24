// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2017-2018 rkx1209 <rkx1209dev@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Loader for the executables (NSO) of the Nintendo Switch, whose segments are
// compressed. The virtual file has their content.

@(private = "file")
Segment :: struct {
	// Of the compressed data in the file. It ends at the next segment.
	offset:  u32le,
	// Relative to the base address.
	address: u32le,
	// Uncompressed
	size:    u32le,
}

@(private = "file")
Header :: struct {
	magic:          [4]u8,
	padding:        [3]u32le,
	text:           Segment,
	padding3:       u32le,
	read_only_data: Segment,
	padding4:       u32le,
	data:           Segment,
	bss_size:       u32le,
}
#assert(size_of(Header) == 64)

@(private = "file")
Object :: struct {
	header:  Header,
	symbols: Nxo_Symbols,
	content: ^util.Buffer,
}

@(private = "file")
BASE_ADDRESS :: 0x8000000
@(private = "file")
VIRTUAL_FILE_NAME :: "decompressed"

// A byte of an LZ4 block stands for up to this number of bytes of the content.
@(private = "file")
MAX_LZ4_RATIO :: 255

@(private = "file", default_calling_convention = "c")
foreign _ {
	// From liblz4. Returns the number of written bytes, or a negative value.
	LZ4_decompress_safe :: proc(source, destination: [^]u8, source_size, capacity: c.int) -> c.int ---
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return BASE_ADDRESS
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [4]u8
	return util.rz_buf_size(buffer) >= 0x20 && buffer_read(buffer, 0, &magic) && nxo_format_name(magic) != nil
}

// Decompress a block that has to give exactly the bytes of content.
@(private = "file")
decompress :: proc "contextless" (buffer: ^util.Buffer, offset, size: u64, content: []u8) -> bool {
	content_size := u64(len(content))
	if size == 0 ||
	   size > u64(max(c.int)) ||
	   content_size > u64(max(c.int)) ||
	   content_size / MAX_LZ4_RATIO > size {
		return false
	}
	block := new_zeroed_array(u8, size)
	defer util.free(block)
	if block == nil || !buffer_read_slice(buffer, offset, block[:size]) {
		return false
	}
	return LZ4_decompress_safe(block, raw_data(content), c.int(size), c.int(content_size)) == c.int(content_size)
}

// Returns the content of all segments one after the other, or nil.
@(private = "file")
new_content :: proc "contextless" (header: ^Header, buffer: ^util.Buffer) -> ^util.Buffer {
	PROCEDURE :: "load_buffer"
	file_size := util.rz_buf_size(buffer)
	text, read_only_data, data := header.text, header.read_only_data, header.data
	if u64(read_only_data.offset) >= file_size {
		log_error("NSO file smaller than ro section offset\n", PROCEDURE)
		return nil
	}
	data_start := u64(text.size) + u64(read_only_data.size)
	size := data_start + u64(data.size)
	// Do not allocate memory for content which can't be in the file.
	if size / MAX_LZ4_RATIO > file_size {
		log_error("Invalid size of the NSO sections\n", PROCEDURE)
		return nil
	}
	content := new_zeroed_array(u8, size)
	if content == nil {
		return nil
	}
	message: cstring
	if !decompress(buffer, u64(text.offset), u64(read_only_data.offset - text.offset), content[:text.size]) {
		message = "Failed to decompress NSO text section\n"
	} else if !decompress(
		buffer,
		u64(read_only_data.offset),
		u64(data.offset - read_only_data.offset),
		content[text.size:data_start],
	) {
		message = "Failed to decompress NSO ro section\n"
	} else if !decompress(buffer, u64(data.offset), file_size - u64(data.offset), content[data_start:size]) {
		message = "Failed to decompress NSO data section\n"
	} else if result := util.rz_buf_new_with_pointers(content, size, true); result != nil {
		return result
	}
	if message != nil {
		log_error(message, PROCEDURE)
	}
	util.free(content)
	return nil
}

@(private = "file")
load :: proc "contextless" (object: ^Object, buffer: ^util.Buffer) -> bool {
	object.symbols = nxo_new_symbols()
	if object.symbols.methods == nil ||
	   object.symbols.imports == nil ||
	   util.rz_buf_size(buffer) < size_of(Header) {
		return false
	}
	buffer_read_record(buffer, 0, &object.header) or_return
	object.content = new_content(&object.header, buffer)
	if object.content == nil {
		return false
	}
	module_offset: u32le
	buffer_read(object.content, u64(offset_of(Nxo_Start, module_offset)), &module_offset) or_return
	util.rz_log(
		"load_buffer",
		#file,
		#line,
		.Info,
		nil,
		"MOD Offset = 0x%llx\n",
		c.ulonglong(module_offset),
	)
	nxo_parse_module(object.symbols, object.content, u32(module_offset), BASE_ADDRESS)
	return true
}

@(private = "file")
free_object :: proc "contextless" (object: ^Object) {
	if object != nil {
		util.rz_pvector_free(object.symbols.methods)
		util.rz_pvector_free(object.symbols.imports)
		util.rz_buf_free(object.content)
		util.free(object)
	}
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	if !util.precondition(file != nil && buffer != nil) {
		return false
	}
	result := new_zeroed(Object)
	if result == nil {
		return false
	}
	if !load(result, buffer) {
		free_object(result)
		object.bin_obj = nil
		return false
	}
	object.bin_obj = result
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	free_object(console_object(file, Object))
}

@(private = "file")
binsym :: proc "c" (file: ^Bin_File, type: Bin_Special_Symbol) -> ^Bin_Addr {
	return nil
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	OFFSET :: u64(offset_of(Header, text))
	offset, address: u32le
	if !buffer_read_record(file.buf, OFFSET + u64(offset_of(Segment, offset)), &offset) ||
	   !buffer_read_record(file.buf, OFFSET + u64(offset_of(Segment, address)), &address) {
		return nil
	}
	return console_new_entry({paddr = u64(offset), vaddr = u64(address) + BASE_ADDRESS})
}

@(private = "file")
get_sdb :: proc "c" (file: ^Bin_File) -> ^util.Sdb {
	return nxo_set_sdb(file, proc "contextless" (sdb: ^util.Sdb) {
		util.sdb_num_set(sdb, "nso_start.offset", 0)
		util.sdb_num_set(sdb, "nso_start.size", 16)
		util.sdb_set(sdb, "nso_start.format", "xxq unused mod_memoffset padding")
		util.sdb_num_set(sdb, "nso_header.offset", 0)
		util.sdb_num_set(sdb, "nso_header.size", 0x40)
		util.sdb_set(
			sdb,
			"nso_header.format",
			"xxxxxxxxxxxx magic unk size unk2 text_offset text_size ro_offset ro_size data_offset data_size bss_size unk3",
		)
	})
}

@(private = "file")
virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_virtual_file_free)))
	if result == nil {
		return nil
	}
	object := console_object(file, Object)
	if object.content != nil {
		console_append(result, Bin_Virtual_File{name = util.rz_str_dup(VIRTUAL_FILE_NAME), buf = object.content})
	}
	return result
}

@(private = "file")
add_map :: proc "contextless" (maps: ^util.Pointer_Vector, name: cstring, segment: Segment, offset: u64, permissions: u32) {
	console_append(
		maps,
		Bin_Map {
			name = util.rz_str_dup(name),
			paddr = offset,
			psize = u64(segment.size),
			vsize = u64(segment.size),
			vaddr = u64(segment.address) + BASE_ADDRESS,
			perm = permissions,
			vfile_name = util.rz_str_dup(VIRTUAL_FILE_NAME),
		},
	)
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	header := console_object(file, Object).header
	add_map(result, "text", header.text, 0, CONSOLE_PERM_RX)
	add_map(result, "ro", header.read_only_data, u64(header.text.size), io.PERM_R)
	add_map(result, "data", header.data, u64(header.text.size + header.read_only_data.size), CONSOLE_PERM_RW)
	return result
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	header_size: u32le
	if !buffer_read(file.buf, u64(offset_of(Header, text)), &header_size) {
		return nil
	}
	result := console_new_sections()
	if result == nil {
		return nil
	}
	console_add_section(result, "header", 0, header_size, 0, header_size, io.PERM_R)
	console_add_sections_of_maps(result, maps(file))
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	magic: [4]u8
	if !buffer_read(file.buf, 0, &magic) {
		return nil
	}
	format := nxo_format_name(magic)
	return nxo_new_info(file, format if format != nil else "nso", "program", "EXEC (executable file)")
}

@(export)
rz_bin_plugin_nso: Bin_Plugin = {
	name          = "nso",
	desc          = "Nintendo Switch NSO",
	license       = "MIT",
	author        = "rkx1209",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	baddr         = baddr,
	binsym        = binsym,
	entries       = entries,
	virtual_files = virtual_files,
	maps          = maps,
	sections      = sections,
	get_sdb       = get_sdb,
	info          = info,
}
