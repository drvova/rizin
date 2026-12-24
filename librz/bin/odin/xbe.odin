// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2014-2019 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Executables of the first Xbox and of Sega Chihiro.
package rz_bin

import "core:c"
import util "rz:util/odin"
import io "rz:io/odin"

@(private = "file")
MAGIC :: "XBEH"

// The addresses of the entry point and of the kernel imports are stored with an XOR key,
// which depends on the kind of machine.
@(private = "file")
Keys :: struct {
	entry:  u32,
	kernel: u32,
}
@(private = "file")
RETAIL_KEYS :: Keys{0xa8fc57ab, 0x5b6d40b6}
@(private = "file")
DEBUG_KEYS :: Keys{0x94859d4b, 0xefb1f152}
@(private = "file")
CHIHIRO_KEYS :: Keys{0x40b5c16e, 0x2290059d}
// Images are smaller, a larger entry point was decoded with the wrong key.
@(private = "file")
ENTRY_LIMIT :: 0x1000000

// Kernel imports are ordinals with this bit.
@(private = "file")
IMPORT_BY_ORDINAL :: 0x80000000

@(private = "file")
SECTION_WRITABLE :: 0x01
@(private = "file")
SECTION_EXECUTABLE :: 0x04

@(private = "file")
Flag :: struct {
	bit:  u32,
	name: cstring,
}

@(rodata, private = "file")
section_flags := [?]Flag {
	{SECTION_WRITABLE, "WRITE"},
	{0x02, "PRELOAD"},
	{SECTION_EXECUTABLE, "EXEC"},
	{0x08, "INSERT"},
	{0x10, "HEAD_READONLY"},
	{0x20, "TAIL_READONLY"},
}

// All addresses in the headers are relative to base.
Xbe_Header :: struct {
	magic:                    [len(MAGIC)]u8,
	signature:                [0x100]u8,
	base:                     u32,
	headers_size:             u32,
	image_size:               u32,
	image_header_size:        u32,
	timestamp:                u32,
	certificate_address:      u32,
	section_count:            u32,
	sections_address:         u32,
	init_flags:               u32,
	// Encoded.
	entry:                    u32,
	tls_address:              u32,
	pe_data:                  [7]u32,
	debug_path_address:       u32,
	debug_name_address:       u32,
	debug_unicode_address:    u32,
	// Encoded.
	kernel_imports_address:   u32,
	other_imports_address:    u32,
	library_count:            u32,
	libraries_address:        u32,
	kernel_library_address:   u32,
	xapi_library_address:     u32,
	padding:                  [2]u32,
}
#assert(size_of(Xbe_Header) == 0x178)

Xbe_Section :: struct {
	flags:           u32,
	vaddr:           u32,
	vsize:           u32,
	offset:          u32,
	size:            u32,
	name_address:    u32,
	reference_count: u32,
	padding:         [2]u32,
	digest:          [20]u8,
}
#assert(size_of(Xbe_Section) == 56)

Xbe_Library :: struct {
	// Without a 0 at the end if all bytes are used.
	name:  [8]u8,
	major: u16,
	minor: u16,
	build: u16,
	flags: u16,
}
#assert(size_of(Xbe_Library) == 16)

Xbe_Object :: struct {
	header:     Xbe_Header,
	debug_name: cstring,
	// The decoded addresses.
	entry:      u32,
	kernel_imports: u32,
	sections:   util.Vector, // Xbe_Section
	libraries:  util.Vector, // Xbe_Library
}

@(rodata, private = "file")
memory_members := [?]Dump_Member {
	{"base", offset_of(Xbe_Header, base), 4, true},
	{"headers_size", offset_of(Xbe_Header, headers_size), 4, false},
	{"image_size", offset_of(Xbe_Header, image_size), 4, false},
	{"image_header_size", offset_of(Xbe_Header, image_header_size), 4, false},
	{"entry_point", offset_of(Xbe_Header, entry), 4, true},
	{"tls_addr", offset_of(Xbe_Header, tls_address), 4, true},
}
@(rodata, private = "file")
sections_members := [?]Dump_Member {
	{"count", offset_of(Xbe_Header, section_count), 4, false},
	{"header_addr", offset_of(Xbe_Header, sections_address), 4, true},
}
@(rodata, private = "file")
debug_members := [?]Dump_Member {
	{"path_addr", offset_of(Xbe_Header, debug_path_address), 4, true},
	{"name_addr", offset_of(Xbe_Header, debug_name_address), 4, true},
	{"uname_addr", offset_of(Xbe_Header, debug_unicode_address), 4, true},
}
@(rodata, private = "file")
libraries_members := [?]Dump_Member {
	{"count", offset_of(Xbe_Header, library_count), 4, false},
	{"versions_addr", offset_of(Xbe_Header, libraries_address), 4, true},
	{"kernel_addr", offset_of(Xbe_Header, kernel_library_address), 4, true},
	{"xapi_addr", offset_of(Xbe_Header, xapi_library_address), 4, true},
	{"kernel_thunk_addr", offset_of(Xbe_Header, kernel_imports_address), 4, true},
	{"nonkernel_import_dir_addr", offset_of(Xbe_Header, other_imports_address), 4, true},
}
@(rodata, private = "file")
section_members := [?]Dump_Member {
	{"vaddr", offset_of(Xbe_Section, vaddr), 4, true},
	{"vsize", offset_of(Xbe_Section, vsize), 4, false},
	{"offset", offset_of(Xbe_Section, offset), 4, false},
	{"size", offset_of(Xbe_Section, size), 4, false},
	{"name_addr", offset_of(Xbe_Section, name_address), 4, true},
	{"refcount", offset_of(Xbe_Section, reference_count), 4, false},
}
@(rodata, private = "file")
library_members := [?]Dump_Member {
	{"major", offset_of(Xbe_Library, major), 2, false},
	{"minor", offset_of(Xbe_Library, minor), 2, false},
	{"build", offset_of(Xbe_Library, build), 2, false},
	{"flags", offset_of(Xbe_Library, flags), 2, false},
}

// The headers start at the base address, so the difference is the offset in the file.
@(private = "file")
offset_of_address :: #force_inline proc "contextless" (header: ^Xbe_Header, address: u32) -> u32 {
	return address - header.base
}

@(private = "file")
keys_of :: proc "contextless" (header: ^Xbe_Header) -> Keys {
	if header.entry & 0xf0000000 == 0x40000000 {
		return CHIHIRO_KEYS
	}
	return DEBUG_KEYS if header.entry ~ RETAIL_KEYS.entry > ENTRY_LIMIT else RETAIL_KEYS
}

// Reads up to count records until one is not complete. The count is only limited by the
// size of the file, reads behind its end can succeed.
@(private = "file")
read_records :: proc "contextless" (buffer: ^util.Buffer, offset, count: u32, records: ^util.Vector, $T: typeid) {
	util.rz_vector_init(records, size_of(T), nil, nil)
	end := util.rz_buf_size(buffer)
	for i in 0 ..< u64(count) {
		record: T
		at := u64(offset) + i * size_of(T)
		if at >= end || !buffer_read_record(buffer, at, &record) || util.rz_vector_push(records, &record) == nil {
			return
		}
	}
}

// The size of a file is negative for more than 2 GiB, then no check of an end fails.
@(private = "file")
file_size :: #force_inline proc "contextless" (file: ^Bin_File) -> u64 {
	return u64(i64(file.size))
}

@(private = "file")
is_loaded :: proc "contextless" (file: ^Bin_File) -> bool {
	return file != nil && file.o != nil && file.o.bin_obj != nil
}

@(private = "file")
object_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Xbe_Object {
	return (^Xbe_Object)(file.o.bin_obj)
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: [len(MAGIC)]u8
	return c.bool(buffer_read_record(buffer, 0, &magic)) && string(magic[:]) == MAGIC
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	result := (^Xbe_Object)(util.calloc(1, size_of(Xbe_Object)))
	if result == nil {
		return false
	}
	header := &result.header
	if !buffer_read_record(buffer, 0, header) {
		util.free(result)
		return false
	}
	keys := keys_of(header)
	result.entry = header.entry ~ keys.entry
	result.kernel_imports = header.kernel_imports_address ~ keys.kernel

	name: [256]u8
	util.rz_buf_read_at(file.buf, u64(offset_of_address(header, header.debug_name_address)), &name[0], len(name))
	result.debug_name = util.rz_str_ndup(&name[0], len(name))

	read_records(
		buffer,
		offset_of_address(header, header.sections_address),
		header.section_count,
		&result.sections,
		Xbe_Section,
	)
	read_records(
		buffer,
		offset_of_address(header, header.libraries_address),
		header.library_count,
		&result.libraries,
		Xbe_Library,
	)
	object.bin_obj = result
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	object := object_of(file)
	if object == nil {
		return
	}
	util.rz_vector_fini(&object.sections)
	util.rz_vector_fini(&object.libraries)
	util.free(rawptr(object.debug_name))
	util.free(object)
	file.o.bin_obj = nil
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return u64(object_of(file).header.base)
}

@(private = "file")
entry_of :: proc "contextless" (object: ^Xbe_Object) -> Bin_Addr {
	vaddr := u64(object.entry)
	return {vaddr = vaddr, paddr = vaddr - u64(object.header.base)}
}

@(private = "file")
binsym :: proc "c" (file: ^Bin_File, type: Bin_Special_Symbol) -> ^Bin_Addr {
	if file == nil || file.buf == nil || type != .Main {
		return nil
	}
	result := (^Bin_Addr)(util.calloc(1, size_of(Bin_Addr)))
	if result != nil {
		result^ = entry_of(object_of(file))
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free) if file != nil && file.buf != nil && is_loaded(file) else nil
	if result != nil {
		dump_append(result, entry_of(object_of(file)))
	}
	return result
}

// The name is a text at an address, with the number of the section behind it.
@(private = "file")
new_section_name :: proc "contextless" (file: ^Bin_File, address: u32, number: int) -> cstring {
	name: [256]u8
	size := file_size(file)
	offset := offset_of_address(&object_of(file).header, address)
	if offset > u32(size) || u64(offset) + len(name) > size {
		return nil
	}
	if util.rz_buf_read_at(file.buf, u64(offset), &name[0], len(name)) < 1 {
		return nil
	}
	name[len(name) - 1] = 0
	return util.rz_str_newf("%s.%i", cstring(&name[0]), c.int(number))
}

@(private = "file")
add_section :: proc "contextless" (file: ^Bin_File, offset: u64, number: int, sections: ^util.Pointer_Vector) -> bool {
	section: Xbe_Section
	if !buffer_read_record(file.buf, offset, &section) {
		return false
	}
	name := new_section_name(file, section.name_address, number)
	if name == nil {
		return false
	}
	permissions: u32 = io.PERM_R
	if section.flags & SECTION_EXECUTABLE != 0 {
		permissions |= io.PERM_X
	}
	if section.flags & SECTION_WRITABLE != 0 {
		permissions |= io.PERM_W
	}
	return dump_append(
		sections,
		Bin_Section {
			name = name,
			paddr = u64(section.offset),
			vaddr = u64(section.vaddr),
			size = u64(section.size),
			vsize = u64(section.vsize),
			perm = permissions,
		},
	)
}

// Returns nil if one of the sections is wrong.
@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	MAX_SECTIONS :: 255
	if !is_loaded(file) || file.buf == nil {
		return nil
	}
	header := &object_of(file).header
	size := file_size(file)
	count := u64(header.section_count)
	offset := offset_of_address(header, header.sections_address)
	if count == 0 ||
	   count > MAX_SECTIONS ||
	   offset > u32(size) ||
	   u64(offset) + count * size_of(Xbe_Section) > size {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
	if result == nil {
		return nil
	}
	for i in 0 ..< int(count) {
		if !add_section(file, u64(offset) + u64(i) * size_of(Xbe_Section), i, result) {
			util.rz_pvector_free(result)
			return nil
		}
	}
	return result
}

@(private = "file")
libs :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free) if is_loaded(file) else nil
	if result == nil {
		return nil
	}
	header := &object_of(file).header
	size := file_size(file)
	// The kernel and the XAPI library have their own address, but it points to an element
	// of the array in all known files.
	start := u64(offset_of_address(header, header.libraries_address))
	for i in 0 ..< u64(header.library_count) {
		offset := start + i * size_of(Xbe_Library)
		library: Xbe_Library
		if offset + size_of(Xbe_Library) > size || !buffer_read_record(file.buf, offset, &library) {
			break
		}
		name: [len(library.name) + 1]u8
		copy(name[:], library.name[:])
		text := util.rz_str_newf(
			"%s %i.%i.%i",
			cstring(&name[0]),
			c.int(library.major),
			c.int(library.minor),
			c.int(library.build),
		)
		if text == nil || !append_pointer(result, rawptr(text)) {
			util.free(rawptr(text))
			break
		}
	}
	return result
}

// Returns the offset of the kernel imports in the file.
@(private = "file")
find_kernel_imports :: proc "contextless" (file: ^Bin_File) -> (offset: u32, found: bool) {
	object := object_of(file)
	header := &object.header
	size := file_size(file)
	start := offset_of_address(header, header.sections_address)
	count := u64(header.section_count)
	if u64(start) + count * size_of(Xbe_Section) > size {
		return
	}
	for i in 0 ..< count {
		section: Xbe_Section
		at := start + u32(i) * size_of(Xbe_Section)
		if at > u32(size) || u64(at) + size_of(Xbe_Section) > size || !buffer_read_record(file.buf, u64(at), &section) {
			return
		}
		if distance := object.kernel_imports - section.vaddr;
		   object.kernel_imports >= section.vaddr && distance < section.vsize {
			return section.offset + distance, true
		}
	}
	return
}

// The imported functions of the kernel.
@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !is_loaded(file) {
		return nil
	}
	object := object_of(file)
	size := file_size(file)
	imports: [len(xbe_kernel_names)]u32
	offset, found := find_kernel_imports(file)
	if !found ||
	   offset > u32(size) ||
	   u64(offset) + size_of(imports) > size ||
	   !buffer_read_record(file.buf, u64(offset), &imports) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rz_bin_symbol_free))
	if result == nil {
		return nil
	}
	for value, i in imports {
		if value == 0 {
			break
		}
		ordinal := value ~ IMPORT_BY_ORDINAL
		if ordinal == 0 || ordinal > len(xbe_kernel_names) {
			continue
		}
		vaddr := u64(object.kernel_imports) + size_of(u32) * u64(i)
		dump_append(
			result,
			Bin_Symbol {
				name = util.rz_str_newf("kt.%s", xbe_kernel_names[ordinal - 1]),
				vaddr = vaddr,
				paddr = vaddr - u64(object.header.base),
				size = size_of(u32),
				ordinal = u32(i),
			},
		)
	}
	return result
}

@(private = "file")
is_signed :: proc "contextless" (header: ^Xbe_Header) -> bool {
	for value in header.signature {
		if value != 0 {
			return true
		}
	}
	return false
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := (^Bin_Info)(util.calloc(1, size_of(Bin_Info))) if is_loaded(file) else nil
	if result == nil {
		return nil
	}
	object := object_of(file)
	result.file = util.rz_str_dup(object.debug_name)
	result.bclass = util.rz_str_dup("program")
	result.machine = util.rz_str_dup("Microsoft Xbox")
	result.os = util.rz_str_dup("xbox")
	result.type = util.rz_str_dup("Microsoft Xbox executable")
	result.arch = util.rz_str_dup("x86")
	result.bits = 32
	result.has_va = true
	result.is_signed = c.bool(is_signed(&object.header))
	result.dbg_info = BIN_DBG_SYMS
	return result
}

@(private = "file")
add_flags :: proc "contextless" (output: ^util.Structured_Data, flags: u32) {
	// Enough for all names with a separator.
	text: [128]u8
	length := 0
	for &flag in section_flags {
		if flags & flag.bit == 0 {
			continue
		}
		if length != 0 {
			length += copy(text[length:], " | ")
		}
		length += copy(text[length:len(text) - 1], string(flag.name))
	}
	if length == 0 {
		copy(text[:], "NONE" if flags == 0 else "UNKNOWN")
	}
	util.rz_structured_data_map_add_unsigned(output, "value", u64(flags), false)
	util.rz_structured_data_map_add_string(output, "readable", cstring(&text[0]))
}

@(private = "file")
add_numbers :: proc "contextless" (parent: ^util.Structured_Data, name: cstring, numbers: []u32) -> bool {
	list := util.rz_structured_data_map_add_array(parent, name)
	if list == nil {
		return false
	}
	for number in numbers {
		util.rz_structured_data_array_add_unsigned(list, u64(number), true)
	}
	return true
}

@(private = "file")
add_sections :: proc "contextless" (parent: ^util.Structured_Data, sections: []Xbe_Section) -> bool {
	list := util.rz_structured_data_map_add_array(parent, "sections_detail")
	if list == nil {
		return false
	}
	for &section in sections {
		output := util.rz_structured_data_array_add_map(list)
		flags := util.rz_structured_data_map_add_map(output, "flags") if output != nil else nil
		if flags == nil {
			return false
		}
		add_flags(flags, section.flags)
		dump_add_members(output, &section, section_members[:])
		add_numbers(output, "padding", section.padding[:])
		util.rz_structured_data_map_add_bytes(output, "digest", &section.digest[0], len(section.digest), .Colon)
	}
	return true
}

@(private = "file")
add_libraries :: proc "contextless" (parent: ^util.Structured_Data, libraries: []Xbe_Library) -> bool {
	list := util.rz_structured_data_map_add_array(parent, "libraries_detail")
	if list == nil {
		return false
	}
	for &library in libraries {
		output := util.rz_structured_data_array_add_map(list)
		if output == nil {
			return false
		}
		util.rz_structured_data_map_add_string_n(output, "name", &library.name[0], len(library.name))
		dump_add_members(output, &library, library_members[:])
	}
	return true
}

@(private = "file")
fill_structure :: proc "contextless" (root: ^util.Structured_Data, object: ^Xbe_Object) -> bool {
	add_map :: util.rz_structured_data_map_add_map
	header := &object.header
	xbe := add_map(root, "xbe")
	identity := add_map(xbe, "identity") if xbe != nil else nil
	if identity == nil {
		return false
	}
	util.rz_structured_data_map_add_bytes(identity, "magic", &header.magic[0], len(header.magic), .Hexdump)
	util.rz_structured_data_map_add_bytes(
		identity,
		"signature",
		&header.signature[0],
		len(header.signature),
		.Hexdump,
	)
	util.rz_structured_data_map_add_unsigned(identity, "timestamp", u64(header.timestamp), false)

	memory := add_map(xbe, "memory")
	if memory == nil {
		return false
	}
	dump_add_members(memory, header, memory_members[:])
	sections := add_map(xbe, "sections")
	if sections == nil {
		return false
	}
	dump_add_members(sections, header, sections_members[:])
	if !add_numbers(xbe, "pe_data", header.pe_data[:]) {
		return false
	}
	debug := add_map(xbe, "debug")
	if debug == nil {
		return false
	}
	dump_add_members(debug, header, debug_members[:])
	libraries := add_map(xbe, "libraries")
	if libraries == nil {
		return false
	}
	dump_add_members(libraries, header, libraries_members[:])
	misc := add_map(xbe, "misc")
	if misc == nil {
		return false
	}
	util.rz_structured_data_map_add_unsigned(misc, "init_flags", u64(header.init_flags), false)
	add_numbers(misc, "padding", header.padding[:])
	return(
		add_sections(xbe, vector_elements(&object.sections, Xbe_Section)) &&
		add_libraries(xbe, vector_elements(&object.libraries, Xbe_Library)) \
	)
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map() if util.precondition(is_loaded(file)) else nil
	if root != nil && !fill_structure(root, object_of(file)) {
		util.rz_structured_data_free(root)
		return nil
	}
	return root
}

@(export)
rz_bin_plugin_xbe: Bin_Plugin = {
	name          = "xbe",
	desc          = "Microsoft Xbox XBE (Xbox Executable)",
	license       = "LGPL3",
	author        = "LemonBoy",
	load_buffer   = load_buffer,
	destroy       = destroy,
	check_buffer  = check_buffer,
	baddr         = baddr,
	binsym        = binsym,
	entries       = entries,
	maps          = rz_bin_maps_of_file_sections,
	sections      = sections,
	symbols       = symbols,
	info          = info,
	libs          = libs,
	bin_structure = structure,
}
