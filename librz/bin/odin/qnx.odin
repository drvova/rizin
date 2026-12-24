// SPDX-FileCopyrightText: 2015-2019 deepakchethan <deepakchethan@outlook.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// The load module format of QNX 4: a list of records, each one has its size.

@(private = "file")
Qnx_Record_Kind :: enum u8 {
	Header,
	Comment,
	Load,
	Fixup,
	Fpu_Fixup,
	Image_End,
	Resource,
	Rw_End,
	Linear_Fixup,
}

@(private = "file")
Qnx_Record :: struct {
	kind:     Qnx_Record_Kind,
	reserved: u8,
	// The size of the data after this structure.
	size:     u16,
	spare:    u16,
}
#assert(size_of(Qnx_Record) == 6)

QNX_HEADER_OFFSET :: size_of(Qnx_Record)

// The magic number is the first record, which contains the header.
QNX_MAGIC :: [6]u8{0, 0, 0x38, 0, 0, 0}

// The data of the first record.
Qnx_Header :: struct {
	version:      u16,
	cflags:       u16,
	cpu:          u16,
	fpu:          u16,
	// Segments of the code, the stack, the heap, and the arguments and environment.
	code_index:   u16,
	stack_index:  u16,
	heap_index:   u16,
	argv_index:   u16,
	spare2:       [4]u16,
	// The entry in the segment of the code.
	code_offset:  u32,
	stack_nbytes: u32,
	heap_nbytes:  u32,
	image_base:   u32,
	spare3:       [2]u32,
}
#assert(size_of(Qnx_Header) == 48)

Qnx_Fixup :: struct {
	offset: u32,
	type:   Bin_Reloc_Type,
}

Qnx_Object :: struct {
	// The header as text.
	kv:        ^util.Sdb,
	header:    Qnx_Header,
	// Elements are Qnx_Fixup.
	fixups:    util.Vector,
	sections:  ^util.Pointer_Vector, // Bin_Section
	maps:      ^util.Pointer_Vector, // Bin_Map
	signature: u32,
}

@(private = "file")
read_header :: proc "contextless" (buffer: ^util.Buffer, header: ^Qnx_Header) -> bool {
	cursor := Loader_Cursor {
		buffer = buffer,
		offset = QNX_HEADER_OFFSET,
	}
	if util.rz_buf_size(buffer) < size_of(Qnx_Header) {
		return false
	}
	// All members up to this one have 16 bits.
	halves := ([^]u16)(header)[:offset_of(Qnx_Header, code_offset) / size_of(u16)]
	for &half in halves {
		loader_read(&cursor, &half) or_return
	}
	return loader_read_words(
		&cursor,
		&header.code_offset,
		&header.stack_nbytes,
		&header.heap_nbytes,
		&header.image_base,
		&header.spare3[0],
		&header.spare3[1],
	)
}

@(private = "file")
store_header :: proc "contextless" (kv: ^util.Sdb, header: ^Qnx_Header) {
	store :: proc "contextless" (kv: ^util.Sdb, key, format: cstring, number: u32) {
		text: [32]u8
		util.snprintf(&text[0], size_of(text), format, number)
		util.sdb_set(kv, key, cstring(&text[0]))
	}
	store(kv, "qnx.version", "0x%xH", u32(header.version))
	store(kv, "qnx.cflags", "0x%xH", u32(header.cflags))
	store(kv, "qnx.cpu", "0x%xH", u32(header.cpu))
	store(kv, "qnx.fpu", "0x%xH", u32(header.fpu))
	store(kv, "qnx.code_index", "0x%x", u32(header.code_index))
	store(kv, "qnx.stack_index", "0x%x", u32(header.stack_index))
	store(kv, "qnx.heap_index", "0x%x", u32(header.heap_index))
	store(kv, "qnx.argv_index", "0x%x", u32(header.argv_index))
	store(kv, "qnx.code_offset", "0x%x", header.code_offset)
	store(kv, "qnx.stack_nbytes", "0x%x", header.stack_nbytes)
	store(kv, "qnx.heap_nbytes", "0x%x", header.heap_nbytes)
	store(kv, "qnx.image_base", "0x%x", header.image_base)
}

@(private = "file")
read_record :: proc "contextless" (cursor: ^Loader_Cursor) -> (record: Qnx_Record, ok: bool) {
	loader_read(cursor, (^u8)(&record.kind)) or_return
	loader_read(cursor, &record.reserved) or_return
	loader_read(cursor, &record.size) or_return
	loader_read(cursor, &record.spare) or_return
	return record, true
}

// Read the start of the data of a record, which is a number with 16 bits and one with
// 32 bits: the segment and the offset in it, or a check and the signature.
@(private = "file")
read_pair :: proc "contextless" (cursor: Loader_Cursor) -> (second: u32, ok: bool) {
	cursor := cursor
	first: u16
	loader_read(&cursor, &first) or_return
	loader_read(&cursor, &second) or_return
	return second, true
}

// Add a section and a map for the content of a record, which follows prefix_size bytes.
// Only the section has the address.
@(private = "file")
add_content :: proc "contextless" (
	object: ^Qnx_Object,
	name: cstring,
	start: u64,
	record: Qnx_Record,
	prefix_size: u16,
	address: u32,
) -> bool {
	size := u64(record.size - prefix_size)
	if loader_add_section(object.sections, name, start, u64(address), size, size, 0) == nil {
		return false
	}
	mapping := new_zeroed(Bin_Map)
	if mapping == nil {
		return false
	}
	mapping.name = util.rz_str_dup(name)
	mapping.paddr = start
	mapping.psize = size
	mapping.vsize = size
	append_pointer(object.maps, mapping)
	return true
}

// Read the data of a record at the cursor. Returns false if the file is malformed.
@(private = "file")
read_data :: proc "contextless" (object: ^Qnx_Object, cursor: Loader_Cursor, record: Qnx_Record) -> bool {
	RESOURCE_PREFIX_SIZE :: 8
	LOAD_PREFIX_SIZE :: 6
	#partial switch record.kind {
	case .Resource:
		if record.size <= RESOURCE_PREFIX_SIZE {
			return false
		}
		prefix: [RESOURCE_PREFIX_SIZE / size_of(u16)]u16
		position := cursor
		for &half in prefix {
			loader_read(&position, &half) or_return
		}
		return add_content(object, "LMF_RESOURCE", cursor.offset, record, RESOURCE_PREFIX_SIZE, 0)
	case .Load:
		if record.size <= LOAD_PREFIX_SIZE {
			return false
		}
		address := read_pair(cursor) or_return
		return add_content(object, "LMF_LOAD", cursor.offset, record, LOAD_PREFIX_SIZE, address)
	case .Fixup, .Fpu_Fixup:
		fixup := Qnx_Fixup {
			offset = read_pair(cursor) or_return,
			type   = Bin_Reloc_Type('f') if record.kind == .Fixup else Bin_Reloc_Type('F'),
		}
		util.rz_vector_push(&object.fixups, &fixup)
	case .Rw_End:
		object.signature = read_pair(cursor) or_return
	}
	return true
}

@(private = "file")
read_file :: proc "contextless" (buffer: ^util.Buffer, object: ^Qnx_Object) -> bool {
	object.sections = loader_new_sections()
	object.maps = util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	object.kv = util.sdb_new0()
	if object.sections == nil || object.maps == nil || object.kv == nil {
		return false
	}
	util.rz_vector_init(&object.fixups, size_of(Qnx_Fixup), nil, nil)
	cursor := Loader_Cursor {
		buffer = buffer,
	}
	record := read_record(&cursor) or_return
	read_header(buffer, &object.header) or_return
	store_header(object.kv, &object.header)
	size := util.rz_buf_size(buffer)
	for {
		cursor.offset += u64(record.size)
		// Some buffers fill reads after their end, so the reads do not have to fail there.
		if cursor.offset >= size {
			return false
		}
		record = read_record(&cursor) or_return
		if record.kind == .Image_End {
			return true
		}
		read_data(object, cursor, record) or_return
	}
}

// Load a file. The result has to be released with qnx_free(). Returns nil if the last
// record is missing or if one is malformed.
qnx_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Qnx_Object {
	object := new_zeroed(Qnx_Object)
	if object == nil {
		return nil
	}
	if !read_file(buffer, object) {
		qnx_free(object)
		return nil
	}
	return object
}

qnx_free :: proc "contextless" (object: ^Qnx_Object) {
	if object == nil {
		return
	}
	util.rz_pvector_free(object.sections)
	util.rz_pvector_free(object.maps)
	util.rz_vector_fini(&object.fixups)
	util.sdb_free(object.kv)
	util.free(object)
}
