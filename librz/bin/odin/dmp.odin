// SPDX-FileCopyrightText: 2020 abcSup <zifan.tan@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the physical memory and the drivers in a crash dump of the 64 bit Windows kernel.
// What is in the file after the header depends on the type of the dump.
package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
append :: proc "contextless" (list: ^util.List, content: $T) -> bool {
	element := (^T)(util.malloc(size_of(T)))
	if element == nil {
		return false
	}
	element^ = content
	if util.rz_list_append(list, element) == nil {
		util.free(element)
		return false
	}
	return true
}

@(private = "file")
load_header :: proc "contextless" (object: ^Dmp_Object) -> bool {
	object.header = (^Dmp_Header)(util.malloc(size_of(Dmp_Header)))
	if object.header == nil {
		log_error("Cannot allocate dmp64_header.\n", #procedure)
		return false
	}
	if !buffer_read(object.b, 0, object.header) {
		log_error("cannot read dmp64 header\n", #procedure)
		return false
	}
	object.directory_table_base = object.header.directory_table_base
	return true
}

// Full dumps: the pages of the runs in the header follow each other in the file.
@(private = "file")
load_memory_runs :: proc "contextless" (object: ^Dmp_Object) -> bool {
	block := &object.header.physical_memory_block
	magic := (^[len(DMP_UNUSED_MAGIC)]u8)(block)
	if string(magic[:]) == DMP_UNUSED_MAGIC {
		log_error("Invalid PhysicalMemoryDescriptor magic\n", #procedure)
		return false
	}
	if block.number_of_runs > len(block.runs) {
		log_error("Invalid PhysicalMemoryDescriptor offset\n", #procedure)
		return false
	}
	object.pages = util.rz_list_newf(util.free)
	if object.pages == nil {
		return false
	}
	max_pages := util.rz_buf_size(object.b) / DMP_PAGE_SIZE
	present: u64
	for &run in block.runs[:block.number_of_runs] {
		if run.page_count > max_pages - present {
			log_error("Invalid Page count.\n", #procedure)
			return false
		}
		if run.page_count == 0 {
			continue
		}
		if run.base_page > max(u64) / DMP_PAGE_SIZE - run.page_count {
			log_error("Invalid address of a memory run.\n", #procedure)
			return false
		}
		pages := Dmp_Pages {
			start       = run.base_page * DMP_PAGE_SIZE,
			file_offset = size_of(Dmp_Header) + present * DMP_PAGE_SIZE,
			size        = run.page_count * DMP_PAGE_SIZE,
		}
		if !append(object.pages, pages) {
			return false
		}
		present += run.page_count
	}
	if block.number_of_pages != present {
		log_text(
			.Warn,
			"%s",
			"The number of pages in the structure does not match with the counted one.\n",
			#procedure,
		)
	}
	return true
}

@(private = "file")
load_bitmap :: proc "contextless" (object: ^Dmp_Object) -> bool {
	object.bitmap_header = (^Dmp_Bitmap_Header)(util.calloc(1, size_of(Dmp_Bitmap_Header)))
	header := object.bitmap_header
	if header == nil {
		log_error("Cannot allocate dmp_bmp_header.\n", #procedure)
		return false
	}
	if util.rz_buf_read_at(object.b, size_of(Dmp_Header), ([^]u8)(header), size_of(Dmp_Bitmap_Header)) < 0 {
		log_error("Cannot read bmp_header\n", #procedure)
		return false
	}
	signature := string(header.signature[:])
	if signature != DMP_BITMAP_MAGIC && signature != DMP_BITMAP_FULL_MAGIC {
		log_error("Invalid Bitmap Magic\n", #procedure)
		return false
	}
	OFFSET :: size_of(Dmp_Header) + size_of(Dmp_Bitmap_Header)
	file_size := util.rz_buf_size(object.b)
	size := header.pages / 8 + (1 if header.pages % 8 != 0 else 0)
	if file_size < OFFSET || size > file_size - OFFSET {
		log_error("Invalid bitmap\n", #procedure)
		return false
	}
	object.bitmap = ([^]u8)(util.malloc(uint(max(size, 1))))
	if object.bitmap == nil {
		log_error("Cannot allocate bitmap\n", #procedure)
		return false
	}
	if util.rz_buf_read_at(object.b, OFFSET, object.bitmap, size) != i64(size) {
		log_error("Cannot read bitmap\n", #procedure)
		return false
	}
	return true
}

// Returns the first page from the given one on whose bit has the value, or the number of
// pages. Hot loop: there is a bit for each page of the memory, and most bytes are 0 or 0xff.
@(private = "file")
find_bit :: proc "contextless" (bitmap: [^]u8, first, pages: u64, value: bool) -> u64 {
	flip: u8 = 0 if value else 0xff
	page := first
	for page < pages {
		bits := (bitmap[page / 8] ~ flip) >> (page % 8)
		if bits != 0 {
			return min(page + u64(intrinsics.count_trailing_zeros(bits)), pages)
		}
		page = (page / 8 + 1) * 8
	}
	return pages
}

// Bitmap dumps: only the pages whose bit is set are in the file.
@(private = "file")
load_bitmap_pages :: proc "contextless" (object: ^Dmp_Object) -> bool {
	object.pages = util.rz_list_newf(util.free)
	if object.pages == nil {
		return false
	}
	header := object.bitmap_header
	present: u64
	end: u64
	for {
		start := find_bit(object.bitmap, end, header.pages, true)
		if start == header.pages {
			break
		}
		end = find_bit(object.bitmap, start, header.pages, false)
		pages := Dmp_Pages {
			start       = start * DMP_PAGE_SIZE,
			file_offset = header.first_page + present * DMP_PAGE_SIZE,
			size        = (end - start) * DMP_PAGE_SIZE,
		}
		if !append(object.pages, pages) {
			return false
		}
		present += end - start
	}
	if header.total_present_pages != present {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"The total present pages number (%llu) in the header does not match with the counted one (%llu).\n",
			header.total_present_pages,
			present,
		)
		return false
	}
	return true
}

@(private = "file")
load_triage_header :: proc "contextless" (object: ^Dmp_Object) -> bool {
	if util.rz_buf_size(object.b) < size_of(Dmp_Header) + size_of(Dmp_Triage) {
		return false
	}
	object.triage = (^Dmp_Triage)(util.calloc(1, size_of(Dmp_Triage)))
	return object.triage != nil && buffer_read_record(object.b, size_of(Dmp_Header), object.triage)
}

// The memory in a triage dump. The number of blocks is limited by the file.
@(private = "file")
load_data_blocks :: proc "contextless" (object: ^Dmp_Object) -> bool {
	object.data_blocks = util.rz_list_newf(util.free)
	if object.data_blocks == nil {
		return false
	}
	triage := object.triage
	// Reads behind the end can succeed.
	end := util.rz_buf_size(object.b)
	for i in 0 ..< u64(triage.data_blocks_count) {
		block: Dmp_Data_Block
		offset := u64(triage.data_blocks_offset) + i * size_of(Dmp_Data_Block)
		if offset >= end || !buffer_read_record(object.b, offset, &block) || !append(object.data_blocks, block) {
			break
		}
	}
	if triage.debugger_data_offset != 0 {
		append(
			object.data_blocks,
			Dmp_Data_Block {
				virtual_address = object.header.kd_debugger_data_block,
				offset = triage.debugger_data_offset,
				size = triage.debugger_data_size,
			},
		)
	}
	return true
}

// The name is the number of its characters and the text in UTF-16. Returns false if the
// file is malformed.
@(private = "file")
new_driver_name :: proc "contextless" (buffer: ^util.Buffer, offset: u64) -> (name: cstring, ok: bool) {
	MAX_LENGTH :: 1024
	length: u32
	if !buffer_read_record(buffer, offset, &length) {
		length = 0
	}
	if length > MAX_LENGTH {
		return nil, false
	}
	// There is a 0 at the end, and after the end of the file too.
	text: [MAX_LENGTH + 1]u16
	size := int(length) * size_of(u16)
	util.rz_buf_seek(buffer, i64(offset) + size_of(length), util.BUFFER_SEEK_SET)
	util.rz_buf_read(buffer, ([^]u8)(&text), u64(size))
	return cstring(util.rz_str_utf16_to_utf8(([^]u8)(&text), c.size_t(size + size_of(u16)), false)), true
}

@(private = "file")
free_driver :: proc "c" (driver: rawptr) {
	util.free(rawptr((^Dmp_Driver)(driver).file))
	util.free(driver)
}

@(private = "file")
load_drivers :: proc "contextless" (object: ^Dmp_Object) -> bool {
	object.drivers = util.rz_list_newf(free_driver)
	if object.drivers == nil {
		return false
	}
	triage := object.triage
	end := util.rz_buf_size(object.b)
	for i in 0 ..< u64(triage.driver_count) {
		entry: Dmp_Driver_Entry
		offset := u64(triage.driver_list_offset) + i * size_of(Dmp_Driver_Entry)
		if offset >= end || !read_driver_entry(object.b, offset, &entry) {
			return false
		}
		name := new_driver_name(object.b, u64(entry.driver_name_offset)) or_return
		driver := Dmp_Driver {
			file      = name,
			size      = entry.size_of_image,
			timestamp = entry.time_date_stamp,
			base      = entry.dll_base,
		}
		if !append(object.drivers, driver) {
			util.free(rawptr(name))
			break
		}
	}
	return true
}

// The rest of the entry can be missing.
@(private = "file")
read_driver_entry :: proc "contextless" (buffer: ^util.Buffer, offset: u64, entry: ^Dmp_Driver_Entry) -> bool {
	return(
		buffer_read_record(buffer, offset + u64(offset_of(Dmp_Driver_Entry, size_of_image)), &entry.size_of_image) &&
		buffer_read_record(buffer, offset + u64(offset_of(Dmp_Driver_Entry, time_date_stamp)), &entry.time_date_stamp) &&
		buffer_read_record(buffer, offset + u64(offset_of(Dmp_Driver_Entry, dll_base)), &entry.dll_base) &&
		buffer_read_record(buffer, offset + u64(offset_of(Dmp_Driver_Entry, driver_name_offset)), &entry.driver_name_offset) \
	)
}

@(private = "file")
load :: proc "contextless" (object: ^Dmp_Object) -> bool {
	if !load_header(object) {
		log_error("Invalid Kernel Dump x64 Format\n", #procedure)
		return false
	}
	switch object.header.dump_type {
	case DMP_TYPE_TRIAGE:
		return load_triage_header(object) && load_data_blocks(object) && load_drivers(object)
	case DMP_TYPE_BITMAP_FULL, DMP_TYPE_BITMAP_KERNEL:
		return load_bitmap(object) && load_bitmap_pages(object)
	case DMP_TYPE_FULL:
		return load_memory_runs(object)
	}
	return true
}

// Returns nil if the file is malformed. The buffer gets another reference.
dmp_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Dmp_Object {
	object := (^Dmp_Object)(util.calloc(1, size_of(Dmp_Object)))
	if object == nil {
		return nil
	}
	object.kv = util.sdb_new0()
	object.size = c.int(util.rz_buf_size(buffer))
	object.b = util.rz_buf_ref(buffer)
	if !load(object) {
		dmp_free(object)
		return nil
	}
	return object
}

dmp_free :: proc "contextless" (object: ^Dmp_Object) {
	if object == nil {
		return
	}
	util.rz_buf_free(object.b)
	util.sdb_free(object.kv)
	util.free(object.header)
	util.free(object.bitmap_header)
	util.free(object.triage)
	util.free(object.bitmap)
	util.rz_list_free(object.pages)
	util.rz_list_free(object.data_blocks)
	util.rz_list_free(object.drivers)
	util.free(object)
}
