// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-FileCopyrightText: 2023 svr <svr.work@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// [1] 3.2 only knows pages of 4 KiB. Offsets in a fixup and in an unpacked page
// have 12 bits.
@(private = "file")
MAX_PAGE_SIZE :: 0x10000

// Check whether the pages of the objects are in the page table. A page belongs to
// one object only, so they can't have more pages than the table. Otherwise a small
// file could describe a huge number of maps.
@(private = "file")
check_object_pages :: proc "contextless" (file: ^Le_File) -> bool {
	header := file.header
	if header.pagesize > MAX_PAGE_SIZE {
		util.rz_log("le", #file, #line, .Error, nil, "LE: unsupported page size 0x%x.\n", header.pagesize)
		return false
	}
	pages: u64
	for &object, i in le_objects(file) {
		if object.page_tbl_entries == 0 {
			continue
		}
		number := c.uint(i + 1)
		count := u64(object.page_tbl_entries)
		end := u64(object.page_tbl_idx - 1) + count
		if end > u64(header.mpages) {
			util.rz_log(
				"le",
				#file,
				#line,
				.Error,
				nil,
				"LE: object #%u page table entry index %lu is out of range.\n",
				number,
				c.ulong(end),
			)
			return false
		}
		if count * u64(header.pagesize) > u64(max(u32)) {
			util.rz_log("le", #file, #line, .Error, nil, "LE: object #%u does not fit into 32 bits.\n", number)
			return false
		}
		pages += count
	}
	if pages > u64(header.mpages) {
		util.rz_log("le", #file, #line, .Error, nil, "LE: objects have more pages than the page table.\n")
		return false
	}
	return true
}

// The entry has the number of the page in 24 bits, big endian, and flags.
@(private = "file")
read_le_page :: proc "contextless" (file: ^Le_File, offset: ^u64, page: ^Le_Page, index: u32) -> bool {
	header := file.header
	entry: u32be
	le_read(file.buf, offset, &entry) or_return
	number, flags := u32(entry) >> 8, u32(entry) & 0xff
	if flags != 0 {
		util.rz_log(
			"le",
			#file,
			#line,
			.Warn,
			nil,
			"LE: unsupported LE page flags 0x%02x for page #%d.\n",
			flags,
			index + 1,
		)
	}
	if number == 0 {
		// Likely a damaged file, usually the pages are in order.
		number = index + 1
		util.rz_log("le", #file, #line, .Warn, nil, "LE: page #%u invalid page number corrected.\n", number)
	}
	page.type = .Legal
	page.paddr = file.mz_off + u64(header.datapage) + u64(number - 1) * u64(header.pagesize)
	page.psize = header.pagesize if index != header.mpages - 1 else header.pageshift
	return true
}

@(private = "file")
Lx_Page_Entry :: struct {
	offset: u32,
	size:   u16,
	type:   Le_Page_Type,
}

@(private = "file")
read_lx_page :: proc "contextless" (file: ^Le_File, offset: ^u64, page: ^Le_Page, index: u32) -> bool {
	header := file.header
	entry: Lx_Page_Entry
	le_read_record(file.buf, offset, &entry, {4, 2, 2}) or_return
	data := u64(entry.offset << header.pageshift)
	switch entry.type {
	case .Legal:
		page.paddr = file.mz_off + u64(header.datapage) + data
	case .Iterated, .Compressed:
		page.paddr = file.mz_off + u64(header.itermap) + data
	case .Zeroed:
	case .Invalid, .Range:
		fallthrough
	case:
		util.rz_log(
			"le",
			#file,
			#line,
			.Warn,
			nil,
			"LE: unsupported LX page flags 0x%04x for page #%d.\n",
			c.uint(entry.type),
			index + 1,
		)
		entry.type = .Zeroed
	}
	page.type = entry.type
	page.psize = u32(entry.size)
	return true
}

@(private = "file")
assign_objects :: proc "contextless" (file: ^Le_File) {
	pages, page_size := le_pages(file), file.header.pagesize
	for &object, i in le_objects(file) {
		if object.page_tbl_entries != 0 {
			first := object.page_tbl_idx - 1
			for &page, j in pages[first:][:object.page_tbl_entries] {
				page.obj_num = u32(i) + 1
				page.vaddr = object.reloc_base_addr + u32(j) * page_size
				page.vsize = page_size
			}
		}
		// The last page is mapped completely, even if the object ends inside of it.
		size := object.page_tbl_entries * page_size
		if size > object.virtual_size && size - object.virtual_size >= page_size {
			util.rz_log(
				"le",
				#file,
				#line,
				.Warn,
				nil,
				"LE: object #%u vsize is smaller than the sum of its pages 0x%x < 0x%x, object has been extended.\n",
				c.uint(i + 1),
				object.virtual_size,
				size,
			)
			object.virtual_size = size
		}
	}
}

// See [1] 3.5 and 3.12.
le_load_pages :: proc "contextless" (file: ^Le_File) -> bool {
	header := file.header
	offset := file.le_off + u64(header.objmap)
	entry_size: u64 = 4 if file.is_le else 8
	if util.rz_buf_size(file.buf) < offset + u64(header.mpages) * entry_size {
		return false
	}
	check_object_pages(file) or_return
	file.le_pages = new_zeroed_array(Le_Page, u64(header.mpages))
	if file.le_pages == nil {
		return false
	}
	pages := le_pages(file)
	for &page, i in pages {
		if file.is_le {
			read_le_page(file, &offset, &page, u32(i)) or_return
		} else {
			read_lx_page(file, &offset, &page, u32(i)) or_return
		}
	}
	assign_objects(file)

	// The end of the fixups of a page is the start of those of the next one.
	records := u32(file.le_off) + header.frectab
	offset = file.le_off + u64(header.fpagetab)
	start: u32
	le_read(file.buf, &offset, &start) or_return
	for &page in pages {
		page.fixup_page_start = start + records
		le_read(file.buf, &offset, &start) or_return
		page.fixup_page_end = start + records
	}
	return true
}

// The unpacked data of a page and the position in the packed data.
@(private = "file")
Unpacker :: struct {
	buffer:   ^util.Buffer,
	offset:   u64,
	end:      u64,
	output:   []u8,
	position: int,
}

@(private = "file")
unpack_integer :: #force_inline proc "contextless" (unpacker: ^Unpacker, $T: typeid) -> (value: T, ok: bool) {
	le_read(unpacker.buffer, &unpacker.offset, &value) or_return
	return value, unpacker.offset <= unpacker.end
}

// Copy bytes from the packed data.
@(private = "file")
unpack_copy :: proc "contextless" (unpacker: ^Unpacker, count: int) -> bool {
	if unpacker.offset + u64(count) > unpacker.end || count > len(unpacker.output) - unpacker.position {
		return false
	}
	target := unpacker.output[unpacker.position:][:count]
	if util.rz_buf_read_at(unpacker.buffer, unpacker.offset, raw_data(target), u64(count)) != i64(count) {
		return false
	}
	unpacker.offset += u64(count)
	unpacker.position += count
	return true
}

// Repeat bytes which are distance bytes before the position. The ranges can overlap.
@(private = "file")
unpack_repeat :: proc "contextless" (unpacker: ^Unpacker, distance, count: int) -> bool {
	if distance > unpacker.position || count > len(unpacker.output) - unpacker.position {
		return false
	}
	for i in unpacker.position ..< unpacker.position + count {
		unpacker.output[i] = unpacker.output[i - distance]
	}
	unpacker.position += count
	return true
}

// Records with a pattern and how often it is repeated, see UnpackMethod1 in [2].
@(private = "file")
unpack_iterated :: proc "contextless" (unpacker: ^Unpacker) -> bool {
	for unpacker.offset < unpacker.end {
		repetitions := unpack_integer(unpacker, u16) or_return
		if repetitions == 0 {
			break
		}
		length := int(unpack_integer(unpacker, u16) or_return)
		pattern := unpacker.position
		unpack_copy(unpacker, length) or_return
		for _ in 1 ..< (repetitions if length != 0 else 0) {
			count := min(length, len(unpacker.output) - unpacker.position)
			intrinsics.mem_copy_non_overlapping(&raw_data(unpacker.output)[unpacker.position], &unpacker.output[pattern], count)
			unpacker.position += count
			if count < length {
				return true
			}
		}
	}
	return true
}

// See UnpackMethod2 in [2]. The lowest bits of the first byte are the kind of the
// instruction, the other numbers are bit fields of overlapping words.
@(private = "file")
unpack_compressed :: proc "contextless" (unpacker: ^Unpacker) -> bool {
	for unpacker.offset < unpacker.end {
		first := unpack_integer(unpacker, u8) or_return
		switch first & 3 {
		case 0:
			if first != 0 {
				unpack_copy(unpacker, int(first >> 2)) or_return
				continue
			}
			count := int(unpack_integer(unpacker, u8) or_return)
			if count == 0 {
				return true
			}
			value := unpack_integer(unpacker, u8) or_return
			if count > len(unpacker.output) - unpacker.position {
				return false
			}
			for &byte in unpacker.output[unpacker.position:][:count] {
				byte = value
			}
			unpacker.position += count
		case 1:
			unpacker.offset -= 1
			word := unpack_integer(unpacker, u16) or_return
			unpack_copy(unpacker, int(word >> 2 & 3)) or_return
			unpack_repeat(unpacker, int(word >> 7), int(word >> 4 & 7) + 3) or_return
		case 2:
			unpacker.offset -= 1
			word := unpack_integer(unpacker, u16) or_return
			unpack_repeat(unpacker, int(word >> 4), int(word >> 2 & 3) + 3) or_return
		case 3:
			unpacker.offset -= 1
			word := unpack_integer(unpacker, u16) or_return
			unpacker.offset -= 1
			next := unpack_integer(unpacker, u16) or_return
			unpack_copy(unpacker, int(word >> 2 & 0xf)) or_return
			unpack_repeat(unpacker, int(next >> 4), int(word >> 6 & 0x3f)) or_return
		}
	}
	return true
}

// Fill the output, which must be zeroed, with the data of a page. What was unpacked
// before an error stays there.
le_unpack_page :: proc "contextless" (file: ^Le_File, page: ^Le_Page, output: []u8) {
	unpacker := Unpacker {
		buffer = file.buf,
		offset = page.paddr,
		end    = page.paddr + u64(page.psize),
		output = output,
	}
	#partial switch page.type {
	case .Iterated:
		if !unpack_iterated(&unpacker) {
			util.rz_log(
				"le",
				#file,
				#line,
				.Warn,
				nil,
				"LE: unpacking type 1 (iterated) page at 0x%lx failed.\n",
				c.ulong(page.paddr),
			)
		}
	case .Compressed:
		if !unpack_compressed(&unpacker) {
			util.rz_log(
				"le",
				#file,
				#line,
				.Warn,
				nil,
				"LE: unpacking type 5 (compressed) page at 0x%lx failed.\n",
				c.ulong(page.paddr),
			)
		}
	}
}
