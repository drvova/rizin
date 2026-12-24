// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-FileCopyrightText: 2023 svr <svr.work@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Counterpart of rz_return_val_if_reached() without the return.
@(private = "file")
report_unreachable :: proc "contextless" (location := #caller_location) {
	when util.CHECKS_LEVEL == 2 {
		util.rz_assert_log(
			.Error,
			"file %.*s: line %d (%.*s): should not be reached; returning false\n",
			c.int(len(location.file_path)),
			raw_data(location.file_path),
			c.int(location.line),
			c.int(len(location.procedure)),
			raw_data(location.procedure),
		)
	}
	when util.CHECKS_LEVEL >= 3 {
		util.abort()
	}
}

@(private = "file")
release_map :: proc "c" (element, user: rawptr) {
	m := (^Le_Map)(element)
	util.rz_buf_free(m.vfile_buf)
	util.free(m.vfile_buf_data)
	util.free(rawptr(m.vfile_name))
}

// Add a part of a page, or extend the previous map with it if possible.
@(private = "file")
add_part :: proc "contextless" (file: ^Le_File, part: Le_Map, page: ^Le_Page) -> bool {
	part := part
	if part.vsize == 0 || (part.size == 0 && part.is_physical) {
		// Only in crafted files.
		return true
	}
	maps := le_maps(file)
	previous := &maps[len(maps) - 1] if len(maps) != 0 else nil
	merge :=
		previous != nil &&
		previous.obj_num == part.obj_num &&
		previous.is_physical == part.is_physical &&
		(!part.is_physical || previous.paddr + u64(previous.size) == part.paddr)
	if merge {
		if !part.is_physical && part.size != 0 {
			// It ends with the zero filled rest of a page.
			previous.size = previous.vsize
		}
		previous.size += part.size
		previous.vsize += part.vsize
	} else if util.rz_vector_push(file.le_maps, &part) == nil {
		return false
	}
	if page.le_map_num == 0 {
		page.le_map_num = u32(file.le_maps.len)
	}
	return true
}

@(private = "file")
add_object_maps :: proc "contextless" (file: ^Le_File, object: ^Le_Object_Entry, number: u32) -> bool {
	page_size := file.header.pagesize
	count_before := file.le_maps.len
	if object.page_tbl_entries != 0 {
		first := object.page_tbl_idx - 1
		for &page, i in le_pages(file)[first:][:object.page_tbl_entries] {
			part := Le_Map {
				vaddr          = page.vaddr,
				size           = page.vsize,
				vsize          = page.vsize,
				obj_num        = number,
				first_page_num = object.page_tbl_idx + u32(i),
			}
			if page.type != .Legal {
				add_part(file, part, &page) or_return
				continue
			}
			part.is_physical = true
			part.paddr = page.paddr
			part.size = page.psize
			part.vsize = page.psize
			add_part(file, part, &page) or_return
			if page.psize < page.vsize {
				part.is_physical = false
				part.paddr = 0
				part.vaddr += page.psize
				part.size = 0
				part.vsize = page_size - page.psize
				add_part(file, part, &page) or_return
			}
		}
	}

	if maps := le_maps(file); uint(len(maps)) >= uint(count_before) + 2 {
		// The zero filled end needs no map of its own.
		if last := maps[len(maps) - 1]; last.size == 0 {
			maps[len(maps) - 2].vsize += last.vsize
			util.rz_vector_pop(file.le_maps, nil)
		}
	}
	if file.le_maps.len == count_before {
		part := Le_Map {
			vaddr          = object.reloc_base_addr,
			vsize          = object.virtual_size,
			obj_num        = number,
			// Of the last page if all of them are empty.
			first_page_num = object.page_tbl_idx + object.page_tbl_entries - 1 if object.page_tbl_entries != 0 else 0,
		}
		if util.rz_vector_push(file.le_maps, &part) == nil {
			return false
		}
	}
	maps := le_maps(file)
	last := &maps[len(maps) - 1]
	if end := object.reloc_base_addr + object.virtual_size; end > last.vaddr + last.vsize {
		last.vsize = end - last.vaddr
	}
	last.is_obj_last = true
	return true
}

// Allocate the data of a map which is not in the file, and unpack its pages.
@(private = "file")
fill_map :: proc "contextless" (file: ^Le_File, m: ^Le_Map, number: u32) -> bool {
	page_size := file.header.pagesize
	size := m.size if m.size != 0 else m.vsize
	data := new_zeroed_array(u8, u64(size))
	if data == nil {
		return false
	}
	offset: u32
	first := m.first_page_num - 1
	pages := le_pages(file)
	if first < u32(len(pages)) {
		for &page, i in pages[first:] {
			// The data of the first page can be in the map before this one.
			if i != 0 && page.le_map_num != number {
				break
			}
			// Only the rest of a legal page is here.
			length := page_size - page.psize if page.type == .Legal else page.vsize
			if offset + length > size {
				util.free(data)
				return false
			}
			le_unpack_page(file, &page, data[offset:][:length])
			offset += length
		}
	}
	m.vfile_buf = util.rz_buf_new_with_pointers(data, u64(m.size), false)
	if m.vfile_buf == nil {
		util.free(data)
		return false
	}
	m.vfile_buf_data = data
	return true
}

le_create_maps :: proc "contextless" (file: ^Le_File) -> bool {
	file.le_maps = util.rz_vector_new(size_of(Le_Map), release_map, nil)
	if file.le_maps == nil {
		return false
	}
	for &object, i in le_objects(file) {
		add_object_maps(file, &object, u32(i) + 1) or_return
	}
	maps := le_maps(file)
	for &m, i in maps {
		m.vfile_name = util.rz_str_newf(
			"obj%d-%s%u",
			m.obj_num,
			cstring("physical") if m.is_physical else cstring("virtual"),
			c.uint(i + 1),
		)
		if m.vfile_name == nil {
			return false
		}
	}
	end: u32
	for &m, i in maps {
		// The zero filled end of an object needs no data.
		if !m.is_physical && (m.size != 0 || !m.is_obj_last) {
			fill_map(file, &m, u32(i) + 1) or_return
		}
	}
	for &m in maps {
		end = max(end, m.vaddr + m.vsize)
	}
	page_size := file.header.pagesize
	if page_size == 0 {
		return false
	}
	file.reloc_target_map_base = end - end % page_size + page_size * 2
	return true
}

// Provide a buffer for the zero filled end of an object up to an address, so that
// fixups can be applied there. The index is the one of the last map of the object.
//
// The bytes behind the data of a map in the file belong to something else. Such a
// map is split, and the maps after it move by one.
le_extend_object :: proc "contextless" (file: ^Le_File, index: u32, end: u32) -> bool {
	index := index
	m := &le_maps(file)[index]
	if end <= m.vaddr || end - m.vaddr <= m.size {
		return true
	}
	if m.is_physical {
		rest := Le_Map {
			vaddr          = m.vaddr + m.size,
			vsize          = m.vsize - m.size,
			obj_num        = m.obj_num,
			first_page_num = m.first_page_num,
		}
		rest.is_obj_last = true
		rest.vfile_name = util.rz_str_newf("obj%d-virtual%u", m.obj_num, c.uint(file.le_maps.len + 1))
		if rest.vfile_name == nil || util.rz_vector_insert(file.le_maps, c.size_t(index + 1), &rest) == nil {
			util.free(rawptr(rest.vfile_name))
			return false
		}
		m = &le_maps(file)[index]
		m.vsize = m.size
		m.is_obj_last = false
		for &page in le_pages(file) {
			if page.le_map_num > index + 1 {
				page.le_map_num += 1
			}
		}
		index += 1
		m = &le_maps(file)[index]
	}
	size := end - m.vaddr
	data := new_zeroed_array(u8, u64(size))
	if data == nil {
		return false
	}
	buffer := util.rz_buf_new_with_pointers(data, u64(size), false)
	if buffer == nil {
		util.free(data)
		return false
	}
	if m.vfile_buf_data != nil {
		intrinsics.mem_copy_non_overlapping(data, m.vfile_buf_data, m.size)
	}
	util.rz_buf_free(m.vfile_buf)
	util.free(m.vfile_buf_data)
	m.vfile_buf = buffer
	m.vfile_buf_data = data
	m.size = size
	m.vsize = max(m.vsize, size)
	return true
}

Le_Access :: enum {
	Read,
	Write,
}

// Copy between data and the maps from an address, which is in the page. The bytes
// can be in several maps, and behind the page:
//
//                      page                            next page
//     ..][...............oooooooooooooooooo][...............ooooooooooooooooo][..
//         \physical part/\zeroed virt part/  \physical part/\zeroed virt part/
//
// Bytes which are in no map are skipped.
le_access_page :: proc "contextless" (
	file: ^Le_File,
	page: ^Le_Page,
	address: u32,
	data: []u8,
	access: Le_Access,
) -> bool {
	maps := le_maps(file)
	end := address + u32(len(data))
	if !le_is_number(page.le_map_num, u64(len(maps))) {
		return true
	}
	for &m in maps[page.le_map_num - 1:] {
		if m.obj_num != page.obj_num || end <= m.vaddr {
			return true
		}
		if m.vaddr + m.size <= address {
			continue
		}
		from, to := max(m.vaddr, address), min(m.vaddr + m.size, end)
		length := to - from
		buffer := file.buf_patched if m.is_physical else m.vfile_buf
		offset := m.paddr + u64(from - m.vaddr)
		if buffer == nil {
			util.rz_log(
				"le",
				#file,
				#line,
				.Error,
				nil,
				"LE: attempted %s %d byte(s) at 0x%lx of map %s with no buffer.\n",
				cstring("reading") if access == .Read else cstring("writing"),
				length,
				c.ulong(offset),
				m.vfile_name if m.vfile_name != nil else cstring("NULL"),
			)
			report_unreachable()
			return false
		}
		part := ([^]u8)(raw_data(data))[from - address:]
		done: i64
		if access == .Read {
			done = util.rz_buf_read_at(buffer, offset, part, u64(length))
		} else {
			done = util.rz_buf_write_at(buffer, offset, part, u64(length))
		}
		if done != i64(length) {
			util.rz_log(
				"le",
				#file,
				#line,
				.Error,
				nil,
				"LE: error %s vfile, %d byte(s) at 0x%lx.\n",
				cstring("reading") if access == .Read else cstring("writing"),
				length,
				c.ulong(offset),
			)
			report_unreachable()
			return false
		}
	}
	return true
}
