// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
POINTER_SIZE :: size_of(u64)

@(private = "file")
load :: #force_inline proc "contextless" (data: []u8, position: u64) -> u64 #no_bounds_check {
	return intrinsics.unaligned_load((^u64)(raw_data(data[position:])))
}

@(private = "file")
store :: #force_inline proc "contextless" (data: []u8, position, value: u64) #no_bounds_check {
	intrinsics.unaligned_store((^u64)(raw_data(data[position:])), value)
}

// Where an offset of the data is in its pages.
@(private = "file")
Page_Position :: struct {
	index:  u64,
	offset: u64,
	// The number of bytes to the next page.
	left:   u64,
}

@(private = "file")
locate_page :: #force_inline proc "contextless" (info: ^Dyld_Rebase_Info, offset: u64) -> Page_Position {
	in_data := offset - info.start_of_data
	page_size := u64(info.page_size)
	in_page := in_data % page_size
	return {in_data / page_size, in_page, page_size - in_page}
}

// The next procedures rebase the pointers in data, which is at offset in the
// cache. data has at least the size of a pointer. Pointers which are completely
// before start_of_write can keep their encoded value.

@(private = "file")
rebase_1 :: proc "contextless" (info: ^Dyld_Rebase_Info_1, data: []u8, offset: u64) {
	// Each bit of an entry is for a value of 4 bytes.
	STEP :: 4
	BITS_PER_BYTE :: 8
	if info.toc == nil || info.entries == nil || info.slide == 0 {
		return
	}
	for position := u64(0); position < u64(len(data)); {
		page := locate_page(info, offset + position)
		bit := page.offset / STEP
		if bit / BITS_PER_BYTE >= u64(info.entries_size) {
			position += page.left
			continue
		}
		if page.index >= u64(info.toc_count) {
			return
		}
		entry := info.toc[page.index]
		if u32(entry) >= info.entries_count {
			return
		}
		bits := info.entries[u64(entry) * u64(info.entries_size) + bit / BITS_PER_BYTE]
		if bits & (1 << (bit % BITS_PER_BYTE)) == 0 {
			position += STEP
			continue
		}
		if u64(len(data)) - position < POINTER_SIZE {
			return
		}
		store(data, position, load(data, position) + info.slide)
		position += POINTER_SIZE
	}
}

@(private = "file")
rebase_2 :: proc "contextless" (info: ^Dyld_Rebase_Info_2, data: []u8, offset, start_of_write: u64) {
	DELTA_UNIT :: 4
	size := u64(len(data))
	for start := u64(0); start < size; {
		page := locate_page(info, offset + start)
		page_start := start
		start += page.left
		if page.index >= u64(info.page_starts_count) {
			continue
		}
		flags := info.page_starts[page.index]
		if flags == DYLD_SLIDE_PAGE_NO_REBASE || flags & DYLD_SLIDE_PAGE_EXTRA != 0 {
			// Pages with several chains are not supported.
			continue
		}
		first := u64(flags) * DELTA_UNIT
		if first < page.offset || first >= page.offset + size {
			continue
		}
		position := page_start + first - page.offset
		for position <= size - POINTER_SIZE {
			raw := load(data, position)
			if position + POINTER_SIZE > start_of_write {
				value := raw & info.value_mask
				if value != 0 {
					value += info.value_add + info.slide
				}
				store(data, position, value)
			}
			delta := u32((raw & info.delta_mask) >> (info.delta_shift & 63))
			if delta == 0 {
				break
			}
			position += u64(delta)
		}
	}
}

@(private = "file")
decode_3 :: #force_inline proc "contextless" (info: ^Dyld_Rebase_Info_3, raw: u64) -> u64 {
	AUTHENTICATED :: 1 << 63
	AUTHENTICATED_OFFSET :: 0xffffffff
	ADDRESS :: 0x7ffffffffff
	// The high byte of the pointer is behind the address. It is a tag.
	HIGH_BYTE_SHIFT :: 13
	WITHOUT_TAG :: 0x00ffffffffffffff
	value: u64
	if raw & AUTHENTICATED != 0 {
		value = (raw & AUTHENTICATED_OFFSET) + info.auth_value_add
	} else {
		value = (((raw << HIGH_BYTE_SHIFT) & ~u64(WITHOUT_TAG)) | (raw & ADDRESS)) & WITHOUT_TAG
	}
	return value + info.slide if value != 0 else 0
}

@(private = "file")
rebase_3 :: proc "contextless" (info: ^Dyld_Rebase_Info_3, data: []u8, offset, start_of_write: u64) {
	DELTA_UNIT :: 8
	size := u64(len(data))
	for start := u64(0); start < size; {
		page := locate_page(info, offset + start)
		page_start := start
		start += page.left
		if page.index >= u64(info.page_starts_count) {
			continue
		}
		first := u64(info.page_starts[page.index])
		if first == DYLD_SLIDE_V3_PAGE_NO_REBASE || first < page.offset || first >= page.offset + size {
			continue
		}
		position := page_start + first - page.offset
		for position <= size - POINTER_SIZE {
			raw := load(data, position)
			if position + POINTER_SIZE > start_of_write {
				store(data, position, decode_3(info, raw))
			}
			delta := ((raw & info.delta_mask) >> (info.delta_shift & 63)) * DELTA_UNIT
			if delta == 0 {
				break
			}
			position += delta
		}
	}
}

@(private = "file")
rebase :: proc "contextless" (info: ^Dyld_Rebase_Info, data: []u8, offset, start_of_write: u64) {
	if len(data) < POINTER_SIZE {
		return
	}
	switch info.version {
	case 1:
		rebase_1((^Dyld_Rebase_Info_1)(info), data, offset)
	case 2, 4:
		rebase_2((^Dyld_Rebase_Info_2)(info), data, offset, start_of_write)
	case 3:
		rebase_3((^Dyld_Rebase_Info_3)(info), data, offset, start_of_write)
	}
}

// Returns the slide info of the first range which overlaps with the bytes.
@(private = "file")
find_info :: proc "contextless" (infos: ^Dyld_Rebase_Infos, offset, size: u64) -> ^Dyld_Rebase_Info {
	if infos == nil || infos.length == 0 {
		return nil
	}
	ranges := infos.entries[:infos.length]
	low, high := 0, len(ranges) - 1
	for low < high {
		middle := low + (high - low) / 2
		if ranges[middle].end <= offset {
			low = middle + 1
		} else {
			high = middle
		}
	}
	range := ranges[low]
	return range.info if range.start <= offset + size && range.end >= offset else nil
}

// The state of a buffer, which reads another one and rebases the pointers.
@(private = "file")
Context :: struct {
	cache:  ^Dyld_Cache,
	offset: u64,
}

// Read size bytes from one page. Returns false if they are not in the buffer or
// not in one page.
@(private = "file")
read_from_page :: proc "contextless" (ctx: ^Context, info: ^Dyld_Rebase_Info, output: [^]u8, size: u64) -> bool {
	if ctx.offset < info.start_of_data || info.page_size > u32(max(c.int)) {
		return false
	}
	page := locate_page(info, ctx.offset)
	if size > page.left {
		return false
	}
	// The pointers are linked from the start of the page, those behind the end of
	// the request do not matter. The last one can end up to 7 bytes behind it.
	buffer := ctx.cache.buf
	start := ctx.offset - page.offset
	end := ctx.offset + min(size + POINTER_SIZE - 1, page.left)
	end = min(end, util.rz_buf_size(buffer))
	if end < ctx.offset + size {
		return false
	}
	data := info.one_page_buf[:end - start]
	got := util.rz_buf_read_at(buffer, start, raw_data(data), u64(len(data)))
	if got < i64(page.offset + size) {
		return false
	}
	rebase(info, data[:got], start, page.offset)
	intrinsics.mem_copy_non_overlapping(output, raw_data(data[page.offset:]), int(size))
	return true
}

// Read size bytes from any number of pages, some of which can be before the
// start or behind the end of the data of info. Returns the number of bytes or -1.
@(private = "file")
read_from_pages :: proc "contextless" (ctx: ^Context, info: ^Dyld_Rebase_Info, output: [^]u8, size: u64) -> i64 {
	buffer := ctx.cache.buf
	page_size := u64(info.page_size)
	request_end, overflow := intrinsics.overflow_add(ctx.offset, size)
	if page_size == 0 || overflow {
		return -1
	}
	// Whole pages are needed, the first one starts at start_of_data.
	in_page := (ctx.offset - info.start_of_data) % page_size if ctx.offset > info.start_of_data else 0
	start := ctx.offset - in_page
	buffer_size := util.rz_buf_size(buffer)
	end := min(request_end, buffer_size)
	rest := (end - info.start_of_data) % page_size if end > info.start_of_data else 0
	if rest != 0 {
		end += min(page_size - rest, buffer_size - end)
	}
	if end < start || end - start > u64(max(c.int)) {
		return -1
	}
	length := end - start

	data := info.one_page_buf
	if length > page_size {
		data = ([^]u8)(util.malloc(c.size_t(length)))
		if data == nil {
			log_error("dyldcache: Cannot allocate memory for 'internal_buf'\n", "read_from_pages")
			return -1
		}
	}
	defer if data != info.one_page_buf {
		util.free(data)
	}
	got := util.rz_buf_read_at(buffer, start, data, length)
	if got <= 0 || size > max(u64) - in_page || u64(got) < in_page + size {
		log_error("dyldcache: Cannot rebase address\n", "read_from_pages")
		return util.rz_buf_read_at(buffer, ctx.offset, output, size)
	}
	// There are no pointers before the start of the data.
	skipped := info.start_of_data - start if info.start_of_data > start else 0
	if skipped < u64(got) {
		rebase(info, data[skipped:got], start + skipped, in_page)
	}
	intrinsics.mem_copy_non_overlapping(output, data[in_page:], int(size))
	return i64(size)
}

@(private = "file")
buffer_init :: proc "c" (buffer: ^util.Buffer, user: rawptr) -> c.bool {
	ctx := new_zeroed(Context)
	if ctx == nil {
		return false
	}
	ctx.cache = (^Dyld_Cache)(user)
	buffer.priv = ctx
	return true
}

@(private = "file")
buffer_finish :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	util.free(buffer.priv)
	return true
}

@(private = "file")
buffer_resize :: proc "c" (buffer: ^util.Buffer, size: u64) -> c.bool {
	return util.rz_buf_resize((^Context)(buffer.priv).cache.buf, size)
}

// Hot: the parsers read every pointer on its own.
@(private = "file")
read_rebased :: proc "c" (buffer: ^util.Buffer, output: [^]u8, size: u64) -> i64 {
	ctx := (^Context)(buffer.priv)
	info := find_info(ctx.cache.rebase_infos, ctx.offset, size)
	if info != nil && info.page_size > 0 && size > 0 && read_from_page(ctx, info, output, size) {
		return i64(size)
	}
	got := util.rz_buf_read_at(ctx.cache.buf, ctx.offset, output, size)
	if got <= 0 || size == 0 || info == nil {
		return got
	}
	return read_from_pages(ctx, info, output, size)
}

@(private = "file")
buffer_write :: proc "c" (buffer: ^util.Buffer, data: [^]u8, size: u64) -> i64 {
	ctx := (^Context)(buffer.priv)
	return util.rz_buf_write_at(ctx.cache.buf, ctx.offset, data, size)
}

@(private = "file")
buffer_size :: proc "c" (buffer: ^util.Buffer) -> u64 {
	return util.rz_buf_size((^Context)(buffer.priv).cache.buf)
}

@(private = "file")
buffer_seek :: proc "c" (buffer: ^util.Buffer, address: i64, whence: c.int) -> i64 {
	ctx := (^Context)(buffer.priv)
	offset := util.buffer_seek_offset(ctx.offset, util.rz_buf_size(buffer), address, whence)
	if offset != -1 {
		ctx.offset = u64(offset)
	}
	return offset
}

@(private = "file")
buffer_get_whole :: proc "c" (buffer: ^util.Buffer, size: ^u64) -> [^]u8 {
	return util.rz_buf_data((^Context)(buffer.priv).cache.buf, size)
}

@(rodata, private = "file")
buffer_methods := util.Buffer_Methods {
	init          = buffer_init,
	fini          = buffer_finish,
	read          = read_rebased,
	write         = buffer_write,
	get_size      = buffer_size,
	resize        = buffer_resize,
	seek          = buffer_seek,
	get_whole_buf = buffer_get_whole,
}

// Returns a buffer with the content of the one of the cache, except that the
// pointers are decoded when they are read. The cache must exist longer.
@(export)
rz_dyldcache_new_rebasing_buf :: proc "c" (cache: ^Dyld_Cache) -> ^util.Buffer {
	if !util.precondition(cache != nil) {
		return nil
	}
	return util.rz_buf_new_with_methods(&buffer_methods, cache, .Custom)
}

// Caches with a slide are memory dumps, whose pointers are already decoded.
@(export)
rz_dyldcache_needs_rebasing :: proc "c" (cache: ^Dyld_Cache) -> c.bool {
	if !util.precondition(cache != nil) {
		return false
	}
	return cache.rebase_infos != nil && rz_dyldcache_get_slide(cache) == 0
}

@(export)
rz_dyldcache_range_needs_rebasing :: proc "c" (cache: ^Dyld_Cache, paddr, size: u64) -> c.bool {
	if !util.precondition(cache != nil) {
		return false
	}
	return rz_dyldcache_needs_rebasing(cache) && find_info(cache.rebase_infos, paddr, size) != nil
}
