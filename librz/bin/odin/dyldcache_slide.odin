// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 keegan
// SPDX-FileCopyrightText: 2020-2021 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	new_buf_64 :: proc(buffer: ^util.Buffer, options: ^Mach0_Options) -> ^Mach0_Object(u64) ---
	mach0_free_64 :: proc(object: ^Mach0_Object(u64)) ---
}

// The slide is not known yet and has to be estimated.
@(private = "file")
UNKNOWN_SLIDE :: max(u64)

@(private = "file")
Estimate :: enum {
	Not_Found,
	Found,
	// An image is malformed.
	Aborted,
}

// Estimate the slide from the difference between the addresses of the classes
// of an image, and of the section which they are in. value_mask and value_add
// decode a pointer.
@(private = "file")
estimate_slide_of_image :: proc "contextless" (
	cache: ^Dyld_Cache,
	image: ^Dyld_Image,
	value_mask, value_add: u64,
) -> (
	slide: u64,
	result: Estimate,
) {
	MAX_CLASSES :: 8
	PAGE_MASK :: 0xfff

	options := Mach0_Options {
		header_at = image.header_at,
	}
	object := new_buf_64(cache.buf, &options)
	if object == nil {
		return 0, .Aborted
	}
	defer mach0_free_64(object)
	sections := cache_sections(object)
	if sections == nil {
		return 0, .Aborted
	}
	defer cache_free_sections(sections)

	class_list, data: ^Mach0_Section
	missing := 2
	for &section in sections {
		if missing == 0 {
			break
		}
		if section.size == 0 {
			continue
		}
		if cache_section_name_has(&section, "__objc_classlist") {
			class_list = &section
			missing -= 1
		} else if cache_section_name_has(&section, "__objc_data") {
			data = &section
			missing -= 1
		}
	}
	if missing > 0 {
		return 0, .Not_Found
	}
	// The first section takes the place of a missing one if the other occurs twice.
	class_list = class_list if class_list != nil else &sections[0]
	data = data if data != nil else &sections[0]
	size := min(class_list.size, MAX_CLASSES * size_of(u64))
	if size % size_of(u64) != 0 {
		return 0, .Not_Found
	}
	pointers: [MAX_CLASSES]u64 = ---
	classes := pointers[:size / size_of(u64)]
	if !cache_read_slice(cache.buf, class_list.offset + image.hdr_offset, classes) {
		return 0, .Not_Found
	}
	begin := data.addr & PAGE_MASK
	end := (data.addr + data.size) & PAGE_MASK
	for pointer in classes {
		address := (pointer & value_mask) + value_add
		in_page := address & PAGE_MASK
		if in_page >= begin && in_page < end {
			return ((address - (in_page - begin)) & value_mask) - (data.addr & value_mask), .Found
		}
	}
	return 0, .Not_Found
}

// Returns the slide, or 0 if there is no sample to estimate it.
@(private = "file")
estimate_slide :: proc "contextless" (cache: ^Dyld_Cache, value_mask, value_add: u64) -> u64 {
	if cache.n_hdr > 1 {
		return 0
	}
	node := cache.bins.head
	for value in next_value(&node) {
		slide, result := estimate_slide_of_image(cache, (^Dyld_Image)(value), value_mask, value_add)
		if result != .Not_Found {
			return slide
		}
	}
	return 0
}

@(private = "file")
resolve_slide :: proc "contextless" (cache: ^Dyld_Cache, slide, value_mask, value_add: u64) -> u64 {
	if slide != UNKNOWN_SLIDE {
		return slide
	}
	estimated := estimate_slide(cache, value_mask, value_add)
	if estimated != 0 {
		util.rz_log("resolve_slide", #file, #line, .Info, nil, "dyldcache is slid: 0x%llx\n", c.ulonglong(estimated))
	}
	return estimated
}

// Read an array into allocated memory, or set values to nil if it is empty.
@(private = "file")
read_table :: proc "contextless" (buffer: ^util.Buffer, offset: u64, count: u64, values: ^[^]$T) -> bool {
	if count == 0 {
		values^ = nil
		return true
	}
	values^ = ([^]T)(util.malloc(c.size_t(count * size_of(T))))
	return values^ != nil && cache_read_slice(buffer, offset, values^[:count])
}

@(private = "file")
allocate_page :: proc "contextless" (info: ^Dyld_Rebase_Info, page_size: u32) -> bool {
	info.page_size = page_size
	if page_size == 0 {
		return true
	}
	info.one_page_buf = ([^]u8)(util.malloc(c.size_t(page_size)))
	return info.one_page_buf != nil
}

// Whether a table is behind the start of the slide info, and inside of it.
@(private = "file")
is_table_in :: proc "contextless" (info_size: u64, offset: u32, size: u64) -> bool {
	return offset != 0 && cache_in_buffer(info_size, u64(offset), size)
}

@(private = "file")
read_info_3 :: proc "contextless" (cache: ^Dyld_Cache, info: ^Dyld_Rebase_Info_3, offset, size, slide: u64) -> bool {
	POINTER_MASK :: 0x7ffffffffffff
	header: Dyld_Slide_Info_3
	cache_read(cache.buf, offset, &header) or_return
	starts_offset, overflow := intrinsics.overflow_add(offset, size_of(header))
	if overflow || header.page_starts_count > max(u32) / size_of(u16) {
		return false
	}
	if u64(header.page_starts_count) * size_of(u16) + size_of(header) > size {
		return false
	}
	read_table(cache.buf, starts_offset, u64(header.page_starts_count), &info.page_starts) or_return
	allocate_page(info, header.page_size) or_return
	info.page_starts_count = header.page_starts_count
	info.delta_mask = 0x3ff8000000000000
	info.delta_shift = 51
	info.auth_value_add = header.auth_value_add
	info.slide = resolve_slide(cache, slide, POINTER_MASK, 0)
	return true
}

@(private = "file")
read_info_2 :: proc "contextless" (cache: ^Dyld_Cache, info: ^Dyld_Rebase_Info_2, offset, size, slide: u64) -> bool {
	// Deltas are multiples of this. Only the bits above are stored.
	DELTA_UNIT :: 4
	header: Dyld_Slide_Info_2
	cache_read(cache.buf, offset, &header) or_return
	is_table_in(size, header.page_starts_offset, u64(header.page_starts_count) * size_of(u16)) or_return
	is_table_in(size, header.page_extras_offset, u64(header.page_extras_count) * size_of(u16)) or_return
	if header.delta_mask % DELTA_UNIT != 0 {
		return false
	}
	read_table(cache.buf, offset + u64(header.page_starts_offset), u64(header.page_starts_count), &info.page_starts) or_return
	read_table(cache.buf, offset + u64(header.page_extras_offset), u64(header.page_extras_count), &info.page_extras) or_return
	allocate_page(info, header.page_size) or_return
	info.page_starts_count = header.page_starts_count
	info.page_extras_count = header.page_extras_count
	info.value_add = header.value_add
	info.delta_mask = header.delta_mask
	info.value_mask = ~header.delta_mask
	info.delta_shift = u32(intrinsics.count_trailing_zeros(header.delta_mask)) - 2
	info.slide = resolve_slide(cache, slide, info.value_mask, info.value_add)
	return true
}

@(private = "file")
read_info_1 :: proc "contextless" (cache: ^Dyld_Cache, info: ^Dyld_Rebase_Info_1, offset, size, slide: u64) -> bool {
	header: Dyld_Slide_Info_1
	cache_read(cache.buf, offset, &header) or_return
	is_table_in(size, header.toc_offset, u64(header.toc_count) * size_of(u16)) or_return
	entries_size := u64(header.entries_count) * u64(header.entries_size)
	if header.entries_offset == 0 || u64(header.entries_offset) > size || u64(header.entries_offset) + entries_size > size {
		return false
	}
	read_table(cache.buf, offset + u64(header.toc_offset), u64(header.toc_count), &info.toc) or_return
	if entries_size > 0 {
		read_table(cache.buf, offset + u64(header.entries_offset), entries_size, &info.entries) or_return
	} else if header.entries_count > 0 {
		// Without any bit, there is nothing to rebase.
		info.entries = cache_new_array(u8, 1)
	}
	allocate_page(info, DYLD_SLIDE_V1_PAGE_SIZE) or_return
	info.toc_count = header.toc_count
	info.entries_count = header.entries_count
	info.entries_size = header.entries_size
	info.slide = resolve_slide(cache, slide, max(u64), 0)
	return true
}

@(private = "file")
free_info :: proc "contextless" (info: ^Dyld_Rebase_Info) {
	if info == nil {
		return
	}
	switch info.version {
	case 1:
		info := (^Dyld_Rebase_Info_1)(info)
		util.free(info.toc)
		util.free(info.entries)
	case 2, 4:
		info := (^Dyld_Rebase_Info_2)(info)
		util.free(info.page_starts)
		util.free(info.page_extras)
	case 3:
		util.free((^Dyld_Rebase_Info_3)(info).page_starts)
	}
	util.free(info.one_page_buf)
	util.free(info)
}

// Allocate the info T and fill it by a reader. Returns nil on failure.
@(private = "file")
load_info :: proc "contextless" (
	cache: ^Dyld_Cache,
	$T: typeid,
	version: u32,
	reader: proc "contextless" (^Dyld_Cache, ^T, u64, u64, u64) -> bool,
	offset, size, start_of_data, slide: u64,
) -> ^Dyld_Rebase_Info {
	info := cache_new(T)
	if info == nil {
		return nil
	}
	info.version = u8(version)
	info.start_of_data = start_of_data
	if !reader(cache, info, offset, size, slide) {
		free_info(info)
		return nil
	}
	return info
}

// Read the slide info of a map which starts at start_of_data.
@(private = "file")
read_info :: proc "contextless" (cache: ^Dyld_Cache, offset, size, start_of_data, slide: u64) -> ^Dyld_Rebase_Info {
	version: u32
	if !cache_read(cache.buf, offset, &version) {
		return nil
	}
	switch version {
	case 1:
		return load_info(cache, Dyld_Rebase_Info_1, version, read_info_1, offset, size, start_of_data, slide)
	case 2, 4:
		return load_info(cache, Dyld_Rebase_Info_2, version, read_info_2, offset, size, start_of_data, slide)
	case 3:
		return load_info(cache, Dyld_Rebase_Info_3, version, read_info_3, offset, size, start_of_data, slide)
	}
	util.rz_log("read_info", #file, #line, .Error, nil, "Unsupported slide info version %d\n", version)
	return nil
}

// Read the slide infos which are referenced by the maps of a header. Returns
// their number.
@(private = "file")
read_infos_of_header :: proc "contextless" (cache: ^Dyld_Cache, base: u64, count: u32, ranges: [^]Dyld_Rebase_Range) -> int {
	maps_offset: u32
	OFFSET_AT :: u64(offset_of(Dyld_Cache_Header, mapping_with_slide_offset))
	if count == 0 || !cache_read(cache.buf, base + OFFSET_AT, &maps_offset) || maps_offset == 0 {
		return 0
	}
	found := 0
	slide := u64(UNKNOWN_SLIDE)
	for i in 0 ..< count {
		mapping: Dyld_Map_With_Slide
		if !cache_read(cache.buf, base + u64(maps_offset) + u64(i) * size_of(mapping), &mapping) {
			break
		}
		if mapping.slide_info_offset == 0 || mapping.slide_info_size == 0 {
			continue
		}
		start := mapping.file_offset + base
		info := read_info(cache, mapping.slide_info_offset + base, mapping.slide_info_size, start, slide)
		// All maps of a cache have the same slide.
		slide = info.slide if info != nil else UNKNOWN_SLIDE
		ranges[found] = {start, start + mapping.size, info}
		found += 1
	}
	return found
}

@(private = "file")
read_infos_of_maps :: proc "contextless" (cache: ^Dyld_Cache, infos: ^Dyld_Rebase_Infos) -> bool {
	counts: [DYLD_MAX_HEADERS]u32 = ---
	total: u32
	for i in 0 ..< cache.n_hdr {
		COUNT_AT :: u64(offset_of(Dyld_Cache_Header, mapping_with_slide_count))
		// Headers of older versions have something else there.
		cache_read(cache.buf, cache.hdr_offset[i] + COUNT_AT, &counts[i]) or_return
		overflow: bool
		total, overflow = intrinsics.overflow_add(total, counts[i])
		if overflow {
			return false
		}
	}
	if total == 0 {
		return false
	}
	ranges := cache_new_array(Dyld_Rebase_Range, u64(total))
	if ranges == nil {
		return false
	}
	found := 0
	for i in 0 ..< cache.n_hdr {
		found += read_infos_of_header(cache, cache.hdr_offset[i], counts[i], ranges[found:])
	}
	if found == 0 {
		util.free(ranges)
		return false
	}
	smaller := ([^]Dyld_Rebase_Range)(util.realloc(ranges, c.size_t(found * size_of(Dyld_Rebase_Range))))
	infos.entries = smaller if smaller != nil else ranges
	infos.length = c.size_t(found)
	return true
}

// Caches of older versions have one slide info, for the second map.
@(private = "file")
read_legacy_info :: proc "contextless" (cache: ^Dyld_Cache, infos: ^Dyld_Rebase_Infos) -> bool {
	if cache.maps_count[0] <= 1 {
		return false
	}
	ranges := cache_new_array(Dyld_Rebase_Range, 1)
	if ranges == nil {
		return false
	}
	header := &cache.hdr[0]
	data := &cache.maps[1]
	ranges[0] = {
		start = data.file_offset,
		end   = data.file_offset + data.size,
		info  = read_info(cache, header.slide_info_offset, header.slide_info_size, data.file_offset, UNKNOWN_SLIDE),
	}
	infos.entries = ranges
	infos.length = 1
	return true
}

// Returns the slide infos to be released with dyld_free_rebase_infos(), or nil
// if there are none.
dyld_read_rebase_infos :: proc "contextless" (cache: ^Dyld_Cache) -> ^Dyld_Rebase_Infos {
	infos := cache_new(Dyld_Rebase_Infos)
	if infos == nil {
		return nil
	}
	is_legacy := cache.hdr[0].slide_info_offset != 0 && cache.hdr[0].slide_info_size != 0
	ok := read_legacy_info(cache, infos) if is_legacy else read_infos_of_maps(cache, infos)
	if !ok {
		util.free(infos)
		return nil
	}
	return infos
}

dyld_free_rebase_infos :: proc "contextless" (infos: ^Dyld_Rebase_Infos) {
	if infos == nil {
		return
	}
	for range in infos.entries[:infos.length] {
		free_info(range.info)
	}
	util.free(infos.entries)
	util.free(infos)
}
