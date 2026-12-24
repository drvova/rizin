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

// Limit of the number of sub-caches, including the main one.
DYLD_MAX_HEADERS :: 16

@(rodata, private = "file")
magics := [?]cstring{"dyld_v1   arm64", "dyld_v1  arm64e", "dyld_v1  x86_64", "dyld_v1 x86_64h"}

// The magic is a string from the beginning of a file. Bytes after the first 16
// are ignored.
@(export)
rz_dyldcache_check_magic :: proc "c" (magic: cstring) -> c.bool {
	for i in 0 ..< len(magics) {
		if util.strcmp(magic, magics[i]) == 0 {
			return true
		}
	}
	return false
}

@(private = "file")
Header_Reader :: struct {
	buffer: ^util.Buffer,
	cursor: u64,
	// The end of the header.
	end:    u64,
}

// Read the next member if the header has it. value is not changed if it is truncated.
@(private = "file")
take :: #force_inline proc "contextless" (r: ^Header_Reader, value: ^$T) -> bool {
	data: T
	if r.cursor + size_of(T) > r.end || !buffer_read(r.buffer, r.cursor, &data) {
		return false
	}
	value^ = data
	r.cursor += size_of(T)
	return true
}

// Read the members which were added over time, up to the first one that is
// missing.
@(private = "file")
read_optional_members :: proc "contextless" (r: ^Header_Reader, header: ^Dyld_Cache_Header) -> bool {
	take(r, &header.patch_info_address) or_return
	take(r, &header.patch_info_size) or_return
	take(r, &header.other_image_group_address) or_return
	take(r, &header.other_image_group_size) or_return
	take(r, &header.prog_closures_address) or_return
	take(r, &header.prog_closures_size) or_return
	take(r, &header.prog_closures_trie_address) or_return
	take(r, &header.prog_closures_trie_size) or_return
	take(r, &header.platform) or_return
	take(r, &header.flags) or_return
	take(r, &header.shared_region_start) or_return
	take(r, &header.shared_region_size) or_return
	take(r, &header.max_slide) or_return
	take(r, &header.dylibs_image_array_address) or_return
	take(r, &header.dylibs_image_array_size) or_return
	take(r, &header.dylibs_trie_address) or_return
	take(r, &header.dylibs_trie_size) or_return
	take(r, &header.other_image_array_address) or_return
	take(r, &header.other_image_array_size) or_return
	take(r, &header.other_trie_address) or_return
	take(r, &header.other_trie_size) or_return
	take(r, &header.mapping_with_slide_offset) or_return
	take(r, &header.mapping_with_slide_count) or_return

	take(r, &header.dylibs_pbl_state_address) or_return
	take(r, &header.dylibs_pbl_set_address) or_return
	take(r, &header.programs_pbl_set_address) or_return
	take(r, &header.programs_pbl_set_size) or_return
	take(r, &header.program_trie_address) or_return
	take(r, &header.program_trie_size) or_return
	take(r, &header.os_version) or_return
	take(r, &header.alt_platform) or_return
	take(r, &header.alt_os_version) or_return
	take(r, &header.swift_opts_offset) or_return
	take(r, &header.swift_opts_size) or_return
	take(r, &header.sub_cache_array_offset) or_return
	take(r, &header.sub_cache_array_count) or_return
	// The start of a truncated one is kept.
	if r.cursor + size_of(header.symbol_file_uuid) > r.end || !buffer_read(r.buffer, r.cursor, &header.symbol_file_uuid) {
		return false
	}
	r.cursor += size_of(header.symbol_file_uuid)
	take(r, &header.rosetta_read_only_address) or_return
	take(r, &header.rosetta_read_only_size) or_return
	take(r, &header.rosetta_read_write_address) or_return
	take(r, &header.rosetta_read_write_size) or_return

	// These two replace the values from the start of the header.
	take(r, &header.images_offset) or_return
	take(r, &header.images_count) or_return

	take(r, &header.cache_sub_type) or_return
	// The next member is aligned.
	r.cursor += size_of(u32)
	take(r, &header.objc_opts_offset) or_return
	take(r, &header.objc_opts_size) or_return
	take(r, &header.cache_atlas_offset) or_return
	take(r, &header.cache_atlas_size) or_return
	take(r, &header.dynamic_data_offset) or_return
	take(r, &header.dynamic_data_max_size) or_return
	return true
}

@(private = "file")
read_header :: proc "contextless" (buffer: ^util.Buffer, offset: u64, header: ^Dyld_Cache_Header) -> bool {
	// Every version has the members before patch_info_address.
	REQUIRED_SIZE :: u64(offset_of(Dyld_Cache_Header, patch_info_address))
	header^ = {}
	required := ([^]u8)(header)[:REQUIRED_SIZE]
	if !buffer_read_slice(buffer, offset, required) || !rz_dyldcache_check_magic(cstring(&header.magic[0])) {
		return false
	}
	r := Header_Reader {
		buffer = buffer,
		cursor = offset + REQUIRED_SIZE,
		end    = offset + u64(header.mapping_offset),
	}
	read_optional_members(&r, header)
	return true
}

// Make an offset in a sub-cache relative to the buffer. 0 means that there is
// no such data.
@(private = "file")
shift :: #force_inline proc "contextless" (value: ^$T, offset: u64) {
	if value^ != 0 {
		value^ += T(offset)
	}
}

// Read the headers of the cache and of the sub-caches in the same buffer. Each
// one follows the code signature of the previous one.
dyld_read_headers :: proc "contextless" (cache: ^Dyld_Cache) {
	headers: [DYLD_MAX_HEADERS]Dyld_Cache_Header = ---
	offsets: [DYLD_MAX_HEADERS]u64 = ---
	count: u32
	offset: u64
	for count < DYLD_MAX_HEADERS {
		header := &headers[count]
		if !read_header(cache.buf, offset, header) {
			break
		}
		offsets[count] = offset
		count += 1

		size, overflow := intrinsics.overflow_add(header.code_signature_offset, header.code_signature_size)
		shift(&header.mapping_offset, offset)
		shift(&header.images_offset, offset)
		shift(&header.code_signature_offset, offset)
		shift(&header.slide_info_offset, offset)
		shift(&header.local_symbols_offset, offset)
		shift(&header.branch_pools_offset, offset)
		shift(&header.images_text_offset, offset)
		if size == 0 || overflow {
			break
		}
		offset, overflow = intrinsics.overflow_add(offset, size)
		if overflow {
			break
		}
	}
	if count == 0 {
		return
	}
	cache.hdr = new_zeroed_array(Dyld_Cache_Header, u64(count))
	cache.hdr_offset = new_zeroed_array(u64, u64(count))
	if cache.hdr == nil || cache.hdr_offset == nil {
		util.free(cache.hdr)
		util.free(cache.hdr_offset)
		cache.hdr = nil
		cache.hdr_offset = nil
		return
	}
	copy(cache.hdr[:count], headers[:count])
	copy(cache.hdr_offset[:count], offsets[:count])
	cache.n_hdr = count
}

@(private = "file")
has_maps :: proc "contextless" (header: ^Dyld_Cache_Header, buffer_size: u64) -> bool {
	return(
		header.mapping_count != 0 &&
		header.mapping_offset != 0 &&
		is_range_in_buffer(buffer_size, u64(header.mapping_offset), size_of(Dyld_Map) * u64(header.mapping_count)) \
	)
}

// Read the maps of all headers. cache.maps stays nil if there are none.
dyld_read_maps :: proc "contextless" (cache: ^Dyld_Cache) {
	buffer_size := util.rz_buf_size(cache.buf)
	headers := cache.hdr[:cache.n_hdr]
	total: u32
	for &header in headers {
		if !has_maps(&header, buffer_size) {
			continue
		}
		overflow: bool
		total, overflow = intrinsics.overflow_add(total, header.mapping_count)
		if overflow {
			return
		}
	}
	if total == 0 {
		return
	}
	indices := new_zeroed_array(u32, u64(len(headers)))
	counts := new_zeroed_array(u32, u64(len(headers)))
	maps := new_zeroed_array(Dyld_Map, u64(total))
	if indices == nil || counts == nil || maps == nil {
		util.free(indices)
		util.free(counts)
		util.free(maps)
		return
	}

	next: u32
	max_address: u64
	for &header, i in headers {
		indices[i] = next
		if !has_maps(&header, buffer_size) {
			continue
		}
		own := maps[next:][:header.mapping_count]
		if !buffer_read_slice(cache.buf, u64(header.mapping_offset), own) {
			continue
		}
		for &mapping in own {
			mapping.file_offset += cache.hdr_offset[i]
			if mapping.address > max_address {
				// The symbols are in the last (sub)cache.
				cache.symbols_off_base = cache.hdr_offset[i]
				max_address = mapping.address
			}
		}
		counts[i] = header.mapping_count
		next += header.mapping_count
	}
	cache.maps_index = indices
	cache.maps_count = counts
	cache.maps = maps
	cache.n_maps = next
}

// Returns the offset of an address without slide, and its map, or CACHE_UNMAPPED.
dyld_find_offset :: proc "contextless" (maps: []Dyld_Map, address: u64) -> (offset: u64, mapping: ^Dyld_Map) #no_bounds_check {
	for &candidate in maps {
		// The end of the map can wrap around.
		if address >= candidate.address && address - candidate.address < candidate.size {
			return candidate.file_offset + (address - candidate.address), &candidate
		}
	}
	return CACHE_UNMAPPED, nil
}

dyld_maps :: #force_inline proc "contextless" (cache: ^Dyld_Cache) -> []Dyld_Map {
	return cache.maps[:cache.n_maps]
}

// Read the accelerator info, whose offsets are made relative to the buffer.
dyld_read_accelerator :: proc "contextless" (cache: ^Dyld_Cache) -> ^Dyld_Accelerator {
	header := &cache.hdr[0]
	if !dyld_header_may_have_accelerator(header) || header.accelerate_info_size == 0 || header.accelerate_info_address == 0 {
		return nil
	}
	maps := cache.maps[:min(header.mapping_count, cache.maps_count[0])]
	offset, _ := dyld_find_offset(maps, header.accelerate_info_address)
	if offset == 0 {
		return nil
	}
	accelerator := new_zeroed(Dyld_Accelerator)
	if accelerator == nil {
		return nil
	}
	if !buffer_read(cache.buf, offset, accelerator) {
		util.free(accelerator)
		return nil
	}
	base := u32(offset)
	accelerator.images_extras_offset += base
	accelerator.bottom_up_list_offset += base
	accelerator.dylib_trie_offset += base
	accelerator.initializers_offset += base
	accelerator.dof_sections_offset += base
	accelerator.re_export_list_offset += base
	accelerator.dep_list_offset += base
	accelerator.range_table_offset += base
	return accelerator
}

@(rodata, private = "file")
platforms := [?]cstring {
	1  = "macOS",
	2  = "iOS",
	3  = "tvOS",
	4  = "watchOS",
	5  = "bridgeOS",
	6  = "iOSMac",
	7  = "iOS_simulator",
	8  = "tvOS_simulator",
	9  = "watchOS_simulator",
	10 = "driverKit",
}

@(export)
rz_dyldcache_get_platform_str :: proc "c" (cache: ^Dyld_Cache) -> cstring {
	platform := cache.hdr[0].platform
	return platforms[platform] if platform > 0 && platform < len(platforms) else "darwin"
}

@(export)
rz_dyldcache_get_type_str :: proc "c" (cache: ^Dyld_Cache) -> cstring {
	switch cache.hdr[0].cache_type {
	case 0:
		return "development"
	case 1:
		return "production"
	case 2:
		return "multi-cache"
	}
	return "unknown"
}
