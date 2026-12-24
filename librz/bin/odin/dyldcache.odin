// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 keegan
// SPDX-FileCopyrightText: 2020-2021 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

@(private = "file")
load_cache :: proc "contextless" (cache: ^Dyld_Cache) -> bool {
	dyld_read_headers(cache)
	if cache.hdr == nil {
		return false
	}
	dyld_read_maps(cache)
	if cache.maps == nil {
		return false
	}
	cache.accel = dyld_read_accelerator(cache)
	cache.bins = dyld_read_images(cache)
	if cache.bins == nil {
		return false
	}
	cache.locsym = dyld_read_local_symbols(cache)
	cache.rebase_infos = dyld_read_rebase_infos(cache)
	return true
}

// Returns nil if the buffer has no cache with images. The cache holds a
// reference to the buffer.
@(export)
rz_dyldcache_new_buf :: proc "c" (buffer: ^util.Buffer) -> ^Dyld_Cache {
	cache := new_zeroed(Dyld_Cache)
	if cache == nil {
		return nil
	}
	copy(cache.magic[:], "dyldcac")
	cache.buf = util.rz_buf_ref(buffer)
	if !load_cache(cache) {
		rz_dyldcache_free(cache)
		return nil
	}
	return cache
}

@(export)
rz_dyldcache_free :: proc "c" (cache: ^Dyld_Cache) {
	if cache == nil {
		return
	}
	util.rz_list_free(cache.bins)
	util.rz_buf_free(cache.buf)
	dyld_free_rebase_infos(cache.rebase_infos)
	util.free(cache.hdr)
	util.free(cache.hdr_offset)
	util.free(cache.maps)
	util.free(cache.maps_index)
	util.free(cache.maps_count)
	util.free(cache.accel)
	util.free(cache.locsym)
	util.free(cache.oi)
	util.free(cache)
}

// Returns the offset in the buffer of an address, from which the slide is
// removed, or 0 if it is not mapped. offset gets the offset in the map and left
// the number of bytes to its end, both are optional and only set if it is mapped.
@(export)
rz_dyldcache_va2pa :: proc "c" (cache: ^Dyld_Cache, vaddr: u64, offset, left: ^u32) -> u64 {
	if !util.precondition(cache != nil) {
		return max(u64)
	}
	address := vaddr - rz_dyldcache_get_slide(cache)
	paddr, mapping := dyld_find_offset(dyld_maps(cache), address)
	if mapping == nil {
		return 0
	}
	in_map := address - mapping.address
	if offset != nil {
		offset^ = u32(min(in_map, u64(max(u32))))
	}
	if left != nil {
		left^ = u32(min(mapping.size - in_map, u64(max(u32))))
	}
	return paddr if paddr != CACHE_UNMAPPED else 0
}

// Returns the slide of the cache, which is not 0 if it is from a memory dump.
@(export)
rz_dyldcache_get_slide :: proc "c" (cache: ^Dyld_Cache) -> u64 {
	if !util.precondition(cache != nil) {
		return 0
	}
	if cache.rebase_infos == nil {
		return 0
	}
	for range in cache.rebase_infos.entries[:cache.rebase_infos.length] {
		if range.info != nil {
			return range.info.slide
		}
	}
	return 0
}
