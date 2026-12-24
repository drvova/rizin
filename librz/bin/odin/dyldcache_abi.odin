// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The types of dyldcache.h and those of mach0_specs.h for caches. The latter are
// read from the file, which is little endian like every target of Odin that is
// supported here. test_dyldcache_layout checks the C side of the layouts.
#assert(ODIN_ENDIAN == .Little)

// Mirrors the bit fields of RzDyldCacheHeader.
Dyld_Cache_Flags :: bit_field u32 {
	format_version:            u32  | 8,
	dylibs_expected_on_disk:   bool | 1,
	simulator:                 bool | 1,
	locally_built_cache:       bool | 1,
	built_from_chained_fixups: bool | 1,
	padding:                   u32  | 20,
}

// Mirrors RzDyldCacheHeader. The offsets are those of the file until
// cache_sub_type, except that the images were moved behind the rosetta members
// in dyld-940. Members which the header of a file does not have are 0.
Dyld_Cache_Header :: struct {
	magic:                       [16]u8,
	mapping_offset:              u32,
	mapping_count:               u32,
	images_offset:               u32,
	images_count:                u32,
	dyld_base_address:           u64,
	code_signature_offset:       u64,
	code_signature_size:         u64,
	slide_info_offset:           u64,
	slide_info_size:             u64,
	local_symbols_offset:        u64,
	local_symbols_size:          u64,
	uuid:                        [16]u8,
	cache_type:                  u64,
	branch_pools_offset:         u32,
	branch_pools_count:          u32,
	// dyldInCacheMH if dyld_header_may_have_accelerator() is false.
	accelerate_info_address:     u64,
	// dyldInCacheEntry if dyld_header_may_have_accelerator() is false.
	accelerate_info_size:        u64,
	images_text_offset:          u64,
	images_text_count:           u64,
	patch_info_address:          u64,
	patch_info_size:             u64,
	other_image_group_address:   u64,
	other_image_group_size:      u64,
	prog_closures_address:       u64,
	prog_closures_size:          u64,
	prog_closures_trie_address:  u64,
	prog_closures_trie_size:     u64,
	platform:                    u32,
	flags:                       Dyld_Cache_Flags,
	shared_region_start:         u64,
	shared_region_size:          u64,
	max_slide:                   u64,
	dylibs_image_array_address:  u64,
	dylibs_image_array_size:     u64,
	dylibs_trie_address:         u64,
	dylibs_trie_size:            u64,
	other_image_array_address:   u64,
	other_image_array_size:      u64,
	other_trie_address:          u64,
	other_trie_size:             u64,
	mapping_with_slide_offset:   u32,
	mapping_with_slide_count:    u32,
	// Since dyld-940:
	dylibs_pbl_state_address:    u64,
	dylibs_pbl_set_address:      u64,
	programs_pbl_set_address:    u64,
	programs_pbl_set_size:       u64,
	program_trie_address:        u64,
	program_trie_size:           u32,
	os_version:                  u32,
	alt_platform:                u32,
	alt_os_version:              u32,
	swift_opts_offset:           u64,
	swift_opts_size:             u64,
	sub_cache_array_offset:      u32,
	sub_cache_array_count:       u32,
	symbol_file_uuid:            [16]u8,
	rosetta_read_only_address:   u64,
	rosetta_read_only_size:      u64,
	rosetta_read_write_address:  u64,
	rosetta_read_write_size:     u64,
	// Since dyld-1042.1:
	cache_sub_type:              u32,
	objc_opts_offset:            u64,
	objc_opts_size:              u64,
	cache_atlas_offset:          u64,
	cache_atlas_size:            u64,
	dynamic_data_offset:         u64,
	dynamic_data_max_size:       u64,
}

// Mirrors RzDyldCacheHeaderVersion.
Dyld_Cache_Version :: enum c.int {
	Before_940,
	Since_940,
	Since_1042_1,
}

// The sizes of the headers since these versions.
DYLD_HEADER_SIZE_940 :: 0x1c8
DYLD_HEADER_SIZE_1042_1 :: 0x200

// Counterpart of rz_dyldcache_header_version(), which is inline in C: the
// mappings are usually behind the header, whose size depends on the version.
dyld_header_version :: proc "contextless" (header: ^Dyld_Cache_Header) -> Dyld_Cache_Version {
	switch {
	case header.mapping_offset < DYLD_HEADER_SIZE_940:
		return .Before_940
	case header.mapping_offset < DYLD_HEADER_SIZE_1042_1:
		return .Since_940
	}
	return .Since_1042_1
}

// Counterpart of rz_dyldcache_header_may_have_accel(), which is inline in C.
dyld_header_may_have_accelerator :: proc "contextless" (header: ^Dyld_Cache_Header) -> bool {
	return dyld_header_version(header) < .Since_1042_1
}

// Mirrors cache_map_t.
Dyld_Map :: struct {
	address:     u64,
	size:        u64,
	// In Dyld_Cache.maps, it is an offset into the whole buffer.
	file_offset: u64,
	max_prot:    u32,
	init_prot:   u32,
}

// Mirrors cache_img_t.
Dyld_Image_Info :: struct {
	address:          u64,
	mod_time:         u64,
	inode:            u64,
	path_file_offset: u32,
	pad:              u32,
}

// Mirrors cache_text_info_t.
Dyld_Text_Info :: struct {
	uuid:              [16]u8,
	load_address:      u64,
	text_segment_size: u32,
	path_offset:       u32,
}

// Mirrors cache_slide3_t. An array of page_starts_count u16 follows.
Dyld_Slide_Info_3 :: struct {
	version:           u32,
	page_size:         u32,
	page_starts_count: u32,
	padding:           u32,
	auth_value_add:    u64,
}

// Mirrors cache_slide2_t. The offsets are relative to this structure.
Dyld_Slide_Info_2 :: struct {
	version:            u32,
	page_size:          u32,
	page_starts_offset: u32,
	page_starts_count:  u32,
	page_extras_offset: u32,
	page_extras_count:  u32,
	delta_mask:         u64,
	value_add:          u64,
}

// Mirrors cache_slide1_t. The offsets are relative to this structure.
Dyld_Slide_Info_1 :: struct {
	version:        u32,
	toc_offset:     u32,
	toc_count:      u32,
	entries_offset: u32,
	entries_count:  u32,
	entries_size:   u32,
}

// Mirrors cache_accel_t.
Dyld_Accelerator :: struct {
	version:               u32,
	image_extras_count:    u32,
	// In Dyld_Cache.accel, the offsets are relative to the buffer.
	images_extras_offset:  u32,
	bottom_up_list_offset: u32,
	dylib_trie_offset:     u32,
	dylib_trie_size:       u32,
	initializers_offset:   u32,
	initializers_count:    u32,
	dof_sections_offset:   u32,
	dof_sections_count:    u32,
	re_export_list_offset: u32,
	re_export_count:       u32,
	dep_list_offset:       u32,
	dep_list_count:        u32,
	range_table_offset:    u32,
	range_table_count:     u32,
	dyld_section_address:  u64,
}

// Mirrors cache_imgxtr_t.
Dyld_Image_Extra :: struct {
	exports_trie_address:         u64,
	weak_bindings_address:        u64,
	exports_trie_size:            u32,
	weak_bindings_size:           u32,
	// Index into the list of dependencies, which ends at DYLD_DEPENDENCIES_END.
	dependents_start_array_index: u32,
	re_exports_start_array_index: u32,
}

DYLD_DEPENDENCIES_END :: 0xffff
// The highest bit marks a weak dependency.
DYLD_DEPENDENCY_INDEX :: 0x7fff

// Mirrors cache_locsym_info_t. The offsets are relative to this structure.
Dyld_Local_Symbols_Info :: struct {
	nlist_offset:   u32,
	nlist_count:    u32,
	strings_offset: u32,
	strings_size:   u32,
	entries_offset: u32,
	entries_count:  u32,
}

// Mirrors cache_locsym_entry_t for T = u32, and cache_locsym_entry_large_t of
// caches with sub-caches for T = u64.
Dyld_Local_Symbols_Entry :: struct($T: typeid) {
	dylib_offset:      T,
	nlist_start_index: u32,
	nlist_count:       u32,
}

// Mirrors cache_mapping_slide.
Dyld_Map_With_Slide :: struct {
	address:           u64,
	size:              u64,
	file_offset:       u64,
	slide_info_offset: u64,
	slide_info_size:   u64,
	unknown:           u64,
	max_prot:          u32,
	init_prot:         u32,
}

// Mirrors objc_cache_opt_info.
Objc_Cache_Info :: struct {
	// Base of the names of the selectors in relative method lists.
	sel_string_base: u64,
}

// Mirrors DYLD_CACHE_SLIDE_*, the flags of the starts of pages.
DYLD_SLIDE_PAGE_EXTRA :: 0x8000
DYLD_SLIDE_PAGE_NO_REBASE :: 0x4000
DYLD_SLIDE_V3_PAGE_NO_REBASE :: 0xffff

// Slide infos of version 1 do not have a page size.
DYLD_SLIDE_V1_PAGE_SIZE :: 4096

// Mirrors RzDyldRebaseInfo, the common part of the types for each version.
Dyld_Rebase_Info :: struct {
	version:       u8,
	slide:         u64,
	// Temporary space of page_size bytes.
	one_page_buf:  [^]u8,
	page_size:     u32,
	// The offset of the first page.
	start_of_data: u64,
}

// Mirrors RzDyldRebaseInfo3, for version 3.
Dyld_Rebase_Info_3 :: struct {
	using common:      Dyld_Rebase_Info,
	page_starts:       [^]u16,
	page_starts_count: u32,
	delta_mask:        u64,
	delta_shift:       u32,
	auth_value_add:    u64,
}

// Mirrors RzDyldRebaseInfo2, for the versions 2 and 4.
Dyld_Rebase_Info_2 :: struct {
	using common:      Dyld_Rebase_Info,
	page_starts:       [^]u16,
	page_starts_count: u32,
	page_extras:       [^]u16,
	page_extras_count: u32,
	delta_mask:        u64,
	value_mask:        u64,
	delta_shift:       u32,
	value_add:         u64,
}

// Mirrors RzDyldRebaseInfo1, for version 1.
Dyld_Rebase_Info_1 :: struct {
	using common:  Dyld_Rebase_Info,
	// The index of the entry of each page.
	toc:           [^]u16,
	toc_count:     u32,
	// Each entry has entries_size bytes with one bit for every 4 bytes of a page.
	entries:       [^]u8,
	entries_count: u32,
	entries_size:  u32,
}

// Mirrors RzDyldRebaseInfosEntry.
Dyld_Rebase_Range :: struct {
	start: u64,
	end:   u64,
	// Owned, can be nil.
	info:  ^Dyld_Rebase_Info,
}

// Mirrors RzDyldRebaseInfos.
Dyld_Rebase_Infos :: struct {
	entries: [^]Dyld_Rebase_Range,
	length:  c.size_t,
}

// Mirrors RzDyldLocSym.
Dyld_Local_Symbols :: struct {
	local_symbols_offset: u64,
	// The other offsets are relative to local_symbols_offset.
	nlists_offset:        u64,
	nlists_count:         u64,
	strings_offset:       u64,
	strings_size:         u64,
}

// Mirrors RzDyldBinImage.
Dyld_Image :: struct {
	file:              cstring,
	// The offset of the Mach-O header in the cache.
	header_at:         u64,
	// The offset of the header of the (sub)cache with the image.
	hdr_offset:        u64,
	// The offset from that (sub)cache to the one with the symbols.
	symbols_off:       u64,
	// The address of the Mach-O header.
	va:                u64,
	nlist_start_index: u32,
	nlist_count:       u32,
}

// Mirrors RzDyldCache.
Dyld_Cache :: struct {
	magic:                [8]u8,
	// The headers of the cache and of its sub-caches, whose offsets are relative
	// to the buffer.
	hdr:                  [^]Dyld_Cache_Header,
	// The offset of each header.
	hdr_offset:           [^]u64,
	// The offset of the (sub)cache with the symbols.
	symbols_off_base:     u64,
	// Index and number of the elements of maps for each header.
	maps_index:           [^]u32,
	maps_count:           [^]u32,
	n_hdr:                u32,
	maps:                 [^]Dyld_Map,
	n_maps:               u32,
	// Elements are ^Dyld_Image.
	bins:                 ^util.List,
	buf:                  ^util.Buffer,
	rebase_infos:         ^Dyld_Rebase_Infos,
	accel:                ^Dyld_Accelerator,
	locsym:               ^Dyld_Local_Symbols,
	oi:                   ^Objc_Cache_Info,
	objc_opt_info_loaded: c.bool,
	// Number of symbols without a name.
	unk_local_n:          u32,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Dyld_Cache_Header) == 0x1f8)
	#assert(offset_of(Dyld_Cache_Header, dyld_base_address) == 0x20)
	#assert(offset_of(Dyld_Cache_Header, uuid) == 0x58)
	#assert(offset_of(Dyld_Cache_Header, accelerate_info_address) == 0x78)
	#assert(offset_of(Dyld_Cache_Header, images_text_offset) == 0x88)
	#assert(offset_of(Dyld_Cache_Header, platform) == 0xd8)
	#assert(offset_of(Dyld_Cache_Header, shared_region_start) == 0xe0)
	#assert(offset_of(Dyld_Cache_Header, mapping_with_slide_offset) == 0x138)
	#assert(offset_of(Dyld_Cache_Header, program_trie_size) == 0x168)
	#assert(offset_of(Dyld_Cache_Header, symbol_file_uuid) == 0x190)
	#assert(offset_of(Dyld_Cache_Header, cache_sub_type) == 0x1c0)
	#assert(offset_of(Dyld_Cache_Header, dynamic_data_max_size) == 0x1f0)
	#assert(size_of(Dyld_Map) == 32)
	#assert(size_of(Dyld_Image_Info) == 32)
	#assert(size_of(Dyld_Text_Info) == 32)
	#assert(size_of(Dyld_Slide_Info_3) == 24)
	#assert(size_of(Dyld_Slide_Info_2) == 40)
	#assert(size_of(Dyld_Slide_Info_1) == 24)
	#assert(size_of(Dyld_Accelerator) == 72)
	#assert(size_of(Dyld_Image_Extra) == 32)
	#assert(size_of(Dyld_Local_Symbols_Info) == 24)
	#assert(size_of(Dyld_Local_Symbols_Entry(u32)) == 12)
	#assert(size_of(Dyld_Local_Symbols_Entry(u64)) == 16)
	#assert(size_of(Dyld_Map_With_Slide) == 56)
	#assert(size_of(Objc_Cache_Info) == 8)
	#assert(size_of(Dyld_Rebase_Info) == 40)
	#assert(offset_of(Dyld_Rebase_Info, slide) == 8)
	#assert(offset_of(Dyld_Rebase_Info, one_page_buf) == 16)
	#assert(offset_of(Dyld_Rebase_Info, page_size) == 24)
	#assert(offset_of(Dyld_Rebase_Info, start_of_data) == 32)
	#assert(size_of(Dyld_Rebase_Info_3) == 80)
	#assert(offset_of(Dyld_Rebase_Info_3, delta_mask) == 56)
	#assert(offset_of(Dyld_Rebase_Info_3, auth_value_add) == 72)
	#assert(size_of(Dyld_Rebase_Info_2) == 104)
	#assert(offset_of(Dyld_Rebase_Info_2, page_extras) == 56)
	#assert(offset_of(Dyld_Rebase_Info_2, value_add) == 96)
	#assert(size_of(Dyld_Rebase_Info_1) == 72)
	#assert(offset_of(Dyld_Rebase_Info_1, entries) == 56)
	#assert(offset_of(Dyld_Rebase_Info_1, entries_size) == 68)
	#assert(size_of(Dyld_Rebase_Range) == 24)
	#assert(size_of(Dyld_Rebase_Infos) == 16)
	#assert(size_of(Dyld_Local_Symbols) == 40)
	#assert(size_of(Dyld_Image) == 48)
	#assert(offset_of(Dyld_Image, nlist_count) == 44)
	#assert(size_of(Dyld_Cache) == 128)
	#assert(offset_of(Dyld_Cache, hdr) == 8)
	#assert(offset_of(Dyld_Cache, symbols_off_base) == 24)
	#assert(offset_of(Dyld_Cache, n_hdr) == 48)
	#assert(offset_of(Dyld_Cache, maps) == 56)
	#assert(offset_of(Dyld_Cache, bins) == 72)
	#assert(offset_of(Dyld_Cache, rebase_infos) == 88)
	#assert(offset_of(Dyld_Cache, oi) == 112)
	#assert(offset_of(Dyld_Cache, unk_local_n) == 124)
}
