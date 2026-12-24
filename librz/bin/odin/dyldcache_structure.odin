// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 keegan
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// A member of a structure which is shown as an unsigned number.
@(private = "file")
Member :: struct {
	name:   cstring,
	offset: uintptr,
	// 4 or 8 bytes.
	size:   int,
	is_hex: bool,
}

@(rodata, private = "file")
members_before_uuid := [?]Member {
	{"mappingOffset", offset_of(Dyld_Cache_Header, mapping_offset), 4, true},
	{"mappingCount", offset_of(Dyld_Cache_Header, mapping_count), 4, false},
	{"imagesOffset", offset_of(Dyld_Cache_Header, images_offset), 4, true},
	{"imagesCount", offset_of(Dyld_Cache_Header, images_count), 4, false},
	{"dyldBaseAddress", offset_of(Dyld_Cache_Header, dyld_base_address), 8, true},
	{"codeSignatureOffset", offset_of(Dyld_Cache_Header, code_signature_offset), 8, true},
	{"codeSignatureSize", offset_of(Dyld_Cache_Header, code_signature_size), 8, false},
	{"slideInfoOffset", offset_of(Dyld_Cache_Header, slide_info_offset), 8, true},
	{"slideInfoSize", offset_of(Dyld_Cache_Header, slide_info_size), 8, false},
	{"localSymbolsOffset", offset_of(Dyld_Cache_Header, local_symbols_offset), 8, true},
	{"localSymbolsSize", offset_of(Dyld_Cache_Header, local_symbols_size), 8, false},
}

@(rodata, private = "file")
members_before_accelerator := [?]Member {
	{"branchPoolsOffset", offset_of(Dyld_Cache_Header, branch_pools_offset), 4, true},
	{"branchPoolsCount", offset_of(Dyld_Cache_Header, branch_pools_count), 4, false},
}

@(rodata, private = "file")
members_before_flags := [?]Member {
	{"imagesTextOffset", offset_of(Dyld_Cache_Header, images_text_offset), 8, true},
	{"imagesTextCount", offset_of(Dyld_Cache_Header, images_text_count), 8, false},
	{"patchInfoAddr", offset_of(Dyld_Cache_Header, patch_info_address), 8, false},
	{"patchInfoSize", offset_of(Dyld_Cache_Header, patch_info_size), 8, false},
	{"otherImageGroupAddrUnused", offset_of(Dyld_Cache_Header, other_image_group_address), 8, true},
	{"otherImageGroupSizeUnused", offset_of(Dyld_Cache_Header, other_image_group_size), 8, false},
	{"progClosuresAddr", offset_of(Dyld_Cache_Header, prog_closures_address), 8, true},
	{"progClosuresSize", offset_of(Dyld_Cache_Header, prog_closures_size), 8, false},
	{"progClosuresTrieAddr", offset_of(Dyld_Cache_Header, prog_closures_trie_address), 8, true},
	{"progClosuresTrieSize", offset_of(Dyld_Cache_Header, prog_closures_trie_size), 8, false},
	{"platform", offset_of(Dyld_Cache_Header, platform), 4, false},
}

@(rodata, private = "file")
members_after_flags := [?]Member {
	{"sharedRegionStart", offset_of(Dyld_Cache_Header, shared_region_start), 8, false},
	{"sharedRegionSize", offset_of(Dyld_Cache_Header, shared_region_size), 8, false},
	{"maxSlide", offset_of(Dyld_Cache_Header, max_slide), 8, false},
	{"dylibsImageArrayAddr", offset_of(Dyld_Cache_Header, dylibs_image_array_address), 8, true},
	{"dylibsImageArraySize", offset_of(Dyld_Cache_Header, dylibs_image_array_size), 8, false},
	{"dylibsTrieAddr", offset_of(Dyld_Cache_Header, dylibs_trie_address), 8, true},
	{"dylibsTrieSize", offset_of(Dyld_Cache_Header, dylibs_trie_size), 8, false},
	{"otherImageArrayAddr", offset_of(Dyld_Cache_Header, other_image_array_address), 8, true},
	{"otherImageArraySize", offset_of(Dyld_Cache_Header, other_image_array_size), 8, false},
	{"otherTrieAddr", offset_of(Dyld_Cache_Header, other_trie_address), 8, true},
	{"otherTrieSize", offset_of(Dyld_Cache_Header, other_trie_size), 8, false},
	{"mappingWithSlideOffset", offset_of(Dyld_Cache_Header, mapping_with_slide_offset), 4, true},
	{"mappingWithSlideCount", offset_of(Dyld_Cache_Header, mapping_with_slide_count), 4, false},
}

// In headers since dyld-940.
@(rodata, private = "file")
members_before_symbol_uuid := [?]Member {
	{"dylibsPBLStateArrayAddrUnused", offset_of(Dyld_Cache_Header, dylibs_pbl_state_address), 8, true},
	{"dylibsPBLSetAddr", offset_of(Dyld_Cache_Header, dylibs_pbl_set_address), 8, true},
	{"programsPBLSetPoolAddr", offset_of(Dyld_Cache_Header, programs_pbl_set_address), 8, true},
	{"programsPBLSetPoolSize", offset_of(Dyld_Cache_Header, programs_pbl_set_size), 8, false},
	{"programTrieAddr", offset_of(Dyld_Cache_Header, program_trie_address), 8, true},
	{"programTrieSize", offset_of(Dyld_Cache_Header, program_trie_size), 4, false},
	{"osVersion", offset_of(Dyld_Cache_Header, os_version), 4, false},
	{"altPlatform", offset_of(Dyld_Cache_Header, alt_platform), 4, false},
	{"altOsVersion", offset_of(Dyld_Cache_Header, alt_os_version), 4, false},
	{"swiftOptsOffset", offset_of(Dyld_Cache_Header, swift_opts_offset), 8, true},
	{"swiftOptsSize", offset_of(Dyld_Cache_Header, swift_opts_size), 8, false},
	{"subCacheArrayOffset", offset_of(Dyld_Cache_Header, sub_cache_array_offset), 4, true},
	{"subCacheArrayCount", offset_of(Dyld_Cache_Header, sub_cache_array_count), 4, false},
}

@(rodata, private = "file")
members_after_symbol_uuid := [?]Member {
	{"rosettaReadOnlyAddr", offset_of(Dyld_Cache_Header, rosetta_read_only_address), 8, true},
	{"rosettaReadOnlySize", offset_of(Dyld_Cache_Header, rosetta_read_only_size), 8, false},
	{"rosettaReadWriteAddr", offset_of(Dyld_Cache_Header, rosetta_read_write_address), 8, true},
	{"rosettaReadWriteSize", offset_of(Dyld_Cache_Header, rosetta_read_write_size), 8, false},
}

// In headers since dyld-1042.1.
@(rodata, private = "file")
members_since_1042_1 := [?]Member {
	{"cacheSubType", offset_of(Dyld_Cache_Header, cache_sub_type), 4, false},
	{"objcOptsOffset", offset_of(Dyld_Cache_Header, objc_opts_offset), 8, true},
	{"objcOptsSize", offset_of(Dyld_Cache_Header, objc_opts_size), 8, false},
	{"cacheAtlasOffset", offset_of(Dyld_Cache_Header, cache_atlas_offset), 8, true},
	{"cacheAtlasSize", offset_of(Dyld_Cache_Header, cache_atlas_size), 8, false},
	{"dynamicDataOffset", offset_of(Dyld_Cache_Header, dynamic_data_offset), 8, true},
	{"dynamicDataMaxSize", offset_of(Dyld_Cache_Header, dynamic_data_max_size), 8, false},
}

@(rodata, private = "file")
accelerator_members := [?]Member {
	{"version", offset_of(Dyld_Accelerator, version), 4, false},
	{"imageExtrasCount", offset_of(Dyld_Accelerator, image_extras_count), 4, false},
	{"imagesExtrasOffset", offset_of(Dyld_Accelerator, images_extras_offset), 4, true},
	{"bottomUpListOffset", offset_of(Dyld_Accelerator, bottom_up_list_offset), 4, true},
	{"dylibTrieOffset", offset_of(Dyld_Accelerator, dylib_trie_offset), 4, true},
	{"dylibTrieSize", offset_of(Dyld_Accelerator, dylib_trie_size), 4, false},
	{"initializersOffset", offset_of(Dyld_Accelerator, initializers_offset), 4, true},
	{"initializersCount", offset_of(Dyld_Accelerator, initializers_count), 4, false},
	{"dofSectionsOffset", offset_of(Dyld_Accelerator, dof_sections_offset), 4, true},
	{"dofSectionsCount", offset_of(Dyld_Accelerator, dof_sections_count), 4, false},
	{"reExportListOffset", offset_of(Dyld_Accelerator, re_export_list_offset), 4, true},
	{"reExportCount", offset_of(Dyld_Accelerator, re_export_count), 4, false},
	{"depListOffset", offset_of(Dyld_Accelerator, dep_list_offset), 4, true},
	{"depListCount", offset_of(Dyld_Accelerator, dep_list_count), 4, false},
	{"rangeTableOffset", offset_of(Dyld_Accelerator, range_table_offset), 4, true},
	{"rangeTableCount", offset_of(Dyld_Accelerator, range_table_count), 4, false},
}

@(private = "file")
add_members :: proc "contextless" (output: ^util.Structured_Data, structure: rawptr, members: []Member) {
	for &member in members {
		at := rawptr(uintptr(structure) + member.offset)
		value := u64((^u32)(at)^) if member.size == size_of(u32) else (^u64)(at)^
		util.rz_structured_data_map_add_unsigned(output, member.name, value, member.is_hex)
	}
}

@(private = "file")
add_uuid :: proc "contextless" (output: ^util.Structured_Data, name: cstring, uuid: ^[16]u8) {
	text: [2 * size_of(uuid^) + 1]u8
	util.rz_hex_bin2str(&uuid[0], size_of(uuid^), &text[0])
	util.rz_structured_data_map_add_string(output, name, cstring(&text[0]))
}

@(private = "file")
add_flags :: proc "contextless" (output: ^util.Structured_Data, flags: Dyld_Cache_Flags) {
	add :: util.rz_structured_data_map_add_unsigned
	add(output, "formatVersion", u64(flags.format_version), false)
	add(output, "dylibsExpectedOnDisk", u64(flags.dylibs_expected_on_disk), false)
	add(output, "simulator", u64(flags.simulator), false)
	add(output, "locallyBuiltCache", u64(flags.locally_built_cache), false)
	add(output, "builtFromChainedFixups", u64(flags.built_from_chained_fixups), false)
	add(output, "padding", u64(flags.padding), true)
}

@(private = "file")
add_header :: proc "contextless" (output: ^util.Structured_Data, header: ^Dyld_Cache_Header, slide: u64) {
	add :: util.rz_structured_data_map_add_unsigned
	version := dyld_header_version(header)
	util.rz_structured_data_map_add_string(output, "magic", cstring(&header.magic[0]))
	add_members(output, header, members_before_uuid[:])
	add_uuid(output, "uuid", &header.uuid)
	util.rz_structured_data_map_add_string(output, "cacheType", "development" if header.cache_type == 0 else "production")
	add_members(output, header, members_before_accelerator[:])
	if dyld_header_may_have_accelerator(header) {
		add(output, "accelerateInfoAddr", header.accelerate_info_address + slide, false)
		add(output, "accelerateInfoSize", header.accelerate_info_size, false)
	} else {
		add(output, "dyldInCacheMH", header.accelerate_info_address, true)
		add(output, "dyldInCacheEntry", header.accelerate_info_size, true)
	}
	add_members(output, header, members_before_flags[:])
	add_flags(output, header.flags)
	add_members(output, header, members_after_flags[:])
	if version >= .Since_940 {
		add_members(output, header, members_before_symbol_uuid[:])
		add_uuid(output, "symbolFileUUID", &header.symbol_file_uuid)
		add_members(output, header, members_after_symbol_uuid[:])
	}
	if version >= .Since_1042_1 {
		add_members(output, header, members_since_1042_1[:])
	}
}

@(private = "file")
add_rebase_info :: proc "contextless" (output: ^util.Structured_Data, info: ^Dyld_Rebase_Info, slide: u64) {
	add :: util.rz_structured_data_map_add_unsigned
	add(output, "version", u64(info.version), false)
	add(output, "slide", slide, false)
	switch info.version {
	case 3:
		info := (^Dyld_Rebase_Info_3)(info)
		add(output, "page_starts_count", u64(info.page_starts_count), false)
		add(output, "page_size", u64(info.page_size), false)
		add(output, "auth_value_add", info.auth_value_add, false)
	case 2, 4:
		info := (^Dyld_Rebase_Info_2)(info)
		add(output, "page_starts_count", u64(info.page_starts_count), false)
		add(output, "page_extras_count", u64(info.page_extras_count), false)
		add(output, "delta_mask", info.delta_mask, true)
		add(output, "value_mask", info.value_mask, true)
		add(output, "value_add", info.value_add, false)
		add(output, "delta_shift", u64(info.delta_shift), false)
		add(output, "page_size", u64(info.page_size), false)
	case 1:
		info := (^Dyld_Rebase_Info_1)(info)
		add(output, "toc_count", u64(info.toc_count), false)
		add(output, "entries_size", u64(info.entries_size), false)
		add(output, "page_size", DYLD_SLIDE_V1_PAGE_SIZE, false)
	}
}

@(private = "file")
add_rebase_infos :: proc "contextless" (output: ^util.Structured_Data, infos: ^Dyld_Rebase_Infos, slide: u64) -> bool {
	add :: util.rz_structured_data_map_add_unsigned
	for range in infos.entries[:infos.length] {
		item := util.rz_structured_data_array_add_map(output)
		if item == nil {
			return false
		}
		add(item, "start", range.start, true)
		add(item, "end", range.end, true)
		if range.info != nil {
			add_rebase_info(item, range.info, slide)
		}
	}
	return true
}

@(private = "file")
add_image :: proc "contextless" (output: ^util.Structured_Data, buffer: ^util.Buffer, info: ^Dyld_Text_Info, slide: u64) {
	add_uuid(output, "uuid", &info.uuid)
	util.rz_structured_data_map_add_unsigned(output, "address", info.load_address + slide, true)
	util.rz_structured_data_map_add_unsigned(output, "textSegmentSize", u64(info.text_segment_size), false)
	data: [CACHE_PATH_SIZE]u8 = ---
	if !cache_read_path(buffer, u64(info.path_offset), &data) {
		return
	}
	path := cstring(&data[0])
	name := &data[cache_last_slash(util.str_slice(path)) + 1]
	util.rz_structured_data_map_add_string(output, "path", path)
	util.rz_structured_data_map_add_string(output, "name", cstring(name))
}

// Returns false only if a value cannot be created. Invalid infos are left out.
@(private = "file")
add_images :: proc "contextless" (output: ^util.Structured_Data, cache: ^Dyld_Cache, slide: u64) -> bool {
	offset := cache.hdr[0].images_text_offset
	count := cache.hdr[0].images_text_count
	buffer_size := util.rz_buf_size(cache.buf)
	// The size of all infos can be too large for 64 bits.
	if offset > buffer_size || count > (buffer_size - offset) / size_of(Dyld_Text_Info) {
		log_error("dyldcache: invalid images text info\n", "add_images")
		return true
	}
	size := count * size_of(Dyld_Text_Info)
	infos := ([^]Dyld_Text_Info)(util.malloc(c.size_t(size)))
	if infos == nil {
		util.rz_log("add_images", #file, #line, .Error, nil, "dyldcache: failed to allocate size: %llu\n", c.ulonglong(size))
		return true
	}
	defer util.free(infos)
	if !buffer_read_slice(cache.buf, offset, infos[:count]) {
		util.rz_log("add_images", #file, #line, .Error, nil, "dyldcache: failed to read size: %llu\n", c.ulonglong(size))
		return true
	}
	for &info in infos[:count] {
		item := util.rz_structured_data_array_add_map(output)
		if item == nil {
			return false
		}
		add_image(item, cache.buf, &info, slide)
	}
	return true
}

@(private = "file")
add_cache :: proc "contextless" (root: ^util.Structured_Data, cache: ^Dyld_Cache) -> bool {
	@(static, rodata)
	versions := [Dyld_Cache_Version]cstring {
		.Before_940   = "<940",
		.Since_940    = "940",
		.Since_1042_1 = "1042.1",
	}
	slide := rz_dyldcache_get_slide(cache)
	header := &cache.hdr[0]
	output := util.rz_structured_data_map_add_map(root, "dyldcache")
	if output == nil {
		return false
	}
	util.rz_structured_data_map_add_string(output, "version", versions[dyld_header_version(header)])
	header_output := util.rz_structured_data_map_add_map(output, "header")
	if header_output == nil {
		return false
	}
	add_header(header_output, header, slide)
	if cache.accel != nil {
		accelerator := util.rz_structured_data_map_add_map(output, "accelerator")
		if accelerator == nil {
			return false
		}
		add_members(accelerator, cache.accel, accelerator_members[:])
		util.rz_structured_data_map_add_unsigned(accelerator, "dyldSectionAddr", cache.accel.dyld_section_address + slide, true)
	}
	if cache.rebase_infos != nil {
		infos := util.rz_structured_data_map_add_array(output, "slideInfo")
		if infos == nil || !add_rebase_infos(infos, cache.rebase_infos, slide) {
			return false
		}
	}
	if header.images_text_count != 0 {
		images := util.rz_structured_data_map_add_array(output, "images")
		if images == nil || !add_images(images, cache, slide) {
			return false
		}
	}
	return true
}

// Returns the content of the headers to be released with
// rz_structured_data_free(), or nil.
dyld_new_structure :: proc "contextless" (cache: ^Dyld_Cache) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	if !add_cache(root, cache) {
		util.rz_structured_data_free(root)
		return nil
	}
	return root
}
