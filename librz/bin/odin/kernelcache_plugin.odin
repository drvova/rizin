// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019 mrmacete <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	new_buf_64 :: proc(buffer: ^util.Buffer, options: ^Mach0_Options) -> ^Mach0_Object(u64) ---
	mach0_free_64 :: proc(object: ^Mach0_Object(u64)) ---
	opts_set_default_64 :: proc(options: ^Mach0_Options) ---
	get_baddr_64 :: proc(object: ^Mach0_Object(u64)) -> u64 ---
}

@(private = "file")
cache_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Kernelcache {
	return (^Kernelcache)(file.o.bin_obj) if file != nil && file.o != nil else nil
}

@(private = "file")
Prelink_Ranges :: struct {
	info:       Kernelcache_Range,
	pa2va_exec: u64,
	pa2va_data: u64,
}

// Find the sections of the prelink info. Fails if one is missing, but the data
// can be in the segment __DATA instead.
@(private = "file")
find_prelink_ranges :: proc "contextless" (object: ^Mach0_Object(u64)) -> (ranges: Prelink_Ranges, ok: bool) {
	sections := cache_sections(object)
	if sections == nil {
		return
	}
	defer cache_free_sections(sections)
	missing := 3
	for &section in sections {
		if cache_section_name_has(&section, "__PRELINK_INFO.__info") {
			ranges.info = {section.offset, section.size}
			missing -= 1
		}
		if missing != 0 && cache_section_name_has(&section, "__PRELINK_TEXT.__text") {
			ranges.pa2va_exec = section.addr - section.offset
			missing -= 1
		}
		if missing != 0 && cache_section_name_has(&section, "__PRELINK_DATA.__data") {
			ranges.pa2va_data = section.addr - section.offset
			missing -= 1
		}
		if missing == 0 {
			return ranges, true
		}
	}
	if missing != 1 || ranges.pa2va_data != 0 {
		return ranges, false
	}
	for &segment in kernelcache_segments(object) {
		if libc.strncmp(cstring(&segment.segname[0]), "__DATA", size_of(segment.segname)) == 0 {
			ranges.pa2va_data = segment.vmaddr - segment.fileoff
			return ranges, true
		}
	}
	return ranges, false
}

// Fill a cache which has the buffer. The caller releases it on failure.
@(private = "file")
load :: proc "contextless" (cache: ^Kernelcache) -> bool {
	options: Mach0_Options
	opts_set_default_64(&options)
	cache.mach0 = new_buf_64(cache.cache_buf, &options)
	if cache.mach0 == nil {
		return false
	}
	ranges := find_prelink_ranges(cache.mach0) or_return
	cache.pa2va_exec = ranges.pa2va_exec
	cache.pa2va_data = ranges.pa2va_data
	if cache.mach0.hdr.filetype != .Fileset && ranges.info.size != 0 {
		cache.prelink_info = rz_cf_value_dict_parse(
			cache.cache_buf,
			ranges.info.offset,
			ranges.info.size,
			CF_OPTION_SKIP_NSDATA | CF_OPTION_SUPPORT_IDREF,
		)
		if cache.prelink_info == nil {
			return false
		}
	}
	cache.rebase_info = kernelcache_read_rebase_info(cache.cache_buf, cache.mach0)
	if rz_xnu_kernelcache_needs_rebasing(cache) {
		cache.patched_buf = rz_xnu_kernelcache_new_patched_buf(cache)
	}
	return true
}

@(private = "file")
free_cache :: proc "contextless" (cache: ^Kernelcache) {
	if cache == nil {
		return
	}
	kernelcache_free_kexts(cache.kexts)
	if cache.mach0 != nil {
		mach0_free_64(cache.mach0)
	}
	util.rz_buf_free(cache.patched_buf)
	util.rz_buf_free(cache.cache_buf)
	if cache.prelink_info != nil {
		rz_cf_value_dict_free(cache.prelink_info)
	}
	kernelcache_free_rebase_info(cache.rebase_info)
	util.free(cache)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	cache := cache_new(Kernelcache)
	if cache == nil {
		return false
	}
	cache.cache_buf = util.rz_buf_ref(buffer)
	if !load(cache) {
		free_cache(cache)
		return false
	}
	object.bin_obj = cache
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	free_cache(cache_of(file))
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	magic: Mach0_Magic
	return cache_read(buffer, 0, &magic) && magic == .Mach_64 && rz_xnu_kernelcache_buf_is_kernelcache(buffer)
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cache := cache_of(file)
	if cache == nil {
		return nil
	}
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	if entry := cache.mach0.entry; cache.pa2va_exec <= entry {
		kernelcache_add_entry(result, entry - cache.pa2va_exec, entry, .Program)
	}
	kernelcache_add_constructor_entries(result, cache)
	return result
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	cache := cache_of(file)
	return get_baddr_64(cache.mach0) if cache != nil else 8
}

@(private = "file")
virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil) {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_virtual_file_free)))
	if result == nil {
		return nil
	}
	if patched := cache_of(file).patched_buf; patched != nil {
		if virtual_file := cache_new(Bin_Virtual_File); virtual_file != nil {
			virtual_file.buf = patched
			virtual_file.name = util.rz_str_dup(MACH0_VFILE_NAME_PATCHED)
			append_pointer(result, virtual_file)
		}
	}
	return result
}

// Returns "index.name" to be released with free().
@(private = "file")
new_segment_name :: proc "contextless" (segment: ^Mach0_Segment_Command(u64), index: int) -> cstring {
	name: [size_of(segment.segname) + 1]u8
	util.rz_str_ncpy(&name[0], cstring(&segment.segname[0]), size_of(name))
	util.rz_str_filter(&name[0])
	return util.rz_str_newf("%d.%s", c.int(index), cstring(&name[0]))
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cache := cache_of(file)
	if cache == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if result == nil {
		return nil
	}
	for &segment, i in kernelcache_segments(cache.mach0) {
		added := cache_new(Bin_Map)
		if added == nil {
			break
		}
		added.name = new_segment_name(&segment, i)
		added.paddr = segment.fileoff + file.o.boffset
		added.psize = segment.vmsize
		added.vsize = segment.vmsize
		added.vaddr = segment.vmaddr if segment.vmaddr != 0 else added.paddr
		added.perm = cache_permissions(segment.initprot)
		if cache.patched_buf != nil {
			added.vfile_name = util.rz_str_dup(MACH0_VFILE_NAME_PATCHED)
		}
		append_pointer(result, added)
	}
	return result
}

// Add the sections of the kernel, or of a kext if it is not nil.
@(private = "file")
add_sections :: proc "contextless" (result: ^util.Pointer_Vector, cache: ^Kernelcache, base: u64, kext: ^Kext) {
	sections := cache_sections(kext.mach0 if kext != nil else cache.mach0)
	defer cache_free_sections(sections)
	paddr := base + (kext.range.offset if kext != nil else 0)
	for &section in sections {
		added := cache_new(Bin_Section)
		if added == nil {
			return
		}
		name := cstring(&section.name[0])
		added.name = util.rz_str_newf("%s.%s", kext.name, name) if kext != nil else util.rz_str_dup(name)
		if util.strstr(added.name, "la_symbol_ptr") != nil {
			added.layout = {
				type         = CACHE_META_TYPE_DATA,
				element_size = size_of(u64),
				count        = c.size_t(c.int(section.size / size_of(u64))),
			}
		}
		added.is_data = cache_has_strings(added.name)
		added.size = section.size
		added.vsize = section.vsize
		added.paddr = section.offset + paddr
		added.vaddr = kernelcache_decode(cache, section.addr)
		if added.vaddr == 0 {
			added.vaddr = added.paddr
		}
		added.perm = u32(section.perm)
		if added.perm == 0 && cache_section_name_has(&section, "__TEXT_EXEC.__text") {
			added.perm = io.PERM_R | io.PERM_X
		}
		append_pointer(result, added)
	}
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cache := cache_of(file)
	if cache == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if result == nil {
		return nil
	}
	kernelcache_load_kexts(cache)
	for kext in kernelcache_kexts(cache) {
		if kernelcache_has_mach0(cache, kext) {
			add_sections(result, cache, file.o.boffset, kext)
		}
	}
	add_sections(result, cache, file.o.boffset, nil)
	for &segment, i in kernelcache_segments(cache.mach0) {
		added := cache_new(Bin_Section)
		if added == nil {
			break
		}
		added.name = new_segment_name(&segment, i)
		added.size = segment.vmsize
		added.vsize = segment.vmsize
		added.paddr = segment.fileoff + file.o.boffset
		added.vaddr = segment.vmaddr if segment.vmaddr != 0 else added.paddr
		added.is_segment = true
		added.perm = cache_permissions(segment.initprot)
		append_pointer(result, added)
	}
	return result
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cache := cache_of(file)
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if result == nil {
		return nil
	}
	kernelcache_load_kexts(cache)
	if !kernelcache_add_symbols(result, cache, file.o.boffset) {
		util.rz_pvector_free(result)
		return nil
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := cache_new(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.bclass = util.rz_str_dup("kernelcache")
	result.rclass = util.rz_str_dup("ios")
	result.os = util.rz_str_dup("iOS")
	result.arch = util.rz_str_dup("arm")
	result.machine = util.rz_str_dup("arm")
	result.subsystem = util.rz_str_dup("xnu")
	result.type = util.rz_str_dup("kernel-cache")
	result.bits = 64
	result.has_va = true
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(export)
rz_bin_plugin_xnu_kernelcache: Bin_Plugin = {
	name          = "kernelcache",
	desc          = "Apple Kernelcache",
	license       = "LGPL3",
	author        = "mrmacete",
	destroy       = destroy,
	load_buffer   = load_buffer,
	entries       = entries,
	baddr         = baddr,
	virtual_files = virtual_files,
	maps          = maps,
	symbols       = symbols,
	sections      = sections,
	check_buffer  = check_buffer,
	info          = info,
}
