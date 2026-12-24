// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 keegan
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	new_buf_64 :: proc(buffer: ^util.Buffer, options: ^Mach0_Options) -> ^Mach0_Object(u64) ---
	mach0_free_64 :: proc(object: ^Mach0_Object(u64)) ---
	opts_set_default_64 :: proc(options: ^Mach0_Options) ---
	// Returns an array which belongs to the object, the last element has last set.
	get_symbols_64 :: proc(object: ^Mach0_Object(u64)) -> [^]Mach0_Symbol ---
}

// The name of the virtual file with the decoded pointers.
@(private = "file")
REBASED_FILE_NAME :: "rebased"

@(private = "file")
cache_of :: #force_inline proc "contextless" (file: ^Bin_File) -> ^Dyld_Cache {
	return (^Dyld_Cache)(file.o.bin_obj)
}

@(private = "file")
va2pa :: proc "c" (address: u64, offset, left: ^u32, user: rawptr) -> u64 {
	return rz_dyldcache_va2pa((^Dyld_Cache)(user), address, offset, left)
}

// Load an image. The offsets of the result are relative to its (sub)cache.
@(private = "file")
open_image :: proc "contextless" (cache: ^Dyld_Cache, image: ^Dyld_Image) -> ^Mach0_Object(u64) {
	buffer := util.rz_buf_new_slice(cache.buf, image.hdr_offset, util.rz_buf_size(cache.buf) - image.hdr_offset)
	if buffer == nil {
		return nil
	}
	// The object has its own reference.
	defer util.rz_buf_free(buffer)
	options: Mach0_Options
	opts_set_default_64(&options)
	options.header_at = image.header_at - image.hdr_offset
	options.symbols_off = image.symbols_off
	object := new_buf_64(buffer, &options)
	if object != nil {
		object.user = cache
		object.va2pa = va2pa
	}
	return object
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	MINIMUM_SIZE :: 32
	magic: [17]u8
	return(
		util.rz_buf_size(buffer) >= MINIMUM_SIZE &&
		cache_read_slice(buffer, 0, magic[:16]) &&
		rz_dyldcache_check_magic(cstring(&magic[0])) \
	)
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	cache := rz_dyldcache_new_buf(buffer)
	if cache == nil {
		return false
	}
	object.bin_obj = cache
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	rz_dyldcache_free(cache_of(file))
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	if entry := cache_new(Bin_Addr); entry != nil {
		append_pointer(result, entry)
	}
	return result
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if file == nil || file.o == nil || cache_of(file) == nil {
		return nil
	}
	cache := cache_of(file)
	result := cache_new(Bin_Info)
	if result == nil {
		return nil
	}
	header := &cache.hdr[0]
	is_x86 := util.strstr(cstring(&header.magic[0]), "x86_64") != nil
	arch: cstring = "x86" if is_x86 else "arm"
	result.file = util.rz_str_dup(file.file)
	result.bclass = util.rz_str_dup("dyldcache")
	result.os = util.rz_str_dup(rz_dyldcache_get_platform_str(cache))
	result.arch = util.rz_str_dup(arch)
	// Every magic is for a CPU with 64 bits.
	result.bits = 64
	result.machine = util.rz_str_dup(arch)
	result.subsystem = util.rz_str_dup("xnu")
	result.guid = cstring(util.rz_hex_bin2strdup(&header.uuid[0], size_of(header.uuid)))
	result.type = util.rz_str_dup(rz_dyldcache_get_type_str(cache))
	result.has_va = true
	result.dbg_info = BIN_DBG_STRIPPED
	return result
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	// The start of the shared region of arm64.
	return 0x180000000
}

@(private = "file")
symbols_of_image :: proc "contextless" (
	result: ^util.Pointer_Vector,
	file: ^Bin_File,
	image: ^Dyld_Image,
	known: ^util.Integer_Set,
) {
	// Lower addresses are special values.
	MINIMUM_ADDRESS :: 100
	object := open_image(cache_of(file), image)
	if object == nil {
		return
	}
	defer mach0_free_64(object)
	symbols := get_symbols_64(object)
	if symbols == nil {
		return
	}
	for i := 0; !symbols[i].last; i += 1 {
		symbol := &symbols[i]
		if util.str_is_empty(symbol.name) || symbol.addr < MINIMUM_ADDRESS {
			continue
		}
		if util.strstr(symbol.name, "<redacted>") != nil {
			continue
		}
		copied := cache_new(Bin_Symbol)
		if copied == nil {
			return
		}
		copied.name = util.rz_str_dup(symbol.name)
		copied.vaddr = symbol.addr
		copied.forwarder = "NONE"
		copied.bind = BIN_BIND_LOCAL_STR if symbol.type == MACH0_SYMBOL_TYPE_LOCAL else BIN_BIND_GLOBAL_STR
		copied.type = BIN_TYPE_FUNC_STR
		copied.paddr = symbol.offset + file.o.boffset
		copied.size = u32(symbol.size)
		copied.ordinal = u32(i)
		util.rz_set_u_add(known, copied.vaddr)
		append_pointer(result, copied)
	}
}

@(private = "file")
symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cache := cache_of(file)
	if cache == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_symbol_free)))
	if result == nil {
		return nil
	}
	node := cache.bins.head
	for value in next_value(&node) {
		image := (^Dyld_Image)(value)
		known := util.rz_set_u_new()
		if known == nil {
			util.rz_pvector_free(result)
			return nil
		}
		symbols_of_image(result, file, image, known)
		rz_dyldcache_symbols_from_locsym(cache, image, result, known)
		util.rz_set_u_free(known)
	}
	slide := rz_dyldcache_get_slide(cache)
	for symbol in elements(result, Bin_Symbol) {
		symbol.vaddr += slide
	}
	return result
}

@(private = "file")
sections_of_image :: proc "contextless" (result: ^util.Pointer_Vector, cache: ^Dyld_Cache, image: ^Dyld_Image) {
	object := open_image(cache, image)
	if object == nil {
		return
	}
	defer mach0_free_64(object)
	sections := cache_sections(object)
	if sections == nil {
		return
	}
	defer cache_free_sections(sections)
	for &section in sections {
		name := cstring(&section.name[0])
		copied := cache_new(Bin_Section)
		if copied == nil {
			return
		}
		copied.name = util.rz_str_newf("%s.%s", image.file, name) if image.file != nil else util.rz_str_dup(name)
		if util.strstr(copied.name, "la_symbol_ptr") != nil {
			copied.layout = {
				type         = CACHE_META_TYPE_DATA,
				element_size = size_of(u64),
				count        = c.size_t(c.int(section.size / size_of(u64))),
			}
		}
		copied.is_data = cache_has_strings(copied.name)
		copied.size = section.size
		copied.vsize = section.vsize
		copied.paddr = rz_dyldcache_va2pa(cache, section.addr, nil, nil)
		copied.vaddr = section.addr if section.addr != 0 else copied.paddr
		copied.perm = u32(section.perm)
		append_pointer(result, copied)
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
	node := cache.bins.head
	for image in next_value(&node) {
		sections_of_image(result, cache, (^Dyld_Image)(image))
	}
	slide := rz_dyldcache_get_slide(cache)
	for section in elements(result, Bin_Section) {
		section.vaddr += slide
	}
	return result
}

@(private = "file")
virtual_files :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_virtual_file_free)))
	if result == nil {
		return nil
	}
	cache := cache_of(file)
	if rz_dyldcache_needs_rebasing(cache) {
		if rebased := cache_new(Bin_Virtual_File); rebased != nil {
			rebased.buf = rz_dyldcache_new_rebasing_buf(cache)
			rebased.buf_owned = true
			rebased.name = util.rz_str_dup(REBASED_FILE_NAME)
			append_pointer(result, rebased)
		}
	}
	return result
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
	slide := rz_dyldcache_get_slide(cache)
	for &mapping, i in dyld_maps(cache) {
		copied := cache_new(Bin_Map)
		if copied == nil {
			util.rz_pvector_free(result)
			return nil
		}
		copied.name = util.rz_str_newf("cache_map.%d", c.int(i))
		copied.paddr = mapping.file_offset
		copied.psize = mapping.size
		copied.vsize = mapping.size
		copied.vaddr = mapping.address + slide
		copied.perm = cache_permissions(mapping.init_prot)
		if rz_dyldcache_range_needs_rebasing(cache, copied.paddr, copied.psize) {
			copied.vfile_name = util.rz_str_dup(REBASED_FILE_NAME)
		}
		append_pointer(result, copied)
	}
	return result
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	if !util.precondition(file != nil && file.o != nil && file.o.bin_obj != nil) {
		return nil
	}
	return dyld_new_structure(cache_of(file))
}

@(private = "file")
Class_Reader :: struct {
	file:          ^Bin_File,
	cache:         ^Dyld_Cache,
	// Has the decoded pointers.
	buffer:        ^util.Buffer,
	// Elements are ^Bin_Class.
	classes:       ^util.Pointer_Vector,
	unnamed_count: u32,
}

@(private = "file")
add_class :: proc "contextless" (r: ^Class_Reader, object: ^Mach0_Object(u64), pointer: u64, is_category: bool) -> bool {
	class := objc_new_class()
	if class == nil {
		return false
	}
	// The parser of Mach-O files expects its own object.
	r.file.o.bin_obj = object
	if is_category {
		get_category_t_64(pointer, r.file, r.buffer, class, nil, r.cache.oi)
	} else {
		get_class_t_64(pointer, r.file, r.buffer, class, false, nil, r.cache.oi)
	}
	r.file.o.bin_obj = r.cache
	if class.name == nil {
		util.rz_log(
			"add_class",
			#file,
			#line,
			.Error,
			nil,
			"CLASS ERROR AT 0x%llx, is_classlist %d\n",
			c.ulonglong(pointer),
			c.int(!is_category),
		)
		class.name = util.rz_str_newf("UnnamedClass%u", r.unnamed_count)
		if class.name == nil {
			rz_bin_class_free(class)
			return false
		}
		r.unnamed_count += 1
	}
	append_pointer(r.classes, class)
	return true
}

// Add the classes or categories of a section with pointers to them. Returns
// false on a fatal error, sections which cannot be read are skipped.
@(private = "file")
add_classes_of_section :: proc "contextless" (r: ^Class_Reader, object: ^Mach0_Object(u64), section: ^Mach0_Section) -> bool {
	is_class_list := cache_section_name_has(section, "__objc_classlist")
	if section.size == 0 || !is_class_list && !cache_section_name_has(section, "__objc_catlist") {
		return true
	}
	// 0 is the header of the cache, and the result for addresses without a map.
	offset := rz_dyldcache_va2pa(r.cache, section.addr, nil, nil)
	if offset == 0 || !cache_in_buffer(util.rz_buf_size(r.buffer), offset, section.size) {
		return true
	}
	data := ([^]u8)(util.malloc(c.size_t(section.size)))
	if data == nil {
		return true
	}
	defer util.free(data)
	if !cache_read_slice(r.buffer, offset, data[:section.size]) {
		return true
	}
	for rest := data[:section.size]; len(rest) > 0; rest = rest[size_of(u64):] {
		if len(rest) < size_of(u64) || !add_class(r, object, cache_load(rest, u64), !is_class_list) {
			return false
		}
	}
	return true
}

@(private = "file")
add_classes_of_image :: proc "contextless" (r: ^Class_Reader, image: ^Dyld_Image) -> bool {
	object := open_image(r.cache, image)
	if object == nil {
		return false
	}
	defer mach0_free_64(object)
	sections := cache_sections(object)
	if sections == nil {
		return false
	}
	defer cache_free_sections(sections)
	for &section in sections {
		if !add_classes_of_section(r, object, &section) {
			return false
		}
	}
	return true
}

@(private = "file")
add_classes :: proc "contextless" (r: ^Class_Reader) -> bool {
	r.buffer = r.file.buf
	rebasing: ^util.Buffer
	if rz_dyldcache_needs_rebasing(r.cache) {
		rebasing = rz_dyldcache_new_rebasing_buf(r.cache)
		if rebasing == nil {
			return false
		}
		r.buffer = rebasing
	}
	defer util.rz_buf_free(rebasing)
	node := r.cache.bins.head
	for image in next_value(&node) {
		if !add_classes_of_image(r, (^Dyld_Image)(image)) {
			return false
		}
	}
	return true
}

@(private = "file")
classes :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	cache := cache_of(file)
	if cache == nil {
		return nil
	}
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_class_free)))
	if result == nil {
		return nil
	}
	if !cache.objc_opt_info_loaded {
		cache.oi = rz_dyldcache_get_objc_opt_info(file, cache)
		cache.objc_opt_info_loaded = true
	}
	r := Class_Reader {
		file    = file,
		cache   = cache,
		classes = result,
	}
	if !add_classes(&r) {
		util.rz_pvector_free(result)
		return nil
	}
	return result
}

// Read the base of the selectors from the section of libobjc with the offsets
// that the linker chose. Fails if there is no valid one.
@(private = "file")
read_selector_base :: proc "contextless" (cache: ^Dyld_Cache, image: ^Dyld_Image) -> (base: u64, ok: bool) {
	SECTION_VERSION :: 2
	MINIMUM_SIZE :: 40
	options := Mach0_Options {
		header_at = image.header_at,
	}
	object := new_buf_64(cache.buf, &options)
	if object == nil {
		return 0, false
	}
	defer mach0_free_64(object)
	sections := cache_sections(object)
	if sections == nil {
		return 0, false
	}
	defer cache_free_sections(sections)
	for &section in sections {
		if section.size == 0 || !cache_section_name_has(&section, "__objc_scoffs") {
			continue
		}
		offset, _ := dyld_find_offset(dyld_maps(cache), section.addr - rz_dyldcache_get_slide(cache))
		// The version, then the start and the end of the selectors.
		header: [3]u64
		if offset == 0 || section.size < MINIMUM_SIZE || !cache_read(cache.buf, offset, &header) {
			return 0, false
		}
		if header[0] != SECTION_VERSION || header[1] == header[2] {
			return 0, false
		}
		return header[1], true
	}
	return 0, false
}

// Returns the info of the last libobjc, to be released with free(), or nil.
@(export)
rz_dyldcache_get_objc_opt_info :: proc "c" (file: ^Bin_File, cache: ^Dyld_Cache) -> ^Objc_Cache_Info {
	result: ^Objc_Cache_Info
	node := cache.bins.head
	for value in next_value(&node) {
		image := (^Dyld_Image)(value)
		if image.file == nil || util.strcmp(image.file, "lib/libobjc.A.dylib") != 0 {
			continue
		}
		base := read_selector_base(cache, image) or_break
		util.free(result)
		result = cache_new(Objc_Cache_Info)
		if result == nil {
			break
		}
		result.sel_string_base = base
	}
	return result
}

@(export)
rz_bin_plugin_dyldcache: Bin_Plugin = {
	name          = "dyldcache",
	desc          = "Apple DYLD Cache",
	license       = "LGPL3",
	author        = "pancake",
	load_buffer   = load_buffer,
	entries       = entries,
	baddr         = baddr,
	symbols       = symbols,
	virtual_files = virtual_files,
	maps          = maps,
	sections      = sections,
	check_buffer  = check_buffer,
	destroy       = destroy,
	classes       = classes,
	bin_structure = structure,
	info          = info,
}
