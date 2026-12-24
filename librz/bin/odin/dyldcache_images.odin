// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 keegan
// SPDX-FileCopyrightText: 2020-2021 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Colon separated parts of the paths of the images to load. The images which
// they depend on are loaded as well.
@(private = "file")
FILTER_VARIABLE :: "RZ_DYLDCACHE_FILTER"

@(private = "file")
Filter :: struct {
	text:       [^]u8,
	// Elements are borrowed from text.
	names:      ^util.List,
	// The number of references to each image of the main header.
	references: []c.int,
}

@(private = "file")
free_image :: proc "c" (value: rawptr) {
	image := (^Dyld_Image)(value)
	util.free(rawptr(image.file))
	util.free(image)
}

// Returns the infos of the images to be released with free(), or nil. base is
// added to the offsets of the paths.
@(private = "file")
read_image_infos :: proc "contextless" (buffer: ^util.Buffer, header: ^Dyld_Cache_Header, base: u64) -> [^]Dyld_Image_Info {
	count := header.images_count
	if count == 0 || header.images_offset == 0 || header.images_offset == max(u32) || count == max(u32) {
		return nil
	}
	if !is_range_in_buffer(util.rz_buf_size(buffer), u64(header.images_offset), size_of(Dyld_Image_Info) * u64(count)) {
		return nil
	}
	infos := new_zeroed_array(Dyld_Image_Info, u64(count))
	if infos == nil {
		return nil
	}
	if !buffer_read_slice(buffer, u64(header.images_offset), infos[:count]) {
		util.free(infos)
		return nil
	}
	for &info in infos[:count] {
		info.path_file_offset += u32(base)
	}
	return infos
}

// Returns the extras of the images to be released with free(), or nil.
@(private = "file")
read_image_extras :: proc "contextless" (buffer: ^util.Buffer, accelerator: ^Dyld_Accelerator) -> [^]Dyld_Image_Extra {
	count := u64(accelerator.image_extras_count)
	offset := u64(accelerator.images_extras_offset)
	if count == 0 || offset == 0 || !is_range_in_buffer(util.rz_buf_size(buffer), offset, size_of(Dyld_Image_Extra) * count) {
		return nil
	}
	extras := new_zeroed_array(Dyld_Image_Extra, count)
	if extras == nil {
		return nil
	}
	if !buffer_read_slice(buffer, offset, extras[:count]) {
		util.free(extras)
		return nil
	}
	return extras
}

// Returns the list of all dependencies to be released with free(), or nil.
@(private = "file")
read_dependencies :: proc "contextless" (buffer: ^util.Buffer, accelerator: ^Dyld_Accelerator) -> [^]u16 {
	count := u64(accelerator.dep_list_count)
	offset := u64(accelerator.dep_list_offset)
	if !is_range_in_buffer(util.rz_buf_size(buffer), offset, size_of(u16) * count) {
		return nil
	}
	dependencies := new_zeroed_array(u16, count)
	if dependencies == nil {
		return nil
	}
	if !buffer_read_slice(buffer, offset, dependencies[:count]) {
		util.free(dependencies)
		return nil
	}
	return dependencies
}

// Returns whether there is no filter or a valid one.
@(private = "file")
init_filter :: proc "contextless" (filter: ^Filter, images_count: u32) -> bool {
	filter.text = util.rz_sys_getenv(FILTER_VARIABLE)
	if filter.text == nil {
		return true
	}
	filter.names = util.rz_str_split_list(filter.text, ":", 0)
	references := new_zeroed_array(c.int, u64(images_count))
	filter.references = references[:images_count] if references != nil else nil
	return filter.names != nil && references != nil
}

@(private = "file")
finish_filter :: proc "contextless" (filter: ^Filter) {
	util.free(raw_data(filter.references))
	util.free(filter.text)
	util.rz_list_free(filter.names)
}

@(private = "file")
is_wanted :: proc "contextless" (filter: ^Filter, path: cstring) -> bool {
	node := filter.names.head
	for name in next_value(&node) {
		if util.strstr(path, cstring(name)) != nil {
			return true
		}
	}
	return false
}

@(private = "file")
log_dependency :: proc "contextless" (path: cstring) {
	util.rz_log("log_dependency", #file, #line, .Info, nil, "-> %s\n", path)
}

// The path of an image, or "FAIL".
@(private = "file")
read_image_path :: proc "contextless" (buffer: ^util.Buffer, info: ^Dyld_Image_Info, path: ^[CACHE_PATH_SIZE]u8) -> cstring {
	return cstring(&path[0]) if cache_read_path(buffer, u64(info.path_file_offset), path) else "FAIL"
}

// Where to get the dependencies of the images from: either the lists of the
// accelerator info, or the load commands of the images.
@(private = "file")
Dependency_Source :: struct {
	extras:       []Dyld_Image_Extra,
	dependencies: []u16,
	// The index of each image, nil if there is an accelerator info.
	indices:      ^util.HtSU,
}

@(private = "file")
init_dependency_source :: proc "contextless" (
	source: ^Dependency_Source,
	cache: ^Dyld_Cache,
	infos: []Dyld_Image_Info,
) -> bool {
	if accelerator := cache.accel; accelerator != nil {
		dependencies := read_dependencies(cache.buf, accelerator)
		extras := read_image_extras(cache.buf, accelerator)
		if dependencies == nil || extras == nil {
			util.free(dependencies)
			util.free(extras)
			return false
		}
		source.dependencies = dependencies[:accelerator.dep_list_count]
		source.extras = extras[:accelerator.image_extras_count]
		return true
	}
	source.indices = util.ht_su_new(.Duplicate)
	if source.indices != nil {
		path: [CACHE_PATH_SIZE]u8 = ---
		for info, i in infos {
			if cache_read_path(cache.buf, u64(info.path_file_offset), &path) {
				util.ht_su_insert(source.indices, cstring(&path[0]), u64(i))
			}
		}
	}
	return true
}

@(private = "file")
finish_dependency_source :: proc "contextless" (source: ^Dependency_Source) {
	util.free(raw_data(source.dependencies))
	util.free(raw_data(source.extras))
	util.ht_su_free(source.indices)
}

@(private = "file")
add_listed_dependencies :: proc "contextless" (
	filter: ^Filter,
	cache: ^Dyld_Cache,
	source: ^Dependency_Source,
	infos: []Dyld_Image_Info,
	image: int,
	is_new: bool,
) {
	for k := source.extras[image].dependents_start_array_index;; k += 1 {
		if int(k) >= len(source.dependencies) {
			log_error("dyldcache: depList overflow\n", "add_listed_dependencies")
			return
		}
		if source.dependencies[k] == DYLD_DEPENDENCIES_END {
			return
		}
		index := int(source.dependencies[k] & DYLD_DEPENDENCY_INDEX)
		if index >= len(infos) {
			log_error("dyldcache: depList contents overflow\n", "add_listed_dependencies")
			return
		}
		filter.references[index] += 1
		if is_new {
			path: [CACHE_PATH_SIZE]u8 = ---
			log_dependency(read_image_path(cache.buf, &infos[index], &path))
		}
	}
}

// Whether the command loads a library, whose name is behind Mach0_Dylib.
@(private = "file")
loads_library :: proc "contextless" (command: Mach0_Command) -> bool {
	#partial switch command {
	case .Load_Dylib, .Load_Weak_Dylib, .Reexport_Dylib, .Load_Upward_Dylib:
		return true
	}
	return false
}

@(private = "file")
add_loaded_dependencies :: proc "contextless" (
	filter: ^Filter,
	cache: ^Dyld_Cache,
	indices: ^util.HtSU,
	address: u64,
	is_new: bool,
) {
	NAME_OFFSET :: size_of(Mach0_Command_Header) + size_of(Mach0_Dylib)
	offset, _ := dyld_find_offset(dyld_maps(cache), address)
	header: Mach0_Header(u64)
	if offset == CACHE_UNMAPPED || !buffer_read(cache.buf, offset, &header) {
		return
	}
	size := header.sizeofcmds
	if header.magic != .Mach_64 || size == 0 || u64(size) > util.rz_buf_size(cache.buf) {
		return
	}
	// The last name can be unterminated.
	data := ([^]u8)(util.malloc(c.size_t(size) + 1))
	if data == nil {
		return
	}
	defer util.free(data)
	if !buffer_read_slice(cache.buf, offset + size_of(header), data[:size]) {
		return
	}
	data[size] = 0
	commands := data[:size]
	for len(commands) >= size_of(Mach0_Command_Header) {
		command := load_value(commands, Mach0_Command_Header)
		if command.cmdsize < size_of(Mach0_Command_Header) || int(command.cmdsize) > len(commands) {
			return
		}
		if loads_library(command.cmd) {
			if len(commands) <= NAME_OFFSET {
				return
			}
			path := cstring(&commands[NAME_OFFSET])
			found: c.bool
			index := util.ht_su_find(indices, path, &found)
			if !found || index >= u64(len(filter.references)) {
				util.rz_log("add_loaded_dependencies", #file, #line, .Warn, nil, "alien dep '%s'\n", path)
			} else {
				filter.references[index] += 1
				if is_new {
					log_dependency(path)
				}
			}
		}
		commands = commands[command.cmdsize:]
	}
}

// Count the references to the images of a header by the filter and by the images
// which it selects. Returns false if the header has to be skipped.
@(private = "file")
apply_filter :: proc "contextless" (filter: ^Filter, cache: ^Dyld_Cache, infos: []Dyld_Image_Info) -> bool {
	source: Dependency_Source
	if !init_dependency_source(&source, cache, infos) {
		return false
	}
	defer finish_dependency_source(&source)

	own := infos[:min(len(infos), len(filter.references))]
	for &info, i in own {
		is_new := filter.references[i] == 0
		buffer: [CACHE_PATH_SIZE]u8 = ---
		path := read_image_path(cache.buf, &info, &buffer)
		if util.strstr(path, "libobjc.A.dylib") != nil {
			filter.references[i] += 1
		}
		if !is_wanted(filter, path) {
			continue
		}
		if is_new {
			util.rz_log("apply_filter", #file, #line, .Info, nil, "FILTER: %s\n", path)
		}
		filter.references[i] += 1
		if i < len(source.extras) {
			add_listed_dependencies(filter, cache, &source, own, i, is_new)
		} else if source.indices != nil {
			add_loaded_dependencies(filter, cache, source.indices, info.address, is_new)
		}
	}
	return true
}

// The last two components of a path.
@(private = "file")
short_path :: proc "contextless" (path: cstring) -> cstring {
	text := util.str_slice(path)
	last := cache_last_slash(text)
	if last < 0 {
		return util.rz_str_dup(path)
	}
	start := cache_last_slash(text[:last])
	if start < 0 {
		start = last
	}
	return util.rz_str_dup(cstring(raw_data(text[start + 1:])))
}

@(private = "file")
new_image :: proc "contextless" (
	cache: ^Dyld_Cache,
	info: ^Dyld_Image_Info,
	header_at, header_offset: u64,
) -> ^Dyld_Image {
	image := new_zeroed(Dyld_Image)
	if image == nil {
		return nil
	}
	image.header_at = header_at
	image.hdr_offset = header_offset
	image.symbols_off = cache.symbols_off_base - header_offset
	image.va = info.address
	path: [CACHE_PATH_SIZE]u8 = ---
	if cache_read_path(cache.buf, u64(info.path_file_offset), &path) {
		image.file = short_path(cstring(&path[0]))
	} else {
		image.file = util.rz_str_newf("unknown_image_%08llx", c.ulonglong(image.symbols_off))
	}
	return image
}

// Append the images of a header which are mapped by it.
@(private = "file")
add_images :: proc "contextless" (images: ^util.List, cache: ^Dyld_Cache, index: u32, infos: []Dyld_Image_Info, filter: ^Filter) {
	first := cache.maps_index[index]
	count := cache.maps_count[index]
	if first >= cache.n_maps || count == 0 {
		return
	}
	maps := cache.maps[first:][:min(count, cache.n_maps - first)]
	for &info, i in infos {
		if filter.names != nil && (i >= len(filter.references) || filter.references[i] == 0) {
			continue
		}
		offset, _ := dyld_find_offset(maps, info.address)
		if offset == CACHE_UNMAPPED {
			continue
		}
		magic: Mach0_Magic
		util.rz_buf_read_at(cache.buf, offset, ([^]u8)(&magic), size_of(magic))
		if magic != .Mach_64 {
			util.rz_log("add_images", #file, #line, .Warn, nil, "Unknown sub-bin\n")
			continue
		}
		image := new_image(cache, &info, offset, cache.hdr_offset[index])
		if image == nil {
			return
		}
		util.rz_list_append(images, image)
	}
}

// Returns a list of ^Dyld_Image, or nil if there are none.
dyld_read_images :: proc "contextless" (cache: ^Dyld_Cache) -> ^util.List {
	filter: Filter
	defer finish_filter(&filter)
	if !init_filter(&filter, cache.hdr[0].images_count) {
		return nil
	}
	images := util.rz_list_newf(free_image)
	if images == nil {
		return nil
	}
	for i in 0 ..< cache.n_hdr {
		header := &cache.hdr[i]
		data := read_image_infos(cache.buf, header, cache.hdr_offset[i])
		if data == nil {
			continue
		}
		defer util.free(data)
		infos := data[:header.images_count]
		if filter.names != nil && !apply_filter(&filter, cache, infos) {
			continue
		}
		add_images(images, cache, i, infos, &filter)
	}
	if images.length == 0 {
		util.rz_list_free(images)
		return nil
	}
	return images
}

// Set the ranges of the local symbols of the images. entries has an element for
// each image of the main header, and the images in the list have the same order.
@(private = "file")
assign_local_symbols :: proc "contextless" (cache: ^Dyld_Cache, entries: []Dyld_Local_Symbols_Entry($T)) {
	infos := read_image_infos(cache.buf, &cache.hdr[0], 0)
	if infos == nil {
		return
	}
	defer util.free(infos)
	node := cache.bins.head
	for entry, i in entries {
		if node == nil {
			break
		}
		image := (^Dyld_Image)(node.val)
		if image.va == infos[i].address {
			image.nlist_start_index = entry.nlist_start_index
			image.nlist_count = entry.nlist_count
			node = node.next
		}
	}
}

@(private = "file")
read_local_symbols_entries :: proc "contextless" (cache: ^Dyld_Cache, $T: typeid, offset: u64, count: u32, failure: cstring) -> bool {
	entries := new_zeroed_array(Dyld_Local_Symbols_Entry(T), u64(count))
	if entries == nil {
		return false
	}
	defer util.free(entries)
	if !buffer_read_slice(cache.buf, offset, entries[:count]) {
		log_error(failure, "read_local_symbols_entries")
		return false
	}
	assign_local_symbols(cache, entries[:count])
	return true
}

@(private = "file")
read_local_symbols_at :: proc "contextless" (cache: ^Dyld_Cache, offset: u64) -> ^Dyld_Local_Symbols {
	info: Dyld_Local_Symbols_Info
	if !buffer_read(cache.buf, offset, &info) {
		log_error("Cannot read cache_locsym_info_t from header\n", "read_local_symbols_at")
		return nil
	}
	if info.entries_count != cache.hdr[0].images_count {
		log_error("The number of entries count differs from cache header image count\n", "read_local_symbols_at")
		return nil
	}
	symbols := new_zeroed(Dyld_Local_Symbols)
	if symbols == nil {
		return nil
	}
	entries_offset := offset + u64(info.entries_offset)
	ok: bool
	if cache.n_hdr > 1 {
		ok = read_local_symbols_entries(cache, u64, entries_offset, info.entries_count, "Cannot read cache_locsym_entry_large_t\n")
	} else {
		ok = read_local_symbols_entries(cache, u32, entries_offset, info.entries_count, "Cannot read cache_locsym_entry_t\n")
	}
	if !ok {
		util.free(symbols)
		return nil
	}
	symbols.local_symbols_offset = offset
	symbols.nlists_offset = u64(info.nlist_offset)
	symbols.nlists_count = u64(info.nlist_count)
	symbols.strings_offset = u64(info.strings_offset)
	symbols.strings_size = u64(info.strings_size)
	return symbols
}

// Read where the local symbols are from the first header which has them.
dyld_read_local_symbols :: proc "contextless" (cache: ^Dyld_Cache) -> ^Dyld_Local_Symbols {
	for &header in cache.hdr[:cache.n_hdr] {
		if header.local_symbols_size == 0 || header.local_symbols_offset == 0 {
			continue
		}
		symbols := read_local_symbols_at(cache, header.local_symbols_offset)
		if symbols == nil {
			log_error("dyldcache: malformed local symbols metadata\n", "dyld_read_local_symbols")
		}
		return symbols
	}
	return nil
}

@(private = "file")
read_symbol_name :: proc "contextless" (cache: ^Dyld_Cache, offset: u64) -> cstring {
	size := util.rz_buf_size(cache.buf)
	name := util.rz_buf_get_nstring(cache.buf, offset, c.size_t(size), true)
	if name != nil {
		return cstring(name)
	}
	number := cache.unk_local_n
	cache.unk_local_n += 1
	return util.rz_str_newf("unk_local%u", number)
}

// Append the local symbols of an image to a vector of ^Bin_Symbol, except those
// whose address is in known. The addresses are added to known.
@(export)
rz_dyldcache_symbols_from_locsym :: proc "c" (
	cache: ^Dyld_Cache,
	image: ^Dyld_Image,
	symbols: ^util.Pointer_Vector,
	known: ^util.Integer_Set,
) {
	table := cache.locsym
	if table == nil {
		return
	}
	first := u64(image.nlist_start_index)
	count := u64(image.nlist_count)
	if first >= table.nlists_count || first + count > table.nlists_count {
		log_error("dyldcache: malformed local symbol entry\n", "rz_dyldcache_symbols_from_locsym")
		return
	}
	Entry :: Mach0_Symbol_Entry(u64)
	entries := new_zeroed_array(Entry, count)
	if entries == nil {
		return
	}
	defer util.free(entries)
	offset := table.local_symbols_offset + table.nlists_offset + first * size_of(Entry)
	if !buffer_read_slice(cache.buf, offset, entries[:count]) {
		return
	}
	slide := rz_dyldcache_get_slide(cache)
	for &entry in entries[:count] {
		if util.rz_set_u_contains(known, entry.n_value) {
			continue
		}
		util.rz_set_u_add(known, entry.n_value)
		if u64(entry.n_strx) >= table.strings_size {
			continue
		}
		symbol := new_zeroed(Bin_Symbol)
		if symbol == nil {
			break
		}
		symbol.type = "LOCAL"
		symbol.vaddr = entry.n_value
		symbol.paddr, _ = dyld_find_offset(dyld_maps(cache), entry.n_value - slide)
		symbol.name = read_symbol_name(cache, table.local_symbols_offset + table.strings_offset + u64(entry.n_strx))
		append_pointer(symbols, symbol)
	}
}
