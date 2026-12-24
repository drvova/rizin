// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019 mrmacete <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// The object has its own reference of the buffer.
	new_buf_64 :: proc(buffer: ^util.Buffer, options: ^Mach0_Options) -> ^Mach0_Object(u64) ---
	mach0_free_64 :: proc(object: ^Mach0_Object(u64)) ---
}

// A kernel extension.
Kext :: struct {
	range:      Kernelcache_Range,
	text_range: Kernelcache_Range,
	name:       cstring,
	// Otherwise the name belongs to the prelink info.
	own_name:   bool,
	vaddr:      u64,
	mach0:      ^Mach0_Object(u64),
	pa2va_exec: u64,
}

// The kexts, in the order of their addresses if the file has them sorted.
Kext_Index :: struct {
	entries: [^]^Kext,
	length:  int,
}

@(private = "file")
free_kext :: proc "c" (kext: rawptr) {
	if kext == nil {
		return
	}
	kext := (^Kext)(kext)
	if kext.mach0 != nil {
		mach0_free_64(kext.mach0)
	}
	if kext.own_name {
		util.free(rawptr(kext.name))
	}
	util.free(kext)
}

kernelcache_free_kexts :: proc "contextless" (index: ^Kext_Index) {
	if index == nil {
		return
	}
	for kext in index.entries[:index.length] {
		free_kext(kext)
	}
	util.free(index.entries)
	util.free(index)
}

kernelcache_kexts :: proc "contextless" (cache: ^Kernelcache) -> []^Kext {
	return cache.kexts.entries[:cache.kexts.length] if cache.kexts != nil else nil
}

// com.apple.driver.AppleMesaSEPDriver -> AppleMesaSEPDriver
kernelcache_short_name :: proc "contextless" (kext: ^Kext) -> cstring {
	name := util.str_slice(kext.name)
	#reverse for character, i in name {
		if character == '.' {
			return cstring(([^]u8)(kext.name)[i + 1:])
		}
	}
	return kext.name
}

// Find the kext with an address in its code by binary search.
kernelcache_find_kext :: proc "contextless" (kexts: []^Kext, vaddr: u64) -> ^Kext {
	if len(kexts) == 0 {
		return nil
	}
	first, last := 0, len(kexts) - 1
	for first < last {
		middle := (first + last) / 2
		kext := kexts[middle]
		if kext.vaddr + kext.text_range.size <= vaddr || (kext.vaddr == vaddr && kext.text_range.size == 0) {
			first = middle + 1
		} else {
			last = middle
		}
	}
	kext := kexts[first]
	return kext if kext.vaddr <= vaddr && kext.vaddr + kext.text_range.size > vaddr else nil
}

// Load the Mach-O file of a kext. Its offsets are relative to the start of the
// kext, or of the whole file if is_shared is set.
@(private = "file")
load_mach0 :: proc "contextless" (cache: ^Kernelcache, kext: ^Kext, is_shared: bool) -> bool {
	options: Mach0_Options
	buffer := cache.cache_buf
	if is_shared {
		options.header_at = kext.range.offset
	} else {
		buffer = util.rz_buf_new_slice(buffer, kext.range.offset, util.rz_buf_size(buffer) - kext.range.offset)
	}
	kext.mach0 = new_buf_64(buffer, &options)
	if !is_shared {
		util.rz_buf_free(buffer)
	}
	return kext.mach0 != nil
}

@(private = "file")
fill_text_range :: proc "contextless" (kext: ^Kext) {
	sections := cache_sections(kext.mach0)
	defer cache_free_sections(sections)
	for &section in sections {
		if cache_section_name_has(&section, "__TEXT_EXEC.__text") {
			kext.text_range = {section.offset, section.size}
			kext.vaddr = section.addr
			return
		}
	}
}

@(private = "file")
Prelink_Field :: enum {
	Type,
	Address,
	Size,
	Module_Info,
	Name,
}

// Take the fields of a kext from its prelink info. Returns false if one is missing
// before a type that is not supported.
@(private = "file")
read_prelink_fields :: proc "contextless" (cache: ^Kernelcache, dict: ^Cf_Dict, kext: ^Kext) -> bool {
	found: bit_set[Prelink_Field]
	node := dict.pairs.head
	fields: for item in next_value(&node) {
		pair := (^Cf_Pair)(item)
		text := (^Cf_String)(pair.value) if pair.value.type == .String else nil
		number := (^Cf_Integer)(pair.value) if pair.value.type == .Integer else nil
		switch string(pair.key) {
		case "CFBundlePackageType":
			if text == nil || util.strcmp(text.value, "KEXT") != 0 {
				break fields
			}
			found += {.Type}
		case "_PrelinkExecutableLoadAddr":
			if number != nil {
				found += {.Address}
				kext.vaddr = number.value
				kext.range.offset = kext.vaddr - cache.pa2va_exec
			}
		case "_PrelinkExecutableSize":
			found += {.Size}
			kext.range.size = number.value if number != nil else 0
		case "_PrelinkKmodInfo":
			if number != nil {
				found += {.Module_Info}
			}
		case "CFBundleIdentifier":
			if text != nil {
				found += {.Name}
				kext.name = text.value
			}
		}
	}
	return found == ~{}
}

@(private = "file")
find_prelink_array :: proc "contextless" (info: ^Cf_Dict) -> ^Cf_Array {
	node := info.pairs.head
	for item in next_value(&node) {
		pair := (^Cf_Pair)(item)
		if util.strcmp(pair.key, "_PrelinkInfoDictionary") == 0 {
			return (^Cf_Array)(pair.value) if pair.value.type == .Array else nil
		}
	}
	return nil
}

@(private = "file")
compare_kexts :: proc "c" (a, b, user: rawptr) -> c.int {
	first, second := (^Kext)(a), (^Kext)(b)
	if first.vaddr != second.vaddr {
		return -1 if first.vaddr < second.vaddr else 1
	}
	if first.text_range.size != second.text_range.size {
		return -1 if first.text_range.size < second.text_range.size else 1
	}
	return 0
}

// Returns nil on failure.
@(private = "file")
kexts_from_prelink_info :: proc "contextless" (cache: ^Kernelcache) -> ^util.List {
	array := find_prelink_array(cache.prelink_info) if cache.prelink_info != nil else nil
	kexts := util.rz_list_newf(free_kext) if array != nil else nil
	if kexts == nil {
		return nil
	}
	is_sorted := true
	previous: ^Kext
	node := array.values.head
	for item in next_value(&node) {
		if (^Cf_Value)(item).type != .Dict {
			continue
		}
		kext := cache_new(Kext)
		if kext == nil {
			util.rz_list_free(kexts)
			return nil
		}
		if !read_prelink_fields(cache, (^Cf_Dict)(item), kext) || !load_mach0(cache, kext, false) {
			free_kext(kext)
			continue
		}
		fill_text_range(kext)
		if previous != nil && kext.vaddr < previous.vaddr {
			is_sorted = false
		}
		previous = kext
		util.rz_list_push(kexts, kext)
	}
	if !is_sorted {
		libc.fprintf(libc.stderr, "SORTING KEXTs...\n")
		util.rz_list_sort(kexts, compare_kexts, nil)
	}
	return kexts
}

@(private = "file")
Command_Result :: enum {
	Ok,
	// The rest of the commands is ignored.
	Stop,
	Error,
}

// Add the kext of a command LC_FILESET_ENTRY at an offset.
@(private = "file")
add_fileset_entry :: proc "contextless" (cache: ^Kernelcache, kexts: ^util.List, offset: u64, size: u32) -> Command_Result {
	NAME_OFFSET :: size_of(Mach0_Fileset_Entry_Command)
	#assert(NAME_OFFSET == 32)
	location: struct {
		vaddr, paddr: u64,
	}
	if !cache_read(cache.cache_buf, offset + size_of(Mach0_Command_Header), &location) {
		return .Error
	}
	name_size := i32(size) - NAME_OFFSET
	if name_size <= 0 {
		return .Ok
	}
	if !cache_in_buffer(util.rz_buf_size(cache.cache_buf), offset + NAME_OFFSET, u64(name_size)) {
		return .Stop
	}
	name := cache_new_array(u8, u64(name_size) + 1)
	if name == nil {
		return .Error
	}
	defer util.free(name)
	if !cache_read_slice(cache.cache_buf, offset + NAME_OFFSET, name[:name_size]) {
		return .Stop
	}
	kext := cache_new(Kext)
	if kext == nil {
		return .Error
	}
	kext.vaddr = location.vaddr
	kext.range.offset = location.paddr
	if !load_mach0(cache, kext, true) {
		free_kext(kext)
		return .Ok
	}
	fill_text_range(kext)
	kext.vaddr = kernelcache_decode(cache, kext.vaddr)
	kext.pa2va_exec = cache.pa2va_exec
	kext.name = util.rz_str_dup(cstring(name))
	kext.own_name = true
	util.rz_list_push(kexts, kext)
	return .Ok
}

// Returns nil on failure.
@(private = "file")
kexts_from_load_commands :: proc "contextless" (cache: ^Kernelcache) -> ^util.List {
	size := util.rz_buf_size(cache.cache_buf)
	header: Mach0_Header(u64)
	if !cache_read(cache.cache_buf, 0, &header) {
		return nil
	}
	kexts := util.rz_list_newf(free_kext)
	if kexts == nil {
		return nil
	}
	cursor := u64(size_of(header))
	for _ in 0 ..< header.ncmds {
		if cursor >= size {
			break
		}
		command: Mach0_Command_Header
		result: Command_Result = .Ok if cache_read(cache.cache_buf, cursor, &command) else .Error
		if result == .Ok && command.cmdsize < size_of(command) {
			// The next command would be this one again.
			break
		}
		if result == .Ok && command.cmd == .Fileset_Entry {
			result = add_fileset_entry(cache, kexts, cursor, command.cmdsize)
		}
		if result == .Error {
			util.rz_list_free(kexts)
			return nil
		}
		if result == .Stop {
			break
		}
		cursor += u64(command.cmdsize)
	}
	return kexts
}

// The used members of kmod_info_t.
@(private = "file")
Module_Info :: struct {
	name:  [65]u8,
	start: u64,
}

// Where the kexts are listed in a kernel without prelink info.
@(private = "file")
Carve_Ranges :: struct {
	pa2va_exec: u64,
	pa2va_data: u64,
	starts:     Kernelcache_Range,
	infos:      Kernelcache_Range,
}

@(private = "file")
find_carve_ranges :: proc "contextless" (object: ^Mach0_Object(u64)) -> (ranges: Carve_Ranges, ok: bool) {
	sections := cache_sections(object)
	defer cache_free_sections(sections)
	missing := 4
	for &section in sections {
		if missing <= 0 {
			break
		}
		if cache_section_name_has(&section, "__TEXT_EXEC.__text") {
			ranges.pa2va_exec = section.addr - section.offset
			missing -= 1
		}
		if cache_section_name_has(&section, "__DATA.__data") {
			ranges.pa2va_data = section.addr - section.offset
			missing -= 1
		}
		if cache_section_name_has(&section, "__PRELINK_INFO.__kmod_start") {
			ranges.starts = {section.offset, section.size}
			missing -= 1
		}
		if cache_section_name_has(&section, "__PRELINK_INFO.__kmod_info") {
			ranges.infos = {section.offset, section.size}
			missing -= 1
		}
	}
	return ranges, missing == 0
}

// Returns the infos to be released with free(), or nil if one cannot be read.
@(private = "file")
read_module_infos :: proc "contextless" (cache: ^Kernelcache, ranges: ^Carve_Ranges) -> (infos: [^]Module_Info, count: u64) {
	NAME_OFFSET :: 0x10
	START_OFFSET :: 0xb4
	count = ranges.infos.size / size_of(u64)
	if count == 0 || !cache_in_buffer(util.rz_buf_size(cache.cache_buf), ranges.infos.offset, count * size_of(u64)) {
		return nil, 0
	}
	infos = cache_new_array(Module_Info, count)
	if infos == nil {
		return nil, 0
	}
	for &info, i in infos[:count] {
		pointer, start: u64
		ok := cache_read(cache.cache_buf, ranges.infos.offset + u64(i) * size_of(u64), &pointer)
		paddr := kernelcache_decode(cache, pointer) - ranges.pa2va_data
		ok = ok && cache_read(cache.cache_buf, paddr + START_OFFSET, &start)
		ok = ok && cache_read_slice(cache.cache_buf, paddr + NAME_OFFSET, info.name[:len(info.name) - 1])
		if !ok {
			util.free(infos)
			return nil, 0
		}
		info.start = kernelcache_decode(cache, start)
	}
	return
}

// Load a kext by the encoded address of its header. Returns nil if it is invalid,
// or has no info.
@(private = "file")
carve_kext :: proc "contextless" (cache: ^Kernelcache, ranges: ^Carve_Ranges, infos: []Module_Info, pointer: u64) -> ^Kext {
	kext := cache_new(Kext)
	if kext == nil {
		return nil
	}
	kext.vaddr = kernelcache_decode(cache, pointer)
	kext.range.offset = kext.vaddr - ranges.pa2va_exec
	if load_mach0(cache, kext, false) {
		fill_text_range(kext)
		kext.vaddr = kernelcache_decode(cache, kext.vaddr)
		kext.pa2va_exec = ranges.pa2va_exec
		for &info in infos {
			if kext.vaddr <= info.start && info.start < kext.vaddr + kext.text_range.size {
				kext.name = util.rz_str_dup(cstring(&info.name[0]))
				kext.own_name = true
				return kext
			}
		}
	}
	free_kext(kext)
	return nil
}

// Returns nil on failure.
@(private = "file")
carve_kexts :: proc "contextless" (cache: ^Kernelcache) -> ^util.List {
	ranges, ok := find_carve_ranges(cache.mach0)
	if !ok {
		return nil
	}
	infos, count := read_module_infos(cache, &ranges)
	if infos == nil {
		return nil
	}
	defer util.free(infos)
	kexts := util.rz_list_newf(free_kext)
	if kexts == nil {
		return nil
	}
	for offset := u64(0); offset < ranges.starts.size; offset += size_of(u64) {
		pointer: u64
		if !cache_read(cache.cache_buf, ranges.starts.offset + offset, &pointer) {
			util.rz_list_free(kexts)
			return nil
		}
		if kext := carve_kext(cache, &ranges, infos[:count], pointer); kext != nil {
			util.rz_list_push(kexts, kext)
		}
	}
	return kexts
}

// Move the kexts into an index. Returns nil if there are none.
@(private = "file")
new_index :: proc "contextless" (kexts: ^util.List) -> ^Kext_Index {
	if kexts == nil {
		return nil
	}
	defer util.rz_list_free(kexts)
	if kexts.length == 0 {
		return nil
	}
	index := cache_new(Kext_Index)
	if index == nil {
		return nil
	}
	index.entries = cache_new_array(^Kext, u64(kexts.length))
	if index.entries == nil {
		util.free(index)
		return nil
	}
	node := kexts.head
	for kext in next_value(&node) {
		index.entries[index.length] = (^Kext)(kext)
		index.length += 1
	}
	kexts.free = nil
	return index
}

// Load the kexts on the first call, from the first source which has some.
kernelcache_load_kexts :: proc "contextless" (cache: ^Kernelcache) {
	if cache.kexts_initialized {
		return
	}
	cache.kexts_initialized = true
	cache.kexts = new_index(kexts_from_prelink_info(cache))
	if cache.kexts == nil {
		cache.kexts = new_index(kexts_from_load_commands(cache))
	}
	if cache.kexts == nil {
		cache.kexts = new_index(carve_kexts(cache))
	}
}
