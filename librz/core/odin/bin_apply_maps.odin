// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Maps the content of a binary into the address space of the core, and applies
// its sections.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
Mapping :: struct {
	core:   ^Core,
	// The file which owns the maps, or nil
	file:   ^Core_File,
	binary: ^binary.Bin_File,
}

@(private = "file")
sum_overflows :: #force_inline proc "contextless" (a, b: u64) -> bool {
	return a > max(u64) - b
}

@(private = "file")
find_reusable_descriptor :: proc "contextless" (
	file: ^Core_File,
	uri: cstring,
	permissions: c.int,
) -> ^io.Descriptor {
	if file == nil {
		return nil
	}
	for descriptor in binary.elements(&file.extra_files, io.Descriptor) {
		if descriptor.perm == permissions && descriptor.uri == uri {
			return descriptor
		}
	}
	return nil
}

@(private = "file")
rename_map :: proc "contextless" (mapped: ^io.Map, name: cstring) {
	util.free(rawptr(mapped.name))
	mapped.name = name
}

// The part of a map which is not in the file is filled with zeroes.
@(private = "file")
map_zeroes :: proc "contextless" (mapping: Mapping, bin_map: ^binary.Bin_Map, address: u64) -> bool {
	gap := bin_map.vsize - bin_map.psize
	permissions := c.int(bin_map.perm)
	uri := util.rz_str_newf("null://%llu", gap)
	defer util.free(rawptr(uri))

	mapped: ^io.Map
	descriptor := find_reusable_descriptor(mapping.file, uri, permissions)
	if descriptor != nil {
		mapped = io.rz_io_map_add_batch(mapping.core.io, descriptor.fd, descriptor.perm, 0, address, gap)
		if mapped == nil {
			return false
		}
	} else {
		descriptor = io.rz_io_open_at(mapping.core.io, uri, permissions, 0o664, address, &mapped)
		if descriptor == nil {
			return false
		}
		if mapped == nil {
			io.rz_io_desc_close(descriptor)
			return false
		}
		if mapping.file != nil {
			push_borrowed(&mapping.file.extra_files, descriptor)
		}
	}
	if mapping.file != nil {
		push_borrowed(&mapping.file.maps, mapped)
	}
	if bin_map.name != nil {
		rename_map(mapped, util.rz_str_newf("mmap.%s", bin_map.name))
	}
	if mapped.user == nil {
		mapped.user = rz_core_io_map_info_new(mapping.file, permissions)
	}
	return true
}

// Virtual files, for example with patched relocations, have their own
// descriptor.
@(private = "file")
open_virtual_file :: proc "contextless" (
	mapping: Mapping,
	name: cstring,
	permissions: c.int,
) -> (
	fd: c.int,
	ok: bool,
) {
	uri := util.rz_str_newf("vfile://%u/%s", mapping.binary.id, name)
	defer util.free(rawptr(uri))
	descriptor := find_reusable_descriptor(mapping.file, uri, permissions)
	if descriptor == nil {
		descriptor = io.rz_io_open_nomap(mapping.core.io, uri, permissions, 0o664)
		if descriptor == nil {
			return 0, false
		}
		if mapping.file != nil {
			push_borrowed(&mapping.file.extra_files, descriptor)
		}
	}
	return descriptor.fd, true
}

@(private = "file")
add_map :: proc "contextless" (mapping: Mapping, bin_map: ^binary.Bin_Map, address: u64) -> (ok: bool) {
	fd := mapping.binary.fd
	descriptor := io.rz_io_desc_get(mapping.core.io, fd)
	if descriptor == nil ||
	   sum_overflows(bin_map.psize, bin_map.paddr) ||
	   sum_overflows(bin_map.vsize, address) ||
	   bin_map.vsize == 0 {
		return false
	}
	if bin_map.vsize > bin_map.psize && !map_zeroes(mapping, bin_map, address + bin_map.psize) {
		return false
	}
	size := min(bin_map.vsize, bin_map.psize)
	if size == 0 {
		return true
	}
	prefix: cstring = "fmap"
	if bin_map.vfile_name != nil {
		fd = open_virtual_file(mapping, bin_map.vfile_name, descriptor.perm) or_return
		prefix = "vmap"
	}
	permissions := c.int(bin_map.perm)
	if bin_map.name != nil && util.strstr(bin_map.name, "text") != nil {
		permissions |= io.PERM_X
	}
	mapped := io.rz_io_map_add_batch(mapping.core.io, fd, permissions, bin_map.paddr, address, size)
	if mapped == nil {
		return false
	}
	mapped.user = rz_core_io_map_info_new(mapping.file, permissions)
	rename_map(
		mapped,
		util.rz_str_newf("%s.%s", prefix, bin_map.name) if bin_map.name != nil else util.rz_str_newf("%s.%d", prefix, fd),
	)
	if mapping.file != nil {
		push_borrowed(&mapping.file.maps, mapped)
	}
	return true
}

// Items which can't be read are not moved with the base address.
@(private = "file")
addressing_of_permissions :: proc "contextless" (is_virtual: bool, permissions: u32) -> Bin_Addressing {
	if !is_virtual {
		return .Physical
	}
	return .Virtual if permissions & io.PERM_R != 0 else .Without_Base
}

@(export)
rz_core_bin_apply_maps :: proc "c" (core: ^Core, file: ^binary.Bin_File, is_virtual: c.bool) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	descriptor := io.rz_io_desc_get(core.io, file.fd)
	if descriptor != nil && io.rz_io_desc_is_dbg(descriptor) {
		// The process has its own maps.
		return true
	}
	object := file.o
	if object == nil {
		return false
	}
	maps := binary.elements(object.maps, binary.Bin_Map)
	if len(maps) == 0 {
		return false
	}
	mapping := Mapping{core, rz_core_file_find_by_fd(core, u64(file.fd)), file}
	for bin_map in maps {
		addressing := addressing_of_permissions(bool(is_virtual), bin_map.perm)
		add_map(mapping, bin_map, bin_address(object, bin_map.paddr, bin_map.vaddr, addressing))
	}
	return true
}

// The result has a NUL byte at its end.
@(private)
section_permissions :: proc "contextless" (permissions: u32) -> [5]u8 {
	text := [5]u8{'-', '-', '-', '-', 0}
	for name, index in ([4]u8{'s', 'r', 'w', 'x'}) {
		if permissions & (io.PERM_SHAR >> uint(index)) != 0 {
			text[index] = name
		}
	}
	return text
}

// Marks the items of a section which consists of one type of data.
@(private = "file")
apply_layout :: proc "contextless" (core: ^Core, section: ^binary.Bin_Section) {
	layout := &section.layout
	type := arch.Analysis_Meta_Type(layout.type)
	if type == .None {
		return
	}
	offset: u64
	for index: uint = 0; index < layout.count && offset < binary.BIN_MAX_HANDLED_LAYOUT_SIZE; {
		arch.rz_meta_set(core.analysis, type, section.vaddr + offset, layout.element_size, "")
		index += 1
		offset = layout.element_size * u64(index)
	}
}

@(export)
rz_core_bin_apply_sections :: proc "c" (core: ^Core, file: ^binary.Bin_File, is_virtual: c.bool) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	object := file.o
	if object == nil {
		return false
	}
	sections := binary.elements(object.sections, binary.Bin_Section)
	spaces := &core.flags.spaces
	// Both spaces have to exist.
	util.rz_spaces_push(spaces, "segments")
	util.rz_spaces_set(spaces, "sections")
	defer util.rz_spaces_pop(spaces)

	has_sections := false
	for section in sections {
		has_sections ||= bool(!section.is_segment)
	}
	prefix := core.bin.prefix
	index: c.int
	for section in sections {
		addressing := addressing_of_permissions(bool(is_virtual), section.perm)
		if !bin_address_is_valid(section.paddr, section.vaddr, addressing) {
			continue
		}
		address := bin_address(object, section.paddr, section.vaddr, addressing)
		util.rz_name_filter(([^]u8)(section.name), c.int(len(section.name) + 1), false)
		apply_layout(core, section)

		type: cstring = "segment" if section.is_segment else "section"
		util.rz_spaces_set(spaces, "segments" if section.is_segment else "sections")
		separator: cstring = "." if prefix != nil else ""
		name := util.rz_str_newf("%s%s%s.%s", text_or_empty(prefix), separator, type, section.name)
		defer util.free(rawptr(name))
		size := section.vsize if core.io.va != 0 else section.size
		flag.rz_flag_set(core.flags, name, address, u32(size))

		// One comment for each address: segments have one without sections.
		if section.is_segment && has_sections {
			continue
		}
		permissions := section_permissions(section.perm)
		comment := util.rz_str_newf(
			"[%02d] %s %s size %lld named %s%s%s",
			index,
			cstring(&permissions[0]),
			type,
			size,
			text_or_empty(prefix),
			cstring("." if prefix != nil else ""),
			section.name,
		)
		defer util.free(rawptr(comment))
		index += 1
		arch.rz_meta_set(core.analysis, .Comment, address, 1, comment)
	}
	return true
}
