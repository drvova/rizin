// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Whether the address is in a range, which can end at the end of the address
// space. Nothing is in a range which starts at an unknown address.
@(private = "file")
range_contains :: #force_inline proc "contextless" (start, size, address: u64) -> bool {
	return start != max(u64) && address >= start && address - start < size
}

@(private = "file")
find_section :: #force_inline proc "contextless" (object: ^Bin_Object, address: u64, virtual, segment: bool) -> ^Bin_Section {
	for section in elements(object.sections, Bin_Section) {
		if section.is_segment != segment {
			continue
		}
		if virtual {
			if range_contains(rz_bin_object_addr_with_base(object, section.vaddr), section.vsize, address) {
				return section
			}
		} else if range_contains(section.paddr, section.size, address) {
			return section
		}
	}
	return nil
}

@(export)
rz_bin_get_section_at :: proc "c" (object: ^Bin_Object, address: u64, virtual: c.bool) -> ^Bin_Section {
	if !util.precondition(object != nil) {
		return nil
	}
	return find_section(object, address, virtual, false)
}

@(export)
rz_bin_get_segment_at :: proc "c" (object: ^Bin_Object, address: u64, virtual: c.bool) -> ^Bin_Section {
	if !util.precondition(object != nil) {
		return nil
	}
	return find_section(object, address, virtual, true)
}

@(private = "file")
map_contains :: #force_inline proc "contextless" (object: ^Bin_Object, mapping: ^Bin_Map, address: u64, virtual: bool) -> bool {
	if virtual {
		return range_contains(rz_bin_object_addr_with_base(object, mapping.vaddr), mapping.vsize, address)
	}
	return range_contains(mapping.paddr, mapping.psize, address)
}

// Returns the last map at the address, which has the highest priority.
@(export)
rz_bin_object_get_map_at :: proc "c" (object: ^Bin_Object, address: u64, virtual: c.bool) -> ^Bin_Map {
	if !util.precondition(object != nil) {
		return nil
	}
	#reverse for mapping in elements(object.maps, Bin_Map) {
		if map_contains(object, mapping, address, virtual) {
			return mapping
		}
	}
	return nil
}

// Returns a vector of all maps at the address for the caller to free.
@(export)
rz_bin_object_get_maps_at :: proc "c" (object: ^Bin_Object, address: u64, virtual: c.bool) -> ^util.Pointer_Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	found := util.rz_pvector_new(nil)
	if found == nil {
		return nil
	}
	for mapping in elements(object.maps, Bin_Map) {
		if map_contains(object, mapping, address, virtual) {
			append_pointer(found, mapping)
		}
	}
	return found
}

// Returns the first file which has the address.
@(export)
rz_bin_file_at :: proc "c" (bin: ^Bin, address: u64) -> ^Bin_File {
	node := bin.binfiles.head if bin.binfiles != nil else nil
	for value in next_value(&node) {
		file := (^Bin_File)(value)
		if file.o == nil {
			continue
		}
		if rz_bin_object_get_map_at(file.o, address, true) != nil {
			return file
		}
		// The size of a file with more than 2 GiB can be negative.
		if range_contains(file.o.opts.baseaddr, u64(max(file.size, 0)), address) {
			return file
		}
	}
	return nil
}

@(private = "file")
address_in_memory :: #force_inline proc "contextless" (mapping: ^Bin_Map, paddr: u64) -> u64 {
	offset := paddr - mapping.paddr
	return mapping.vaddr + offset if offset < mapping.vsize else max(u64)
}

// Returns the virtual address of an offset in the file, or max(u64).
@(export)
rz_bin_object_p2v :: proc "c" (object: ^Bin_Object, paddr: u64) -> u64 {
	if !util.precondition(object != nil) {
		return max(u64)
	}
	mapping := rz_bin_object_get_map_at(object, paddr, false)
	return address_in_memory(mapping, paddr) if mapping != nil else max(u64)
}

// Returns a vector of u64 for the caller to free.
@(export)
rz_bin_object_p2v_all :: proc "c" (object: ^Bin_Object, paddr: u64) -> ^util.Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	addresses := util.rz_vector_new(size_of(u64), nil, nil)
	if addresses == nil {
		return nil
	}
	for mapping in elements(object.maps, Bin_Map) {
		if !map_contains(object, mapping, paddr, false) {
			continue
		}
		vaddr := address_in_memory(mapping, paddr)
		if vaddr != max(u64) {
			util.rz_vector_push(addresses, &vaddr)
		}
	}
	return addresses
}

// Returns the offset in the file, or max(u64), of a virtual address which is not
// moved, like those of the maps and the result of rz_bin_object_p2v().
@(export)
rz_bin_object_v2p :: proc "c" (object: ^Bin_Object, vaddr: u64) -> u64 {
	if !util.precondition(object != nil) {
		return max(u64)
	}
	mapping := rz_bin_object_get_map_at(object, rz_bin_object_addr_with_base(object, vaddr), true)
	if mapping == nil {
		return max(u64)
	}
	offset := vaddr - mapping.vaddr
	return mapping.paddr + offset if offset < mapping.psize else max(u64)
}

// Adds a vector of the sections of the plugin as maps. It is for formats which
// map exactly their sections. See also rz_bin_sections_of_maps().
@(export)
rz_bin_maps_of_file_sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil) {
		return nil
	}
	if file.o == nil || file.o.plugin == nil || file.o.plugin.sections == nil {
		return nil
	}
	sections := file.o.plugin.sections(file)
	if sections == nil {
		return nil
	}
	defer util.rz_pvector_free(sections)
	maps := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	if maps == nil {
		return nil
	}
	for section in elements(sections, Bin_Section) {
		mapping := (^Bin_Map)(util.calloc(1, size_of(Bin_Map)))
		if mapping == nil {
			break
		}
		mapping.name = util.rz_str_dup(section.name)
		mapping.paddr = section.paddr
		mapping.psize = section.size
		mapping.vaddr = section.vaddr
		mapping.vsize = section.vsize
		mapping.perm = section.perm
		append_pointer(maps, mapping)
	}
	return maps
}

// Returns a vector of the maps as sections, to which a plugin can add sections
// which are not mapped. See also rz_bin_maps_of_file_sections().
@(export)
rz_bin_sections_of_maps :: proc "c" (maps: ^util.Pointer_Vector) -> ^util.Pointer_Vector {
	if !util.precondition(maps != nil) {
		return nil
	}
	sections := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_section_free)))
	if sections == nil {
		return nil
	}
	for mapping in elements(maps, Bin_Map) {
		section := rz_bin_section_new(mapping.name)
		if section == nil {
			break
		}
		section.paddr = mapping.paddr
		section.size = mapping.psize
		section.vaddr = mapping.vaddr
		section.vsize = mapping.vsize
		section.perm = mapping.perm
		append_pointer(sections, section)
	}
	return sections
}

@(private = "file")
is_data :: proc "contextless" (size: u64, name: cstring, perm: u32) -> bool {
	if size == 0 {
		return false
	}
	if name != nil && util.strstr(name, "data") != nil {
		return true
	}
	switch perm & (io.PERM_R | io.PERM_W | io.PERM_X) {
	case io.PERM_R, io.PERM_R | io.PERM_X, io.PERM_R | io.PERM_W:
		return true
	}
	return false
}

@(export)
rz_bin_section_is_data :: proc "c" (section: ^Bin_Section) -> c.bool {
	if !util.precondition(section != nil) {
		return false
	}
	return is_data(section.size, section.name, section.perm)
}

@(export)
rz_bin_map_is_data :: proc "c" (mapping: ^Bin_Map) -> c.bool {
	if !util.precondition(mapping != nil) {
		return false
	}
	return is_data(mapping.psize, mapping.name, mapping.perm)
}

@(private = "file")
finish_section_map :: proc "c" (element, user: rawptr) {
	util.rz_pvector_fini(&(^Bin_Section_Map)(element).sections)
}

// Whether the segment has the complete section.
@(private = "file")
section_in_segment :: proc "contextless" (section, segment: ^Bin_Section) -> bool {
	if section.vaddr < segment.vaddr {
		return false
	}
	offset := section.vaddr - segment.vaddr
	return offset <= segment.size && section.vsize <= segment.size - offset
}

// Returns a vector of Bin_Section_Map, one for each segment, for the caller to free.
@(export)
rz_bin_object_sections_mapping_list :: proc "c" (object: ^Bin_Object) -> ^util.Vector {
	if !util.precondition(object != nil) {
		return nil
	}
	if object.sections == nil {
		return nil
	}
	mapping := util.rz_vector_new(size_of(Bin_Section_Map), finish_section_map, nil)
	if mapping == nil {
		return nil
	}
	all := elements(object.sections, Bin_Section)
	for segment in all {
		if !segment.is_segment || segment.vaddr == max(u64) {
			continue
		}
		entry := Bin_Section_Map {
			segment = segment,
		}
		util.rz_pvector_init(&entry.sections, nil)
		for section in all {
			if section.is_segment || section.vaddr == max(u64) || util.str_is_empty(section.name) {
				continue
			}
			if section_in_segment(section, segment) {
				append_pointer(&entry.sections, section)
			}
		}
		util.rz_vector_push(mapping, &entry)
	}
	return mapping
}

append_pointer :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, pointer: rawptr) -> bool {
	pointer := pointer
	return util.rz_vector_push(&vector.v, &pointer) != nil
}
