// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
MAX_LISTED_SECTIONS :: 128
// Core files have only segments.
@(private = "file")
CORE_SEGMENT_ALIGN :: 0x1000
// RZ_META_TYPE_DATA of rz_analysis.h.
@(private = "file")
META_TYPE_DATA :: 1

@(private = "file")
permissions :: proc "contextless" (protection: u32) -> u32 {
	result := u32(0)
	if protection & MACH0_PROT_READ != 0 {
		result |= io.PERM_R
	}
	if protection & MACH0_PROT_WRITE != 0 {
		result |= io.PERM_W
	}
	if protection & MACH0_PROT_EXECUTE != 0 {
		result |= io.PERM_X
	}
	return result
}

mach0_segments :: #force_inline proc "contextless" (object: ^Mach0_Object($W)) -> []Mach0_Segment_Command(W) {
	return object.segs[:object.nsegs] if object.segs != nil else nil
}

// The segment which contains the address.
@(private = "file")
find_segment :: proc "contextless" (object: ^Mach0_Object($W), address: u64) -> (index: int, ok: bool) {
	for &segment, i in mach0_segments(object) {
		if address >= u64(segment.vmaddr) && address - u64(segment.vmaddr) < u64(segment.vmsize) {
			return i, true
		}
	}
	return 0, false
}

// Returns the paddr of an address. ok is false if no segment contains it.
mach0_find_paddr :: proc "contextless" (object: ^Mach0_Object($W), address: u64) -> (paddr: u64, ok: bool) {
	index := find_segment(object, address) or_return
	segment := &object.segs[index]
	return u64(segment.fileoff) + (address - u64(segment.vmaddr)), true
}

// Returns the address of a paddr, 0 if no segment contains it.
mach0_find_vaddr :: proc "contextless" (object: ^Mach0_Object($W), paddr: u64) -> u64 {
	for &segment in mach0_segments(object) {
		if paddr >= u64(segment.fileoff) && paddr - u64(segment.fileoff) < u64(segment.filesize) {
			return u64(segment.vmaddr) + (paddr - u64(segment.fileoff))
		}
	}
	return 0
}

@(private = "file")
filtered_name :: proc "contextless" (name: ^[16]u8) -> cstring {
	text := util.rz_str_ndup(raw_data(name[:]), len(name))
	util.rz_str_filter(([^]u8)(text))
	return text
}

// file_offset is where the object starts in the file, which is not 0 in a fat
// file.
mach0_maps_unpatched :: proc "contextless" (
	object: ^Mach0_Object($W),
	file_offset: u64,
) -> ^util.Pointer_Vector {
	maps := util.rz_pvector_new(util.Pointer_Free(rz_bin_map_free))
	if maps == nil {
		return nil
	}
	for &segment in mach0_segments(object) {
		if segment.initprot == 0 {
			continue
		}
		mapping := (^Bin_Map)(util.calloc(1, size_of(Bin_Map)))
		if mapping == nil {
			break
		}
		mapping.psize = u64(segment.vmsize)
		mapping.vaddr = u64(segment.vmaddr)
		mapping.vsize = u64(segment.vmsize)
		mapping.name = filtered_name(&segment.segname)
		mapping.perm = permissions(segment.initprot)
		mapping.paddr = u64(segment.fileoff) + file_offset
		append_pointer(maps, mapping)
	}
	return maps
}

@(private = "file")
is_patched :: proc "contextless" (object: ^Mach0_Object($W), first, last: u64) -> bool {
	for patch in vector_elements(&object.patches, Mach0_Patch) {
		if patch.size == 0 {
			continue
		}
		end, overflow := intrinsics.overflow_add(patch.paddr, u64(patch.size) - 1)
		if patch.paddr <= last && (overflow || end >= first) {
			return true
		}
	}
	return false
}

// Like mach0_maps_unpatched(), but the maps with relocations use the virtual
// file with the patched data. Adds the map of the targets of the relocations.
mach0_maps :: proc "contextless" (object: ^Mach0_Object($W), file_offset: u64) -> ^util.Pointer_Vector {
	maps := mach0_maps_unpatched(object, file_offset)
	if maps == nil {
		return nil
	}
	if mach0_needs_patched_vfile(object) {
		for mapping in elements(maps, Bin_Map) {
			if mapping.psize == 0 {
				continue
			}
			first := mapping.paddr - file_offset
			last, overflow := intrinsics.overflow_add(first, mapping.psize - 1)
			if !is_patched(object, first, max(u64) if overflow else last) {
				continue
			}
			mapping.vfile_name = util.rz_str_dup(MACH0_VFILE_NAME_PATCHED)
			mapping.paddr = first
		}
	}
	rz_bin_relocs_patch_maps(
		maps,
		nil,
		file_offset,
		mach0_reloc_targets_map_base(object),
		mach0_reloc_targets_vfile_size(object),
		MACH0_VFILE_NAME_PATCHED,
		MACH0_VFILE_NAME_RELOC_TARGETS,
	)
	return maps
}

@(private = "file")
has_string_data :: proc "contextless" (name: cstring) -> bool {
	return(
		util.strstr(name, "_cstring") != nil ||
		util.strstr(name, "_objc_methname") != nil ||
		util.strstr(name, "_objc_classname") != nil ||
		util.strstr(name, "_objc_methtype") != nil \
	)
}

@(private = "file")
new_section :: proc "contextless" (
	object: ^Mach0_Object($W),
	section: ^Mach0_Section_Header(W),
	index: int,
	file_offset: u64,
) -> ^Bin_Section {
	result := (^Bin_Section)(util.calloc(1, size_of(Bin_Section)))
	if result == nil {
		return nil
	}
	result.vaddr = u64(section.addr)
	result.vsize = u64(section.size)
	result.align = 1 << (section.align & 63)
	result.size = u64(section.size) if section.flags != u32(Mach0_Section_Type.Zerofill) else 0
	result.type = u64(section.flags & MACH0_SECTION_TYPE)
	result.flags = u64(section.flags & MACH0_SECTION_ATTRIBUTES)
	// Sections without data in the file have the offset 0.
	result.paddr = u64(section.offset) + file_offset if section.offset != 0 else 0
	segment_index, has_segment := find_segment(object, result.vaddr)
	segment := &object.segs[segment_index]
	if has_segment {
		result.perm = permissions(segment.initprot)
	}
	name: [len(section.sectname) + 1]u8
	util.snprintf(raw_data(name[:]), len(name), "%.16s", cstring(raw_data(section.sectname[:])))
	name_text := cstring(raw_data(name[:]))
	result.name = util.rz_str_newf(
		"%zu.%.16s.%s",
		index,
		cstring(raw_data(segment.segname[:])),
		name_text,
	)
	result.is_data = result.name != nil && has_string_data(result.name)
	if util.strstr(name_text, "interpos") != nil || util.strstr(name_text, "__mod_") != nil {
		result.layout = {
			type         = META_TYPE_DATA,
			element_size = size_of(W),
			count        = uint(result.vsize / size_of(W)),
		}
	}
	return result
}

// The segments and then the sections. The object owns the elements.
mach0_get_segments :: proc "contextless" (
	object: ^Mach0_Object($W),
	file_offset: u64,
) -> ^util.Pointer_Vector {
	if object.sections_cache == nil {
		result := util.rz_pvector_new(util.Pointer_Free(rz_bin_section_free))
		if result == nil {
			return nil
		}
		for &segment in mach0_segments(object) {
			if segment.initprot == 0 {
				continue
			}
			entry := rz_bin_section_new(nil)
			if entry == nil {
				break
			}
			entry.vaddr = u64(segment.vmaddr)
			entry.vsize = u64(segment.vmsize)
			entry.size = u64(segment.vmsize)
			entry.paddr = u64(segment.fileoff) + file_offset
			entry.name = filtered_name(&segment.segname)
			entry.is_segment = true
			entry.perm = permissions(segment.initprot)
			append_pointer(result, entry)
		}
		for &section, i in object.sects[:clamp(object.nsects, 0, MAX_LISTED_SECTIONS)] {
			entry := new_section(object, &section, i, file_offset)
			if entry == nil {
				break
			}
			append_pointer(result, entry)
		}
		object.sections_cache = result
	}
	return (^util.Pointer_Vector)(util.rz_vector_clone(&object.sections_cache.v))
}

mach0_section_type_to_string :: proc "contextless" (type: u64) -> cstring {
	if type <= u64(max(u8)) {
		#partial switch Mach0_Section_Type(type) {
		case .Regular:
			return util.rz_str_dup("REGULAR")
		case .Zerofill:
			return util.rz_str_dup("ZEROFILL")
		case .Cstring_Literals:
			return util.rz_str_dup("CSTRING_LITERALS")
		case .Literals_4_Byte:
			return util.rz_str_dup("4BYTE_LITERALS")
		case .Literal_Pointers:
			return util.rz_str_dup("LITERAL_POINTERS")
		case .Non_Lazy_Symbol_Pointers:
			return util.rz_str_dup("NON_LAZY_SYMBOL_POINTERS")
		case .Lazy_Symbol_Pointers:
			return util.rz_str_dup("LAZY_SYMBOL_POINTERS")
		case .Symbol_Stubs:
			return util.rz_str_dup("SYMBOL_STUBS")
		case .Mod_Init_Func_Pointers:
			return util.rz_str_dup("MOD_INIT_FUNC_POINTERS")
		case .Mod_Term_Func_Pointers:
			return util.rz_str_dup("MOD_TERM_FUNC_POINTERS")
		case .Coalesced:
			return util.rz_str_dup("COALESCED")
		case .Gb_Zerofill:
			return util.rz_str_dup("GB_ZEROFILL")
		}
	}
	return util.rz_str_newf("0x%llx", type)
}

@(private = "file")
Attribute :: struct {
	flag: u64,
	name: cstring,
}

@(rodata, private = "file")
attributes := [?]Attribute {
	{MACH0_SECTION_PURE_INSTRUCTIONS, "PURE_INSTRUCTIONS"},
	{MACH0_SECTION_NO_TOC, "NO_TOC"},
	{MACH0_SECTION_SOME_INSTRUCTIONS, "SOME_INSTRUCTIONS"},
	{MACH0_SECTION_EXT_RELOC, "EXT_RELOC"},
	{MACH0_SECTION_SELF_MODIFYING_CODE, "SELF_MODIFYING_CODE"},
	{MACH0_SECTION_DEBUG, "DEBUG"},
	{MACH0_SECTION_LIVE_SUPPORT, "LIVE_SUPPORT"},
	{MACH0_SECTION_STRIP_STATIC_SYMS, "STRIP_STATIC_SYMS"},
	{MACH0_SECTION_NO_DEAD_STRIP, "NO_DEAD_STRIP"},
}

// The names in the list are constants.
mach0_section_flags_to_list :: proc "contextless" (flags: u64) -> ^util.List {
	list := util.rz_list_new()
	for attribute in attributes {
		if flags & attribute.flag != 0 {
			util.rz_list_append(list, rawptr(attribute.name))
		}
	}
	return list
}

// Hot path, the Objective-C parser calls this for each class. The array ends
// with an element that has last set. Files without sections have an element for
// each segment.
mach0_get_sections :: proc "contextless" (object: ^Mach0_Object($W)) -> [^]Mach0_Section {
	segments := mach0_segments(object)
	if object.nsects < 1 && len(segments) > 0 {
		sections := ([^]Mach0_Section)(util.calloc(uint(len(segments) + 1), size_of(Mach0_Section)))
		if sections == nil {
			return nil
		}
		for &segment, i in segments {
			section := &sections[i]
			section.addr = u64(segment.vmaddr)
			section.offset = u64(segment.fileoff)
			section.size = u64(segment.vmsize)
			section.vsize = u64(segment.vmsize)
			section.align = CORE_SEGMENT_ALIGN
			section.flags = segment.flags
			section.perm = c.int(permissions(segment.initprot))
		}
		sections[len(segments)].last = 1
		return sections
	}
	if object.sects == nil || object.nsects < 1 {
		return nil
	}
	count := min(int(object.nsects), MAX_LISTED_SECTIONS)
	sections := ([^]Mach0_Section)(util.calloc(uint(count + 1), size_of(Mach0_Section)))
	if sections == nil {
		return nil
	}
	for &header, i in object.sects[:count] {
		section := &sections[i]
		section.offset = u64(header.offset)
		section.addr = u64(header.addr)
		section.size = u64(header.size) if header.flags != u32(Mach0_Section_Type.Zerofill) else 0
		section.vsize = u64(header.size)
		section.align = header.align
		section.flags = header.flags
		index, ok := find_segment(object, section.addr)
		if ok {
			section.perm = c.int(permissions(segments[index].initprot))
		}
		name: [len(header.sectname) * 4 + 1]u8
		util.snprintf(raw_data(name[:]), len(name), "%.16s", cstring(raw_data(header.sectname[:])))
		util.rz_str_filter(raw_data(name[:]))
		util.snprintf(
			raw_data(section.name[:]),
			len(section.name),
			"%d.%.16s.%s",
			c.int(i),
			cstring(raw_data(header.segname[:])),
			cstring(raw_data(name[:])),
		)
	}
	sections[count].last = 1
	return sections
}
