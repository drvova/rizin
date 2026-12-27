// SPDX-FileCopyrightText: 2024 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The address ranges to search, analyze or show. All procedures return a list of io.Map
// which were allocated only for it. A requested interval with the address max(u64) and
// the size 0 stands for everything.

// Mirrors rz_itv_contain(). An interval can end at the end of the address space.
@(private)
interval_contains :: proc "contextless" (interval: util.Address_Interval, address: u64) -> bool {
	end := interval.addr + interval.size
	return interval.addr <= address && (end == 0 || address < end)
}

// Mirrors rz_itv_overlap().
@(private)
interval_overlaps :: proc "contextless" (a, b: util.Address_Interval) -> bool {
	a_end, b_end := a.addr + a.size, b.addr + b.size
	return (a_end == 0 || b.addr < a_end) && (b_end == 0 || a.addr < b_end)
}

// Mirrors rz_itv_intersect().
@(private)
interval_intersect :: proc "contextless" (a, b: util.Address_Interval) -> util.Address_Interval {
	start := max(a.addr, b.addr)
	last := min(a.addr + a.size - 1, b.addr + b.size - 1)
	return {start, last + 1 - start}
}

// Mirrors rz_analysis_block_contains().
@(private)
block_contains :: proc "contextless" (block: ^arch.Analysis_Block, address: u64) -> bool {
	return block.addr <= address && address < block.addr + block.size
}

@(private = "file")
boundaries_new :: proc "contextless" () -> ^util.List {
	return util.rz_list_newf(util.free)
}

// Appends the requested part of the boundaries. Returns false if there is no memory.
@(private = "file")
add_boundaries :: proc "contextless" (
	core: ^Core,
	list: ^util.List,
	boundaries, requested: util.Address_Interval,
	perm: c.int,
) -> bool {
	interval: util.Address_Interval
	if requested.addr == max(u64) && requested.size == 0 {
		interval = boundaries
	} else if interval_overlaps(boundaries, requested) {
		interval = interval_intersect(boundaries, requested)
	}
	if interval.size == 0 {
		return true
	}
	mapping := (^io.Map)(util.calloc(1, size_of(io.Map)))
	if mapping == nil || util.rz_list_append(list, mapping) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: failed to allocate and append RzIOMap boundaries.\n",
		)
		util.free(mapping)
		return false
	}
	mapping.interval = interval
	mapping.perm = perm
	if core.io != nil && core.io.descriptor != nil {
		mapping.fd = io.rz_io_fd_get_current(core.io)
	}
	return true
}

@(private = "file")
single_boundaries :: proc "contextless" (
	core: ^Core,
	boundaries, requested: util.Address_Interval,
	perm: c.int,
) -> ^util.List {
	if boundaries.size == max(u64) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: invalid boundaries (size is UT64_MAX).\n",
		)
		return nil
	}
	list := boundaries_new()
	if !add_boundaries(core, list, boundaries, requested, perm) {
		util.rz_list_free(list)
		return nil
	}
	return list
}

@(export)
rz_core_get_boundaries_raw :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	if !util.precondition(core != nil && core.io != nil) {
		return nil
	}
	return io.rz_io_get_boundaries_raw(core.io, interval)
}

@(export)
rz_core_get_boundaries_block :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	return single_boundaries(core, {core.offset, u64(core.blocksize)}, interval, io.PERM_RWX)
}

@(private = "file")
current_function :: proc "contextless" (core: ^Core) -> ^arch.Analysis_Function {
	return arch.rz_analysis_get_fcn_in(
		core.analysis,
		core.offset,
		arch.FCN_TYPE_FCN | arch.FCN_TYPE_SYM,
	)
}

@(export)
rz_core_get_boundaries_current_function :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	function := current_function(core)
	if function == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: invalid function boundaries, not found at 0x%llx\n",
			core.offset,
		)
		return nil
	}
	boundaries := util.Address_Interval {
		addr = arch.rz_analysis_function_min_addr(function),
		size = arch.rz_analysis_function_linear_size(function),
	}
	return single_boundaries(core, boundaries, interval, io.PERM_RX)
}

@(export)
rz_core_get_boundaries_current_function_bb :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	function := current_function(core)
	if function == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: invalid basic block boundaries, function not found at 0x%llx\n",
			core.offset,
		)
		return nil
	}
	for item in util.pointers(function.bbs) {
		block := (^arch.Analysis_Block)(item)
		if block_contains(block, core.offset) {
			return single_boundaries(core, {block.addr, block.size}, interval, io.PERM_RX)
		}
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"core: invalid basic block boundaries, bb not found at 0x%llx\n",
		core.offset,
	)
	return nil
}

@(export)
rz_core_get_boundaries_current_io_map :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	mapping := io.rz_io_map_get(core.io, core.offset)
	if mapping == nil {
		return boundaries_new()
	}
	return single_boundaries(core, mapping.interval, interval, mapping.perm)
}

// Sections and segments are the same type, at their virtual or physical addresses.
@(private = "file")
section_interval :: proc "contextless" (
	section: ^binary.Bin_Section,
	is_virtual: bool,
) -> util.Address_Interval {
	return {section.vaddr, section.vsize} if is_virtual else {section.paddr, section.size}
}

@(export)
rz_core_get_boundaries_current_bin_section :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	return current_section_boundaries(core, interval, binary.rz_bin_get_section_at)
}

@(export)
rz_core_get_boundaries_current_bin_segment :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	return current_section_boundaries(core, interval, binary.rz_bin_get_segment_at)
}

@(private = "file")
current_section_boundaries :: proc "contextless" (
	core: ^Core,
	requested: util.Address_Interval,
	section_at: proc "c" (^binary.Bin_Object, u64, c.bool) -> ^binary.Bin_Section,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	is_virtual := config.rz_config_get_b(core.config, "io.va")
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return boundaries_new()
	}
	section := section_at(object, core.offset, is_virtual)
	if section == nil {
		return boundaries_new()
	}
	return single_boundaries(
		core,
		section_interval(section, is_virtual),
		requested,
		c.int(section.perm),
	)
}

@(export)
rz_core_get_boundaries_io_maps :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
	perms, perms_mask: c.int,
) -> ^util.List {
	if !util.precondition(core != nil && core.io != nil) {
		return nil
	}
	return io.rz_io_get_boundaries_io_maps(core.io, interval, perms, perms_mask)
}

@(export)
rz_core_get_boundaries_io_skyline :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
	perms, perms_mask: c.int,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	return io.rz_io_get_boundaries_io_skyline(core.io, interval, perms, perms_mask)
}

@(private = "file")
section_boundaries :: proc "contextless" (
	core: ^Core,
	requested: util.Address_Interval,
	perms, perms_mask: c.int,
	sections_of: proc "c" (^binary.Bin_Object) -> ^util.Pointer_Vector,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	is_virtual := config.rz_config_get_b(core.config, "io.va")
	list := boundaries_new()
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return list
	}
	sections := sections_of(object)
	defer util.rz_pvector_free(sections)
	for item in util.pointers(sections) {
		section := (^binary.Bin_Section)(item)
		if c.int(section.perm) & perms_mask != perms {
			continue
		}
		boundaries := section_interval(section, is_virtual)
		if !add_boundaries(core, list, boundaries, requested, c.int(section.perm)) {
			util.rz_list_free(list)
			return nil
		}
	}
	return list
}

@(export)
rz_core_get_boundaries_bin_segments :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
	perms, perms_mask: c.int,
) -> ^util.List {
	return section_boundaries(
		core,
		interval,
		perms,
		perms_mask,
		binary.rz_bin_object_get_segments,
	)
}

@(export)
rz_core_get_boundaries_bin_sections :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
	perms, perms_mask: c.int,
) -> ^util.List {
	return section_boundaries(
		core,
		interval,
		perms,
		perms_mask,
		binary.rz_bin_object_get_sections,
	)
}

// The executable sections, or the executable maps if there are none.
@(export)
rz_core_get_boundaries_code_only :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	list := rz_core_get_boundaries_bin_sections(core, interval, io.PERM_X, io.PERM_X)
	if list == nil || list.head != nil {
		return list
	}
	for item in util.pointers(io.rz_io_maps(core.io)) {
		mapping := (^io.Map)(item)
		if mapping.perm & io.PERM_X == 0 {
			continue
		}
		if !add_boundaries(core, list, mapping.interval, interval, mapping.perm) {
			util.rz_list_free(list)
			return nil
		}
	}
	return list
}

@(private = "file")
Debug_Map_Kind :: enum {
	// Of the given permissions
	Maps,
	Current,
	Heap,
	Stack,
	Program,
}

@(private = "file")
is_wanted_map :: proc "contextless" (
	core: ^Core,
	mapping: ^debug.Debug_Map,
	kind: Debug_Map_Kind,
	perms, perms_mask: c.int,
) -> bool {
	switch kind {
	case .Maps, .Current:
		if mapping.perm & perms_mask != perms {
			return false
		}
		interval := util.Address_Interval{mapping.addr, mapping.addr_end - mapping.addr}
		return kind == .Maps || interval_contains(interval, core.offset)
	case .Heap:
		return libc.strstr(mapping.name, "heap") != nil && mapping.perm & io.PERM_W != 0
	case .Stack:
		return libc.strstr(mapping.name, "stack") != nil
	case .Program:
		return mapping.perm & io.PERM_X != 0
	}
	return false
}

@(private = "file")
debug_boundaries :: proc "c" (
	core: ^Core,
	requested: util.Address_Interval,
	kind: Debug_Map_Kind,
	perms: c.int = 0,
	perms_mask: c.int = 0,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	if core.bin.is_debugger == 0 {
		subject: cstring
		switch kind {
		case .Maps, .Current:
			subject = "maps"
		case .Heap:
			subject = "heap"
		case .Stack:
			subject = "stack"
		case .Program:
			subject = "program"
		}
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: no debugger connected for debug %s boundaries.\n",
			subject,
		)
		return nil
	}
	debug.rz_debug_map_sync(core.dbg)
	list := boundaries_new()
	maps := core.dbg.maps
	for node := maps.head if maps != nil else nil; node != nil; node = node.next {
		mapping := (^debug.Debug_Map)(node.val)
		if !is_wanted_map(core, mapping, kind, perms, perms_mask) {
			continue
		}
		boundaries := util.Address_Interval{mapping.addr, mapping.addr_end - mapping.addr}
		if !add_boundaries(core, list, boundaries, requested, mapping.perm) {
			util.rz_list_free(list)
			return nil
		}
	}
	return list
}

@(export)
rz_core_get_boundaries_debug_maps :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
	perms, perms_mask: c.int,
	current: c.bool,
) -> ^util.List {
	return debug_boundaries(core, interval, .Current if current else .Maps, perms, perms_mask)
}

@(export)
rz_core_get_boundaries_debug_heap :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	return debug_boundaries(core, interval, .Heap)
}

@(export)
rz_core_get_boundaries_debug_stack :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	return debug_boundaries(core, interval, .Stack)
}

@(export)
rz_core_get_boundaries_debug_program :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
) -> ^util.List {
	return debug_boundaries(core, interval, .Program)
}

@(private = "file")
Region_Boundaries :: proc "c" (core: ^Core, interval: util.Address_Interval) -> ^util.List

@(private = "file")
Region :: struct {
	name:       cstring,
	boundaries: Region_Boundaries,
}

@(rodata, private = "file")
regions := [?]Region {
	{"raw", rz_core_get_boundaries_raw},
	{"file", rz_core_get_boundaries_raw},
	{"block", rz_core_get_boundaries_block},
	{"dbg.map", current_debug_map},
	{"io.map", rz_core_get_boundaries_current_io_map},
	{"range", all_io_maps},
	{"io.maps", all_io_maps},
	{"io.sky", all_io_skyline},
	{"code", rz_core_get_boundaries_code_only},
	{"bin.segment", rz_core_get_boundaries_current_bin_segment},
	{"bin.section", rz_core_get_boundaries_current_bin_section},
	{"bin.segments", all_bin_segments},
	{"bin.sections", all_bin_sections},
	{"analysis.fcn", rz_core_get_boundaries_current_function},
	{"analysis.bb", rz_core_get_boundaries_current_function_bb},
	{"dbg.maps", all_debug_maps},
	{"dbg.heap", rz_core_get_boundaries_debug_heap},
	{"dbg.stack", rz_core_get_boundaries_debug_stack},
	{"dbg.program", rz_core_get_boundaries_debug_program},
}

@(private = "file")
current_debug_map :: proc "c" (core: ^Core, interval: util.Address_Interval) -> ^util.List {
	return rz_core_get_boundaries_debug_maps(core, interval, 0, 0, true)
}

@(private)
all_debug_maps :: proc "c" (core: ^Core, interval: util.Address_Interval) -> ^util.List {
	return rz_core_get_boundaries_debug_maps(core, interval, 0, 0, false)
}

@(private = "file")
all_io_maps :: proc "c" (core: ^Core, interval: util.Address_Interval) -> ^util.List {
	return rz_core_get_boundaries_io_maps(core, interval, 0, 0)
}

@(private = "file")
all_io_skyline :: proc "c" (core: ^Core, interval: util.Address_Interval) -> ^util.List {
	return rz_core_get_boundaries_io_skyline(core, interval, 0, 0)
}

@(private = "file")
all_bin_segments :: proc "c" (core: ^Core, interval: util.Address_Interval) -> ^util.List {
	return rz_core_get_boundaries_bin_segments(core, interval, 0, 0)
}

@(private = "file")
all_bin_sections :: proc "c" (core: ^Core, interval: util.Address_Interval) -> ^util.List {
	return rz_core_get_boundaries_bin_sections(core, interval, 0, 0)
}

// Regions whose name ends with permissions, like "io.maps.rx".
@(private = "file")
Permission_Region :: struct {
	prefix:     cstring,
	boundaries: proc "c" (^Core, util.Address_Interval, c.int, c.int) -> ^util.List,
}

@(rodata, private = "file")
permission_regions := [?]Permission_Region {
	{"dbg.maps.", debug_maps_with_permissions},
	{"io.sky.", rz_core_get_boundaries_io_skyline},
	{"io.maps.", rz_core_get_boundaries_io_maps},
	{"bin.segments.", rz_core_get_boundaries_bin_segments},
	{"bin.sections.", rz_core_get_boundaries_bin_sections},
}

@(private = "file")
debug_maps_with_permissions :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
	perms, perms_mask: c.int,
) -> ^util.List {
	return rz_core_get_boundaries_debug_maps(core, interval, perms, perms_mask, false)
}

@(export)
rz_core_get_boundaries :: proc "c" (
	core: ^Core,
	interval: util.Address_Interval,
	region: cstring,
) -> ^util.List {
	if !util.precondition(core != nil) {
		return nil
	}
	for &candidate in regions {
		if region == candidate.name {
			return candidate.boundaries(core, interval)
		}
	}
	for &candidate in permission_regions {
		if util.rz_str_startswith(region, candidate.prefix) {
			perms := util.rz_str_rwx(cstring(([^]u8)(region)[len(candidate.prefix):]))
			return candidate.boundaries(core, interval, perms, perms)
		}
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"core: Invalid mode '%s' for [0x%llx, 0x%llx]\n",
		region,
		interval.addr,
		interval.size,
	)
	return nil
}

@(export)
rz_core_get_boundaries_select :: proc "c" (
	core: ^Core,
	from_key, to_key, in_key: cstring,
) -> ^util.List {
	if !util.precondition(core != nil && from_key != nil && to_key != nil && in_key != nil) {
		return nil
	}
	from := config.rz_config_get_i(core.config, from_key)
	to := config.rz_config_get_i(core.config, to_key)
	return rz_core_get_boundaries(core, {from, to - from}, config.rz_config_get(core.config, in_key))
}
