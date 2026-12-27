// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds values in memory which are addresses.
package rz_core

import "base:intrinsics"
import "core:c"
import "core:mem"
import arch "rz:arch/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Bytes which are searched at once.
@(private = "file")
VALUE_WINDOW_SIZE :: 4096

// Larger regions are not searched for pointers into them.
@(private = "file")
MAX_REGION_SIZE :: 0x7ffffff

// Mirrors inRangeCb.
Value_Callback :: proc "c" (core: ^Core, from, to: u64, value_size: c.int, user: rawptr)

@(private = "file")
Value_Search :: struct {
	core:                ^Core,
	low, high:           u64,
	value_size:          int,
	alignment:           u64,
	// Whether to also look at the bytes in functions, or in the ranges of functions
	in_functions:        bool,
	in_function_ranges:  bool,
	finds_strings:       bool,
	is_big_endian:       bool,
	// Whether the lowest bit of an address can stand for Thumb
	has_thumb_addresses: bool,
	callback:            Value_Callback,
	user:                rawptr,
	hits:                c.int,
}

@(private = "file")
is_aligned :: proc "contextless" (addr, alignment: u64) -> bool {
	return alignment > 0 && addr % alignment == 0
}

// Whether the address is mapped to a file with bytes.
@(private = "file")
has_mapped_file :: proc "contextless" (reader: ^io.Io, addr: u64) -> bool {
	mapping := io.rz_io_map_get(reader, addr)
	if mapping == nil {
		return false
	}
	size := i64(io.rz_io_fd_size(reader, mapping.fd))
	if size > 0 && mapping.delta > u64(size) {
		return false
	}
	descriptor := io.rz_io_desc_get(reader, mapping.fd)
	return descriptor != nil && !has_prefix(descriptor.name, "null://")
}

// Marks a string to which an instruction refers. Without its address, it is the one which ESIL
// runs.
@(export)
rz_core_add_string_ref :: proc "c" (core: ^Core, xref_from, xref_to: u64) {
	if xref_to == max(u64) || xref_to == 0 {
		return
	}
	from := xref_from
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil != nil && (from == 0 || from == max(u64)) {
		from = esil.address
	}
	text: cstring
	length: c.size_t
	encoding: util.String_Encoding
	if !rz_core_get_string_at(core, xref_to, &text, &length, &encoding, true) {
		return
	}
	arch.rz_analysis_xrefs_set(core.analysis, from, xref_to, .Data)
	arch.rz_meta_set_with_subtype(
		core.analysis,
		.String,
		c.int(encoding),
		xref_to,
		u64(length),
		text,
	)
	if text != nil {
		rz_core_bin_set_string_flag(core, text, xref_to, u32(length))
		util.free(rawptr(text))
	}
}

@(private = "file")
is_ignored_position :: proc "contextless" (search: ^Value_Search, addr: u64) -> bool {
	if search.in_functions {
		return false
	}
	analysis := search.core.analysis
	if search.in_function_ranges {
		return arch.rz_analysis_get_fcn_in_bounds(analysis, addr, arch.FCN_TYPE_NULL) != nil
	}
	return arch.rz_analysis_get_fcn_in(analysis, addr, arch.FCN_TYPE_NULL) != nil
}

@(private = "file")
report_value :: proc "contextless" (search: ^Value_Search, addr, value: u64) {
	is_thumb := search.has_thumb_addresses && value & 1 != 0
	if value == 0 || (!is_aligned(value, search.alignment) && !is_thumb) {
		return
	}
	search.callback(search.core, addr, value, c.int(search.value_size), search.user)
	if search.finds_strings {
		rz_core_add_string_ref(search.core, addr, value)
	}
	search.hits += 1
}

// Returns false if the search was interrupted.
@(private = "file")
search_window :: proc "contextless" (search: ^Value_Search, base: u64, window: []u8) -> bool {
	core := search.core
	op := arch.rz_analysis_op_new()
	defer arch.rz_analysis_op_free(op)
	for i := 0; i + search.value_size <= len(window); i += 1 {
		if util.rz_interrupt_is_breaked(core.intr) {
			return false
		}
		addr := base + u64(i)
		if !is_aligned(addr, search.alignment) {
			continue
		}
		bytes := window[i:][:search.value_size]
		value := read_word(bytes, search.is_big_endian)
		is_match := value >= search.low && value <= search.high && !is_ignored_position(search, addr)
		if is_match {
			report_value(search, addr, value)
		} else if op != nil && search.callback == add_value_pointer {
			// Skips code
			arch.rz_analysis_op_init(op)
			length := arch.rz_analysis_op(
				core.analysis,
				op,
				addr,
				raw_data(bytes),
				u64(len(bytes)),
				arch.OP_MASK_BASIC,
			)
			if length > 0 {
				i += int(length) - 1
			}
			arch.rz_analysis_op_fini(op)
		}
	}
	return true
}

// Whether the window starts with four bytes 0x00 or 0xff, as unmapped memory does.
@(private = "file")
looks_unmapped :: proc "contextless" (window: ^[VALUE_WINDOW_SIZE]u8) -> bool {
	start := intrinsics.unaligned_load((^u32)(window))
	return start == 0 || start == max(u32)
}

@(private = "file")
search_values :: proc "contextless" (search: ^Value_Search, first, to: u64) -> c.int {
	reader := search.core.io
	if !io.rz_io_is_valid_offset(reader, first, 0) {
		return -1
	}
	buffer: [VALUE_WINDOW_SIZE]u8 = ---
	from := first
	for from < to {
		size := min(to - from, len(buffer))
		mem.set(&buffer[0], 0xff, len(buffer))
		if util.rz_interrupt_is_breaked(search.core.intr) {
			break
		}
		is_read := io.rz_io_read_at_mapped(reader, from, &buffer[0], c.size_t(size))
		if (!is_read || looks_unmapped(&buffer)) && !has_mapped_file(reader, from) {
			next := io.rz_io_map_next_address(reader, from)
			from = next if next != max(u64) else from + len(buffer)
			continue
		}
		if size < u64(search.value_size) {
			break
		}
		if !search_window(search, from, buffer[:size]) || size == to - from {
			break
		}
		from += size - u64(search.value_size) + 1
	}
	return search.hits
}

@(private = "file")
fail_value_search :: proc "contextless" (message: cstring) -> c.int {
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: %s\n", message)
	return -1
}

// Calls cb for each aligned value of vsize bytes between vmin and vmax. Returns the number of
// them, or -1.
@(export)
rz_core_search_value_in_range :: proc "c" (
	core: ^Core,
	search_itv: util.Address_Interval,
	vmin, vmax: u64,
	vsize: c.int,
	cb: Value_Callback,
	cb_user: rawptr,
) -> c.int {
	from, to := search_itv.addr, search_itv.addr + search_itv.size
	if from >= to {
		return fail_value_search("`from` must be lower than `to`")
	}
	if vmin >= vmax {
		return fail_value_search("`vmin` must be lower than `vmax`")
	}
	if to == max(u64) {
		return fail_value_search("invalid destination boundary")
	}
	switch vsize {
	case 1, 2, 4, 8:
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: unknown vsize %d (supported only 1,2,4,8)\n",
			vsize,
		)
		return -1
	}
	alignment := core.search.alignment
	search := Value_Search {
		core                = core,
		low                 = vmin,
		high                = vmax,
		value_size          = int(vsize),
		alignment           = u64(max(alignment, 0)),
		in_functions        = bool(config.rz_config_get_b(core.config, "analysis.vinfun")),
		in_function_ranges  = bool(config.rz_config_get_b(core.config, "analysis.vinfunrange")),
		finds_strings       = bool(config.rz_config_get_b(core.config, "analysis.strings")),
		is_big_endian       = bool(config.rz_config_get_b(core.config, "cfg.bigendian")),
		has_thumb_addresses = alignment > 1 &&
			bool(arch.rz_analysis_plugin_is_arch(core.analysis, "arm")) &&
			arch.rz_analysis_get_bits(core.analysis) != 64,
		callback            = cb,
		user                = cb_user,
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	return search_values(&search, from, to)
}

// Marks a value as a pointer unless it seems to be there by accident.
@(private = "file")
add_value_pointer :: proc "c" (core: ^Core, from, to: u64, value_size: c.int, _: rawptr) {
	analysis := core.analysis
	text_alignment := arch.rz_analysis_archinfo(analysis, .Text_Align)
	alignment := text_alignment
	if alignment < 1 {
		alignment = c.int(config.rz_config_get_i(core.config, "search.align"))
	}
	is_plausible :=
		text_alignment >= 0 &&
		is_aligned(from, u64(alignment)) &&
		is_aligned(to, u64(alignment))
	if !is_plausible {
		if !has_thumb_code(core) || (from | to) & 1 == 0 {
			return
		}
		when LOG_DEBUG_MESSAGES {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"Warning: aav: false positive in 0x%08llx\n",
				from,
			)
		}
	}
	if !config.rz_config_get_b(core.config, "analysis.vinfun") &&
	   arch.rz_analysis_get_fcn_in(analysis, from, arch.FCN_TYPE_ANY) != nil {
		return
	}
	arch.rz_analysis_xrefs_set(analysis, from, to, .Null)
	arch.rz_meta_set(analysis, .Data, from, u64(value_size), nil)
	if name := util.rz_str_newf("aav.0x%08llx", to); name != nil {
		flag.rz_flag_set_if_free(core.flags, name, to, u32(value_size))
		util.free(rawptr(name))
	}
}

@(private = "file")
find_pointers_in_process :: proc "contextless" (core: ^Core, value_size: c.int) {
	from := config.rz_config_get_i(core.config, "analysis.from")
	to := config.rz_config_get_i(core.config, "analysis.to")
	maps := all_debug_maps(core, {from, to - from})
	if maps == nil {
		return
	}
	defer util.rz_list_free(maps)
	for node := maps.head; node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		interval := (^io.Map)(node.val).interval
		end := interval.addr + interval.size
		rz_core_notify_done(core, "from 0x%llx to 0x%llx (aav)", interval.addr, end)
		rz_core_search_value_in_range(
			core,
			interval,
			interval.addr,
			end,
			value_size,
			add_value_pointer,
			nil,
		)
	}
}

// Finds the pointers from all regions to one of them.
@(private = "file")
find_pointers_to_region :: proc "contextless" (
	core: ^Core,
	regions: ^util.List,
	from, to: u64,
	value_size: c.int,
) {
	for node := regions.head; node != nil; node = node.next {
		interval := (^io.Map)(node.val).interval
		end := interval.addr + interval.size
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		if end - interval.addr > u64(max(u32)) {
			rz_core_notify_done(core, "Skipping huge range")
			continue
		}
		rz_core_notify_done(
			core,
			"0x%08llx-0x%08llx in 0x%llx-0x%llx (aav)",
			from,
			to,
			interval.addr,
			end,
		)
		rz_core_search_value_in_range(core, interval, from, to, value_size, add_value_pointer, nil)
	}
}

@(private = "file")
find_pointers_in_file :: proc "contextless" (core: ^Core, value_size: c.int) {
	regions := rz_core_get_boundaries_select(core, "analysis.from", "analysis.to", "analysis.in")
	if regions == nil {
		return
	}
	defer util.rz_list_free(regions)
	for node := regions.head; node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		interval := (^io.Map)(node.val).interval
		from, to := interval.addr, interval.addr + interval.size
		if to - from > MAX_REGION_SIZE {
			rz_core_notify_done(
				core,
				"Skipping large region (from 0x%08llx to 0x%08llx)",
				from,
				to,
			)
			continue
		}
		rz_core_notify_done(core, "Value from 0x%08llx to 0x%08llx (aav)", from, to)
		find_pointers_to_region(core, regions, from, to, value_size)
	}
}

// Marks the values which point to the regions with code.
@(export)
rz_core_analysis_value_pointers :: proc "c" (core: ^Core, _: Output_Mode) {
	settings := core.config
	old_alignment := config.rz_config_get_i(settings, "search.align")
	old_region := util.rz_str_dup(config.rz_config_get(settings, "analysis.in"))
	text_alignment := arch.rz_analysis_archinfo(core.analysis, .Text_Align)
	config.rz_config_set_i(settings, "search.align", u64(max(text_alignment, 1)))
	config.rz_config_set(settings, "analysis.in", "io.maps.x")
	rz_core_notify_done(core, "Finding xrefs in noncode section with analysis.in=io.maps")
	// The addresses of MIPS code are not in one value
	architecture := config.rz_config_get(settings, "asm.arch")
	if architecture == nil || architecture != "mips" {
		value_size: c.int = 8 if arch.rz_asm_get_bits(core.rasm) == 64 else 4
		rz_core_notify_done(core, "Analyze value pointers (aav)")
		util.rz_interrupt_break_push(core.intr, nil, nil)
		if config.rz_config_get_b(settings, "cfg.debug") {
			find_pointers_in_process(core, value_size)
		} else {
			find_pointers_in_file(core, value_size)
		}
		util.rz_interrupt_break_pop(core.intr)
	}
	config.rz_config_set(settings, "analysis.in", old_region)
	util.free(rawptr(old_region))
	config.rz_config_set_i(settings, "search.align", max(old_alignment, 1))
}
