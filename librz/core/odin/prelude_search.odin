// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds functions by the instructions with which they usually start.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
MAX_DELAY_SLOTS :: 8

// Whether the address is in the delay slots of an instruction before it, where no function can
// start. Only for architectures whose instructions all have the same size.
@(private = "file")
is_in_delay_slot :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	size := arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size)
	if size < 1 || size > 8 || size != arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size) {
		return false
	}
	bytes: [8]u8
	data := raw_data(&bytes)
	for slot in 1 ..= c.int(MAX_DELAY_SLOTS) {
		distance := u64(size) * u64(slot)
		if addr < distance {
			break
		}
		at := addr - distance
		if !io.rz_io_read_at_mapped(core.io, at, data, c.size_t(size)) {
			return false
		}
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		length := arch.rz_analysis_op(core.analysis, &op, at, data, u64(size), arch.OP_MASK_BASIC)
		has_slot := length == size && op.delay >= slot
		arch.rz_analysis_op_fini(&op)
		if has_slot {
			return true
		}
	}
	return false
}

@(private = "file")
analyze_hit :: proc "c" (keyword: ^search.Keyword, user: rawptr, addr: u64) -> c.int {
	core := (^Core)(user)
	if !util.precondition(core.search != nil) {
		return 0
	}
	if !is_in_delay_slot(core, addr) {
		depth := c.int(config.rz_config_get_i(core.config, "analysis.depth"))
		rz_core_analysis_fcn(core, addr, max(u64), c.int(arch.Xref_Type.Null), depth)
		core.search.prelude_count += 1
	}
	return 1
}

// Analyzes a function at each occurrence of the bytes and returns the number of them.
@(export)
rz_core_search_prelude :: proc "c" (
	core: ^Core,
	from, to: u64,
	bytes: [^]u8,
	length: c.int,
	mask: [^]u8,
	mask_length: c.int,
) -> c.int {
	block := ([^]u8)(util.malloc(c.size_t(core.blocksize)))
	if block == nil {
		return 0
	}
	defer util.free(block)
	if from >= to {
		util.rz_log(
			#procedure, #file, #line, .Error, nil,
			"core: Invalid search range 0x%08llx - 0x%08llx\n",
			from, to,
		)
		return 0
	}
	finder := core.search
	search.rz_search_reset(finder, .Keyword)
	search.rz_search_kw_add(finder, search.rz_search_keyword_new(bytes, length, mask, mask_length, nil))
	search.rz_search_begin(finder)
	search.rz_search_set_callback(finder, analyze_hit, core)
	finder.prelude_count = 0
	at := from
	for !util.rz_interrupt_is_breaked(core.intr) && io.rz_io_is_valid_offset(core.io, at, 0) {
		io.rz_io_read_at_mapped(core.io, at, block, c.size_t(core.blocksize))
		if search.rz_search_update(finder, at, block, c.long(core.blocksize)) == -1 {
			util.rz_log(
				#procedure, #file, #line, .Error, nil,
				"core: update read error at 0x%08llx\n",
				at,
			)
			break
		}
		if u64(core.blocksize) >= to - at {
			break
		}
		at += u64(core.blocksize)
	}
	search.rz_search_kw_reset(finder)
	return finder.prelude_count
}

// Searches analysis.prelude, or the preludes of the architecture, in the executable maps of the
// search range. Returns the number of hits of the last one, or -1.
@(export)
rz_core_search_preludes :: proc "c" (core: ^Core, log: c.bool) -> c.int {
	result: c.int = -1
	limit := config.rz_config_get_i(core.config, "analysis.prelude.limit")
	boundaries := rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in")
	if boundaries == nil {
		return -1
	}
	defer util.rz_list_free(boundaries)

	configured: [^]u8
	configured_length: c.int
	arch_preludes: ^util.List
	defer util.free(configured)
	defer util.rz_list_free(arch_preludes)
	if digits := config.rz_config_get(core.config, "analysis.prelude"); !util.str_is_empty(digits) {
		configured = ([^]u8)(util.malloc(len(digits) + 1))
		if configured == nil {
			report_error("aap: cannot allocate 'analysis.prelude' buffer\n")
			return -1
		}
		configured_length = util.rz_hex_str2bin(([^]u8)(digits), configured)
	} else {
		arch_preludes = arch.rz_analysis_preludes(core.analysis)
		if arch_preludes == nil {
			return -1
		}
	}

	node := boundaries.head
	for mapping in next_list_value(&node, ^io.Map) {
		if mapping.perm & io.PERM_X == 0 {
			continue
		}
		from, to := mapping.interval.addr, io.interval_end(mapping.interval)
		if to - from >= limit {
			util.rz_log(
				#procedure, #file, #line, .Warn, nil,
				"aap: search interval (from 0x%llx to 0x%llx) exceeds analysis.prelude.limit (0x%llx), skipping it.\n",
				from, to, limit,
			)
			continue
		}
		if configured != nil && configured_length > 0 {
			result = rz_core_search_prelude(core, from, to, configured, configured_length, nil, 0)
			continue
		}
		if arch_preludes == nil {
			continue
		}
		prelude_node := arch_preludes.head
		for prelude in next_list_value(&prelude_node, ^search.Keyword) {
			result = rz_core_search_prelude(
				core, from, to,
				prelude.bytes, c.int(prelude.length),
				prelude.mask, c.int(prelude.mask_length),
			)
		}
	}
	return result
}
