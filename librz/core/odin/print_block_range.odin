// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Divides the mapped range of addresses into blocks, of which each one gives a value of a chart.
package rz_core

import "core:c"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private)
Block_Range :: struct {
	start:   u64,
	size:    int,
	count:   int,
	// Blocks in front of the first one which is shown, not used by every chart
	skipped: int,
}

@(private)
block_start :: #force_inline proc "contextless" (range: Block_Range, index: int) -> u64 {
	return range.start + u64((index + range.skipped) * range.size)
}

// The range from the first map of the configuration to the end of the last one, else the one of the file
@(private = "file")
mapped_range :: proc "contextless" (core: ^Core) -> (start, size: u64, ok: bool) {
	if core.file != nil && core.io != nil {
		size = io.rz_io_fd_size(core.io, core.file.fd)
		if i64(size) < 1 {
			report_error("core: Cannot determine file size\n")
			return
		}
	}
	return boundaries(core, size)
}

@(private = "file")
boundaries :: proc "contextless" (core: ^Core, otherwise: u64) -> (start, size: u64, ok: bool) {
	maps := rz_core_get_boundaries_select(core, "zoom.from", "zoom.to", "zoom.in")
	if maps == nil {
		return
	}
	defer util.rz_list_free(maps)
	if maps.head == nil {
		return core.offset, otherwise, true
	}
	start = (^io.Map)(maps.head.val).interval.addr
	end: u64
	node := maps.head
	for entry in next_list_value(&node, ^io.Map) {
		end = entry.interval.addr + entry.interval.size
	}
	return start, end - start, true
}

@(private = "file")
debug_range :: proc "contextless" (core: ^Core) -> (start, size: u64) {
	entry := debug.rz_debug_map_get(core.dbg, core.offset)
	if entry == nil {
		return
	}
	return entry.addr, entry.addr_end - entry.addr
}

// Reports numbers which are not usable. The size of a program in debug mode can be given, all others are
// known. A negative number of blocks gives those with the size of the block of the core.
@(private)
calculate_block_range :: proc "contextless" (
	core: ^Core,
	total_size: u64,
	count, skipped: c.int,
) -> (
	range: Block_Range,
	ok: bool,
) {
	if count == 0 {
		return
	}
	total := total_size
	is_debugged := bool(config.rz_config_get_b(core.config, "cfg.debug"))
	if is_debugged {
		if total_size == max(u64) {
			range.start, total = debug_range(core)
		}
	} else if total_size == max(u64) {
		range.start, total = mapped_range(core) or_return
	} else {
		range.start, total = boundaries(core, total_size) or_return
	}
	range.skipped = int(max(skipped, 0))
	if count > 0 {
		range.count = int(count)
		range.size = int(total / u64(count))
		if range.size == 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: the range of %llu bytes cannot be split into %d blocks\n",
				total,
				count,
			)
		}
		return range, range.size != 0
	}
	range.size = int(core.blocksize)
	blocks := total / u64(core.blocksize)
	if blocks == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the range of %llu bytes is smaller than a block of %lld bytes\n",
			total,
			i64(range.size),
		)
		return range, false
	}
	if blocks > u64(max(c.int)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the range of %llu bytes holds more than %d blocks of %lld bytes\n",
			total,
			max(c.int),
			i64(range.size),
		)
		return range, false
	}
	range.count = int(blocks)
	return range, true
}
