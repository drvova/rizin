// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Flags and blocks inside of an instruction, where a listing can continue instead of behind it.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private)
Middle :: struct {
	// MIDFLAGS_*
	mode:      c.int,
	has_flag:  bool,
	has_block: bool,
}

@(private = "file")
FLAG_SPACE_RELOCATIONS :: "relocs"

// Finds the first flag inside of an instruction which counts for asm.flags.middle. Returns its
// distance, or 0 if the listing does not have to stop there.
@(private = "file")
flag_inside :: proc "contextless" (core: ^Core, addr: u64, length: c.int) -> (middle: Middle, skip: c.int) {
	middle.mode = c.int(config.rz_config_get_i(core.config, "asm.flags.middle"))
	if middle.mode == MIDFLAGS_HIDE {
		return
	}
	for distance in 1 ..< length {
		item := flag.rz_flag_get_i(core.flags, addr + u64(distance))
		if item == nil || item.name == nil {
			continue
		}
		if arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr + u64(distance)) != nil {
			middle.mode = MIDFLAGS_SHOW
		}
		skip = distance
		switch {
		case middle.mode == MIDFLAGS_REALIGN && (has_prefix(item.name, "$") || has_prefix(item.realname, "$")),
		     has_prefix(item.name, "hit."):
			skip = 0
		case has_prefix(item.name, "str."):
			middle.mode = MIDFLAGS_REALIGN
		case flag_is_in_space(item, FLAG_SPACE_RELOCATIONS),
		     middle.mode == MIDFLAGS_SYMALIGN && !has_prefix(item.name, "sym."):
			continue
		}
		middle.has_flag = true
		return
	}
	return middle, 0
}

// The distance to the first block which starts inside of an instruction, or 0.
@(private = "file")
block_inside :: proc "contextless" (core: ^Core, addr: u64, length: c.int) -> c.int {
	// Blocks can have a single byte, nest and overlap, so every address counts
	for distance in 1 ..< length {
		inner := addr + u64(distance)
		function := arch.rz_analysis_get_fcn_in(core.analysis, inner, arch.FCN_TYPE_NULL)
		if function == nil {
			continue
		}
		block := arch.rz_analysis_fcn_bbget_in(core.analysis, function, inner)
		if block != nil && block.addr > addr {
			return c.int(block.addr - addr)
		}
	}
	return 0
}

// Updates ds.middle for the current instruction. Returns the distance to the flag or, for the
// option asm.midcursor, to the cursor.
@(private)
find_middle_flag :: proc "contextless" (ds: ^Disassembly) -> (skip: c.int) {
	core := ds.core
	if ds.settings.in_middle_of_cursor && core.print.cur != -1 {
		cursor := core.offset + u64(core.print.cur)
		if ds.at < cursor && cursor < ds.at + u64(ds.length) {
			ds.middle.mode = c.int(config.rz_config_get_i(core.config, "asm.flags.middle"))
			ds.middle.has_flag = false
			return c.int(cursor - ds.at)
		}
	}
	has_block := ds.middle.has_block
	ds.middle, skip = flag_inside(core, ds.at, ds.length)
	ds.middle.has_block = has_block
	return
}

@(private)
find_middle_block :: proc "contextless" (ds: ^Disassembly) -> c.int {
	skip := block_inside(ds.core, ds.at, ds.length)
	ds.middle.has_block = skip != 0
	return skip
}

// The number of bytes which pi and pdi show of an instruction.
@(private)
length_until_middle :: proc "contextless" (core: ^Core, addr: u64, length, mode: c.int, blocks: bool) -> c.int {
	_, flag_skip := flag_inside(core, addr, length)
	block_skip := block_inside(core, addr, length) if blocks else 0
	length := length
	if flag_skip != 0 && mode > MIDFLAGS_SHOW {
		length = flag_skip
	}
	if block_skip != 0 && block_skip < length {
		length = block_skip
	}
	return length
}

// Ends an instruction at a flag or a block inside of it, as far as the options
// asm.flags.middle and asm.bb.middle want that. result is what the disassembler returned.
@(private)
rz_core_asm_bb_middle :: proc "contextless" (core: ^Core, addr: u64, length, result: ^c.int) {
	if !util.precondition(core != nil && length != nil && result != nil) {
		return
	}
	blocks := config.rz_config_get_b(core.config, "asm.bb.middle")
	middle, flag_skip := flag_inside(core, addr, length^)
	block_skip := block_inside(core, addr, length^) if blocks else 0
	if flag_skip != 0 && middle.mode > MIDFLAGS_SHOW {
		length^, result^ = flag_skip, flag_skip
	}
	if block_skip != 0 && block_skip < result^ {
		length^ = block_skip
	}
}

// Returns the distance to a flag inside of an instruction, or 0, and stores what
// asm.flags.middle means for it.
@(export)
rz_core_flag_in_middle :: proc "c" (core: ^Core, addr: u64, length: c.int, mode: ^c.int) -> c.int {
	if !util.precondition(mode != nil) {
		return 0
	}
	middle, skip := flag_inside(core, addr, length)
	mode^ = middle.mode
	return skip
}

@(export)
rz_core_bb_starts_in_middle :: proc "c" (core: ^Core, addr: u64, length: c.int) -> c.int {
	return block_inside(core, addr, length)
}
