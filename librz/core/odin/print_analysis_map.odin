// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Overview of what the analysis found in the parts of the searched range.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", rodata)
table_columns := [?]cstring{"offset", "flags", "funcs", "cmts", "syms", "str", "sigs", "imps"}

@(private = "file")
Overview :: struct {
	statistics:  ^Statistics,
	start, end:  u64,
	// The number of bytes for each part
	part_size:   u64,
}

@(private = "file")
part_range :: proc "contextless" (overview: Overview, index: int) -> (start, end: u64) {
	start = rz_core_analysis_stats_get_block_from(overview.statistics, c.size_t(index))
	end = rz_core_analysis_stats_get_block_to(overview.statistics, c.size_t(index)) + 1
	return
}

@(private = "file")
parts_of :: proc "contextless" (overview: Overview) -> []Statistics_Item {
	return elements_of(&overview.statistics.blocks, Statistics_Item)
}

// The range from the lowest to the highest address which is searched
@(private = "file")
searched_range :: proc "contextless" (core: ^Core) -> (start, end: u64, ok: bool) {
	maps := rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in")
	defer util.rz_list_free(maps)
	if list_is_empty(maps) {
		report_error("No range to calculate stats for.\n")
		return
	}
	start = max(u64)
	node := maps.head
	for entry in next_list_value(&node, ^io.Map) {
		start = min(start, entry.interval.addr)
		end = max(end, entry.interval.addr + entry.interval.size)
	}
	return start, end, true
}

// The statistics of the result are released with rz_core_analysis_stats_free(). The number of parts is
// the optional argument, but not less than the number of columns of a hexdump.
@(private = "file")
create_overview :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (overview: Overview, ok: bool) {
	width := clamped_argument(core, argc, argv, 1, i64(f64(core.print.cols) * 2.7))
	count := u64(max(width, c.int(config.rz_config_get_i(core.config, "hex.cols")), 1))
	has_range: bool
	overview.start, overview.end, has_range = searched_range(core)
	if has_range {
		size := overview.end - overview.start
		overview.part_size = max(size / count, 1)
		if overview.part_size * count != size {
			overview.part_size += 1
		}
		overview.statistics = rz_core_analysis_get_stats(core, overview.start, overview.end - 1, overview.part_size)
	}
	if overview.statistics == nil {
		report_error("Cannot find valid range for calculating the analysis information\n")
	}
	return overview, overview.statistics != nil
}

@(private = "file")
part_symbol :: proc "contextless" (part: ^Statistics_Item) -> cstring {
	switch {
	case part.strings > 0:
		return "z"
	case part.signatures > 0:
		return "S"
	case part.imports > 0:
		return "i"
	case part.symbols > 0:
		return "s"
	case part.functions > 0:
		return "F"
	case part.comments > 0:
		return "c"
	case part.flags > 0:
		return "."
	case part.in_functions > 0:
		return "f"
	}
	return "_"
}

@(private = "file")
part_color :: proc "contextless" (core: ^Core, addr: u64) -> cstring {
	pal := &core.cons.current.pal
	entry := io.rz_io_map_get(core.io, addr)
	if entry == nil {
		return pal.graph_false
	}
	return pal.graph_ujump if entry.perm & io.PERM_X != 0 else pal.graph_true
}

@(private = "file")
print_overview :: proc "contextless" (core: ^Core, overview: Overview) {
	has_color := config.rz_config_get_i(core.config, "scr.color") != 0
	cons.rz_cons_printf(core.cons, "0x%08llx [", overview.start)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for &part, i in parts_of(overview) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		start, end := part_range(overview, i)
		if core.offset >= start && core.offset < end {
			print_text(core, "^")
		} else {
			if has_color {
				print_text(core, part_color(core, start))
			}
			print_text(core, part_symbol(&part))
		}
		if has_color {
			print_text(core, cons.ANSI_RESET)
		}
	}
	cons.rz_cons_printf(core.cons, "] 0x%08llx\n", overview.end)
}

@(private = "file")
add_count :: proc "contextless" (pj: ^util.Pj, name: cstring, count: u32) {
	if count != 0 {
		util.pj_ki(pj, name, c.int(count))
	}
}

@(private = "file")
add_part :: proc "contextless" (pj: ^util.Pj, part: ^Statistics_Item, start, size: u64) {
	util.pj_o(pj)
	defer util.pj_end(pj)
	if has_content(part) || part.perm != 0 {
		util.pj_kn(pj, "offset", start)
		util.pj_kn(pj, "size", size)
	}
	add_count(pj, "flags", part.flags)
	add_count(pj, "functions", part.functions)
	add_count(pj, "in_functions", part.in_functions)
	add_count(pj, "comments", part.comments)
	add_count(pj, "symbols", part.symbols)
	add_count(pj, "strings", part.strings)
	add_count(pj, "signatures", part.signatures)
	add_count(pj, "imports", part.imports)
	if part.perm != 0 {
		util.pj_ks(pj, "perm", util.rz_str_rwx_i(c.int(part.perm)))
	}
}

// A part which is only inside of a function does not count.
@(private = "file")
has_content :: proc "contextless" (part: ^Statistics_Item) -> bool {
	return(
		part.flags |
			part.functions |
			part.comments |
			part.symbols |
			part.strings |
			part.signatures |
			part.imports !=
		0 \
	)
}

@(private = "file")
add_overview :: proc "contextless" (core: ^Core, pj: ^util.Pj, overview: Overview) {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	util.pj_o(pj)
	util.pj_kn(pj, "from", overview.start)
	util.pj_kn(pj, "to", overview.end)
	util.pj_ki(pj, "blocksize", c.int(overview.part_size))
	util.pj_ka(pj, "blocks")
	for &part, i in parts_of(overview) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		start, end := part_range(overview, i)
		add_part(pj, &part, start, end - start)
	}
	util.pj_end(pj)
	util.pj_end(pj)
}

rz_print_minus_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	overview, is_valid := create_overview(core, argc, argv)
	if !is_valid {
		return .Error
	}
	defer rz_core_analysis_stats_free(overview.statistics)
	#partial switch state.mode {
	case .Json:
		add_overview(core, state.d.pj, overview)
	case .Standard:
		print_overview(core, overview)
	case:
		util.warn_if_reached()
	}
	return .Ok
}

// Prints the entropy as a digit.
@(private = "file")
print_entropy :: proc "contextless" (core: ^Core, start, size: u64, has_color: bool) {
	bytes := ([^]u8)(util.malloc(c.size_t(size)))
	if bytes == nil {
		return
	}
	defer util.free(bytes)
	if io.rz_io_read_at_mapped(core.io, start, bytes, c.size_t(size)) {
		digit := 9 * int(u8(hash.rz_hash_entropy_fraction(bytes, size) * 255)) / 200
		color: cstring = ""
		if has_color {
			color = cons.ANSI_BG_RED if digit > 6 else cons.ANSI_BG_GREEN if digit > 3 else cons.ANSI_BG_BLUE
		}
		reset: cstring = cons.ANSI_RESET if has_color else ""
		cons.rz_cons_printf(core.cons, "%s%d%s", color, c.int(digit), reset)
	}
	if has_color {
		print_text(core, cons.ANSI_RESET)
	}
}

rz_print_minus_entropy_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	overview, is_valid := create_overview(core, argc, argv)
	if !is_valid {
		return .Error
	}
	defer rz_core_analysis_stats_free(overview.statistics)
	has_color := config.rz_config_get_i(core.config, "scr.color") != 0
	cons.rz_cons_printf(core.cons, "0x%08llx [", overview.start)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for _, i in parts_of(overview) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		start, end := part_range(overview, i)
		print_entropy(core, start, end - start, has_color)
	}
	cons.rz_cons_printf(core.cons, "] 0x%08llx\n", overview.end)
	return .Ok
}

rz_print_minus_table_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	overview, is_valid := create_overview(core, argc, argv)
	if !is_valid {
		return .Error
	}
	defer rz_core_analysis_stats_free(overview.statistics)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	table := state.d.t
	rz_cmd_state_output_array_start(state)
	names := table_columns
	rz_cmd_state_output_set_columnsf(
		state,
		"xddddddd",
		names[0],
		names[1],
		names[2],
		names[3],
		names[4],
		names[5],
		names[6],
		names[7],
	)
	table.show_sum = true
	table.show_fancy = true
	for &part, i in parts_of(overview) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		if !has_content(&part) {
			continue
		}
		start, _ := part_range(overview, i)
		util.rz_table_add_rowf(
			table,
			"xddddddd",
			start,
			part.flags,
			part.functions,
			part.comments,
			part.symbols,
			part.strings,
			part.signatures,
			part.imports,
		)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}
