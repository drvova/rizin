// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds where the entropy of the blocks rises above a threshold or falls below another one.
package rz_core

import "core:c"
import hash "rz:hash/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
DEFAULT_RISING_THRESHOLD :: 0.95
@(private = "file")
DEFAULT_FALLING_THRESHOLD :: 0.85

@(private = "file")
Direction :: enum {
	Falling,
	Rising,
}

@(private = "file")
Edge :: struct {
	direction: Direction,
	addr:      u64,
	index:     int,
	entropy:   f64,
}

@(private = "file")
Edge_Scan :: struct {
	core:       ^Core,
	range:      Block_Range,
	block:      [^]u8,
	thresholds: [Direction]f64,
	index:      int,
	last:       Direction,
	// The entropy left the area of the last edge, so that the next one is reported
	is_armed:   bool,
	is_failed:  bool,
}

// A SIGINT ends the scan
@(private = "file")
next_edge :: proc "contextless" (scan: ^Edge_Scan) -> (edge: Edge, ok: bool) {
	size := scan.range.size
	for scan.index < scan.range.count && !util.rz_interrupt_is_breaked(scan.core.intr) {
		index := scan.index
		scan.index += 1
		addr := scan.range.start + u64(index * size)
		if !io.rz_io_read_at_mapped(scan.core.io, addr, scan.block, c.size_t(size)) {
			scan.is_failed = true
			return
		}
		entropy := hash.rz_hash_entropy_fraction(scan.block, u64(size))
		if !scan.is_armed {
			scan.is_armed =
				entropy > scan.thresholds[.Falling] if scan.last == .Falling else entropy < scan.thresholds[.Rising]
		}
		if !scan.is_armed {
			continue
		}
		if entropy >= scan.thresholds[.Rising] {
			scan.last = .Rising
		} else if entropy <= scan.thresholds[.Falling] {
			scan.last = .Falling
		} else {
			continue
		}
		scan.is_armed = false
		return Edge{scan.last, addr, index, entropy}, true
	}
	return
}

@(private = "file")
edge_type :: proc "contextless" (edge: Edge) -> cstring {
	return "rising entropy edge" if edge.direction == .Rising else "falling entropy edge"
}

@(private = "file")
add_edges :: proc "contextless" (scan: ^Edge_Scan, pj: ^util.Pj) {
	util.pj_a(pj)
	for edge in next_edge(scan) {
		util.pj_o(pj)
		util.pj_kn(pj, "addr", edge.addr)
		util.pj_kn(pj, "index", u64(edge.index))
		util.pj_ks(pj, "edge_type", edge_type(edge))
		util.pj_kd(pj, "entropy_value", edge.entropy)
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

@(private = "file")
fill_table :: proc "contextless" (scan: ^Edge_Scan, table: ^util.Table) {
	util.rz_table_add_column(table, .Number, "addr")
	util.rz_table_add_column(table, .Number, "index")
	util.rz_table_add_column(table, .String, "edge_type")
	util.rz_table_add_column(table, .Number, "entropy_value")
	for edge in next_edge(scan) {
		util.rz_table_add_rowf(table, "xnsf", edge.addr, u64(edge.index), edge_type(edge), edge.entropy)
	}
}

@(private = "file")
print_edges :: proc "contextless" (scan: ^Edge_Scan, mode: Output_Mode) {
	text := util.rz_strbuf_new("")
	defer util.rz_strbuf_free(text)
	for edge in next_edge(scan) {
		util.rz_strbuf_appendf(text, "0x%08llx", edge.addr)
		name: cstring = "Rising" if edge.direction == .Rising else "Falling"
		#partial switch mode {
		case .Standard:
			util.rz_strbuf_appendf(text, " %s entropy edge", name)
		case .Long:
			util.rz_strbuf_appendf(text, " %03x %s entropy edge (%8lf)", c.int(edge.index), name, edge.entropy)
		}
		util.rz_strbuf_append(text, "\n")
	}
	if !scan.is_failed {
		print_text(scan.core, cstring(util.rz_strbuf_get(text)))
	}
}

rz_print_rising_and_falling_entropy_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rising, falling: f64 = DEFAULT_RISING_THRESHOLD, DEFAULT_FALLING_THRESHOLD
	if argc >= 3 {
		rising = util.rz_num_get_float(core.num, argv[1])
		falling = util.rz_num_get_float(core.num, argv[2])
	}
	if falling > rising {
		report_error("falling threshold is greater than rising threshold\n")
		return .Error
	}
	if rising > 1 {
		report_error("threshold can't be greater than 1\n")
		return .Error
	}
	range, is_valid := calculate_block_range(core, max(u64), -1, 0)
	if !is_valid {
		report_error("Cannot calculate blocks range\n")
		return .Error
	}
	block := ([^]u8)(util.malloc(c.size_t(range.size)))
	if block == nil {
		report_error("core: failed to malloc memory\n")
		return .Error
	}
	defer util.free(block)
	scan := Edge_Scan {
		core = core,
		range = range,
		block = block,
		thresholds = {.Falling = falling, .Rising = rising},
		is_armed = true,
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	#partial switch state.mode {
	case .Table:
		fill_table(&scan, state.d.t)
	case .Json:
		add_edges(&scan, state.d.pj)
	case .Quiet, .Standard, .Long:
		print_edges(&scan, state.mode)
	case:
		util.warn_if_reached()
		return .Error
	}
	return status_of(!scan.is_failed)
}
