// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Counts what the analysis found, in total and in the pieces of a range of memory for overview
// bars.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Of rz_core_analysis_get_stats(). The last piece can be smaller than step.
@(private = "file")
Pieces :: struct {
	from, to, step: u64,
	items:          []Statistics_Item,
}

// Returns nil for an address outside of the range.
@(private = "file")
piece_at :: proc "contextless" (pieces: ^Pieces, addr: u64) -> ^Statistics_Item {
	if addr < pieces.from || addr > pieces.to {
		return nil
	}
	return &pieces.items[(addr - pieces.from) / pieces.step]
}

@(private = "file")
count_flag :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	piece := piece_at((^Pieces)(user), item.offset)
	if flag_is_in_space(item, "flirt") {
		piece.signatures += 1
	}
	piece.flags += 1
	return true
}

@(private = "file")
count_function :: proc "contextless" (pieces: ^Pieces, fcn: ^arch.Analysis_Function) {
	piece := piece_at(pieces, fcn.addr)
	if piece == nil {
		return
	}
	piece.functions += 1
	size := max(arch.rz_analysis_function_linear_size(fcn), 1)
	offset := fcn.addr - pieces.from
	last := min((offset + size - 1) / pieces.step, u64(len(pieces.items) - 1))
	for i := offset / pieces.step; i <= last; i += 1 {
		pieces.items[i].in_functions += 1
	}
	for item in util.pointers(fcn.bbs) {
		if of_block := piece_at(pieces, (^arch.Analysis_Block)(item).addr); of_block != nil {
			of_block.blocks += 1
		}
	}
}

@(private = "file")
count_symbols :: proc "contextless" (pieces: ^Pieces, object: ^binary.Bin_Object) {
	if object == nil {
		return
	}
	for item in util.pointers(binary.rz_bin_object_get_symbols(object)) {
		symbol := (^binary.Bin_Symbol)(item)
		if piece := piece_at(pieces, symbol.vaddr); piece != nil {
			piece.symbols += 1
			piece.imports += u32(symbol.is_imported)
		}
	}
}

@(private = "file")
count_metadata :: proc "contextless" (pieces: ^Pieces, analysis: ^arch.Analysis) {
	// The size of the whole address space does not fit
	size := max(pieces.to - pieces.from + 1, pieces.to - pieces.from)
	nodes := arch.rz_meta_get_all_intersect(analysis, pieces.from, size, .Any)
	if nodes == nil {
		return
	}
	for item in util.pointers(nodes) {
		node := (^util.Interval_Node)(item)
		if node.start < pieces.from || node.end > pieces.to {
			continue
		}
		piece := piece_at(pieces, node.start)
		#partial switch (^arch.Analysis_Meta_Item)(node.data).type {
		case .String:
			piece.strings += 1
		case .Comment:
			piece.comments += 1
		}
	}
	util.rz_pvector_free(nodes)
}

@(private = "file")
set_permissions :: proc "contextless" (pieces: ^Pieces, reader: ^io.Io) {
	fallback := reader.descriptor.perm if reader.descriptor != nil else 0
	for &piece, i in pieces.items {
		mapping := io.rz_io_map_get(reader, pieces.from + u64(i) * pieces.step)
		piece.perm = u32(mapping.perm if mapping != nil else fallback)
	}
}

// The number of pieces of the range, or 0 if it does not fit.
@(private = "file")
piece_count :: proc "contextless" (from, to, step: u64) -> u64 {
	size := to - from + 1
	if size == 0 {
		// 2^64 / step
		count := -step / step + 1
		return count + 1 if count * step != 0 else count
	}
	return size / step + u64(size % step != 0)
}

// Splits the range, whose end is inclusive, into pieces of size step and counts what is in
// each of them. The caller owns the result.
@(export)
rz_core_analysis_get_stats :: proc "c" (core: ^Core, from, to, step: u64) -> ^Statistics {
	if !util.precondition(core != nil && to >= from && step != 0) {
		return nil
	}
	statistics := (^Statistics)(util.calloc(1, size_of(Statistics)))
	if statistics == nil {
		return nil
	}
	statistics.from, statistics.to, statistics.step = from, to, step
	util.rz_vector_init(&statistics.blocks, size_of(Statistics_Item), nil, nil)
	count := piece_count(from, to, step)
	items: [^]Statistics_Item
	if count != 0 && count <= max(u64) / size_of(Statistics_Item) {
		items = ([^]Statistics_Item)(
			util.rz_vector_insert_range(&statistics.blocks, 0, nil, c.size_t(count)),
		)
	}
	if items == nil {
		rz_core_analysis_stats_free(statistics)
		return nil
	}
	pieces := Pieces{from, to, step, items[:count]}
	for &piece in pieces.items {
		piece = {}
	}
	set_permissions(&pieces, core.io)
	flag.rz_flag_foreach_range(core.flags, from, to, count_flag, &pieces)
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		count_function(&pieces, (^arch.Analysis_Function)(node.val))
	}
	count_symbols(&pieces, binary.rz_bin_cur_object(core.bin))
	count_metadata(&pieces, core.analysis)
	return statistics
}

@(export)
rz_core_analysis_stats_free :: proc "c" (s: ^Statistics) {
	if s != nil {
		util.rz_vector_fini(&s.blocks)
		util.free(s)
	}
}

// The lowest address in the piece.
@(export)
rz_core_analysis_stats_get_block_from :: proc "c" (s: ^Statistics, i: c.size_t) -> u64 {
	return s.from + s.step * u64(i) if util.precondition(s != nil) else 0
}

// The highest address in the piece.
@(export)
rz_core_analysis_stats_get_block_to :: proc "c" (s: ^Statistics, i: c.size_t) -> u64 {
	if !util.precondition(s != nil) || !util.precondition(i < s.blocks.len) {
		return 0
	}
	if i + 1 == s.blocks.len {
		return s.to
	}
	return rz_core_analysis_stats_get_block_from(s, i + 1) - 1
}

// Bytes which are marked as data or are part of functions that a map with code contains.
// Returns max(uint) for invalid arguments, like the other counts.
@(export)
rz_core_analysis_coverage_count :: proc "c" (core: ^Core) -> c.size_t {
	if !util.precondition(core != nil && core.analysis != nil) {
		return max(c.size_t)
	}
	count := arch.rz_meta_get_size(core.analysis, .Data)
	maps := util.pointers(io.rz_io_maps(core.io))
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		fcn := (^arch.Analysis_Function)(node.val)
		size := arch.rz_analysis_function_realsize(fcn)
		for item in maps {
			mapping := (^io.Map)(item)
			range := mapping.interval
			if mapping.perm & io.PERM_X != 0 &&
			   fcn.addr >= range.addr &&
			   fcn.addr + size <= range.addr + range.size {
				count += size
			}
		}
	}
	return c.size_t(count)
}

// Bytes which are marked as data or are in a map with code.
@(export)
rz_core_analysis_code_count :: proc "c" (core: ^Core) -> c.size_t {
	if !util.precondition(core != nil) {
		return max(c.size_t)
	}
	count := arch.rz_meta_get_size(core.analysis, .Data)
	for item in util.pointers(io.rz_io_maps(core.io)) {
		if mapping := (^io.Map)(item); mapping.perm & io.PERM_X != 0 {
			count += mapping.interval.size
		}
	}
	return c.size_t(count)
}

// References from all functions.
@(export)
rz_core_analysis_calls_count :: proc "c" (core: ^Core) -> c.size_t {
	if !util.precondition(core != nil && core.analysis != nil) {
		return max(c.size_t)
	}
	count := 0
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		xrefs := arch.rz_analysis_function_get_xrefs_from((^arch.Analysis_Function)(node.val))
		count += list_length(xrefs)
		util.rz_list_free(xrefs)
	}
	return c.size_t(count)
}
