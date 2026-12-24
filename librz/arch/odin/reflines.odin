// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lines from jumps to their destinations in the disassembly.
package rz_arch

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_meta_get_all_at :: proc "c" (analysis: ^Analysis, addr: u64) -> ^util.Pointer_Vector ---
}

// The level of a line which does not have a column yet.
@(private = "file")
NO_LEVEL :: -1

@(private = "file")
Scan :: struct {
	analysis:   ^Analysis,
	// Of ^Analysis_Refline, nil if only the size of the listing is needed.
	lines:      ^util.Pointer_Vector,
	// The addresses of the listing.
	start:      u64,
	size:       u64,
	max_count:  c.size_t,
	// Keep lines which leave the listing.
	is_open:    bool,
	with_calls: bool,
	// Metadata and all instructions count as rows, not only executable ones.
	is_counted: bool,
	decode:     Analysis_Refline_Decode,
	user:       rawptr,
}

// Bytes which refline_decode_buffer() decodes.
@(private = "file")
Buffer_Input :: struct {
	analysis: ^Analysis,
	start:    u64,
	bytes:    []u8,
}

@(private = "file")
Endpoint :: struct {
	addr: u64,
	line: ^Analysis_Refline,
}

@(private = "file")
is_full :: #force_inline proc "contextless" (scan: ^Scan) -> bool {
	return scan.lines.v.len >= scan.max_count
}

// Lines which are not wanted are left out. Returns false if there is no memory.
@(private = "file")
add_line :: proc "contextless" (scan: ^Scan, from, to: u64) -> bool {
	if is_full(scan) || (!scan.is_open && (to < scan.start || to - scan.start >= scan.size)) {
		return true
	}
	line := (^Analysis_Refline)(util.calloc(1, size_of(Analysis_Refline)))
	if line == nil {
		return false
	}
	line.from = from
	line.to = to
	line.level = NO_LEVEL
	line.direction = 1 if to > from else -1
	if util.rz_vector_push(&scan.lines.v, &line) == nil {
		util.free(line)
		return false
	}
	return true
}

@(private = "file")
add_lines_of_op :: proc "contextless" (scan: ^Scan, op: ^Analysis_Op) -> bool {
	switch op.type {
	case OP_TYPE_CALL, OP_TYPE_CJMP, OP_TYPE_JMP:
		if op.type == OP_TYPE_CALL && !scan.with_calls {
			return true
		}
		if op.jump != max(u64) && !add_line(scan, op.addr, op.jump) {
			return false
		}
		if op.delay == 0 && op.fail != max(u64) && op.fail != op.addr + u64(op.size) {
			return add_line(scan, op.addr, op.fail)
		}
	case OP_TYPE_SWITCH:
		if op.switch_op == nil {
			return true
		}
		for node := op.switch_op.cases.head; node != nil && !is_full(scan); node = node.next {
			if !add_line(scan, op.switch_op.addr, (^Analysis_Case_Op)(node.val).jump) {
				return false
			}
		}
	}
	return true
}

// The size of the data at addr, or 0 if there is none.
@(private = "file")
data_size_at :: proc "contextless" (analysis: ^Analysis, addr: u64) -> u64 {
	items := rz_meta_get_all_at(analysis, addr)
	if items == nil {
		return 0
	}
	defer util.rz_pvector_free(items)
	for element in util.pointers(items) {
		node := (^util.Interval_Node)(element)
		#partial switch (^Analysis_Meta_Item)(node.data).type {
		case .Data, .String, .Hide, .Format, .Magic:
			return meta_item_size(node.start, node.end)
		}
	}
	return 0
}

// Visit at most row_count rows, or all for a negative number. Returns the size of
// what was visited, and false if there is no memory.
@(private = "file")
scan_rows :: proc "contextless" (scan: ^Scan, limit: u64, row_count: c.int) -> (offset: u64, ok: bool) {
	analysis := scan.analysis
	for row: i64 = 0; offset < limit && row != i64(row_count); row += 1 {
		if util.rz_interrupt_is_breaked(analysis.intr) {
			break
		}
		addr := scan.start + offset
		step := data_size_at(analysis, addr)
		if step == 0 {
			is_executable :=
				scan.lines != nil && bool(analysis.iob.is_valid_offset(analysis.iob.io, addr, io.PERM_X))
			step = 4
			if scan.is_counted || is_executable {
				op: Analysis_Op
				length := scan.decode(scan.user, addr, &op)
				is_added := length <= 0 || !is_executable || add_lines_of_op(scan, &op)
				rz_analysis_op_fini(&op)
				if !is_added {
					return offset, false
				}
				if length <= 0 {
					break
				}
				step = u64(length)
			}
		}
		offset += min(step, limit - offset)
		if offset > max(u64) - scan.start || (scan.lines != nil && is_full(scan)) {
			break
		}
	}
	return offset, true
}

// By address. At a shared endpoint, the newer line takes the inner column.
@(private = "file")
compare_endpoints :: proc "c" (a, b: rawptr) -> c.int {
	left, right := (^Endpoint)(a), (^Endpoint)(b)
	if left.addr != right.addr {
		return -1 if left.addr < right.addr else 1
	}
	return c.int(right.line.index > left.line.index) - c.int(right.line.index < left.line.index)
}

// Remove the lines which leave the listing, because the range of a counted one is only
// known after its last row.
@(private = "file")
remove_outside :: proc "contextless" (lines: ^util.Pointer_Vector, start, size: u64) {
	elements := util.pointers(lines)
	count := 0
	for element in elements {
		line := (^Analysis_Refline)(element)
		if line.to < start || line.to - start >= size {
			util.free(line)
			continue
		}
		elements[count] = line
		count += 1
	}
	lines.v.len = c.size_t(count)
}

// Give each line the lowest level which no other line has between its ends.
@(private = "file")
assign_levels :: proc "contextless" (lines: []rawptr) -> bool {
	if len(lines) == 0 {
		return true
	}
	endpoints := ([^]Endpoint)(util.calloc(c.size_t(len(lines)), 2 * size_of(Endpoint)))
	is_used := ([^]bool)(util.calloc(c.size_t(len(lines)) + 1, 1))
	defer {
		util.free(endpoints)
		util.free(is_used)
	}
	if endpoints == nil || is_used == nil {
		return false
	}
	for element, i in lines {
		line := (^Analysis_Refline)(element)
		line.index = c.int(i)
		endpoints[2 * i] = {line.from, line}
		endpoints[2 * i + 1] = {line.to, line}
	}
	libc.qsort(endpoints, c.size_t(2 * len(lines)), size_of(Endpoint), compare_endpoints)
	lowest_free: c.int
	for endpoint in endpoints[:2 * len(lines)] {
		line := endpoint.line
		if line.level != NO_LEVEL {
			is_used[line.level - 1] = false
			lowest_free = min(lowest_free, line.level - 1)
			continue
		}
		is_used[lowest_free] = true
		lowest_free += 1
		line.level = lowest_free
		for is_used[lowest_free] {
			lowest_free += 1
		}
	}
	return true
}

@(private = "file")
collect_lines :: proc "contextless" (scan: ^Scan, limit: u64, row_count: c.int) -> ^util.Pointer_Vector {
	lines := util.rz_pvector_new(util.free)
	if lines == nil {
		return nil
	}
	analysis := scan.analysis
	has_limit := analysis.maxreflines > 0
	scan.size = limit
	scan.max_count = c.size_t(analysis.maxreflines) if has_limit else max(c.size_t)
	ok := true
	util.rz_interrupt_break_push(analysis.intr, nil, nil)
	if scan.is_counted && !scan.is_open && has_limit {
		// Resolve forward targets before spending the limited number of visible lines.
		scan.size, ok = scan_rows(scan, limit, row_count)
	}
	scan.lines = lines
	scanned: u64
	if ok {
		scanned, ok = scan_rows(scan, scan.size, row_count)
	}
	util.rz_interrupt_break_pop(analysis.intr)
	if ok {
		if !scan.is_open {
			remove_outside(lines, scan.start, scanned if scan.is_counted && !has_limit else scan.size)
		}
		ok = assign_levels(util.pointers(lines))
	}
	if !ok {
		util.rz_pvector_free(lines)
		return nil
	}
	return lines
}

@(private = "file")
decode_buffer :: proc "c" (user: rawptr, addr: u64, op: ^Analysis_Op) -> c.int {
	input := (^Buffer_Input)(user)
	bytes := input.bytes[addr - input.start:]
	size := min(u64(len(bytes)), u64(max(i32)))
	rz_analysis_op(input.analysis, op, addr, raw_data(bytes), size, OP_MASK_BASIC | OP_MASK_HINT)
	return max(op.size, 1)
}

// Collect the lines of the instructions in bytes, which are at addr. At most row_count
// rows are visited, or all for a negative number. The caller frees the result, which
// is nil on failure.
@(export)
rz_analysis_reflines_get :: proc "c" (
	analysis: ^Analysis,
	addr: u64,
	bytes: [^]u8,
	size: u64,
	row_count, lines_out, lines_call: c.int,
) -> ^util.Pointer_Vector {
	if !util.precondition(analysis != nil && bytes != nil) {
		return nil
	}
	input := Buffer_Input{analysis, addr, bytes[:size]}
	scan := Scan {
		analysis   = analysis,
		start      = addr,
		is_open    = lines_out != 0,
		with_calls = lines_call != 0,
		decode     = decode_buffer,
		user       = &input,
	}
	return collect_lines(&scan, size, row_count)
}

// Same for row_count rows of a listing, which may be metadata. decode returns the
// size of the instruction as it is shown.
@(export)
rz_analysis_reflines_get_count :: proc "c" (
	analysis: ^Analysis,
	addr: u64,
	row_count: c.int,
	lines_out, lines_call: c.bool,
	decode: Analysis_Refline_Decode,
	user: rawptr,
) -> ^util.Pointer_Vector {
	if !util.precondition(analysis != nil && decode != nil && row_count >= 0) {
		return nil
	}
	scan := Scan {
		analysis   = analysis,
		start      = addr,
		is_open    = bool(lines_out),
		with_calls = bool(lines_call),
		is_counted = true,
		decode     = decode,
		user       = user,
	}
	return collect_lines(&scan, max(u64), row_count)
}

@(export)
rz_analysis_reflines_free :: proc "c" (line: ^Analysis_Refline) {
	util.free(line)
}

// Whether a line ends at addr or before it, for a size above 0. This is less precise
// than the name suggests, but the listing with asm.middle depends on it.
@(export)
rz_analysis_reflines_middle :: proc "c" (
	analysis: ^Analysis,
	lines: ^util.Pointer_Vector,
	addr: u64,
	size: c.int,
) -> c.bool {
	if !util.precondition(analysis != nil && lines != nil) || addr >= addr + u64(size) {
		return false
	}
	for element in util.pointers(lines) {
		if (^Analysis_Refline)(element).to <= addr {
			return true
		}
	}
	return false
}
