// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Searches the code for references.
package rz_core

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Bytes which the search for one address reads at once.
@(private = "file")
WINDOW_SIZE :: 0x1000

// Bytes after the last start of an instruction in a window, so that it is not cut.
@(private = "file")
WINDOW_LOOKAHEAD :: 256

// What the search looks at, the characters of the commands.
@(private = "file")
Search_Mode :: enum c.int {
	All   = 0,
	Call  = 'c',
	Code  = 'x',
	Read  = 'r',
	Write = 'w',
}

@(private = "file")
Reference_Search :: struct {
	core:          ^Core,
	// max(u64) for any address
	target:        u64,
	mode:          Search_Mode,
	// Pointers which can lead from data to the target
	pointer_depth: int,
	word_size:     c.int,
	is_big_endian: bool,
	// Of arch.Xref, or nil
	hits:          ^util.List,
}

@(private = "file")
Candidate :: struct {
	target:        u64,
	type:          arch.Xref_Type,
	// Pointers which can lead from the target to the one of the search
	pointer_depth: int,
}

// Whether the instruction accesses memory at ptr. Some plugins give the direction, the others
// only the type of the instruction.
@(private = "file")
accesses_memory :: proc "contextless" (op: ^arch.Analysis_Op, direction: c.uint, type: u32) -> bool {
	// Some plugins put an immediate in ptr as well, as x86 for `mov dword [esp], str.foo`
	if u64(op.ptr) == op.val {
		return false
	}
	if op.direction != 0 {
		return op.direction & direction != 0
	}
	return op.type & arch.OP_TYPE_MASK == type
}

// Returns false if the search does not look at this kind of reference.
@(private = "file")
candidate_of :: proc "contextless" (
	search: ^Reference_Search,
	op: ^arch.Analysis_Op,
) -> (
	candidate: Candidate,
	ok: bool,
) {
	wants_code := search.mode == .All || search.mode == .Code
	wants_calls := wants_code || search.mode == .Call
	switch op.type {
	case arch.OP_TYPE_JMP, arch.OP_TYPE_CJMP:
		return {op.jump, .Code, 0}, wants_code
	case arch.OP_TYPE_CALL, arch.OP_TYPE_CCALL:
		return {op.jump, .Call, 0}, wants_calls
	case arch.OP_TYPE_UJMP,
	     arch.OP_TYPE_UCJMP,
	     arch.OP_TYPE_IJMP,
	     arch.OP_TYPE_RJMP,
	     arch.OP_TYPE_IRJMP,
	     arch.OP_TYPE_RCJMP,
	     arch.OP_TYPE_MJMP,
	     arch.OP_TYPE_MCJMP:
		// The target is read through the pointer
		return {u64(op.ptr), .Code, 1}, wants_code
	case arch.OP_TYPE_UCALL,
	     arch.OP_TYPE_ICALL,
	     arch.OP_TYPE_RCALL,
	     arch.OP_TYPE_IRCALL,
	     arch.OP_TYPE_UCCALL:
		return {u64(op.ptr), .Call, 1}, wants_calls
	}
	is_write := accesses_memory(op, arch.OP_DIR_WRITE, arch.OP_TYPE_STORE)
	candidate = {u64(op.ptr), .Mem_Write if is_write else .Data, 0}
	#partial switch search.mode {
	case .All:
		candidate.pointer_depth = search.pointer_depth
		return candidate, true
	case .Read:
		return candidate, accesses_memory(op, arch.OP_DIR_READ, arch.OP_TYPE_LOAD)
	case .Write:
		return candidate, is_write
	}
	return candidate, false
}

@(private = "file")
add_hit :: proc "contextless" (hits: ^util.List, xref: arch.Xref) -> bool {
	if hits == nil {
		return true
	}
	hit := (^arch.Xref)(util.malloc(size_of(arch.Xref)))
	if hit == nil {
		return false
	}
	hit^ = xref
	if util.rz_list_append(hits, hit) == nil {
		util.free(hit)
		return false
	}
	return true
}

// Records the reference if it leads to the target of the search, directly or through pointers.
@(private = "file")
record_reference :: proc "contextless" (
	search: ^Reference_Search,
	from: u64,
	candidate: Candidate,
) -> bool {
	core := search.core
	to := candidate.target
	for depth := candidate.pointer_depth; to != 0 && to != max(u64); depth -= 1 {
		if search.target == max(u64) || to == search.target {
			// One which cannot be recorded, as to unmapped memory, is not reported either
			return(
				bool(arch.rz_analysis_xrefs_set(core.analysis, from, to, candidate.type)) &&
				add_hit(search.hits, {from, to, candidate.type}) \
			)
		}
		if depth < 1 ||
		   !io.rz_io_read_i(core.io, to, &to, search.word_size, search.is_big_endian) {
			return false
		}
	}
	return false
}

// Looks at the instruction and returns its size and whether it is a hit.
@(private = "file")
search_instruction :: proc "contextless" (
	search: ^Reference_Search,
	addr: u64,
	data: []u8,
) -> (
	size: u64,
	is_hit: bool,
) {
	analysis := search.core.analysis
	op: arch.Analysis_Op
	defer arch.rz_analysis_op_fini(&op)
	if arch.rz_analysis_op(analysis, &op, addr, raw_data(data), u64(len(data)), arch.OP_MASK_BASIC) <=
	   0 {
		return 1, false
	}
	arch.resolve_hppa_pc_link(analysis, &op)
	if candidate, ok := candidate_of(search, &op); ok {
		is_hit = record_reference(search, addr, candidate)
	}
	return u64(max(op.size, 1)), is_hit
}

// Records the references to an address from the code in [from, to). A reference through a
// pointer to it counts as well: from an indirect jump or call, or, up to `analysis.ptrdepth`
// pointers, from data. Returns the number of references, or -1.
@(export)
rz_core_analysis_search_refs :: proc "c" (
	core: ^Core,
	from, to: u64,
	ref: u64,
	mode: c.int,
	max_hits: u64,
	hits: ^util.List,
) -> i64 {
	if !util.precondition(core != nil) {
		return -1
	}
	if ref == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: null reference search is not supported\n",
		)
		return -1
	}
	search := Reference_Search {
		core          = core,
		target        = ref,
		mode          = Search_Mode(mode),
		pointer_depth = int(i32(config.rz_config_get_i(core.config, "analysis.ptrdepth"))),
		word_size     = c.int(config.rz_config_get_i(core.config, "asm.bits") / 8),
		is_big_endian = bool(config.rz_config_get_b(core.config, "cfg.bigendian")),
		hits          = hits,
	}
	if core.file != nil {
		io.rz_io_use_fd(core.io, core.file.fd)
	}
	shows_progress := bool(rz_core_search_shows_hit_count(core))
	limit := max_hits if max_hits != 0 else max(u64)
	count := u64(0)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	for addr := from; addr < to && count < limit && !util.rz_interrupt_is_breaked(core.intr); {
		if shows_progress {
			libc.fprintf(libc.stderr, "Searching... hits: %llu\r", count)
		}
		next := search_window(&search, addr, to, limit, &count)
		if next < addr {
			break
		}
		addr = next
	}
	if shows_progress {
		cons.rz_cons_clear_line(core.cons, libc.stderr)
	}
	util.rz_interrupt_break_pop(core.intr)
	return i64(count)
}

// Returns the address of the next window. It starts after the last instruction, which may end
// past this window.
@(private = "file")
search_window :: proc "contextless" (
	search: ^Reference_Search,
	addr, to, limit: u64,
	count: ^u64,
) -> u64 {
	core := search.core
	buffer: [WINDOW_SIZE + WINDOW_LOOKAHEAD]u8 = ---
	starts := min(WINDOW_SIZE, to - addr)
	data := buffer[:starts + WINDOW_LOOKAHEAD]
	// Unmapped bytes are the fill byte also without io.ff
	intrinsics.mem_zero(raw_data(data), len(data))
	if core.io.overflow_byte != 0 {
		for &value in data {
			value = u8(core.io.overflow_byte)
		}
	}
	if !io.rz_io_read_at_mapped(core.io, addr, raw_data(data), len(data)) {
		return addr + starts
	}
	offset := u64(0)
	for offset < starts && count^ < limit {
		size, is_hit := search_instruction(search, addr + offset, data[offset:])
		count^ += u64(is_hit)
		offset += size
	}
	return addr + offset
}

@(export)
rz_core_analysis_search :: proc "c" (
	core: ^Core,
	from, to: u64,
	ref: u64,
	mode: c.int,
) -> c.int {
	if !util.precondition(core != nil) {
		return -1
	}
	return c.int(rz_core_analysis_search_refs(core, from, to, ref, mode, 0, nil))
}

@(private = "file")
search_range :: proc "contextless" (core: ^Core, from, to: u64) -> bool {
	if (from == max(u64) && to == max(u64)) || (from == 0 && to == 0) {
		return false
	}
	return rz_core_analysis_search_xrefs(core, from, to) > 0
}

// Creates functions from which the calls outside of all functions come.
@(export)
rz_core_analysis_resolve_jumps :: proc "c" (core: ^Core) {
	xrefs := arch.rz_analysis_xrefs_list(core.analysis)
	defer util.rz_list_free(xrefs)
	is_recursive := config.rz_config_get_b(core.config, "analysis.calls")
	for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
		xref := xref_of(node)
		if xref.type == .Call &&
		   arch.rz_analysis_get_fcn_in(core.analysis, xref.from, arch.FCN_TYPE_ANY) == nil {
			rz_core_analysis_function_add(core, nil, xref.from, is_recursive)
		}
	}
}

// Finds the references in the next bytes, or in the map or the maps for 0 bytes.
@(export)
rz_core_analysis_refs :: proc "c" (core: ^Core, nbytes: c.size_t) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	is_debugging := config.rz_config_get_b(core.config, "cfg.debug")
	if nbytes != 0 {
		return search_range(core, core.offset, core.offset + u64(nbytes))
	}
	if is_debugging {
		mapping := debug.rz_debug_map_get(core.dbg, core.offset)
		if mapping == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Cannot find debug map boundaries at current offset\n",
			)
			return false
		}
		return search_range(core, mapping.addr, mapping.addr_end)
	}
	list := rz_core_get_boundaries_select(core, "analysis.from", "analysis.to", "analysis.in")
	if list == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot get xrefs boundaries when analysis.in=%s.\n",
			config.rz_config_get(core.config, "analysis.in"),
		)
		return false
	}
	defer util.rz_list_free(list)
	for node := list.head; node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		interval := (^io.Map)(node.val).interval
		search_range(core, interval.addr, interval.addr + interval.size)
	}
	return true
}

// Finds all references in a range of addresses.
@(private = "file")
Xref_Scan :: struct {
	core:               ^Core,
	is_debugging:       bool,
	finds_strings:      bool,
	follows_cond_jumps: bool,
	// Lower values are not taken for addresses
	min_value:          i64,
	count:              c.int,
}

@(private = "file")
is_mapped :: proc "contextless" (scan: ^Xref_Scan, addr: u64) -> bool {
	core := scan.core
	if scan.is_debugging {
		return debug.rz_debug_map_get(core.dbg, addr) != nil
	}
	return core.io.va == 0 || bool(io.rz_io_is_valid_offset(core.io, addr, 0))
}

// Adds the reference, and the string at its target, if the target is mapped.
@(private = "file")
add_reference :: proc "contextless" (scan: ^Xref_Scan, from, to: u64, type: arch.Xref_Type) {
	if !is_mapped(scan, to) {
		return
	}
	core := scan.core
	scan.count += 1
	if type == .Data {
		text: cstring
		length: c.size_t
		encoding: util.String_Encoding
		if rz_core_get_string_at(core, to, &text, &length, &encoding, scan.finds_strings) {
			arch.rz_meta_set_with_subtype(
				core.analysis,
				.String,
				c.int(encoding),
				to,
				u64(length),
				text,
			)
			if text != nil {
				rz_core_bin_set_string_flag(core, text, to, u32(length))
			}
			util.free(rawptr(text))
		}
	}
	if to != 0 {
		arch.rz_analysis_xrefs_set(core.analysis, from, to, type)
	}
}

@(private = "file")
is_large_value :: proc "contextless" (scan: ^Xref_Scan, value: i64) -> bool {
	return value > scan.min_value && value != -1 && value != i64(max(u32))
}

// The displacement of `[reg * mul + disp]` is taken for an address, except a small one, which is
// likely an offset on the stack or in a structure.
@(private = "file")
has_address_displacement :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	return op.disp > 512 && op.disp != max(u64) && op.addr > 512
}

@(private = "file")
scan_instruction :: proc "contextless" (scan: ^Xref_Scan, op: ^arch.Analysis_Op) {
	count_before := scan.count
	if is_large_value(scan, i64(op.val)) {
		add_reference(scan, op.addr, op.val, .Data)
	}
	for &value in op.analysis_vals {
		if is_large_value(scan, value.imm) {
			add_reference(scan, op.addr, u64(value.imm), .Data)
		}
	}
	if op.ptr != 0 && op.ptr != -1 && op.ptr != i64(max(u32)) {
		add_reference(scan, op.addr, u64(op.ptr), .Data)
	}
	arch.resolve_hppa_pc_link(scan.core.analysis, op)
	switch op.type {
	case arch.OP_TYPE_JMP:
		add_reference(scan, op.addr, op.jump, .Code)
	case arch.OP_TYPE_CJMP:
		if scan.follows_cond_jumps {
			add_reference(scan, op.addr, op.jump, .Code)
		}
	case arch.OP_TYPE_CALL, arch.OP_TYPE_CCALL:
		add_reference(scan, op.addr, op.jump, .Call)
	case arch.OP_TYPE_UJMP,
	     arch.OP_TYPE_IJMP,
	     arch.OP_TYPE_RJMP,
	     arch.OP_TYPE_IRJMP,
	     arch.OP_TYPE_MJMP,
	     arch.OP_TYPE_UCJMP:
		// These count even without a known target
		scan.count += 1
		add_reference(scan, op.addr, u64(op.ptr), .Code)
	case arch.OP_TYPE_UCALL,
	     arch.OP_TYPE_ICALL,
	     arch.OP_TYPE_RCALL,
	     arch.OP_TYPE_IRCALL,
	     arch.OP_TYPE_UCCALL:
		add_reference(scan, op.addr, u64(op.ptr), .Call)
	}
	// Often wrong, so it is only used if there is nothing else
	if scan.count == count_before && has_address_displacement(op) {
		add_reference(scan, op.addr, op.disp, .Data)
	}
}

@(private = "file")
is_filled_with :: proc "contextless" (data: []u8, fill: u8) -> bool {
	for value in data {
		if value != fill {
			return false
		}
	}
	return true
}

// Finds all references from the code in [from, to). Returns their number, or -1.
@(export)
rz_core_analysis_search_xrefs :: proc "c" (core: ^Core, from, to: u64) -> c.int {
	MIN_BLOCK_SIZE :: 8
	if !util.precondition(core != nil) {
		return -1
	}
	if from == to {
		return -1
	}
	if from > to {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Invalid range (0x%llx >= 0x%llx)\n",
			from,
			to,
		)
		return -1
	}
	if core.blocksize <= MIN_BLOCK_SIZE {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"block size is too small (blocksize <= %u)\n",
			c.uint(MIN_BLOCK_SIZE),
		)
		return -1
	}
	scan := Xref_Scan {
		core               = core,
		is_debugging       = bool(config.rz_config_get_b(core.config, "cfg.debug")),
		finds_strings      = bool(config.rz_config_get_b(core.config, "analysis.strings")),
		follows_cond_jumps = bool(config.rz_config_get_b(core.config, "analysis.jmp.cref")),
		min_value          = i64(config.rz_config_get_i(core.config, "asm.sub.varmin")),
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	buffer: [8096]u8
	for addr := from; addr < to && !util.rz_interrupt_is_breaked(core.intr); {
		if !io.rz_io_is_valid_offset(core.io, addr, io.PERM_X) {
			break
		}
		length := io.rz_io_nread_at(core.io, addr, &buffer[0], len(buffer))
		if length <= 0 {
			return -1
		}
		if is_filled_with(buffer[:], 0xff) || is_filled_with(buffer[:], 0) {
			addr += len(buffer)
			continue
		}
		scan_window(&scan, addr, to, buffer[:length])
		addr += u64(length)
	}
	return scan.count
}

@(private = "file")
scan_window :: proc "contextless" (scan: ^Xref_Scan, addr, to: u64, data: []u8) {
	core := scan.core
	for offset := 0;
	    offset < len(data) && addr + u64(offset) < to && !util.rz_interrupt_is_breaked(core.intr); {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		rest := data[offset:]
		size := arch.rz_analysis_op(
			core.analysis,
			&op,
			addr + u64(offset),
			raw_data(rest),
			u64(len(rest)),
			arch.OP_MASK_BASIC | arch.OP_MASK_HINT,
		)
		offset += int(max(size, 1))
		if offset > len(data) {
			break
		}
		scan_instruction(scan, &op)
	}
}
