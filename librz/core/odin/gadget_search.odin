// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2024 z3phyr <giridh1337@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds gadgets: short sequences of instructions which end with a return, an indirect
// jump or an indirect call.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Of x86, the only important architecture without alignment.
@(private = "file")
MAX_INSTRUCTION_SIZE :: 15

@(private = "file")
hits_of :: #force_inline proc "contextless" (hitlist: ^util.Pointer_Vector) -> []^Asm_Hit {
	return pointers_of(hitlist, ^Asm_Hit)
}

// Prints and analyzes a gadget, depending on the mask of the search. The instructions
// are of type ^Asm_Hit. delay_size is the number of those behind the terminator, on
// architectures with delay slots.
@(export)
rz_core_handle_gadget_request_type :: proc "c" (
	core: ^Core,
	search: ^Gadget_Search_Context,
	hitlist: ^util.Pointer_Vector,
	delay_size: c.int,
) -> c.bool {
	if !util.precondition(core != nil && core.analysis != nil && hitlist != nil && search != nil) {
		return false
	}
	hits := hits_of(hitlist)
	is_conditional := false
	if search.allow_conditional {
		terminator := gadget_terminator(hits, delay_size)
		is_conditional =
			terminator != nil &&
			is_gadget_terminator(core, search.type, terminator, true) &&
			!is_gadget_terminator(core, search.type, terminator, false)
	}
	if .Print in search.mask {
		count := max(len(hits) - 1, 1) if search.subchains else 1
		for i in 0 ..< count {
			if !print_gadget(core, search, hits[min(i, len(hits)):], is_conditional) {
				return false
			}
		}
	}
	info: ^Gadget_Info
	if .Analyze in search.mask {
		info = analyze_gadget(core, search.type, search.allow_conditional, hits, delay_size)
		if info == nil {
			return .Print_Detail not_in search.mask
		}
	}
	if .Print_Detail in search.mask {
		print_gadget_info(core, search, info, is_conditional)
	}
	return true
}

@(private = "file")
configured_range :: proc "contextless" (core: ^Core) -> (range: util.Address_Interval, ok: bool) {
	from := config.rz_config_get_i(core.config, "search.from")
	to := config.rz_config_get_i(core.config, "search.to")
	switch {
	case from > to && to != 0:
		report_error("core: search.from > search.to is not supported\n")
		return
	case from == max(u64) && to == max(u64):
		// The size of all addresses does not fit, so the last one is left out
		return {0, max(u64)}, true
	case from == to:
		report_error("core: `from` address is equal `to`\n")
		return
	}
	return {from, to - from}, true
}

// Returns the distance of the addresses at which instructions can start, or the old one
// if the architecture does not have a known alignment.
@(private = "file")
search_step :: proc "contextless" (core: ^Core, name: cstring, step: c.int) -> c.int {
	switch {
	case is_same_text(name, "mips"):
		return 4
	case is_same_text(name, "arm"):
		return 2 if config.rz_config_get_i(core.config, "asm.bits") == 16 else 4
	case is_same_text(name, "avr"):
		return 2
	case is_same_text(name, "riscv"):
		return c.int(arch.rz_analysis_get_pc_align(core.analysis))
	}
	return step
}

// Splits the regular expressions at ";" and ",,". Returns nil if the filter is not one.
@(export)
rz_core_gadget_handle_grep_args :: proc "c" (filter: cstring, regexp: c.bool) -> ^util.List {
	if filter == nil || !regexp {
		return nil
	}
	text := util.rz_str_dup(filter)
	if text == nil {
		return nil
	}
	replaced := util.rz_str_replace(([^]u8)(text), ",,", ";", 1)
	if replaced == nil {
		return nil
	}
	defer util.free(replaced)
	patterns := util.rz_list_newf(util.free)
	if patterns == nil {
		return nil
	}
	rest := string(cstring(replaced))
	for len(rest) > 0 {
		length := 0
		for length < len(rest) && rest[length] != ';' {
			length += 1
		}
		if length > 0 {
			pattern := util.rz_str_ndup(raw_data(rest), length)
			if pattern == nil {
				break
			}
			util.rz_str_trim(([^]u8)(pattern))
			util.rz_list_append(patterns, rawptr(pattern))
		}
		rest = rest[min(length + 1, len(rest)):]
	}
	return patterns
}

// A filter by the texts of the instructions, all parts of which have to match in order.
@(private = "file")
Text_Filter :: struct {
	// Of plain text, nil behind the last part
	rest:    [^]u8,
	part:    cstring,
	// Of regular expressions
	pattern: ^util.List_Node,
}

@(private = "file")
next_part :: proc "contextless" (filter: ^Text_Filter, rest: [^]u8) {
	util.free(rawptr(filter.part))
	filter.part = nil
	filter.rest = rest
	if rest == nil {
		return
	}
	length := 0
	for rest[length] != 0 && rest[length] != ';' {
		length += 1
	}
	part := util.rz_str_ndup(rest, length)
	util.rz_str_trim(([^]u8)(part))
	filter.part = part
}

@(private = "file")
filter_text :: proc "contextless" (filter: ^Text_Filter, text: cstring) {
	if filter.pattern != nil {
		if util.rz_regex_contains(
			cstring(filter.pattern.val),
			text,
			util.REGEX_ZERO_TERMINATED,
			util.REGEX_EXTENDED,
			0,
		) {
			filter.pattern = filter.pattern.next
		}
	} else if filter.part != nil && util.strstr(text, filter.part) != nil {
		rest := filter.rest
		for rest[0] != 0 && rest[0] != ';' {
			rest = rest[1:]
		}
		next_part(filter, rest[1:] if rest[0] == ';' else nil)
	}
}

// The state of a search in one map.
@(private = "file")
Gadget_Search :: struct {
	core:     ^Core,
	using options: ^Gadget_Search_Context,
	// Of cstring, nil without regular expressions
	patterns: ^util.List,
	// The bytes at from, empty for gadgets of the cache
	data:     []u8,
}

@(private = "file")
is_filter_finished :: proc "contextless" (filter: ^Text_Filter) -> bool {
	return filter.pattern == nil && filter.part == nil
}

// Returns whether the texts of the instructions match the filter of the search. It has
// another meaning if there is a filter for details.
@(private = "file")
matches_text :: proc "contextless" (search: ^Gadget_Search, hits: []^Asm_Hit) -> bool {
	if search.greparg == nil || search.detail_mask != {} || search.mask & {.Print_Detail, .Analyze} != {} {
		return true
	}
	filter: Text_Filter
	if search.regexp {
		filter.pattern = search.patterns.head if search.patterns != nil else nil
	} else {
		next_part(&filter, ([^]u8)(search.greparg))
	}
	defer util.free(rawptr(filter.part))
	for hit in hits {
		if is_filter_finished(&filter) {
			break
		}
		buffer: [32]u8
		bytes: []u8
		if len(search.data) > 0 {
			offset := hit.addr - search.from
			if offset >= u64(len(search.data)) {
				continue
			}
			bytes = search.data[offset:]
		} else {
			if io.rz_io_nread_at(search.core.io, hit.addr, &buffer[0], len(buffer)) < 0 {
				continue
			}
			bytes = buffer[:]
		}
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		status := arch.rz_analysis_op(
			search.core.analysis,
			&op,
			hit.addr,
			raw_data(bytes),
			u64(len(bytes)),
			arch.OP_MASK_DISASM,
		)
		if status >= 0 && op.mnemonic != nil {
			filter_text(&filter, op.mnemonic)
		}
	}
	return is_filter_finished(&filter)
}

// The last instruction of possible gadgets.
@(private = "file")
Gadget_End :: struct {
	// Of the instruction, or of the one in the delay slot
	offset:     int,
	delay_size: c.int,
}

@(private = "file")
find_gadget_ends :: proc "contextless" (search: ^Gadget_Search, ends: ^util.Vector) {
	core := search.core
	length := int(c.int(len(search.data)))
	for offset := 0; offset < length; offset += int(search.increment) {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		data := search.data[offset:length]
		addr := search.from + u64(offset)
		if arch.rz_analysis_op(core.analysis, &op, addr, raw_data(data), u64(len(data)), arch.OP_MASK_BASIC) < 1 {
			continue
		}
		if op.family != .Security && is_gadget_end(search.type, &op, search.allow_conditional) {
			end := Gadget_End{offset + (int(search.increment) if op.delay != 0 else 0), op.delay}
			util.rz_vector_push(ends, &end)
		}
		if util.rz_interrupt_is_breaked(core.intr) {
			return
		}
	}
}

// Returns whether the text is that of no instruction. It is nil if the plugin of the
// architecture does not set the mnemonic.
@(private = "file")
is_invalid_text :: proc "contextless" (text: cstring) -> bool {
	if text == nil {
		return false
	}
	return util.rz_str_ncasecmp(text, "invalid", 7) == 0 || util.rz_str_ncasecmp(text, ".byte", 5) == 0
}

// Disassembles from the offset to the end of a gadget. Returns nil if there is no gadget,
// else the instructions as a vector of ^Asm_Hit. Their bytes are appended to hex.
@(private = "file")
disassemble_gadget :: proc "contextless" (
	search: ^Gadget_Search,
	start: int,
	end: Gadget_End,
	hex: ^util.String_Buffer,
) -> ^util.Pointer_Vector {
	core := search.core
	hitlist := util.rz_pvector_new(rz_core_asm_hit_free)
	if hitlist == nil {
		return nil
	}
	is_valid := false
	defer if !is_valid {
		util.rz_pvector_free(hitlist)
	}
	terminators := 0
	offset := start
	for _ in 0 ..< search.max_instr {
		if offset >= len(search.data) {
			return nil
		}
		data := search.data[offset:]
		addr := search.from + u64(offset)
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		mask := c.uint(arch.OP_MASK_DISASM | arch.OP_MASK_IL)
		status := arch.rz_analysis_op(core.analysis, &op, addr, raw_data(data), u64(len(data)), mask)
		if status < 0 || op.type == arch.OP_TYPE_NOP && op.size == 0 {
			return nil
		}
		if op.family != .Security && is_gadget_end(search.type, &op, false) {
			terminators += 1
		}
		asm_op: arch.Asm_Op
		defer arch.rz_asm_op_fini(&asm_op)
		if arch.rz_asm_disassemble(core.rasm, &asm_op, raw_data(data), c.int(len(data))) < 0 {
			return nil
		}
		if terminators > 1 || is_invalid_text(op.mnemonic) {
			return nil
		}
		hit := rz_core_asm_hit_new()
		if hit == nil {
			return nil
		}
		hit.addr = addr
		hit.len = op.size
		push_pointer(hitlist, hit)
		op_hex := arch.rz_asm_op_get_hex(&asm_op)
		util.rz_strbuf_append(hex, op_hex)
		util.free(rawptr(op_hex))
		if end.offset <= offset {
			is_valid = end.offset == offset
			return hitlist if is_valid else nil
		}
		offset += int(op.size)
	}
	return nil
}

@(private = "file")
node_of :: #force_inline proc "contextless" (node: ^util.RB_Node) -> ^Gadget_Cache_Node {
	return (^Gadget_Cache_Node)(node)
}

@(private = "file")
free_cache_node :: proc "c" (node: ^util.RB_Node, _: rawptr) {
	if node != nil {
		util.rz_pvector_free(node_of(node).hitlist)
		util.free(node)
	}
}

@(private = "file")
compare_cache_node :: proc "c" (addr: rawptr, node: ^util.RB_Node, _: rawptr) -> c.int {
	a, b := (^u64)(addr)^, node_of(node).addr
	return c.int(a > b) - c.int(a < b)
}

@(private = "file")
copy_hitlist :: proc "contextless" (hitlist: ^util.Pointer_Vector) -> ^util.Pointer_Vector {
	copied := util.rz_pvector_new(rz_core_asm_hit_free)
	if copied == nil {
		return nil
	}
	for hit in hits_of(hitlist) {
		new_hit := rz_core_asm_hit_new()
		if new_hit == nil {
			util.rz_pvector_free(copied)
			return nil
		}
		new_hit^ = hit^
		new_hit.code = util.rz_str_dup(hit.code)
		push_pointer(copied, new_hit)
	}
	return copied
}

@(private = "file")
add_to_cache :: proc "contextless" (
	search: ^Gadget_Search,
	addr: u64,
	hitlist: ^util.Pointer_Vector,
	delay_size: c.int,
) -> bool {
	cache := arch.rz_analysis_get_gadget_cache(search.core.analysis, c.uint(search.type))
	if cache == nil {
		return false
	}
	node := new_zeroed(Gadget_Cache_Node)
	if node == nil {
		return false
	}
	node.addr = addr
	node.hitlist = copy_hitlist(hitlist)
	node.delay_size = delay_size
	if node.hitlist == nil {
		util.free(node)
		return false
	}
	if !util.rz_rbtree_insert(&cache.tree, &node.addr, node, compare_cache_node, nil) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to cache gadget for address 0x%llx\n", addr)
		free_cache_node(node, nil)
		return false
	}
	return true
}

// Returns the gadget between the offset and the end if it is new and matches the filter
// for texts.
@(private = "file")
find_gadget :: proc "contextless" (search: ^Gadget_Search, offset: int, end: Gadget_End) -> ^util.Pointer_Vector {
	hex: util.String_Buffer
	defer util.rz_strbuf_fini(&hex)
	hitlist := disassemble_gadget(search, offset, end, &hex)
	if hitlist == nil {
		return nil
	}
	has_delay_slots := end.delay_size == 0 || int(hitlist.v.len) >= 1 + int(end.delay_size)
	// The bytes are equal if the instructions are
	is_new :=
		has_delay_slots &&
		util.rz_strbuf_length(&hex) > 0 &&
		util.ht_su_insert(search.unique_hitlists, cstring(util.rz_strbuf_get(&hex)), 1)
	if is_new &&
	   (!search.cache || add_to_cache(search, search.from + u64(offset), hitlist, end.delay_size)) &&
	   matches_text(search, hits_of(hitlist)) {
		return hitlist
	}
	util.rz_pvector_free(hitlist)
	return nil
}

// Returns true if there are enough results.
@(private = "file")
count_result :: proc "contextless" (search: ^Gadget_Search) -> bool {
	if search.max_count == 0 {
		return false
	}
	search.max_count -= 1
	return search.max_count == 0
}

// Searches and handles the gadget which starts at the offset. Returns true if there are
// enough results.
@(private = "file")
search_at :: proc "contextless" (search: ^Gadget_Search, offset: int, end: Gadget_End) -> bool {
	core := search.core
	old_pc := arch.rz_asm_get_pc(core.rasm)
	defer arch.rz_asm_set_pc(core.rasm, old_pc)
	op: arch.Asm_Op
	data := search.data[offset:]
	size := arch.rz_asm_disassemble(core.rasm, &op, raw_data(data), c.int(len(data)))
	arch.rz_asm_op_fini(&op)
	if size == 0 {
		return false
	}
	addr := search.from + u64(offset)
	arch.rz_asm_set_pc(core.rasm, addr)
	hitlist := find_gadget(search, offset, end)
	if hitlist == nil {
		return false
	}
	defer util.rz_pvector_free(hitlist)
	if search.max_count == 0 {
		// Only the cache is completed
		return false
	}
	if !passes_filters(core, search, hits_of(hitlist), end.delay_size, addr) ||
	   !rz_core_handle_gadget_request_type(core, search, hitlist, end.delay_size) {
		return false
	}
	return count_result(search) && !search.cache
}

@(private = "file")
Search_Status :: enum {
	Ok,
	Failed,
	Interrupted,
}

// Searches between from and to, which are in one map.
@(private = "file")
search_map :: proc "contextless" (search: ^Gadget_Search) -> Search_Status {
	core := search.core
	size := search.to - search.from
	data := ([^]u8)(util.calloc(c.size_t(size), 1))
	defer util.free(data)
	if data == nil || io.rz_io_nread_at(core.io, search.from, data, c.size_t(size)) < 0 {
		return .Failed
	}
	search.data = data[:size]
	defer search.data = nil
	end_vector: util.Vector
	util.rz_vector_init(&end_vector, size_of(Gadget_End), nil, nil)
	defer util.rz_vector_fini(&end_vector)
	find_gadget_ends(search, &end_vector)
	ends := elements_of(&end_vector, Gadget_End)
	if len(ends) == 0 {
		return .Failed
	}
	if util.rz_interrupt_is_breaked(core.intr) {
		return .Interrupted
	}
	// The gadgets for an end start in this distance in front of it
	step := int(search.increment)
	distance := int(c.int(int(search.max_instr) * (MAX_INSTRUCTION_SIZE if step == 1 else step)))
	for offset := 0; offset < len(search.data) && (search.cache || search.max_count > 0); offset += step {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		if offset > ends[0].offset {
			ends = ends[1:]
			if len(ends) == 0 {
				break
			}
			offset = max(ends[0].offset - distance, 0)
		}
		if search_at(search, offset, ends[0]) {
			break
		}
	}
	return .Ok
}

@(private = "file")
search_cache :: proc "contextless" (search: ^Gadget_Search, cache: ^arch.Gadget_Cache) -> bool {
	iterator := util.rz_rbtree_lower_bound_forward(cache.tree, &search.from, compare_cache_node, nil)
	for iterator.length > 0 {
		node := node_of(iterator.path[iterator.length - 1])
		if node.addr >= search.to {
			break
		}
		util.rz_rbtree_iter_next(&iterator)
		hits := hits_of(node.hitlist)
		if !matches_text(search, hits) || !passes_filters(search.core, search, hits, node.delay_size, node.addr) {
			continue
		}
		if !rz_core_handle_gadget_request_type(search.core, search, node.hitlist, node.delay_size) {
			return false
		}
		if count_result(search) {
			break
		}
	}
	return true
}

@(private = "file")
log_info :: proc "contextless" (message: cstring) {
	util.rz_log(#procedure, #file, #line, .Info, nil, message)
}

// Uses the cache if it was made with the same options. Else a new one is prepared, and
// is_used is false.
@(private = "file")
use_cache :: proc "contextless" (search: ^Gadget_Search) -> (is_used: bool, status: Search_Status) {
	analysis := search.core.analysis
	cache := arch.rz_analysis_get_gadget_cache(analysis, c.uint(search.type))
	if cache != nil {
		is_valid :=
			search.from >= cache.from &&
			search.to <= cache.to &&
			search.max_instr == cache.max_instr &&
			search.allow_conditional == cache.allow_conditional
		if is_valid {
			log_info("core: Using gadget cache\n")
			if search_cache(search, cache) {
				return true, .Ok
			}
			report_error("core: Failed to print gadgets from cache\n")
			return true, .Failed
		}
		log_info("core: Parameters change detected, Rebuilding cache\n")
	}
	cache = new_zeroed(arch.Gadget_Cache)
	if cache == nil {
		report_error("core: Failed to allocate gadget cache\n")
		return true, .Failed
	}
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"core: Building gadget cache for address range 0x%llx - 0x%llx\n",
			search.from,
			search.to,
		)
	}
	cache^ = {
		from              = search.from,
		to                = search.to,
		max_instr         = search.max_instr,
		allow_conditional = search.allow_conditional,
		free              = free_cache_node,
	}
	arch.rz_analysis_set_gadget_cache(analysis, cache, c.uint(search.type))
	return false, .Ok
}

// The result is that of the last map.
@(private = "file")
search_maps :: proc "contextless" (search: ^Gadget_Search, range: util.Address_Interval) -> (status: Search_Status) {
	core := search.core
	maps := rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in")
	if maps == nil {
		return
	}
	defer util.rz_list_free(maps)
	node := maps.head
	for io_map in next_list_value(&node, ^io.Map) {
		if !io.intervals_overlap(range, io_map.interval) {
			continue
		}
		part := io.intersection(range, io_map.interval)
		search.from = part.addr
		search.to = io.interval_end(part)
		if util.rz_interrupt_is_breaked(core.intr) {
			return
		}
		status = search_map(search)
		if status == .Interrupted {
			return
		}
	}
	return
}

// Searches the range in the configuration, or its part between from and to if one of
// them is set.
@(export)
rz_core_gadget_search :: proc "c" (core: ^Core, options: ^Gadget_Search_Context) -> Command_Status {
	if !util.precondition(core != nil && core.search != nil && options != nil) {
		return .Error
	}
	range, ok := configured_range(core)
	if !ok {
		return .Error
	}
	if options.max_instr <= 1 {
		report_error("core: Gadget length (gadget.len) must be greater than 1.\n")
		if options.max_instr == 1 {
			report_error(
				"core: For gadget.len = 1, use /c to search for single instructions. See /c? for help.\n",
			)
		}
		return .Error
	}
	options.increment = search_step(core, options.arch, options.increment)
	if options.max_count == 0 {
		options.max_count = max(u64)
	}
	if options.ret_val {
		options.buf = util.rz_strbuf_new(nil)
	}
	options.unique_hitlists = util.ht_su_new(.Duplicate)
	defer {
		util.ht_su_free(options.unique_hitlists)
		options.unique_hitlists = nil
	}
	if options.from != 0 || options.to != 0 {
		range = io.intersection(range, {options.from, options.to - options.from})
	}
	search := Gadget_Search {
		core     = core,
		options  = options,
		patterns = rz_core_gadget_handle_grep_args(options.greparg, options.regexp),
	}
	defer util.rz_list_free(search.patterns)

	if options.state != nil {
		rz_cmd_state_output_array_start(options.state)
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	// The analysis of the gadgets executes them with the registers of the user
	registers := arch.rz_analysis_get_reg(core.analysis)
	regs.rz_reg_arena_push(registers)
	defer regs.rz_reg_arena_pop(registers)
	is_cached := false
	status: Search_Status
	if options.cache {
		options.from = range.addr
		options.to = io.interval_end(range)
		is_cached, status = use_cache(&search)
	}
	if !is_cached {
		status = search_maps(&search, range)
	}
	if util.rz_interrupt_is_breaked(core.intr) {
		libc.fprintf(libc.stderr, "\n")
	}
	if options.state != nil {
		rz_cmd_state_output_array_end(options.state)
	}
	return .Ok if status == .Ok else .Error
}

@(export)
rz_core_gadget_info :: proc "c" (core: ^Core, options: ^Gadget_Search_Context) -> Command_Status {
	if !util.precondition(core != nil && core.analysis != nil && options != nil) {
		return .Error
	}
	return rz_core_gadget_search(core, options)
}
