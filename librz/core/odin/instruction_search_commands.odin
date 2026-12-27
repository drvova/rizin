// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which search instructions, deltas and references and print each hit at once. They use
// core.search with its state instead of rz_search_on_io().
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import search "rz:search/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// Of a hit, which the commands show.
@(private = "file")
MAX_SHOWN_BYTES :: 40

// Bytes which can be read for one instruction.
@(private = "file")
MAX_INSTRUCTION :: 32

// A running search. The commands of the user can change the configuration while it runs.
@(private = "file")
Legacy_Search :: struct {
	core:        ^Core,
	// Between search.from and search.to
	range:       util.Address_Interval,
	// Of ^io.Map
	boundaries:  ^util.List,
	hit_command: cstring,
	hit_prefix:  cstring,
	sets_flags:  bool,
	shows_bytes: bool,
	// Whether search.kwidx stays as it is
	keeps_index: bool,
	// nil if the output is text
	json:        ^util.Pj,
}

// Returns false if the command failed, without JSON output then.
@(private = "file")
Legacy_Body :: proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool

@(private = "file")
copy_of_option :: proc "contextless" (core: ^Core, key: cstring) -> cstring {
	return util.rz_str_dup(text_or_empty(config.rz_config_get(core.config, key)))
}

@(private = "file")
read_search_range :: proc "contextless" (core: ^Core) -> (range: util.Address_Interval, ok: bool) {
	from := config.rz_config_get_i(core.config, "search.from")
	to := config.rz_config_get_i(core.config, "search.to")
	if from > to && to != 0 {
		report_error("core: search.from > search.to is not supported\n")
		return
	}
	if from == max(u64) && to == max(u64) {
		// Without the last address, because the size of the full address space does not fit
		return {0, max(u64)}, true
	}
	if from == to {
		report_error("core: `from` address is equal `to`\n")
		return
	}
	return {from, to - from}, true
}

@(private = "file")
search_configured_range :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
	body: Legacy_Body,
) -> bool {
	s := Legacy_Search {
		core = core,
	}
	s.range = read_search_range(core) or_return
	s.hit_command = copy_of_option(core, "cmd.hit")
	s.hit_prefix = copy_of_option(core, "search.prefix")
	s.shows_bytes = config.rz_config_get_i(core.config, "search.show") != 0
	s.sets_flags = config.rz_config_get_i(core.config, "search.flags") != 0
	s.boundaries = rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in")
	core.search.alignment = c.int(config.rz_config_get_i(core.config, "search.align"))
	core.search.max_hits = config.rz_config_get_i(core.config, "search.maxhits")
	core.search.overlap = config.rz_config_get_i(core.config, "search.overlap") != 0
	if mode == .Json {
		s.json = util.pj_new()
	}
	ok := body(&s, argc, argv)
	if !s.keeps_index {
		config.rz_config_set_i(core.config, "search.kwidx", u64(core.search.keyword_count))
	}
	if ok && s.json != nil {
		cons.rz_cons_println(core.cons, cstring(util.pj_string(s.json)))
	}
	util.pj_free(s.json)
	util.rz_list_free(s.boundaries)
	util.free(rawptr(s.hit_command))
	util.free(rawptr(s.hit_prefix))
	return ok
}

@(private = "file")
run_legacy_search :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
	body: Legacy_Body,
) -> Command_Status {
	if !util.precondition(core != nil && argv != nil) {
		return .Error
	}
	if core.io == nil {
		report_error("core: Can't search if we don't have an open file.\n")
		return .Error
	}
	if core.in_search {
		report_error("core: Can't search from within a search.\n")
		return .Error
	}
	core.in_search = true
	util.rz_spaces_push(&core.flags.spaces, "search")
	ok := search_configured_range(core, argc, argv, mode, body)
	core.num.value = core.search.hit_count
	core.in_search = false
	util.rz_spaces_pop(&core.flags.spaces)
	search.rz_search_kw_reset(core.search)
	return status_of(c.bool(ok))
}

// Joins the arguments, each with a space in front of it. Returns nil without arguments. The
// caller owns the text.
@(private = "file")
join_arguments :: proc "contextless" (argc: c.int, argv: [^]cstring) -> cstring {
	if argc < 2 {
		return nil
	}
	joined := util.rz_strbuf_new(nil)
	for argument in argv[1:argc] {
		util.rz_strbuf_appendf(joined, " %s", argument)
	}
	return cstring(util.rz_strbuf_drain(joined))
}

@(private = "file")
set_hit_flag :: proc "contextless" (s: ^Legacy_Search, addr: u64, size, keyword, count: c.int) {
	name: [128]u8
	libc.snprintf(raw_data(&name), len(name), "%s%d_%d", s.hit_prefix, keyword, count)
	flag.rz_flag_set(s.core.flags, cstring(raw_data(&name)), addr, u32(size))
}

@(private = "file")
run_configured_command :: proc "contextless" (s: ^Legacy_Search, addr: u64) {
	if !util.str_is_empty(s.hit_command) {
		run_hit_command(s.core, addr, s.hit_command)
	}
}

@(private = "file")
print_delta_hit :: proc "contextless" (s: ^Legacy_Search, addr: u64, keyword, count, length: c.int) {
	digits: [MAX_SHOWN_BYTES * 2 + len("...") + 1]u8
	shows_bytes := s.shows_bytes && length > 1
	if shows_bytes {
		bytes: [MAX_SHOWN_BYTES]u8
		shown := min(length, MAX_SHOWN_BYTES)
		io.rz_io_read_at_mapped(s.core.io, addr, raw_data(&bytes), c.size_t(shown))
		util.rz_hex_bin2str(raw_data(&bytes), shown, raw_data(&digits))
		if shown < length {
			copy(digits[2 * shown:], "...")
		}
	}
	text := cstring(raw_data(&digits))
	if s.json != nil {
		util.pj_o(s.json)
		util.pj_kn(s.json, "offset", addr)
		if shows_bytes {
			util.pj_ks(s.json, "type", "hexpair")
			util.pj_ks(s.json, "data", text)
		} else {
			util.pj_ki(s.json, "len", length)
		}
		util.pj_end(s.json)
		return
	}
	console, prefix := s.core.cons, s.hit_prefix
	if shows_bytes {
		cons.rz_cons_printf(console, "0x%08llx %s%d_%d %s\n", addr, prefix, keyword, count, text)
	} else if s.sets_flags {
		cons.rz_cons_printf(console, "%s%d_%d\n", prefix, keyword, count)
	} else {
		cons.rz_cons_printf(console, "f %s%d_%d %d @ 0x%08llx\n", prefix, keyword, count, length, addr)
	}
}

@(private = "file")
handle_delta_hit :: proc "c" (keyword: ^search.Keyword, user: rawptr, addr: u64) -> c.int {
	s := (^Legacy_Search)(user)
	// n differences are between n + 1 bytes
	length := c.int(keyword.length) + 1
	print_delta_hit(s, addr, keyword.index, keyword.count, length)
	if s.sets_flags {
		set_hit_flag(s, addr, length, keyword.index, keyword.count)
	}
	run_configured_command(s, addr)
	return 1
}

@(private = "file")
print_progress :: proc "contextless" (s: ^Legacy_Search, at, to: u64) {
	if s.json != nil {
		return
	}
	hits := c.int(s.core.search.hit_count)
	if s.core.cons.columns < 50 {
		libc.fprintf(libc.stderr, "\r[  ]  0x%08llx  hits = %d   \r%s", at, hits, cstring("[# ]"))
	} else {
		libc.fprintf(
			libc.stderr,
			"\r[  ]  0x%08llx < 0x%08llx  hits = %d   \r%s",
			at, to, hits, cstring("[# ]"),
		)
	}
}

// Searches the keywords of core.search in one range. Returns false when there are enough hits.
@(private = "file")
search_deltas_in :: proc "contextless" (s: ^Legacy_Search, range: util.Address_Interval, block: [^]u8) -> bool {
	core := s.core
	finder := core.search
	to := io.interval_end(range)
	previous_hits := finder.hit_count
	if s.json == nil {
		first := (^search.Keyword)(list_first(finder.keywords))
		length := c.int(first.length) if first != nil else 0
		libc.fprintf(
			libc.stderr,
			"Searching %d %s in [0x%llx,0x%llx)\n",
			length, cstring("bytes" if length > 1 else "byte"), range.addr, to,
		)
	}
	node := finder.keywords.head
	for keyword in next_list_value(&node, ^search.Keyword) {
		keyword.last = 0
	}
	at := range.addr
	// The end is 0 if the last address belongs to the range
	for at != to {
		print_progress(s, at, to)
		if util.rz_interrupt_is_breaked(core.intr) {
			libc.fprintf(libc.stderr, "\n\n")
			break
		}
		if !io.rz_io_is_valid_offset(core.io, at, 0) {
			break
		}
		length := min(u64(core.blocksize), to - at)
		io.rz_io_read_at_mapped(core.io, at, block, c.size_t(length))
		search.rz_search_update(finder, at, block, c.long(length))
		if finder.max_hits > 0 && finder.hit_count >= finder.max_hits {
			return false
		}
		at += length
	}
	print_progress(s, at, to)
	cons.rz_cons_clear_line(core.cons, libc.stderr)
	core.num.value = finder.hit_count
	if s.json == nil {
		libc.fprintf(libc.stderr, "hits: %lld\n", i64(finder.hit_count - previous_hits))
	}
	return true
}

@(private = "file")
search_deltas :: proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
	core := s.core
	finder := core.search
	deltas := join_arguments(argc, argv)
	if deltas == nil {
		report_error("core: Missing delta\n")
		return true
	}
	search.rz_search_reset(finder, .Delta_Key)
	search.rz_search_kw_add(finder, search.rz_search_keyword_new_hexmask(deltas, nil))
	util.free(rawptr(deltas))
	search.rz_search_begin(finder)
	config.rz_config_set_i(core.config, "search.kwidx", u64(finder.keyword_count))

	if s.json != nil {
		util.pj_a(s.json)
	} else if !s.sets_flags {
		cons.rz_cons_printf(core.cons, "fs hits\n")
	}
	finder.is_inverse = 0
	if finder.keyword_count > 0 {
		search.rz_search_set_callback(finder, handle_delta_hit, s)
		block := ([^]u8)(util.malloc(c.size_t(core.blocksize)))
		if block == nil {
			return false
		}
		util.rz_interrupt_break_push(core.intr, nil, nil)
		node := s.boundaries.head if s.boundaries != nil else nil
		for mapping in next_list_value(&node, ^io.Map) {
			if !io.intervals_overlap(s.range, mapping.interval) {
				continue
			}
			if util.rz_interrupt_is_breaked(core.intr) {
				break
			}
			if !search_deltas_in(s, io.intersection(s.range, mapping.interval), block) {
				break
			}
		}
		util.rz_interrupt_break_pop(core.intr)
		util.free(block)
	} else {
		report_error("core: No keywords defined\n")
	}
	if s.json != nil {
		util.pj_end(s.json)
	}
	return true
}

// What the text of /a commands is compared with.
@(private = "file")
Instruction_Property :: enum {
	Mnemonic,
	Family,
	Type,
}

@(private = "file")
has_property :: proc "contextless" (op: ^arch.Analysis_Op, property: Instruction_Property, wanted: cstring) -> bool {
	is_any := util.str_is_empty(wanted)
	switch property {
	case .Mnemonic:
		return op.mnemonic != nil && (is_any || bool(util.rz_str_startswith(op.mnemonic, wanted)))
	case .Family:
		name := arch.rz_analysis_op_family_to_string(c.int(op.family))
		return name != nil && (is_any || wanted == name)
	case .Type:
		name := arch.rz_analysis_optype_to_string(c.int(op.type))
		if name == nil {
			return false
		}
		if is_any || wanted == "cswi" {
			// The conditional ones are found too
			return is_any || name == "swi"
		}
		if wanted != name {
			return false
		}
		return libc.strstr(wanted, "swi") == nil || op.cond == .Al
	}
	return false
}

@(private = "file")
print_instruction :: proc "contextless" (
	s: ^Legacy_Search,
	op: ^arch.Analysis_Op,
	addr: u64,
	size: c.int,
	property: Instruction_Property,
) {
	core := s.core
	text := rz_core_op_str(core, addr)
	if s.json != nil {
		util.pj_o(s.json)
		util.pj_kn(s.json, "addr", addr)
		util.pj_ki(s.json, "size", size)
		util.pj_ks(s.json, "opstr", text)
		util.pj_end(s.json)
	} else if property == .Family {
		family := arch.rz_analysis_op_family_to_string(c.int(op.family))
		cons.rz_cons_printf(core.cons, "0x%08llx %d %s %s\n", addr, size, family, text)
	} else {
		cons.rz_cons_printf(core.cons, "0x%08llx %d %s\n", addr, size, text)
	}
	util.free(rawptr(text))
}

// The distance from an instruction to the next one to look at.
@(private = "file")
step_behind :: proc "contextless" (s: ^Legacy_Search, size: c.int) -> u64 {
	alignment := s.core.search.alignment
	return u64(alignment) if alignment > 1 else u64(size)
}

@(private = "file")
search_property :: proc "contextless" (
	s: ^Legacy_Search,
	argc: c.int,
	argv: [^]cstring,
	property: Instruction_Property,
) -> bool {
	core := s.core
	arguments := join_arguments(argc, argv)
	defer util.free(rawptr(arguments))
	wanted := util.rz_str_trim_head_ro(text_or_empty(arguments))
	if s.json != nil {
		util.pj_a(s.json)
	}
	defer if s.json != nil {
		util.pj_end(s.json)
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	keyword := core.search.keyword_count
	count: c.int
	node := s.boundaries.head if s.boundaries != nil else nil
	for mapping in next_list_value(&node, ^io.Map) {
		at, to := mapping.interval.addr, io.interval_end(mapping.interval)
		for at < to && !util.rz_interrupt_is_breaked(core.intr) {
			data: [MAX_INSTRUCTION]u8
			io.rz_io_read_at_mapped(core.io, at, raw_data(&data), len(data))
			op: arch.Analysis_Op
			arch.rz_analysis_op_init(&op)
			size := arch.rz_analysis_op(
				core.analysis, &op, at,
				raw_data(&data), len(data),
				arch.OP_MASK_BASIC | arch.OP_MASK_DISASM,
			)
			is_hit := size > 0 && has_property(&op, property, wanted)
			if is_hit {
				print_instruction(s, &op, at, size, property)
			}
			arch.rz_analysis_op_fini(&op)
			if is_hit {
				if !util.str_is_empty(wanted) && s.sets_flags {
					set_hit_flag(s, at, size, keyword, count)
				}
				run_configured_command(s, at)
				count += 1
				if core.search.max_hits != 0 && u64(count) >= core.search.max_hits {
					return true
				}
			}
			step := step_behind(s, size) if size > 0 else 1
			if step >= to - at {
				break
			}
			at += step
		}
	}
	return true
}

@(private = "file")
Assembly_Search :: struct {
	// What rz_core_asm_strsearch() compares, as a letter, or 0 for the text of the instruction.
	kind:          c.int,
	is_regex:      bool,
	is_every_byte: bool,
}

@(private = "file")
print_assembly_hit :: proc "contextless" (s: ^Legacy_Search, hit: ^Asm_Hit, replaces_names: bool) {
	core := s.core
	if s.json != nil {
		util.pj_o(s.json)
		util.pj_kn(s.json, "offset", hit.addr)
		util.pj_ki(s.json, "len", hit.len)
		util.pj_ks(s.json, "code", hit.code)
		util.pj_end(s.json)
		return
	}
	filtered: [128]u8
	code := hit.code
	if replaces_names {
		hint := arch.rz_analysis_hint_get(core.analysis, hit.addr)
		code = cstring(raw_data(&filtered))
		arch.rz_parse_filter(
			core.parser, hit.addr, core.flags, hint, hit.code,
			code, len(filtered),
			core.print.big_endian != 0,
		)
		arch.rz_analysis_hint_free(hint)
	}
	cons.rz_cons_printf(core.cons, "0x%08llx   # %i: %s\n", hit.addr, hit.len, code)
}

@(private = "file")
search_assembly :: proc "contextless" (
	s: ^Legacy_Search,
	argc: c.int,
	argv: [^]cstring,
	how: Assembly_Search,
) -> bool {
	core := s.core
	wanted := join_arguments(argc, argv)
	defer util.free(rawptr(wanted))
	max_hits := c.int(config.rz_config_get_i(core.config, "search.maxhits"))
	replaces_names := config.rz_config_get_i(core.config, "asm.sub.names") != 0
	keyword := core.search.keyword_count
	count: c.int
	if s.json != nil {
		util.pj_a(s.json)
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	node := s.boundaries.head if s.boundaries != nil else nil
	for mapping in next_list_value(&node, ^io.Map) {
		if !io.intervals_overlap(s.range, mapping.interval) {
			continue
		}
		if util.rz_interrupt_is_breaked(core.intr) || (max_hits != 0 && count >= max_hits) {
			break
		}
		hits := rz_core_asm_strsearch(
			core, wanted,
			mapping.interval.addr, io.interval_end(mapping.interval),
			max_hits - count if max_hits != 0 else 0,
			c.int(how.is_regex), c.int(how.is_every_byte), how.kind,
		)
		if hits == nil {
			continue
		}
		hit_node := hits.head
		for hit in next_list_value(&hit_node, ^Asm_Hit) {
			if util.rz_interrupt_is_breaked(core.intr) {
				break
			}
			if !util.str_is_empty(s.hit_command) {
				rz_core_cmdf(core, "%s @ 0x%llx", s.hit_command, hit.addr)
			}
			print_assembly_hit(s, hit, replaces_names)
			if s.sets_flags {
				set_hit_flag(s, hit.addr, hit.len, keyword, count)
			}
			count += 1
		}
		util.rz_list_free(hits)
	}
	util.rz_interrupt_break_pop(core.intr)
	if s.json != nil {
		util.pj_end(s.json)
	}
	return true
}

// Finds the number of the system call in the last move to its register.
@(private = "file")
Syscall_Search :: struct {
	// Parts of the ESIL text of a move to the register. The second one can be nil.
	assignment:       cstring,
	short_assignment: cstring,
	number:           c.int,
	count:            c.int,
}

@(private = "file")
note_syscall_number :: proc "contextless" (state: ^Syscall_Search, op: ^arch.Analysis_Op) {
	if op.type != arch.OP_TYPE_MOV || op.val == max(u64) {
		return
	}
	esil := cstring(util.rz_strbuf_get(&op.esil))
	if esil == nil {
		return
	}
	if libc.strstr(esil, state.assignment) != nil ||
	   (state.short_assignment != nil && libc.strstr(esil, state.short_assignment) != nil) {
		state.number = c.int(op.val)
	}
}

@(private = "file")
handle_syscall :: proc "contextless" (
	s: ^Legacy_Search,
	state: ^Syscall_Search,
	addr: u64,
	size: c.int,
	value: u64,
) {
	core := s.core
	vector := c.int(value) if value > 0 else -1
	item := syscall.rz_syscall_get(arch.rz_analysis_get_syscall(core.analysis), state.number, vector)
	name := item.name if item != nil else "syscall"
	if item != nil {
		cons.rz_cons_printf(core.cons, "0x%08llx %s\n", addr, name)
	}
	if s.sets_flags {
		flag_name := util.rz_str_newf(
			"%s%d_%d.%s",
			s.hit_prefix, core.search.keyword_count, state.count, name,
		)
		flag.rz_flag_set(core.flags, flag_name, addr, u32(size))
		util.free(rawptr(flag_name))
	}
	syscall.rz_syscall_item_free(item)
	run_configured_command(s, addr)
	state.count += 1
	state.number = 0
}

// Returns false when there are enough hits.
@(private = "file")
search_syscalls_in :: proc "contextless" (
	s: ^Legacy_Search,
	state: ^Syscall_Search,
	from, to: u64,
	buffer: []u8,
) -> bool {
	core := s.core
	alignment := core.search.alignment
	min_size := max(1, arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size))
	at, index := from, u64(0)
	for at < to && !util.rz_interrupt_is_breaked(core.intr) {
		if index >= u64(len(buffer) - MAX_INSTRUCTION) {
			index = 0
		}
		if index == 0 {
			io.rz_io_read_at_mapped(core.io, at, raw_data(buffer), len(buffer))
		}
		step := u64(1)
		if alignment <= 1 || at % u64(alignment) == 0 {
			op: arch.Analysis_Op
			arch.rz_analysis_op_init(&op)
			rest := buffer[index:]
			size := arch.rz_analysis_op(
				core.analysis, &op, at,
				raw_data(rest), u64(len(rest)),
				arch.OP_MASK_ESIL,
			)
			note_syscall_number(state, &op)
			is_syscall := op.type == arch.OP_TYPE_SWI && size != 0
			value := op.val
			arch.rz_analysis_op_fini(&op)
			if is_syscall {
				handle_syscall(s, state, at, size, value)
				if core.search.max_hits > 0 && u64(state.count) >= core.search.max_hits {
					return false
				}
			}
			if alignment > 1 || size > 0 {
				step = step_behind(s, size)
			} else {
				step = u64(min_size) + 1
			}
		}
		if step >= to - at {
			break
		}
		index += step
		at += step
	}
	return true
}

@(private = "file")
search_syscalls :: proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
	core := s.core
	buffer_size := max(64, int(core.blocksize))
	buffer := ([^]u8)(util.malloc(c.size_t(buffer_size)))
	if buffer == nil {
		util.rz_log(
			#procedure, #file, #line, .Error, nil,
			"core: Cannot allocate %d byte(s)\n",
			c.int(buffer_size),
		)
		return true
	}
	here := core.offset
	registers := arch.rz_analysis_get_reg(core.analysis)
	name := regs.rz_reg_get_name(registers, debug.ROLE_SN)
	state := Syscall_Search {
		assignment = util.rz_str_newf("%s,=", name),
	}
	if arch.rz_asm_get_bits(core.rasm) == 64 {
		if short := regs.rz_reg_64_to_32(registers, name); short != nil {
			state.short_assignment = util.rz_str_newf("%s,=", short)
		}
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	node := s.boundaries.head if s.boundaries != nil else nil
	for mapping in next_list_value(&node, ^io.Map) {
		from, to := mapping.interval.addr, io.interval_end(mapping.interval)
		if from >= to {
			report_error("core: `from` value must be lower than `to` value\n")
			break
		}
		if to == max(u64) {
			report_error("core: Invalid destination boundary\n")
			break
		}
		if !search_syscalls_in(s, &state, from, to, buffer[:buffer_size]) {
			break
		}
	}
	rz_core_seek(core, here, true)
	util.rz_interrupt_break_pop(core.intr)
	util.free(rawptr(state.assignment))
	util.free(rawptr(state.short_assignment))
	util.free(buffer)
	return true
}

// Prints the addresses of jumps to themselves.
@(private = "file")
search_endless_loops :: proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
	LENGTH :: 24
	core := s.core
	node := s.boundaries.head if s.boundaries != nil else nil
	for mapping in next_list_value(&node, ^io.Map) {
		size := mapping.interval.size
		data := ([^]u8)(util.calloc(c.size_t(size), 1))
		if data == nil {
			continue
		}
		start := mapping.interval.addr
		io.rz_io_read_at_mapped(core.io, start, data, c.size_t(size))
		offset := u64(0)
		for offset < size && size - offset > LENGTH {
			at := start + offset
			op: arch.Analysis_Op
			arch.rz_analysis_op_init(&op)
			arch.rz_analysis_op(core.analysis, &op, at, data[offset:], LENGTH, arch.OP_MASK_HINT)
			if at == op.jump {
				cons.rz_cons_printf(core.cons, "0x%08llx\n", at)
			}
			offset += u64(max(op.size, 0)) + 1
			arch.rz_analysis_op_fini(&op)
		}
		util.free(data)
	}
	return true
}

// Prints the instructions which the bytes at address 0 are with every value of one of them.
@(private = "file")
try_byte_values :: proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
	core := s.core
	index := c.int(util.rz_num_math_ut64(core.num, argv[1])) if argc > 1 else 0
	data: [32]u8
	io.rz_io_read_at_mapped(core.io, 0, raw_data(&data), len(data))
	if index < 0 || index >= len(data) - 1 {
		return true
	}
	for value in 0 ..= 0xff {
		data[index] = u8(value)
		op: arch.Asm_Op
		if arch.rz_asm_disassemble(core.rasm, &op, raw_data(&data), len(data)) > 0 {
			text := cstring(util.rz_strbuf_get(&op.buf_asm))
			if libc.strstr(text, "invalid") == nil && libc.strstr(text, "unaligned") == nil {
				cons.rz_cons_printf(core.cons, "%02x  %s\n", c.int(value), text)
			}
		}
		arch.rz_asm_op_fini(&op)
	}
	return true
}

@(private = "file")
report_chunk_usage :: proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
	report_error("core: Usage: /+ [string]\n")
	return true
}

// Searches the parts of a string, which are made smaller until each is found.
@(private = "file")
search_chunks :: proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
	core := s.core
	arguments := join_arguments(argc, argv)
	if arguments == nil {
		return report_chunk_usage(s, argc, argv)
	}
	defer util.free(rawptr(arguments))
	text := ([^]u8)(arguments)[1:]
	length := util.rz_str_unescape(text)
	digits := ([^]u8)(util.malloc(2 * c.size_t(max(length, 0)) + 1))
	if digits == nil {
		return false
	}
	defer util.free(digits)
	max_chunk := c.int(config.rz_config_get_i(core.config, "search.chunk"))
	if max_chunk < 1 {
		max_chunk = arch.rz_asm_get_bits(core.rasm) / 8
	}
	max_chunk = min(length, max_chunk)
	log_chunk :: proc "contextless" (format: cstring, value: $T) {
		util.rz_log(#procedure, #file, #line, .Error, nil, format, value)
	}
	log_chunk("core: Using chunksize: %d\n", max_chunk)
	core.in_search = false
	for start := c.int(0); start < length; {
		chunk := max_chunk
		for {
			util.rz_hex_bin2str(text[start:], min(chunk, length - start), digits)
			log_chunk("core: /x %s\n", cstring(digits))
			rz_core_cmdf(core, "/x %s", cstring(digits))
			if core.num.value != 0 {
				break
			}
			chunk -= 1
			if chunk < 1 {
				report_error("core: Oops\n")
				s.keeps_index = true
				return true
			}
			log_chunk("core: Repeat with chunk size %d\n", chunk)
		}
		start += chunk
	}
	return true
}

@(private = "file")
search_references_to :: proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
	core := s.core
	target := util.rz_num_math_ut64(core.num, argv[1]) if argc > 1 else core.offset
	if argc > 1 && target == 0 {
		report_error("core: Cannot find null references.\n")
		return false
	}
	if s.json != nil {
		util.pj_a(s.json)
	}
	node := s.boundaries.head if s.boundaries != nil else nil
	for mapping in next_list_value(&node, ^io.Map) {
		from, to := mapping.interval.addr, io.interval_end(mapping.interval)
		rz_core_analysis_search(core, from, to, target, 0)
		print_references_in(core, target, from, to, s.json, s.hit_command)
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
	}
	if s.json != nil {
		util.pj_end(s.json)
	}
	return true
}

// "/a1"
@(export)
rz_cmd_search_assemble_1_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(core, argc, argv, .Standard, try_byte_values)
}

// "/aI"
@(export)
rz_cmd_search_assemble_I_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(core, argc, argv, .Standard, search_endless_loops)
}

// "/aa"
@(export)
rz_cmd_search_assemble_a_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_assembly(s, argc, argv, {kind = 'a'})
		},
	)
}

// "/ac"
@(export)
rz_cmd_search_assemble_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_assembly(s, argc, argv, {kind = 'c'})
		},
	)
}

// "/ad"
@(export)
rz_cmd_search_assemble_d_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_assembly(s, argc, argv, {})
		},
	)
}

// "/ad/"
@(export)
rz_cmd_search_assemble_d_slash_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_assembly(s, argc, argv, {is_regex = true})
		},
	)
}

// "/ad/a"
@(export)
rz_cmd_search_assemble_d_slasha_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_assembly(s, argc, argv, {is_regex = true, is_every_byte = true})
		},
	)
}

// "/ae"
@(export)
rz_cmd_search_assemble_e_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_assembly(s, argc, argv, {kind = 'e'})
		},
	)
}

// "/ai"
@(export)
rz_cmd_search_assemble_i_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_assembly(s, argc, argv, {kind = 'i'})
		},
	)
}

// "/ao"
@(export)
rz_cmd_search_assemble_o_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_assembly(s, argc, argv, {kind = 'o', is_every_byte = true})
		},
	)
}

// "/af"
@(export)
rz_cmd_search_assemble_f_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_property(s, argc, argv, .Family)
		},
	)
}

// "/am"
@(export)
rz_cmd_search_assemble_m_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_property(s, argc, argv, .Mnemonic)
		},
	)
}

// "/at"
@(export)
rz_cmd_search_assemble_t_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, mode,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			return search_property(s, argc, argv, .Type)
		},
	)
}

// "/as"
@(export)
rz_cmd_search_assemble_s_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(core, argc, argv, .Standard, search_syscalls)
}

// "/d"
@(export)
rz_cmd_search_deltified_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(core, argc, argv, mode, search_deltas)
}

// "/r"
@(export)
rz_cmd_search_reference_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(core, argc, argv, mode, search_references_to)
}

// "/al"
@(export)
rz_cmd_search_assemble_l_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return run_legacy_search(
		core, argc, argv, .Standard,
		proc "contextless" (s: ^Legacy_Search, argc: c.int, argv: [^]cstring) -> bool {
			rz_core_cmd0(s.core, "aoma")
			return true
		},
	)
}

// "/+"
@(export)
rz_cmd_search_str_chunk_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	body: Legacy_Body = search_chunks if mode == .Standard else report_chunk_usage
	return run_legacy_search(core, argc, argv, mode, body)
}
