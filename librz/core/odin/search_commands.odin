// SPDX-FileCopyrightText: 2026 MrQuantum1915 <darshanpatelgdh@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which search bytes, strings, values, hashes and other data in memory (/).
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import search "rz:search/odin"
import util "rz:util/odin"

// Returns false if another search is running. Else leave_search() has to follow.
@(private)
enter_search :: proc "contextless" (core: ^Core) -> bool {
	if core.in_search {
		report_error("core: recursive search is forbidden.\n")
		return false
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	core.in_search = true
	return true
}

@(private)
leave_search :: proc "contextless" (core: ^Core) {
	util.rz_interrupt_break_pop(core.intr)
	core.in_search = false
}

@(private = "file")
print_hit :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	hit: ^search.Hit,
	flag_name, detail: cstring,
) {
	#partial switch state.mode {
	case .Quiet:
		cons.rz_cons_printf(core.cons, "0x%08llx\n", hit.address)
	case .Standard:
		cons.rz_cons_printf(core.cons, "0x%08llx %llu %s", hit.address, u64(hit.size), flag_name)
		if detail != nil {
			cons.rz_cons_printf(core.cons, " %s", detail)
		}
		cons.rz_cons_newline(core.cons)
	case .Json:
		json := state.d.pj
		util.pj_o(json)
		util.pj_kn(json, "address", hit.address)
		util.pj_kn(json, "size", u64(hit.size))
		util.pj_ks(json, "flag", flag_name)
		search.rz_search_hit_detail_as_json(hit, json)
		util.pj_end(json)
	case .Table:
		util.rz_table_add_rowf(
			state.d.t,
			"xXss",
			hit.address, u64(hit.size), flag_name, text_or_empty(detail),
		)
	case:
		util.warn_if_reached()
	}
}

@(private = "file")
flag_and_print_hits :: proc "contextless" (core: ^Core, state: ^Command_Output, hits: ^util.List) {
	prefix := config.rz_config_get(core.config, "search.prefix")
	if util.str_is_empty(prefix) {
		prefix = "hit"
	}
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"xXss",
		cstring("offset"), cstring("size"), cstring("flag"), cstring("detail"),
	)
	util.rz_spaces_push(&core.flags.spaces, "search")
	index := c.size_t(0)
	node := hits.head
	for hit in next_list_value(&node, ^search.Hit) {
		name := search.rz_search_hit_flag_name(hit, index, prefix)
		item := flag.rz_flag_set(core.flags, name, hit.address, u32(hit.size))
		detail := search.rz_search_hit_detail_as_string(hit)
		if detail != nil {
			flag.rz_flag_item_set_comment(item, detail)
		}
		print_hit(core, state, hit, name, detail)
		util.free(rawptr(detail))
		util.free(rawptr(name))
		index += 1
	}
	util.rz_spaces_pop(&core.flags.spaces)
	rz_cmd_state_output_array_end(state)
}

// Prints the hits, or runs cmd.hit at each instead. Takes ownership of hits, which is nil after a
// failure.
@(private = "file")
handle_hits :: proc "contextless" (core: ^Core, state: ^Command_Output, hits: ^util.List) -> Command_Status {
	if hits == nil {
		core.num.value = 0
		return .Error
	}
	if rz_core_search_shows_hit_count(core) {
		// Removes the last notification
		cons.rz_cons_clear_line(core.cons, libc.stderr)
	}
	// The command can change the configuration
	command := util.rz_str_dup(config.rz_config_get(core.config, "cmd.hit"))
	if util.str_is_empty(command) {
		flag_and_print_hits(core, state, hits)
	} else {
		node := hits.head
		for hit in next_list_value(&node, ^search.Hit) {
			run_hit_command(core, hit.address, command)
		}
	}
	util.free(rawptr(command))
	core.num.value = u64(hits.length)
	util.rz_list_free(hits)
	return .Ok
}

// Returns nil if the configuration is invalid.
@(private = "file")
new_configured_options :: proc "contextless" (core: ^Core) -> ^search.Options {
	options := search.rz_search_opt_new()
	max_threads := util.rz_th_max_threads(
		util.Thread_Count(config.rz_config_get_i(core.config, "search.max_threads")),
	)
	max_hits := u32(config.rz_config_get_i(core.config, "search.maxhits"))
	chunk := u32(config.rz_config_get_i(core.config, "search.chunk"))
	progress := config.rz_config_get(core.config, "search.show_progress")
	if !search.rz_search_opt_set_max_threads(options, max_threads) ||
	   !search.rz_search_opt_set_max_hits(options, c.size_t(max_hits)) ||
	   !search.rz_search_opt_set_show_progress_from_str(options, progress) ||
	   !search.rz_search_opt_set_interrupt(options, core.intr) ||
	   (chunk != 0 && !search.rz_search_opt_set_chunk_size(options, u64(chunk))) {
		report_error("Failed setup find options.\n")
		search.rz_search_opt_free(options)
		return nil
	}
	find_options := rz_core_setup_default_search_find_opts(core)
	if find_options == nil {
		report_error("Failed init find options.\n")
		search.rz_search_opt_free(options)
		return nil
	}
	if !search.rz_search_opt_set_find_options(options, find_options) {
		report_error("Failed add find options to the search optoins.\n")
		search.rz_search_find_opt_free(find_options)
		search.rz_search_opt_free(options)
		return nil
	}
	return options
}

// Starts a search, which finish_search() has to end. Returns nil if another one is running or
// if the configuration is invalid.
@(private = "file")
begin_search :: proc "contextless" (core: ^Core) -> ^search.Options {
	if core.in_search {
		report_error("core: recursive search is forbidden.\n")
		return nil
	}
	options := new_configured_options(core)
	if options != nil {
		enter_search(core)
	}
	return options
}

// Takes ownership of the options and the hits, which are nil after a failure.
@(private = "file")
finish_search :: proc "contextless" (
	core: ^Core,
	options: ^search.Options,
	state: ^Command_Output,
	hits: ^util.List,
) -> Command_Status {
	leave_search(core)
	search.rz_search_opt_free(options)
	if hits == nil {
		report_error("Failed to perform search.\n")
		return .Error
	}
	return handle_hits(core, state, hits)
}

// Takes ownership of the pattern, which is nil if the text of it was invalid.
@(private = "file")
search_pattern :: proc "contextless" (
	core: ^Core,
	pattern: ^search.Bytes_Pattern,
	state: ^Command_Output,
) -> Command_Status {
	if pattern == nil {
		report_error("Failed to parse given pattern.\n")
		return .Error
	}
	options := begin_search(core)
	if options == nil {
		search.rz_search_bytes_pattern_free(pattern)
		return .Error
	}
	return finish_search(core, options, state, rz_core_search_bytes(core, options, pattern))
}

// Searches bytes, or what a regular expression matches. Takes ownership of the bytes.
@(private = "file")
search_plain_bytes :: proc "contextless" (
	core: ^Core,
	bytes: [^]u8,
	length: int,
	description: cstring,
	is_regex: bool,
	state: ^Command_Output,
) -> Command_Status {
	pattern: ^search.Bytes_Pattern
	if bytes != nil && length > 0 {
		pattern = search.rz_search_bytes_pattern_new(
			bytes, nil,
			c.size_t(length),
			description,
			c.bool(is_regex),
		)
	} else {
		util.free(bytes)
	}
	return search_pattern(core, pattern, state)
}

// Takes ownership of the ranges.
@(private = "file")
search_value_ranges :: proc "contextless" (
	core: ^Core,
	ranges: ^util.Vector,
	state: ^Command_Output,
) -> Command_Status {
	options := begin_search(core)
	if options == nil {
		util.rz_vector_free(ranges)
		return .Error
	}
	return finish_search(core, options, state, rz_core_search_values(core, options, ranges))
}

@(private = "file")
new_value_ranges :: proc "contextless" () -> ^util.Vector {
	return util.rz_vector_new(size_of(search.Value_Range), nil, nil)
}

// Searches the values min <= x <= max of width bytes.
@(private = "file")
search_values_between :: proc "contextless" (
	core: ^Core,
	width: c.size_t,
	min, max: cstring,
	state: ^Command_Output,
) -> Command_Status {
	range := search.Value_Range {
		width         = width,
		is_big_endian = config.rz_config_get_b(core.config, "cfg.bigendian"),
		interval      = {a = util.rz_num_math_ut64(nil, min), b = util.rz_num_math_ut64(nil, max)},
	}
	ranges := new_value_ranges()
	util.rz_vector_push(ranges, &range)
	return search_value_ranges(core, ranges, state)
}

// The type is a width of 1, 2, 4 or 8 bytes, followed by b, l, or a for cfg.bigendian.
@(private = "file")
parse_value_type :: proc "contextless" (
	core: ^Core,
	type: cstring,
) -> (
	width: c.size_t,
	is_big_endian: c.bool,
	ok: bool,
) {
	letters := ([^]u8)(type)
	switch letters[0] {
	case '1', '2', '4', '8':
		width = c.size_t(letters[0] - '0')
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid number of bytes: '%s'.\n", type)
		return
	}
	switch letters[1] {
	case 'b':
		is_big_endian = true
	case 'a':
		is_big_endian = config.rz_config_get_b(core.config, "cfg.bigendian")
	}
	return width, is_big_endian, true
}

@(private = "file")
list_op_names :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	count: c.int,
	name_of: proc "c" (id: c.int) -> cstring,
) {
	rz_cmd_state_output_array_start(state)
	for id in 0 ..< count {
		name := name_of(id)
		if name != nil && name == "undefined" {
			continue
		}
		if state.mode == .Json {
			util.pj_s(state.d.pj, name)
		} else {
			cons.rz_cons_println(core.cons, name)
		}
	}
	rz_cmd_state_output_array_end(state)
}

// Returns 0 and prints an error if it is not a size.
@(private = "file")
parse_block_size :: proc "contextless" (text: cstring) -> u64 {
	size := util.rz_num_get(nil, text)
	if size == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "search: bad block size (%s).\n", text)
	}
	return size
}

@(private = "file")
search_entropy :: proc "contextless" (
	core: ^Core,
	argv: [^]cstring,
	is_fractional: bool,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(core != nil) {
		return .Error
	}
	block_size := parse_block_size(argv[3])
	if block_size == 0 {
		return .Wrong_Args
	}
	min_entropy, max_entropy := f64(libc.strtod(argv[1], nil)), f64(libc.strtod(argv[2], nil))
	options := begin_search(core)
	if options == nil {
		return .Error
	}
	hits := rz_core_search_entropy(
		core, options,
		c.bool(is_fractional),
		min_entropy, max_entropy,
		block_size,
	)
	return finish_search(core, options, state, hits)
}

@(private = "file")
is_hex_digit :: proc "contextless" (byte: u8) -> bool {
	switch byte {
	case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
		return true
	}
	return false
}

// Replaces "xNN" in a regular expression by the byte. The caller owns the result, which is nil
// if the text is invalid.
@(private = "file")
parse_byte_regex :: proc "contextless" (text: string) -> (expression: [^]u8, length: int) {
	bytes := ([^]u8)(util.malloc(c.size_t(len(text)) + 1))
	if bytes == nil {
		return
	}
	for i := 0; i < len(text); length += 1 {
		if text[i] != 'x' {
			bytes[length] = text[i]
			i += 1
			continue
		}
		if i + 2 >= len(text) {
			report_error("'x' in the pattern must be followed by two hexadecimal nibbles (N = [a-fA-F0-9]): xNN.\n")
			util.free(bytes)
			return
		}
		high, low := text[i + 1], text[i + 2]
		if !is_hex_digit(high) || !is_hex_digit(low) {
			util.rz_log(
				#procedure, #file, #line, .Error, nil,
				"Bytes with non-hexadecimal nibbles are not allowed. Got: 'x%c%c'.\n",
				c.int(high), c.int(low),
			)
			util.free(bytes)
			return
		}
		pair := [2]u8{high, low}
		bytes[length] = u8(util.rz_hex_digit_pair_to_byte(raw_data(&pair)))
		i += 3
	}
	return bytes, length
}

@(private = "file")
parse_encoding :: proc "contextless" (core: ^Core, name: cstring) -> (encoding: util.String_Encoding, ok: bool) {
	encoding = util.rz_str_enc_string_as_type(name)
	if encoding == .Settings {
		encoding = util.rz_str_enc_string_as_type(config.rz_config_get(core.config, "str.encoding"))
	}
	// Unknown names are taken as a guess too
	if encoding == .Guess && name != "guess" && name != "settings" {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: invalid encoding '%s'.\n", name)
		return
	}
	return encoding, true
}

// Returns false if the arguments are invalid.
@(private = "file")
find_string :: proc "contextless" (
	core: ^Core,
	options: ^search.Options,
	text, encoding_name: cstring,
	flags: u32,
) -> (
	hits: ^util.List,
	ok: bool,
) {
	pattern := util.rz_str_dup(text)
	defer util.free(rawptr(pattern))
	if util.str_is_empty(pattern) {
		report_error("core: invalid string: empty string.\n")
		return
	}
	if util.str_is_empty(encoding_name) {
		report_error("core: invalid encoding: empty encoding.\n")
		return
	}
	if util.rz_str_unescape(([^]u8)(pattern)) < 1 {
		report_error("core: invalid string: failed to unescape.\n")
		return
	}
	literal_length := c.size_t(0)
	if flags & util.REGEX_LITERAL != 0 {
		literal_length = util.rz_utf8_strlen(([^]u8)(pattern))
		if literal_length < core.bin.str_search_cfg.min_length {
			rz_core_log_after(
				core, #procedure, #file, #line, .Warn,
				"|%s| < search.str.min_length so some search hits may be hidden. Set search.str.min_length to %llu to see them.\n",
				pattern, u64(literal_length),
			)
		}
	}
	encoding := parse_encoding(core, encoding_name) or_return
	return rz_core_search_string(core, options, pattern, literal_length, flags, encoding), true
}

@(private = "file")
search_file_headers :: proc "contextless" (core: ^Core, from, to: u64) {
	if core.file == nil {
		report_error("core: Can't search if we don't have an open file.\n")
		return
	}
	fd := core.file.fd
	file := util.rz_buf_new_with_io_fd(arch.rz_analysis_get_io_bind(core.analysis), fd)
	if file == nil {
		return
	}
	// The default range has no end, but there are no headers behind the file
	end := to
	if size := util.rz_buf_size(file); size != 0 {
		end = min(end, size)
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	for at := from; at < end && !util.rz_interrupt_is_breaked(core.intr); at += 1 {
		part := util.rz_buf_new_slice(file, at, end)
		if plugin := binary.rz_bin_get_binplugin_by_buffer(core.bin, part); plugin != nil {
			cons.rz_cons_printf(core.cons, "0x%08llx  %s\n", at, plugin.name)
			if plugin.size != nil {
				options := binary.Bin_Options {
					pluginname = plugin.name,
					sz         = 4096,
					fd         = fd,
				}
				opened := binary.rz_bin_open_io(core.bin, &options)
				size := c.int(plugin.size(opened)) if opened != nil else 0
				if size > 0 {
					cons.rz_cons_printf(core.cons, "size %d\n", size)
				}
			}
		}
		util.rz_buf_free(part)
	}
	util.rz_buf_free(file)
	util.rz_interrupt_break_pop(core.intr)
}

@(private = "file")
print_similarity :: proc "contextless" (core: ^Core, addr: u64, equal: c.int) {
	size := c.int(core.blocksize)
	percent := c.int(i64(equal) * 100 / i64(size))
	cons.rz_cons_printf(core.cons, "0x%08llx %4d/%d %3d%%  ", addr, equal, size, percent)
	options := cons.Histogram_Options {
		unicode  = config.rz_config_get_b(core.config, "scr.utf8"),
		thinline = !config.rz_config_get_b(core.config, "scr.hist.block"),
		offset   = config.rz_config_get_b(core.config, "hex.offset"),
		offpos   = max(u64),
		color    = config.rz_config_get_i(core.config, "scr.color") != 0,
		pal      = &core.cons.current.pal,
	}
	bar := [2]u8{u8(f64(percent) * 2.5), 0}
	histogram := cons.rz_histogram_vertical(&options, raw_data(&bar), 1, size)
	if histogram == nil {
		report_error("Cannot generate vertical histogram\n")
		return
	}
	text := cstring(util.rz_strbuf_drain(histogram))
	print_text(core, text)
	util.free(rawptr(text))
}

// Prints the blocks of which at least min_equal bytes are those of the current block.
@(private = "file")
search_similar_blocks :: proc "contextless" (core: ^Core, min_equal: c.int, from, to: u64) {
	size := u64(core.blocksize)
	block := ([^]u8)(util.calloc(c.size_t(size), 1))
	if block == nil {
		return
	}
	addr := from
	for addr < to {
		io.rz_io_read_at_mapped(core.io, addr, block, c.size_t(size))
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		equal: c.int
		for byte, i in block[:size] {
			equal += c.int(byte == core.block[i])
		}
		if equal >= min_equal {
			print_similarity(core, addr, equal)
		}
		if size >= to - addr {
			break
		}
		addr += size
	}
	util.free(block)
}

@(private = "file")
print_previous_instruction :: proc "contextless" (core: ^Core, addr: u64, mode: Output_Mode) {
	if mode == .Json {
		cons.rz_cons_printf(core.cons, "[%llu]", addr)
	} else {
		cons.rz_cons_printf(core.cons, "0x%08llx\n", addr)
	}
}

@(private = "file")
print_paths :: proc "contextless" (core: ^Core, argv: [^]cstring, follows_calls: bool, state: ^Command_Output) {
	rz_core_analysis_paths(
		core,
		util.rz_num_get(nil, argv[1]), util.rz_num_get(nil, argv[2]),
		c.bool(follows_calls),
		c.int(config.rz_config_get_i(core.config, "analysis.depth")),
		state.mode == .Json,
	)
}

// "/a"
@(export)
rz_cmd_search_assemble_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(core != nil && core.rasm != nil) {
		return .Error
	}
	code := arch.rz_asm_massemble(core.rasm, argv[1])
	if code == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to assemble '%s'\n", argv[1])
		report_error("Consider using \"/ad\" instead.\n")
		return .Error
	}
	length := code.len
	bytes := ([^]u8)(util.rz_mem_dup(code.bytes, length))
	arch.rz_asm_code_free(code)
	return search_plain_bytes(core, bytes, int(length), "asm_text", false, state)
}

// "/afl"
@(export)
rz_cmd_search_assemble_fl_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list_op_names(core, state, c.int(arch.Analysis_Op_Family.Last), arch.rz_analysis_op_family_to_string)
	return .Ok
}

// "/atl"
@(export)
rz_cmd_search_assemble_tl_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	list_op_names(core, state, arch.OP_TYPE_LAST, arch.rz_analysis_optype_to_string)
	return .Ok
}

// "/asl"
@(export)
rz_cmd_search_assemble_sl_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_analysis_syscall_print_handler(core, 1, argv, state)
}

// "/cm"
@(export)
rz_cmd_search_cryptographic_material_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(core != nil) {
		return .Error
	}
	if argc < 2 || util.str_is_empty(argv[1]) {
		return .Wrong_Args
	}
	type := search.Cryptographic_Type.All
	if argv[1] != "all" && !search.rz_search_collection_cryptographic_name_to_type(argv[1], &type) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse given type (%s).\n", argv[1])
		return .Wrong_Args
	}
	options := begin_search(core)
	if options == nil {
		return .Error
	}
	return finish_search(core, options, state, rz_core_search_cryptographic_material(core, options, type))
}

// "/ch"
@(export)
rz_cmd_search_hash_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(core != nil) {
		return .Error
	}
	block_size := parse_block_size(argv[3])
	if block_size == 0 {
		return .Wrong_Args
	}
	options := begin_search(core)
	if options == nil {
		return .Error
	}
	return finish_search(core, options, state, rz_core_search_hash(core, options, argv[1], argv[2], block_size))
}

// "/ce"
@(export)
rz_cmd_search_hash_entropy_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_entropy(core, argv, false, state)
}

// "/cef"
@(export)
rz_cmd_search_hash_entropy_fractional_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_entropy(core, argv, true, state)
}

// "/F"
@(export)
rz_cmd_search_file_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	path := argv[1]
	offset := util.rz_num_get(core.num, argv[2]) if argc > 2 else 0
	length := util.rz_num_get(core.num, argv[3]) if argc > 3 else 0
	if !util.rz_file_exists(path) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "File '%s' does not exist.\n", path)
		return .Error
	}
	size := util.rz_file_size(path)
	if length > u64(max(c.int)) || (length == 0 && size > u64(max(c.int))) {
		report_error("File sizes larger than INT_MAX are not supported currently.\n")
		return .Error
	}
	if offset >= size {
		util.rz_log(
			#procedure, #file, #line, .Error, nil,
			"Given offset %llu exceeds file size %llu.\n",
			offset, size,
		)
		return .Error
	}
	read: c.int
	bytes := util.rz_file_slurp_range(path, offset, c.int(length if length != 0 else size), &read)
	if bytes == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read file: '%s'.\n", path)
		return .Error
	}
	return search_plain_bytes(core, bytes, int(read), "keyword_file", false, state)
}

// "/g"
@(export)
rz_cmd_search_graph_path_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	print_paths(core, argv, false, state)
	return .Ok
}

// "/gg"
@(export)
rz_cmd_search_graph_path_follow_calls_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	print_paths(core, argv, true, state)
	return .Ok
}

// "/m"
@(export)
rz_cmd_search_magic_const_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !enter_search(core) {
		return .Error
	}
	hits := rz_core_search_magic(core, nil, argv[1] if argc > 1 else nil)
	leave_search(core)
	return handle_hits(core, state, hits)
}

// "/mb"
@(export)
rz_cmd_search_magic_bin_headers_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !enter_search(core) {
		return .Error
	}
	from := config.rz_config_get_i(core.config, "search.from")
	to := config.rz_config_get_i(core.config, "search.to")
	search_file_headers(core, from, to)
	leave_search(core)
	return .Ok
}

// "/o"
@(export)
rz_cmd_search_insn_offset_backwards_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	count := i64(util.rz_num_math_ut64(core.num, argv[1]))
	count = max(abs(count), 1)
	addr: u64
	if !rz_core_prevop_addr(core, core.offset, c.int(count), &addr) {
		addr = max(u64)
		rz_core_asm_bwdis_len(core, nil, &addr, u32(count))
	}
	print_previous_instruction(core, addr, mode)
	return .Ok
}

// "/O"
@(export)
rz_cmd_search_insn_offset_backwards_fallback_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	count := max(util.rz_num_math_ut64(core.num, argv[1]), 1)
	print_previous_instruction(core, rz_core_prevop_addr_force(core, core.offset, c.int(count)), mode)
	return .Ok
}

// "/p"
@(export)
rz_cmd_search_pattern_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	size := util.rz_num_get(nil, argv[1])
	if size <= 1 {
		report_error("Pattern size must be greater than 1.\n")
		return .Error
	}
	if !enter_search(core) {
		return .Error
	}
	defer leave_search(core)
	boundaries := rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in")
	if boundaries == nil {
		return .Ok
	}
	defer util.rz_list_free(boundaries)
	node := boundaries.head
	for mapping in next_list_value(&node, ^io.Map) {
		from, to := mapping.interval.addr, io.interval_end(mapping.interval)
		libc.fprintf(libc.stderr, "-- %llx %llx\n", from, to)
		util.rz_interrupt_break_push(core.intr, nil, nil)
		search.rz_search_pattern_size(core.search, c.int(size))
		ok := search.rz_search_pattern(core.search, from, to)
		util.rz_interrupt_break_pop(core.intr)
		if !ok {
			report_error("Pattern search failed.\n")
			return .Error
		}
	}
	return .Ok
}

// "/P"
@(export)
rz_cmd_search_blocks_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !enter_search(core) {
		return .Error
	}
	defer leave_search(core)
	boundaries := rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in")
	if boundaries == nil {
		return .Ok
	}
	defer util.rz_list_free(boundaries)
	min_equal := c.int(util.rz_num_get(nil, argv[1]))
	node := boundaries.head
	for mapping in next_list_value(&node, ^io.Map) {
		search_similar_blocks(core, min_equal, mapping.interval.addr, io.interval_end(mapping.interval))
	}
	return .Ok
}

// "/v"
@(export)
rz_cmd_search_value_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	width, is_big_endian, ok := parse_value_type(core, argv[1])
	if !ok {
		return .Error
	}
	ranges := new_value_ranges()
	for text in argv[2:argc] {
		range := search.Value_Range {
			width         = width,
			is_big_endian = is_big_endian,
		}
		if !util.rz_itv_str_to_bounded_itv_ut64(text, &range.interval) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse interval: '%s'.\n", text)
			util.rz_vector_free(ranges)
			return .Error
		}
		util.rz_vector_push(ranges, &range)
	}
	return search_value_ranges(core, ranges, state)
}

// "/v1"
@(export)
rz_cmd_search_value_alias_v1_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_values_between(core, 1, argv[1], argv[1], state)
}

// "/v2"
@(export)
rz_cmd_search_value_alias_v2_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_values_between(core, 2, argv[1], argv[1], state)
}

// "/v4"
@(export)
rz_cmd_search_value_alias_v4_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_values_between(core, 4, argv[1], argv[1], state)
}

// "/v8"
@(export)
rz_cmd_search_value_alias_v8_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_values_between(core, 8, argv[1], argv[1], state)
}

// "/V1"
@(export)
rz_cmd_search_value_alias_v1_range_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_values_between(core, 1, argv[1], argv[2], state)
}

// "/V2"
@(export)
rz_cmd_search_value_alias_v2_range_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_values_between(core, 2, argv[1], argv[2], state)
}

// "/V4"
@(export)
rz_cmd_search_value_alias_v4_range_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_values_between(core, 4, argv[1], argv[2], state)
}

// "/V8"
@(export)
rz_cmd_search_value_alias_v8_range_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_values_between(core, 8, argv[1], argv[2], state)
}

// "/x"
@(export)
rz_cmd_search_hex_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return search_pattern(core, search.rz_search_parse_byte_pattern(argv[1], "bytes"), state)
}

// "/xr"
@(export)
rz_cmd_search_hex_regex_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(core != nil && state != nil && argv != nil) {
		return .Error
	}
	expression, length := parse_byte_regex(string(argv[1]))
	if expression == nil {
		return .Error
	}
	return search_plain_bytes(core, expression, length, "bytes", true, state)
}

// "/z"
@(export)
rz_cmd_search_string_sensitive_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	flags := util.rz_regex_parse_flag_desc(argv[2])
	if flags == max(u32) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Regex flags are invalid: '%s'\n", argv[2])
		return .Error
	}
	options := begin_search(core)
	if options == nil {
		return .Error
	}
	// Reading unmapped memory is a lot faster without filling it
	fills_unmapped := config.rz_config_get_b(core.config, "io.ff")
	config.rz_config_set_b(core.config, "io.ff", false)
	hits, ok := find_string(core, options, argv[1], argv[3], flags)
	config.rz_config_set_b(core.config, "io.ff", fills_unmapped)
	search.rz_search_opt_free(options)
	leave_search(core)
	return handle_hits(core, state, hits) if ok else .Error
}
