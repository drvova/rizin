// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Modifiers like `cmd @ addr`, which change the state for one command. A statement has the command
// and all modifiers, each of which runs the next one and the last one the command.
package rz_core

import "core:c"
import "core:c/libc"
import "core:strings"
import config "rz:config/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private)
run_first_modifier :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return run_statement(state, types.ts_node_named_child(node, 1))
}

// The next modifier, or the command after the last one
@(private = "file")
next_in_statement :: proc "contextless" (node: TS_Node) -> TS_Node {
	next := types.ts_node_next_named_sibling(node)
	if types.ts_node_is_null(next) {
		return types.ts_node_named_child(types.ts_node_parent(node), 0)
	}
	return next
}

@(private = "file")
run_next :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return run_statement(state, next_in_statement(node))
}

// Runs the rest of the statement and seeks back.
@(private = "file")
run_next_and_return :: proc "contextless" (state: ^Shell_State, node: TS_Node, offset: u64) -> Command_Status {
	status := run_statement_elsewhere(state, next_in_statement(node))
	rz_core_seek(state.core, offset, true)
	return status
}

@(private = "file")
index_in_statement :: proc "contextless" (node: TS_Node) -> (index: u32) {
	for previous := ts_node_prev_named_sibling(node);
	    !types.ts_node_is_null(previous);
	    previous = ts_node_prev_named_sibling(previous) {
		index += 1
	}
	return
}

@(private = "file")
modifier_argument :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> cstring {
	return parse_text_argument(
		state,
		types.ts_node_parent(node),
		index_in_statement(node),
		types.ts_node_named_child(node, 0),
		true,
	)
}

@(private = "file")
number_of :: proc "contextless" (core: ^Core, text: cstring) -> u64 {
	return util.rz_num_math_ut64(core.num, text)
}

// `@ addr`, or `@ +delta` and `@ -delta`
@(private)
with_seek :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	target := number_of(core, argument)
	offset := core.offset
	switch ([^]u8)(argument)[0] {
	case 'a' ..= 'z', 'A' ..= 'Z':
		if target == 0 && flag.rz_flag_get(core.flags, argument) == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid address (%s)\n", argument)
			return .Invalid
		}
	case '-', '+':
		target += core.offset
	}
	rz_core_seek(core, target, true)
	return run_next_and_return(state, node, offset)
}

// `@!size`
@(private)
with_block_size :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	size := core.blocksize
	rz_core_block_size(core, u32(number_of(core, argument)))
	defer rz_core_block_size(core, size)
	return run_next(state, node)
}

@(private = "file")
Range_Options :: struct {
	from, to: cstring,
}

@(rodata, private = "file")
RANGE_OPTIONS := [?]Range_Options {
	{"analysis.from", "analysis.to"},
	{"diff.from", "diff.to"},
	{"graph.from", "graph.to"},
	{"search.from", "search.to"},
	{"zoom.from", "zoom.to"},
}

// `@(from to)`
@(private)
with_range :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	args := parse_arguments(
		state,
		types.ts_node_parent(node),
		index_in_statement(node),
		types.ts_node_named_child(node, 0),
		{unwraps = true, is_grandchild = true},
	)
	defer rz_cmd_parsed_args_free(args)
	if args == nil || args.argc != 3 {
		return .Invalid
	}
	from, to := number_of(core, args.argv[1]), number_of(core, args.argv[2])
	hold := config.rz_config_hold_new(core.config)
	for option in RANGE_OPTIONS {
		config.rz_config_hold_var(hold, option.from, option.to, cstring(nil))
		config.rz_config_set_i(core.config, option.from, from)
		config.rz_config_set_i(core.config, option.to, to)
	}
	status := run_next(state, node)
	config.rz_config_hold_restore(hold)
	config.rz_config_hold_free(hold)
	return status
}

@(private = "file")
Saved_Bits :: struct {
	bits:         cstring,
	is_fixed:     c.bool,
	ignores_hints: u64,
}

@(private = "file")
set_bits :: proc "contextless" (core: ^Core, bits: c.int) -> (saved: Saved_Bits) {
	saved.bits = util.rz_str_dup(config.rz_config_get(core.config, "asm.bits"))
	saved.is_fixed = core.fixedbits
	config.rz_config_set_i(core.config, "asm.bits", u64(bits))
	core.fixedbits = true
	saved.ignores_hints = config.rz_config_get_i(core.config, "analysis.ignbithints")
	config.rz_config_set_i(core.config, "analysis.ignbithints", 1)
	return
}

@(private = "file")
restore_bits :: proc "contextless" (core: ^Core, saved: Saved_Bits) {
	config.rz_config_set(core.config, "asm.bits", saved.bits)
	core.fixedbits = saved.is_fixed
	config.rz_config_set_i(core.config, "analysis.ignbithints", saved.ignores_hints)
	util.free(rawptr(saved.bits))
}

// `@a:arch` or `@a:arch:bits`
@(private)
with_arch :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	bits: c.int
	if colon := strings.index_byte(string(argument), ':'); colon >= 0 {
		text := ([^]u8)(argument)
		text[colon] = 0
		bits = c.int(number_of(core, cstring(text[colon + 1:])))
	}
	old_arch := util.rz_str_dup(config.rz_config_get(core.config, "asm.arch"))
	was_fixed := core.fixedarch
	config.rz_config_set(core.config, "asm.arch", argument)
	core.fixedarch = true
	saved: Saved_Bits
	if bits > 0 {
		saved = set_bits(core, bits)
	}

	status := run_next(state, node)

	core.fixedarch = was_fixed
	config.rz_config_set(core.config, "asm.arch", old_arch)
	util.free(rawptr(old_arch))
	if bits > 0 {
		restore_bits(core, saved)
	}
	return status
}

// `@b:bits`
@(private)
with_bits :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	saved := set_bits(state.core, c.int(number_of(state.core, argument)))
	defer restore_bits(state.core, saved)
	return run_next(state, node)
}

// `@B:n`: the instruction with an index in the basic block, from its end if it is negative
@(private)
with_instruction_of_block :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	offset := core.offset
	rz_core_seek_bb_instruction(core, c.int(number_of(core, argument)))
	return run_next_and_return(state, node, offset)
}

// `@e:option=value,option=value`
@(private)
with_options :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	arguments := types.ts_node_named_child(node, 0)
	hold := config.rz_config_hold_new(core.config)
	for i in 0 ..< types.ts_node_named_child_count(arguments) {
		text := types.node_text(types.ts_node_named_child(arguments, i), state.input)
		if equal := strings.index_byte(string(text), '='); equal >= 0 {
			bytes := ([^]u8)(text)
			bytes[equal] = 0
			config.rz_config_hold_var(hold, text, cstring(nil))
			config.rz_config_set_any(core.config, text, cstring(bytes[equal + 1:]))
		} else {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: Missing '=' in e: expression (%s)\n", text)
		}
		util.free(rawptr(text))
	}
	status := run_next(state, node)
	config.rz_config_hold_restore(hold)
	config.rz_config_hold_free(hold)
	return status
}

// `@F:flagspace`
@(private)
with_flag_space :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	spaces := &state.core.flags.spaces
	util.rz_spaces_push(spaces, argument)
	defer util.rz_spaces_pop(spaces)
	return run_next(state, node)
}

// `@i:n`: n instructions after the offset
@(private)
with_relative_instruction :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	offset := core.offset
	if count := number_of(core, argument); count != 0 {
		rz_core_seek_opcode(core, c.int(count), false)
	}
	return run_next_and_return(state, node, offset)
}

// `@k:key`: the address in a value of the database
@(private)
with_query :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	offset := core.offset
	if value := util.sdb_querys(core.sdb, nil, 0, argument); value != nil {
		rz_core_seek(core, number_of(core, cstring(value)), true)
		util.free(value)
	}
	return run_next_and_return(state, node, offset)
}

// `@o:fd`
@(private)
with_file_descriptor :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	fd := core.io.descriptor.fd if core.io.descriptor != nil else -1
	io.rz_io_use_fd(core.io, libc.atoi(argument))
	defer io.rz_io_use_fd(core.io, fd)
	return run_next(state, node)
}

// `@r:register`
@(private)
with_register :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	offset := core.offset
	rz_core_seek(core, debug.rz_debug_reg_get(core.dbg, argument), true)
	return run_next_and_return(state, node, offset)
}

// Runs the rest of the statement with a temporary file, which has the bytes, at the offset.
@(private = "file")
run_next_with_bytes :: proc "contextless" (state: ^Shell_State, node: TS_Node, bytes: []u8) -> Command_Status {
	core := state.core
	is_physical := core.io.va == 0
	buffer := util.rz_buf_new_with_bytes(raw_data(bytes), u64(len(bytes)))
	defer util.rz_buf_free(buffer)
	fd := io.rz_io_fd_get_current(core.io)
	file := io.rz_io_open_buffer(core.io, buffer, io.PERM_RWX, 0)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot open io buffer\n")
		return .Invalid
	}
	if is_physical {
		config.rz_config_set_i(core.config, "io.va", 1)
	}
	io.rz_io_map_new(core.io, file.fd, file.perm, 0, core.offset, util.rz_buf_size(buffer))
	block_size, was_fixed := core.blocksize, core.fixedblock
	rz_core_block_size(core, u32(util.rz_buf_size(buffer)))
	core.fixedblock = true
	rz_core_block_read(core)

	status := run_next(state, node)

	core.fixedblock = was_fixed
	if is_physical {
		config.rz_config_set_i(core.config, "io.va", 0)
	}
	io.rz_io_desc_close(file)
	rz_core_block_size(core, block_size)
	io.rz_io_use_fd(core.io, fd)
	return status
}

// `@f:path`
@(private)
with_file_content :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	size: c.size_t
	content := util.rz_file_slurp(argument, &size)
	if content == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot open '%s'\n", argument)
		return .Invalid
	}
	defer util.free(content)
	return run_next_with_bytes(state, node, content[:size])
}

// `@s:text`
@(private)
with_string :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	return run_next_with_bytes(state, node, ([^]u8)(argument)[:len(argument)])
}

// `@v:number`: a value of asm.bits in the order of cfg.bigendian
@(private)
with_value :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	value := number_of(core, argument)
	is_big_endian := config.rz_config_get_b(core.config, "cfg.bigendian")
	bits := config.rz_config_get_i(core.config, "asm.bits")
	bytes: [8]u8
	size := min(int(bits / 8), len(bytes))
	switch bits {
	case 8, 16, 24, 32, 64:
		for i in 0 ..< size {
			bytes[size - 1 - i if is_big_endian else i] = u8(value >> uint(8 * i))
		}
	}
	return run_next_with_bytes(state, node, bytes[:size])
}

// `@x:hexpairs`
@(private)
with_hex_bytes :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	argument := modifier_argument(state, node)
	if argument == nil {
		return .Invalid
	}
	defer util.free(rawptr(argument))
	bytes := ([^]u8)(util.malloc(c.size_t(len(argument)) + 1))
	defer util.free(bytes)
	size := util.rz_hex_str2bin(([^]u8)(argument), bytes)
	if size <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid hexpair for @x:\n")
		return .Invalid
	}
	return run_next_with_bytes(state, node, bytes[:size])
}
