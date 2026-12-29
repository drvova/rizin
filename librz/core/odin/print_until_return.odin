// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the instructions which run from an address on up to a return.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
DEFAULT_LIMIT :: 1024

// Follows the direct jumps, up to a return, an indirect jump or the limit.
@(private = "file")
Path :: struct {
	core:      ^Core,
	addr:      u64,
	remaining: int,
	// An instruction was not decoded
	is_broken: bool,
}

// A SIGINT ends the path. The result is released with rz_analysis_op_free().
@(private = "file")
next_path_op :: proc "contextless" (path: ^Path) -> (op: ^arch.Analysis_Op, addr: u64, ok: bool) {
	if path.remaining <= 0 || util.rz_interrupt_is_breaked(path.core.intr) {
		return
	}
	addr = path.addr
	op = rz_core_analysis_op(path.core, addr, arch.OP_MASK_BASIC | arch.OP_MASK_DISASM)
	if op == nil {
		path.is_broken = true
		return
	}
	path.remaining -= 1
	switch op.type & arch.OP_MASK_WILDCARD {
	case arch.OP_TYPE_RET, arch.OP_TYPE_UJMP:
		path.remaining = 0
	}
	path.addr = op.jump if op.type == arch.OP_TYPE_JMP else addr + u64(i64(op.size))
	return op, addr, true
}

@(private = "file")
add_op :: proc "contextless" (pj: ^util.Pj, op: ^arch.Analysis_Op, addr: u64) {
	util.pj_o(pj)
	util.pj_kn(pj, "offset", addr)
	util.pj_ki(pj, "size", op.size)
	util.pj_ks(pj, "opcode", text_or_empty(op.mnemonic))
	util.pj_ks(pj, "type", arch.rz_analysis_optype_to_string(c.int(op.type)))
	if op.jump != max(u64) {
		util.pj_kn(pj, "jump", op.jump)
	}
	if op.fail != max(u64) {
		util.pj_kn(pj, "fail", op.fail)
	}
	util.pj_end(pj)
}

@(private = "file")
append_op :: proc "contextless" (
	core: ^Core,
	output: ^util.String_Buffer,
	op: ^arch.Analysis_Op,
	addr: u64,
	is_quiet: bool,
) {
	if is_quiet {
		util.rz_strbuf_append(output, text_or_empty(op.mnemonic))
		return
	}
	has_color := i32(config.rz_config_get_i(core.config, "scr.color")) != 0
	util.rz_strbuf_appendf(
		output,
		"%s0x%08llx%s  %10s %s\n",
		core.cons.current.pal.offset if has_color else "",
		addr,
		cstring(cons.ANSI_RESET if has_color else ""),
		cstring(""),
		text_or_empty(op.mnemonic),
	)
}

@(private = "file")
add_path :: proc "contextless" (path: ^Path, pj: ^util.Pj) {
	util.pj_a(pj)
	for op, addr in next_path_op(path) {
		add_op(pj, op, addr)
		arch.rz_analysis_op_free(op)
	}
	if !path.is_broken {
		util.pj_end(pj)
	}
}

@(private = "file")
append_path :: proc "contextless" (path: ^Path, output: ^util.String_Buffer, is_quiet: bool) {
	for op, addr in next_path_op(path) {
		defer arch.rz_analysis_op_free(op)
		append_op(path.core, output, op, addr, is_quiet)
		type := op.type & arch.OP_MASK_WILDCARD
		if type != arch.OP_TYPE_RET && type != arch.OP_TYPE_UJMP {
			util.rz_strbuf_append(output, "\n")
		}
	}
}

// Prints each instruction when it is decoded, so that those in front of an undecodable one are shown.
@(private = "file")
print_path :: proc "contextless" (path: ^Path, is_quiet: bool) {
	core := path.core
	line := util.rz_strbuf_new("")
	defer util.rz_strbuf_free(line)
	for op, addr in next_path_op(path) {
		defer arch.rz_analysis_op_free(op)
		util.rz_strbuf_set(line, "")
		append_op(core, line, op, addr, is_quiet)
		print_text(core, cstring(util.rz_strbuf_get(line)))
		if is_quiet {
			cons.rz_cons_newline(core.cons)
		}
	}
}

@(private = "file")
report_broken :: proc "contextless" (path: ^Path) -> bool {
	if path.is_broken {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot get op at 0x%08llx\n", path.addr)
	}
	return !path.is_broken
}

// Appends the instructions to the buffer if is_returned is set, else prints them.
@(export)
rz_core_disasm_until_ret :: proc "c" (
	core: ^Core,
	addr: u64,
	limit: c.int,
	mode: Output_Mode,
	is_returned: c.bool,
	output: ^util.String_Buffer,
) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	if limit < 0 || (output == nil && bool(is_returned)) {
		return false
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	path := Path {
		core      = core,
		addr      = addr,
		remaining = int(limit),
	}
	if mode != .Json {
		if is_returned {
			append_path(&path, output, mode == .Quiet)
		} else {
			print_path(&path, mode == .Quiet)
		}
		return c.bool(report_broken(&path))
	}
	pj := util.pj_new()
	if pj == nil {
		return false
	}
	defer util.pj_free(pj)
	add_path(&path, pj)
	if !report_broken(&path) {
		return false
	}
	if is_returned {
		return util.rz_strbuf_append(output, cstring(util.pj_string(pj)))
	}
	print_line(core, cstring(util.pj_string(pj)))
	return true
}

rz_print_instr_until_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	limit := evaluate_argument(core, argc, argv, 1, DEFAULT_LIMIT)
	if limit > u64(max(c.int)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: Instruction limit must be between 0 and %d\n",
			max(c.int),
		)
		return .Wrong_Args
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	path := Path {
		core      = core,
		addr      = core.offset,
		remaining = int(limit),
	}
	if state.mode == .Json {
		add_path(&path, state.d.pj)
	} else {
		print_path(&path, state.mode == .Quiet)
	}
	return status_of(report_broken(&path))
}

@(private = "file")
print_gadget :: proc "contextless" (core: ^Core, start: u64, limit: int, state: ^Command_Output) {
	pal := &core.cons.current.pal
	has_color := i32(config.rz_config_get_i(core.config, "scr.color")) > 0
	addr_color: cstring = pal.b0x00 if has_color else ""
	op_color: cstring = pal.jmp if has_color else ""
	reset: cstring = cons.ANSI_RESET if has_color else ""
	path := Path {
		core      = core,
		addr      = start,
		remaining = limit,
	}
	for op, addr in next_path_op(&path) {
		defer arch.rz_analysis_op_free(op)
		mnemonic := text_or_empty(op.mnemonic)
		#partial switch state.mode {
		case .Quiet:
			cons.rz_cons_printf(core.cons, "%s%s%s\n", op_color, mnemonic, reset)
		case .Standard:
			cons.rz_cons_printf(core.cons, "%s0x%08llx%s %-11s%s\n", addr_color, addr, op_color, mnemonic, reset)
		case .Json:
			util.pj_o(state.d.pj)
			util.pj_ks(state.d.pj, "mnemonic", mnemonic)
			util.pj_kn(state.d.pj, "address", addr)
			util.pj_end(state.d.pj)
		case:
			util.warn_if_reached()
		}
	}
}

@(private = "file")
print_chain_word :: proc "contextless" (
	core: ^Core,
	addr, word: u64,
	word_size, limit: int,
	state: ^Command_Output,
) {
	pal := &core.cons.current.pal
	has_color := i32(config.rz_config_get_i(core.config, "scr.color")) > 0
	addr_color: cstring = pal.offset if has_color else ""
	word_color: cstring = pal.num if has_color else ""
	reset: cstring = cons.ANSI_RESET if has_color else ""
	#partial switch state.mode {
	case .Quiet, .Standard:
		is_quiet := state.mode == .Quiet
		cons.rz_cons_printf(
			core.cons,
			"%s%s0x%08llx%s%s %s0x%08llx%s\n",
			cstring("" if is_quiet else "["),
			addr_color,
			addr,
			reset,
			cstring("" if is_quiet else "]"),
			word_color,
			word,
			reset,
		)
		print_gadget(core, word, limit, state)
	case .Json:
		util.pj_o(state.d.pj)
		util.pj_kn(state.d.pj, "address", addr)
		util.pj_kn(state.d.pj, "bits", u64(word_size) * 8)
		util.pj_kn(state.d.pj, "word", word)
		util.pj_ka(state.d.pj, "opcodes")
		print_gadget(core, word, limit, state)
		util.pj_end(state.d.pj)
		util.pj_end(state.d.pj)
	case:
		util.warn_if_reached()
	}
}

// Shows the words of the block as a chain of addresses, each with the code there.
rz_cmd_disassemble_ropchain_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	limit := evaluate_argument(core, argc, argv, 1, DEFAULT_LIMIT)
	if limit > DEFAULT_LIMIT {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"the limit value exceeds the max value (%d).\n",
			c.int(DEFAULT_LIMIT),
		)
		return .Error
	}
	word_size := 8 if arch.rz_asm_get_bits(core.rasm) >= 64 else 4
	size := int(core.blocksize)
	if size < word_size {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"block size is not enough big to host a word (needs to be >= %u bytes).\n",
			u32(word_size),
		)
		return .Error
	}
	bytes := ([^]u8)(util.calloc(c.size_t(size), 1))
	if bytes == nil {
		report_error("cannot allocate buffer.\n")
		return .Error
	}
	defer util.free(bytes)
	io.rz_io_read_at_mapped(core.io, core.offset, bytes, c.size_t(size))
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	rz_cmd_state_output_array_start(state)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for i := 0; i + word_size <= size && !util.rz_interrupt_is_breaked(core.intr); i += word_size {
		word := read_word(bytes[i:i + word_size], is_big_endian)
		print_chain_word(core, core.offset + u64(i), word, word_size, int(limit), state)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}
