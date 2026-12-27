// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which change the current offset (s).
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// How many bytes are disassembled to get the size of an instruction.
@(private = "file")
INSTRUCTION_READ_SIZE :: 32

@(private)
status_of :: #force_inline proc "contextless" (ok: c.bool) -> Command_Status {
	return .Ok if ok else .Error
}

// Like strtoll() of C23 with base 0.
@(private)
parse_signed :: proc "contextless" (text: cstring) -> i64 {
	digits, is_negative := util.binary_digits(text)
	if digits == nil {
		return i64(libc.strtoll(text, nil, 0))
	}
	value := u64(libc.strtoull(digits, nil, 2))
	if is_negative {
		return -i64(value) if value <= u64(max(i64)) else min(i64)
	}
	return i64(min(value, u64(max(i64))))
}

@(export)
rz_core_seek_to_register :: proc "c" (core: ^Core, name: cstring, is_silent: c.bool) -> c.bool {
	return rz_core_seek_opt(core, rz_core_reg_getv_by_role_or_name(core, name), true, !is_silent)
}

// Goes back by count instructions, and returns by how many bytes.
@(private = "file")
seek_opcode_backward :: proc "contextless" (core: ^Core, count: c.int, silent: c.bool) -> c.int {
	size: c.int
	addr := core.offset
	if rz_core_prevop_addr(core, core.offset, count, &addr) {
		size = c.int(u32(core.offset - addr))
	} else {
		addr = core.offset
		min_size := arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size)
		for _ in 0 ..< count {
			previous := rz_core_prevop_addr_force(core, addr, 1)
			if previous == max(u64) {
				previous = addr - u64(i64(min_size))
			}
			if previous == max(u64) || previous >= core.offset {
				break
			}
			rz_core_seek(core, previous, true)
			// The block can be smaller than an instruction
			bytes: [INSTRUCTION_READ_SIZE]u8 = ---
			io.rz_io_read_at_mapped(core.io, previous, raw_data(&bytes), len(bytes))
			op: arch.Asm_Op
			arch.rz_asm_disassemble(core.rasm, &op, raw_data(&bytes), len(bytes))
			size += max(op.size, min_size)
			arch.rz_asm_op_fini(&op)
			addr = previous
		}
	}
	rz_core_seek_opt(core, addr, true, !silent)
	return size
}

@(export)
rz_core_seek_opcode_forward :: proc "c" (core: ^Core, count: c.int, silent: c.bool) -> c.int {
	if !silent {
		rz_core_seek_mark(core)
	}
	total: c.int
	for _ in 0 ..< count {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		size := arch.rz_analysis_op(
			core.analysis,
			&op,
			core.offset,
			core.block,
			u64(core.blocksize),
			arch.OP_MASK_BASIC,
		)
		arch.rz_analysis_op_fini(&op)
		size = max(size, 1)
		rz_core_seek_delta(core, i64(size), false)
		total += size
	}
	rz_core_seek_save(core)
	return total
}

// Skips count instructions, backward if it is negative, and returns the number of bytes.
@(export)
rz_core_seek_opcode :: proc "c" (core: ^Core, count: c.int, silent: c.bool) -> c.int {
	size :=
		seek_opcode_backward(core, -count, silent) if count < 0 else rz_core_seek_opcode_forward(core, count, silent)
	core.num.value = u64(i64(size))
	return size
}

@(export)
rz_seek_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if argc == 1 {
		cons.rz_cons_printf(core.cons, "0x%llx\n", core.offset)
		return .Ok
	}
	rz_core_seek_mark(core)

	// The names of local labels depend on the function at the offset
	text := string(argv[1])
	for i in 0 ..< max(len(text) - 1, 0) {
		if text[i] == '+' && text[i + 1] == '.' {
			function := util.rz_str_ndup(([^]u8)(argv[1]), i)
			core.offset = util.rz_num_math_ut64(core.num, function)
			util.free(rawptr(function))
			break
		}
	}
	addr := util.rz_num_math_ut64(core.num, argv[1])
	if core.num.nc.errors != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot seek to unknown address '%s'\n",
			core.num.nc.calc_buf,
		)
		return .Error
	}
	return status_of(rz_core_seek_and_save(core, addr, true))
}

@(export)
rz_seek_delta_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_seek_delta(core, parse_signed(argv[1]), true))
}

@(export)
rz_seek_padded_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	width := libc.atoi(argv[1]) if argc > 1 else 0
	if width < 1 {
		width = 8
	}
	text := util.rz_str_newf("0x%0*llx", width, core.offset)
	cons.rz_cons_printf(core.cons, "%s\n", text)
	util.free(rawptr(text))
	return .Ok
}

@(export)
rz_seek_base_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_seek_base(core, argv[1], true) != 0)
}

// Returns the block size divided by the optional argument, or 0 if that is not positive.
@(private = "file")
block_step :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (step: i64, ok: bool) {
	divisor := c.int(util.rz_num_math_ut64(core.num, argv[1])) if argc == 2 else 1
	if divisor < 1 {
		report_error("invalid argument: number is negative or zero\n")
		return 0, false
	}
	return i64(core.blocksize / u32(divisor)), true
}

@(export)
rz_seek_blocksize_backward_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	step, ok := block_step(core, argc, argv)
	return status_of(ok && rz_core_seek_delta(core, -step, true))
}

@(export)
rz_seek_blocksize_forward_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	step, ok := block_step(core, argc, argv)
	return status_of(ok && rz_core_seek_delta(core, step, true))
}

@(export)
rz_seek_redo_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_seek_redo(core))
}

@(export)
rz_seek_undo_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_seek_undo(core))
}

@(export)
rz_seek_undo_reset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_seek_reset(core)
	return .Ok
}

@(export)
rz_seek_history_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	items := rz_core_seek_list(core)
	defer util.rz_list_free(items)
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	if items == nil {
		return .Ok
	}
	is_behind_current := false
	node := items.head
	for item in next_list_value(&node, ^Seek_Item) {
		name := rz_core_addr_get_flag_offset(core.flags, item.offset)
		defer util.free(rawptr(name))
		is_behind_current ||= bool(item.is_current)
		#partial switch state.mode {
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kn(pj, "offset", item.offset)
			util.pj_kn(pj, "cursor", u64(i64(item.cursor)))
			if name != nil {
				util.pj_ks(pj, "name", name)
			}
			util.pj_kb(pj, "current", item.is_current)
			util.pj_end(pj)
		case .Standard:
			comment: cstring = ""
			if item.is_current {
				comment = " # current seek"
			} else if is_behind_current {
				comment = " # redo"
			}
			cons.rz_cons_printf(core.cons, "0x%llx %s%s\n", item.offset, text_or_empty(name), comment)
		case:
			util.warn_if_reached()
		}
	}
	return .Ok
}

@(export)
rz_seek_asz_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	alignment := util.rz_num_math_ut64(nil, argv[1])
	rz_core_seek_mark(core)
	if argc > 2 {
		rz_core_seek(core, util.rz_num_math_ut64(core.num, argv[2]), false)
	}
	return status_of(rz_core_seek_align(core, alignment, true))
}

@(export)
rz_seek_basicblock_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_seek_analysis_bb(core, core.offset, true))
}

// Goes to the end of the current function, or to the start of the one with the name.
@(export)
rz_seek_function_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr: u64
	if argc == 1 {
		function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
		if function == nil {
			return .Error
		}
		addr = arch.rz_analysis_function_max_addr(function)
	} else {
		function := arch.rz_analysis_get_function_byname(core.analysis, argv[1])
		if function == nil {
			return .Error
		}
		addr = function.addr
	}
	return status_of(rz_core_seek_and_save(core, addr, true))
}

@(export)
rz_seek_function_current_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function == nil {
		return .Error
	}
	return status_of(rz_core_seek_and_save(core, function.addr, true))
}

@(export)
rz_seek_begin_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	mapping := io.rz_io_map_get(core.io, core.offset)
	return status_of(rz_core_seek_and_save(core, mapping.interval.addr if mapping != nil else 0, true))
}

@(export)
rz_seek_end_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr: u64
	if mapping := io.rz_io_map_get(core.io, core.offset); mapping != nil {
		// The next map often starts directly behind this one, "sG" goes into it
		addr = mapping.interval.addr + mapping.interval.size + 2
	} else if core.file != nil {
		addr = io.rz_io_fd_size(core.io, core.file.fd)
	} else {
		return .Error
	}
	return status_of(rz_core_seek_and_save(core, addr, true))
}

@(private = "file")
item_type :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> cstring {
	return argv[1] if argc > 1 else config.rz_config_get(core.config, "scr.nkey")
}

@(export)
rz_seek_next_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_seek_next(core, item_type(core, argc, argv), true))
}

@(export)
rz_seek_prev_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_seek_prev(core, item_type(core, argc, argv), true))
}

@(export)
rz_seek_opcode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	text := argv[1] if argc > 1 else ""
	if ([^]u8)(text)[0] == '?' {
		report_error("core: Usage: so [-][n]\n")
		return .Ok
	}
	count := c.int(util.rz_num_math_ut64(core.num, "-1" if text == "-" else text))
	rz_core_seek_opcode(core, count if count != 0 else 1, false)
	return .Ok
}

@(export)
rz_seek_register_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_seek_to_register(core, argv[1], false))
}
