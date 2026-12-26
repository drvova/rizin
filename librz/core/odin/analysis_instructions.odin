// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Decodes instructions one after the other.
package rz_core

import "core:c"
import "core:mem"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// disasm.c
	rz_core_asm_bb_middle :: proc(core: ^Core, addr: u64, length, result: ^c.int) ---
	rz_core_calc_subrel_addr :: proc(core: ^Core, op: ^arch.Analysis_Op) ---
}

// Bytes which are available to decode an instruction from the file. Only longer ones can be cut
// by the end of the window.
@(private = "file")
LOOKAHEAD :: 256

@(private = "file")
DECODED_MASK ::
	arch.OP_MASK_ESIL | arch.OP_MASK_IL | arch.OP_MASK_OPEX | arch.OP_MASK_HINT

// Where to continue and when to stop.
@(private = "file")
Decode_Range :: struct {
	core:      ^Core,
	addr:      u64,
	start:     u64,
	// Bytes, 0 for no limit
	size:      u64,
	// Instructions, 0 for no limit
	max_count: u64,
	count:     u64,
}

// Of rz_core_analysis_op_chunk_iter().
@(private = "file")
Op_Iterator :: struct {
	using range: Decode_Range,
	bytes:       [256]u8,
	mask:        c.int,
	op:          arch.Analysis_Op,
}

// Of rz_core_analysis_bytes().
@(private = "file")
Decoded_Iterator :: struct {
	using range:           Decode_Range,
	substitutes_variables: bool,
	is_big_endian:         bool,
	// The bytes of the caller, or nil to read them from the file
	bytes:                 [^]u8,
	// Bytes of the file at window_addr
	window:                []u8,
	window_addr:           u64,
	is_window_loaded:      bool,
	decoded:               Decoded_Bytes,
}

@(private = "file")
is_in_decode_range :: proc "contextless" (range: ^Decode_Range) -> bool {
	if range.size > 0 && !interval_contains({range.start, range.size}, range.addr) {
		return false
	}
	return range.max_count == 0 || range.count < range.max_count
}

@(private = "file")
advance :: proc "contextless" (range: ^Decode_Range, size: c.int) {
	range.addr += u64(max(size, 1))
	range.count += 1
}

@(private = "file")
length_to_next :: proc "contextless" (
	core: ^Core,
	bytes: []u8,
	addr: u64,
	min_size: c.int,
) -> c.int {
	op: arch.Analysis_Op
	asm_op: arch.Asm_Op
	data, size := raw_data(bytes), len(bytes)
	arch.rz_asm_op_init(&asm_op)
	arch.rz_asm_set_pc(core.rasm, addr)
	arch.rz_analysis_op_init(&op)
	analyzed := arch.rz_analysis_op(core.analysis, &op, addr, data, u64(size), arch.OP_MASK_HINT)
	arch.rz_analysis_op_fini(&op)
	disassembled := arch.rz_asm_disassemble(core.rasm, &asm_op, data, c.int(size))
	length := arch.rz_asm_op_get_size(&asm_op)
	arch.rz_asm_op_fini(&asm_op)
	if analyzed < 1 || disassembled < 1 {
		return min_size
	}
	rz_core_asm_bb_middle(core, addr, &length, &disassembled)
	return length
}

// The size of up to nops instructions in the buffer.
@(export)
rz_core_analysis_ops_size :: proc "c" (
	core: ^Core,
	start_addr: u64,
	buf: [^]u8,
	len, nops: u64,
) -> u64 {
	// Hints can change the bits and with them this size on the way
	min_size := max(arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size), 1)
	size := u64(0)
	end := start_addr + len
	for count := u64(0); start_addr + size < end && count < nops; count += 1 {
		size += u64(length_to_next(core, buf[size:len], start_addr + size, min_size))
	}
	return size
}

@(private = "file")
next_op :: proc "c" (iterator: ^util.Iterator) -> rawptr {
	state := (^Op_Iterator)(iterator.user)
	if !is_in_decode_range(&state.range) {
		return nil
	}
	core := state.core
	size := io.rz_io_nread_at(core.io, state.addr, &state.bytes[0], size_of(state.bytes))
	if size < 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: failed to read at 0x%08llx size %llu.",
			state.addr,
			u64(size_of(state.bytes)),
		)
		return nil
	}
	arch.rz_analysis_op_init(&state.op)
	if arch.rz_analysis_op(
		   core.analysis,
		   &state.op,
		   state.addr,
		   &state.bytes[0],
		   u64(size),
		   c.uint(state.mask),
	   ) <
	   1 {
		arch.rz_analysis_op_fini(&state.op)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: invalid instruction at 0x%08llx...\n",
			state.addr,
		)
		return nil
	}
	advance(&state.range, state.op.size)
	return &state.op
}

@(private = "file")
op_fini :: proc "c" (op: rawptr) {
	arch.rz_analysis_op_fini((^arch.Analysis_Op)(op))
}

// Initializes an iterator over the instructions, whose elements are arch.Analysis_Op. One of
// the limits n_bytes and max_ops can be 0 for no limit.
@(export)
rz_core_analysis_op_chunk_iter :: proc "c" (
	core: ^Core,
	start_addr, n_bytes, max_ops: u64,
	mask: c.int,
	iterator: ^util.Iterator,
) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	if n_bytes == 0 && max_ops == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: n_bytes & max_ops are zeros. One of them must be > 0.",
		)
		return false
	}
	state := (^Op_Iterator)(util.calloc(1, size_of(Op_Iterator)))
	if state == nil {
		return false
	}
	state.range = {
		core      = core,
		addr      = start_addr,
		start     = start_addr,
		size      = n_bytes,
		max_count = max_ops,
	}
	state.mask = mask
	return util.rz_iterator_init(next_op, op_fini, util.free, state, iterator)
}

// Initializes an iterator over the instructions of the function by address, whose elements are
// arch.Analysis_Op.
@(export)
rz_core_analysis_op_function_iter :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	mask: c.int,
	iterator: ^util.Iterator,
) -> c.bool {
	if !util.precondition(core != nil && fcn != nil) {
		return false
	}
	end := arch.rz_analysis_function_max_addr(fcn)
	if end <= fcn.addr {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot print function because the end offset is less or equal to the start offset\n",
		)
		return false
	}
	return rz_core_analysis_op_chunk_iter(core, fcn.addr, end - fcn.addr, 0, mask, iterator)
}

// Returns the bytes of the file from the current address, at least LOOKAHEAD.
@(private = "file")
bytes_in_window :: proc "contextless" (state: ^Decoded_Iterator) -> []u8 {
	offset := state.addr - state.window_addr
	if !state.is_window_loaded ||
	   state.addr < state.window_addr ||
	   offset > u64(len(state.window) - LOOKAHEAD) {
		reader := state.core.io
		// Bytes which cannot be read decode as the fill byte, as in the text disassembly
		mem.set(raw_data(state.window), u8(reader.overflow_byte), len(state.window))
		io.rz_io_read_at_mapped(reader, state.addr, raw_data(state.window), len(state.window))
		state.window_addr = state.addr
		state.is_window_loaded = true
		offset = 0
	}
	return state.window[offset:]
}

@(private = "file")
bytes_to_decode :: proc "contextless" (state: ^Decoded_Iterator) -> []u8 {
	offset := state.addr - state.start
	if state.bytes != nil {
		return state.bytes[offset:state.size]
	}
	bytes := bytes_in_window(state)
	if state.size > 0 {
		bytes = bytes[:min(u64(len(bytes)), state.size - offset)]
	}
	return bytes
}

@(private = "file")
mnemonic_of :: proc "contextless" (decoded: ^Decoded_Bytes) -> cstring {
	text := arch.rz_asm_op_get_asm(&decoded.as_op)
	if text == nil {
		text = decoded.an_op.mnemonic
	}
	if text == nil {
		return nil
	}
	end := util.rz_str_trim_head_wp(text)
	if decoded.an_op.prefix != 0 {
		text = util.rz_str_trim_head_ro(end)
		end = util.rz_str_trim_head_wp(text)
	}
	start := ([^]u8)(text)
	return util.rz_str_ndup(start, int(uintptr(rawptr(end)) - uintptr(start)))
}

@(private = "file")
hexadecimal :: proc "contextless" (bytes: []u8) -> cstring {
	return cstring(util.rz_hex_bin2strdup(raw_data(bytes), c.int(len(bytes))))
}

// Sets the disassembly with variables and flags, and the pseudo code.
@(private = "file")
set_disassembly :: proc "contextless" (state: ^Decoded_Iterator, opcode: []u8) {
	core := state.core
	decoded := &state.decoded
	parser := core.parser
	buffer: [512]u8
	text := cstring(&buffer[0])
	if state.substitutes_variables {
		fcn := arch.rz_analysis_get_fcn_in(core.analysis, state.addr, arch.FCN_TYPE_NULL)
		arch.rz_parse_subvar(
			parser,
			fcn,
			&decoded.an_op,
			cstring(raw_data(opcode)),
			text,
			len(buffer),
		)
	}
	if buffer[0] == 0 {
		copy(buffer[:len(buffer) - 1], opcode)
	}
	unfiltered := util.rz_str_dup(text)
	arch.rz_parse_filter(
		parser,
		state.addr,
		core.flags,
		decoded.hint,
		unfiltered,
		text,
		len(buffer),
		c.bool(state.is_big_endian),
	)
	util.free(rawptr(unfiltered))
	parser.subrel_addr = 0
	decoded.pseudo = arch.rz_parse_pseudocode(parser, text)
	decoded.description = arch.rz_asm_describe(core.rasm, decoded.mnemonic)
	decoded.disasm = util.rz_str_ndup(&buffer[0], len(buffer))
}

@(private = "file")
set_invalid :: proc "contextless" (state: ^Decoded_Iterator, bytes: []u8) {
	decoded := &state.decoded
	decoded.oplen = arch.rz_analysis_archinfo(state.core.analysis, .Min_Op_Size)
	decoded.opcode = util.rz_str_dup("invalid")
	decoded.disasm = util.rz_str_dup("invalid")
	decoded.mnemonic = util.rz_str_dup("invalid")
	// The minimum size can exceed the bytes at the end of the buffer
	decoded.bytes = hexadecimal(bytes[:min(uint(len(bytes)), uint(decoded.oplen))])
}

@(private = "file")
next_decoded :: proc "c" (iterator: ^util.Iterator) -> rawptr {
	state := (^Decoded_Iterator)(iterator.user)
	if !is_in_decode_range(&state.range) {
		return nil
	}
	core := state.core
	decoded := &state.decoded
	decoded_fini(decoded)
	bytes := bytes_to_decode(state)
	arch.rz_asm_set_pc(core.rasm, state.addr)
	arch.rz_analysis_op_init(&decoded.an_op)
	arch.rz_asm_op_init(&decoded.as_op)
	decoded.hint = arch.rz_analysis_hint_get(core.analysis, state.addr)
	analyzed := arch.rz_analysis_op(
		core.analysis,
		&decoded.an_op,
		state.addr,
		raw_data(bytes),
		u64(len(bytes)),
		DECODED_MASK,
	)
	disassembled := arch.rz_asm_disassemble(
		core.rasm,
		&decoded.as_op,
		raw_data(bytes),
		c.int(len(bytes)),
	)
	if analyzed < 1 || disassembled < 1 {
		set_invalid(state, bytes)
		advance(&state.range, decoded.oplen)
		return decoded
	}
	decoded.oplen = arch.rz_asm_op_get_size(&decoded.as_op)
	rz_core_calc_subrel_addr(core, &decoded.an_op)
	text := &decoded.as_op.buf_asm
	opcode := util.rz_strbuf_get(text)[:util.rz_strbuf_length(text)]
	decoded.opcode = util.rz_str_ndup(raw_data(opcode), len(opcode))
	decoded.mnemonic = mnemonic_of(decoded)
	set_disassembly(state, opcode)
	own := bytes[:min(uint(len(bytes)), uint(decoded.oplen))]
	mask := arch.rz_analysis_mask(core.analysis, u32(len(own)), raw_data(own), state.addr)
	decoded.mask = cstring(util.rz_hex_bin2strdup(mask, c.int(len(own))))
	util.free(mask)
	decoded.bytes = hexadecimal(own)
	// Another instruction can start inside of this one
	rz_core_asm_bb_middle(core, state.addr, &decoded.oplen, &disassembled)
	advance(&state.range, decoded.oplen)
	return decoded
}

@(private = "file")
decoded_fini :: proc "c" (element: rawptr) {
	decoded := (^Decoded_Bytes)(element)
	if decoded == nil {
		return
	}
	arch.rz_analysis_op_fini(&decoded.an_op)
	arch.rz_asm_op_fini(&decoded.as_op)
	arch.rz_analysis_hint_free(decoded.hint)
	texts := [?]cstring {
		decoded.opcode,
		decoded.pseudo,
		decoded.disasm,
		decoded.description,
		decoded.mask,
		decoded.mnemonic,
		decoded.bytes,
	}
	for text in texts {
		util.free(rawptr(text))
	}
	decoded^ = {}
}

@(private = "file")
decoded_iterator_free :: proc "c" (user: rawptr) {
	state := (^Decoded_Iterator)(user)
	util.free(raw_data(state.window))
	util.free(state)
}

@(private = "file")
new_decoded_iterator :: proc "contextless" (
	core: ^Core,
	range: Decode_Range,
	bytes: [^]u8,
) -> ^Decoded_Iterator {
	message: cstring
	if bytes != nil && range.size == 0 {
		message = "core: n_bytes must be > 0."
	} else if range.size == 0 && range.max_count == 0 {
		message = "core: n_bytes & max_ops are zeros. One of them must be > 0.\n"
	}
	if message != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
		return nil
	}
	state := (^Decoded_Iterator)(util.calloc(1, size_of(Decoded_Iterator)))
	if state == nil {
		return nil
	}
	if bytes == nil {
		size := max(core.blocksize, 2 * LOOKAHEAD)
		window := ([^]u8)(util.malloc(c.size_t(size)))
		if window == nil {
			util.free(state)
			return nil
		}
		state.window = window[:size]
	}
	state.range = range
	state.bytes = bytes
	state.substitutes_variables = config.rz_config_get_i(core.config, "asm.sub.var") != 0
	state.is_big_endian = bool(arch.rz_asm_is_big_endian_set(core.rasm))
	return state
}

// Initializes an iterator over the instructions with all of their representations, whose
// elements are Decoded_Bytes. Without buf it reads the file, and one of the limits n_bytes and
// max_ops can be 0 for no limit.
@(export)
rz_core_analysis_bytes :: proc "c" (
	core: ^Core,
	start_addr: u64,
	buf: [^]u8,
	n_bytes, max_ops: u64,
	iterator: ^util.Iterator,
) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	core.parser.subrel = config.rz_config_get_i(core.config, "asm.sub.rel") != 0
	core.parser.localvar_only = config.rz_config_get_i(core.config, "asm.sub.varonly") != 0
	range := Decode_Range {
		core      = core,
		addr      = start_addr,
		start     = start_addr,
		size      = n_bytes,
		max_count = max_ops,
	}
	state := new_decoded_iterator(core, range, buf)
	if state == nil {
		iterator^ = {}
		return false
	}
	return util.rz_iterator_init(next_decoded, decoded_fini, decoded_iterator_free, state, iterator)
}

// The most bytes which the code between the addresses has on the stack.
@(export)
rz_core_get_stacksz :: proc "c" (core: ^Core, from, to: u64) -> c.int {
	size, highest: c.int
	step := max(arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size), 1)
	for at := from; at < to; {
		op := rz_core_analysis_op(core, at, arch.OP_MASK_BASIC)
		if op == nil || op.size <= 0 {
			at += u64(step)
		} else {
			if op.stackop == .Inc && abs(op.stackptr) < 8096 {
				size += c.int(op.stackptr)
				highest = max(highest, size)
			}
			at += u64(op.size)
		}
		arch.rz_analysis_op_free(op)
	}
	return highest
}
