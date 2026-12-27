// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import arch "rz:arch/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
MAX_INSTRUCTIONS :: 1023
@(private = "file")
MAX_INSTRUCTION_SIZE :: 15

@(export)
rz_core_asm_hit_new :: proc "c" () -> ^Asm_Hit {
	hit := new_zeroed(Asm_Hit)
	if hit != nil {
		hit.addr = max(u64)
	}
	return hit
}

@(export)
rz_core_asm_hit_list_new :: proc "c" () -> ^util.List {
	return util.rz_list_newf(rz_core_asm_hit_free)
}

@(export)
rz_core_asm_hit_free :: proc "c" (value: rawptr) {
	hit := (^Asm_Hit)(value)
	if hit != nil {
		util.free(rawptr(hit.code))
		util.free(hit)
	}
}

// Returns the bytes of the instructions in hexadecimal.
@(export)
rz_core_asm_search :: proc "c" (core: ^Core, source: cstring) -> cstring {
	code := arch.rz_asm_massemble(core.rasm, source)
	if code == nil {
		return nil
	}
	defer arch.rz_asm_code_free(code)
	return arch.rz_asm_code_get_hex(code)
}

// How the instructions are compared.
@(private = "file")
Match_Mode :: enum c.int {
	// The start of the instruction, ignoring the case
	Prefix     = 'a',
	// The ESIL of the instruction
	Esil       = 'e',
	// Its numbers are in a range
	Immediates = 'i',
}

@(private = "file")
Instruction_Search :: struct {
	core:        ^Core,
	mode:        Match_Mode,
	// Texts of consecutive instructions
	tokens:      []cstring,
	// Of the tokens, nil if they are plain text
	regexes:     []rawptr,
	// The range for .Immediates
	low:         u64,
	high:        u64,
	end:         u64,
	// Search at every byte instead of behind the previous instruction
	every_byte:  bool,
	// 0 is no limit
	max_hits:    int,
	hits:        ^util.List,
	is_finished: bool,
}

@(private = "file")
add_hit :: proc "contextless" (search: ^Instruction_Search, addr: u64, length: c.int, code: cstring) {
	hit := rz_core_asm_hit_new()
	if hit == nil {
		search.is_finished = true
		return
	}
	hit.addr = addr
	hit.len = length
	hit.code = util.rz_str_dup(code)
	util.rz_list_append(search.hits, hit)
	search.is_finished = search.max_hits != 0 && int(search.hits.length) >= search.max_hits
}

@(private = "file")
has_immediate :: proc "contextless" (search: ^Instruction_Search, op: ^arch.Analysis_Op) -> bool {
	is_match :: #force_inline proc "contextless" (search: ^Instruction_Search, value: u64, unset: u64) -> bool {
		return value != unset && search.low <= value && value <= search.high
	}
	UNSET_SIGNED :: u64(max(i64))

	if is_match(search, op.val, max(u64)) {
		return true
	}
	for &value in op.analysis_vals {
		if is_match(search, u64(value.imm), UNSET_SIGNED) {
			return true
		}
	}
	return is_match(search, op.disp, max(u64)) || is_match(search, u64(op.ptr), UNSET_SIGNED)
}

@(private = "file")
search_immediate :: proc "contextless" (search: ^Instruction_Search, addr: u64, data: []u8) {
	core := search.core
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	length := min(len(data), MAX_INSTRUCTION_SIZE)
	mask := c.uint(arch.OP_MASK_BASIC | arch.OP_MASK_DISASM)
	if arch.rz_analysis_op(core.analysis, &op, addr, raw_data(data), u64(length), mask) < 1 ||
	   !has_immediate(search, &op) {
		return
	}
	text: arch.Asm_Op
	arch.rz_asm_disassemble(core.rasm, &text, raw_data(data), c.int(len(data)))
	add_hit(search, addr, op.size, cstring(util.rz_strbuf_get(&text.buf_asm)))
	arch.rz_asm_op_fini(&text)
}

@(private = "file")
is_same_instruction :: proc "contextless" (search: ^Instruction_Search, text: cstring, index: int) -> bool {
	if text == "invalid" || text == "unaligned" {
		return false
	}
	token := search.tokens[index]
	switch {
	case search.mode == .Prefix:
		return util.rz_str_ncasecmp(text, token, util.strlen(token)) == 0
	case search.regexes == nil:
		return util.strstr(text, token) != nil
	}
	groups := util.rz_regex_match_first(search.regexes[index], text, util.REGEX_ZERO_TERMINATED, 0, 0)
	defer util.rz_pvector_free(groups)
	return groups != nil && groups.v.len > 0
}

// An instruction with the text to compare. Its text is valid until instruction_fini().
@(private = "file")
Instruction :: struct {
	text:     cstring,
	size:     int,
	op:       arch.Asm_Op,
	analysis: arch.Analysis_Op,
}

@(private = "file")
instruction_init :: proc "contextless" (
	instruction: ^Instruction,
	search: ^Instruction_Search,
	addr: u64,
	data: []u8,
) -> bool {
	core := search.core
	if search.mode != .Esil {
		size := arch.rz_asm_disassemble(core.rasm, &instruction.op, raw_data(data), c.int(len(data)))
		instruction.size = int(size)
		instruction.text = cstring(util.rz_strbuf_get(&instruction.op.buf_asm))
		return size != 0
	}
	op := &instruction.analysis
	arch.rz_analysis_op_init(op)
	length := u64(min(len(data), MAX_INSTRUCTION_SIZE))
	if arch.rz_analysis_op(core.analysis, op, addr, raw_data(data), length, arch.OP_MASK_ESIL) < 1 {
		return false
	}
	instruction.size = int(op.size)
	instruction.text = cstring(util.rz_strbuf_get(&op.esil))
	return true
}

@(private = "file")
instruction_fini :: proc "contextless" (instruction: ^Instruction, search: ^Instruction_Search) {
	if search.mode == .Esil {
		arch.rz_analysis_op_fini(&instruction.analysis)
	} else {
		arch.rz_asm_op_fini(&instruction.op)
	}
}

// Instructions which match the first tokens.
@(private = "file")
Partial_Match :: struct {
	start:      int,
	count:      int,
	// Of the first instruction, at least 1
	first_size: int,
	// The instructions, separated by "; "
	code:       util.String_Buffer,
}

@(private = "file")
reset_match :: proc "contextless" (match: ^Partial_Match) {
	util.rz_strbuf_fini(&match.code)
	match^ = {}
}

// Compares the instruction at the offset in the block with the next token. Returns the
// offset to continue at.
@(private = "file")
search_instruction :: proc "contextless" (
	search: ^Instruction_Search,
	match: ^Partial_Match,
	base: u64,
	block: []u8,
	offset: int,
) -> int {
	instruction: Instruction
	defer instruction_fini(&instruction, search)
	addr := base + u64(offset)
	if !instruction_init(&instruction, search, addr, block[offset:]) {
		next := match.start + 1 if match.count > 0 else offset + 1
		reset_match(match)
		return next
	}
	step := 1 if search.every_byte else max(instruction.size, 1)
	alignment := search.core.search.alignment
	is_aligned := alignment <= 1 || addr % u64(alignment) == 0
	if !is_aligned || !is_same_instruction(search, instruction.text, match.count) {
		// The instructions behind the first one of a partial match can start another match
		next := match.start + match.first_size if match.count > 0 else offset + step
		reset_match(match)
		return next
	}
	if match.count == 0 {
		match.start = offset
		match.first_size = step
	} else {
		util.rz_strbuf_append(&match.code, "; ")
	}
	util.rz_strbuf_append(&match.code, instruction.text)
	match.count += 1
	if match.count < len(search.tokens) {
		return offset + instruction.size
	}
	start := match.start
	length := c.int(offset + instruction.size - start)
	add_hit(search, base + u64(start), length, cstring(util.rz_strbuf_get(&match.code)))
	reset_match(match)
	return start + 1
}

@(private = "file")
search_block :: proc "contextless" (search: ^Instruction_Search, base: u64, block: []u8) {
	match: Partial_Match
	defer reset_match(&match)
	for offset := 0; offset < len(block) && !search.is_finished; {
		addr := base + u64(offset)
		if addr > search.end {
			return
		}
		arch.rz_asm_set_pc(search.core.rasm, addr)
		if search.mode == .Immediates {
			search_immediate(search, addr, block[offset:])
			offset += 1
		} else {
			offset = search_instruction(search, &match, base, block, offset)
		}
	}
}

// Splits the text at semicolons, which are replaced. Returns the number of tokens.
@(private = "file")
split_tokens :: proc "contextless" (text: [^]u8, tokens: []cstring) -> (count: int) {
	for start := 0; count < len(tokens); {
		for text[start] == ';' {
			start += 1
		}
		if text[start] == 0 {
			return
		}
		end := start
		for text[end] != 0 && text[end] != ';' {
			end += 1
		}
		is_last := text[end] == 0
		text[end] = 0
		util.rz_str_trim(text[start:])
		tokens[count] = cstring(text[start:])
		count += 1
		if is_last {
			return
		}
		start = end + 1
	}
	return
}

@(private = "file")
free_regexes :: proc "contextless" (regexes: []rawptr) {
	for regex in regexes {
		util.rz_regex_free(regex)
	}
	util.free(raw_data(regexes))
}

// Returns nil if one of the tokens is not valid.
@(private = "file")
compile_regexes :: proc "contextless" (tokens: []cstring) -> []rawptr {
	regexes := ([^]rawptr)(util.calloc(c.size_t(len(tokens)), size_of(rawptr)))[:len(tokens)]
	if raw_data(regexes) == nil {
		return nil
	}
	for token, i in tokens {
		regexes[i] = util.rz_regex_new(token, util.REGEX_EXTENDED, 0, nil)
		if regexes[i] == nil {
			free_regexes(regexes)
			return nil
		}
	}
	return regexes
}

// Evaluates "x<from> <to>" or "x<value>". The first character is ignored.
@(private = "file")
parse_range :: proc "contextless" (core: ^Core, input: cstring) -> (low, high: u64, ok: bool) {
	text := util.rz_str_trim_dup(cstring(([^]u8)(input)[1:]))
	defer util.free(text)
	second: cstring
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == ' ' {
			text[i] = 0
			second = cstring(text[i + 1:])
			break
		}
	}
	low = util.rz_num_math_ut64(core.num, cstring(text))
	high = util.rz_num_math_ut64(core.num, second) if second != nil else low
	if low > high {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: Invalid range [0x%08llx:0x%08llx]\n",
			low,
			high,
		)
		return
	}
	return low, high, true
}

@(private = "file")
search_range :: proc "contextless" (search: ^Instruction_Search, from: u64) {
	core := search.core
	block_size := core.blocksize
	block := ([^]u8)(util.calloc(c.size_t(block_size), 1))
	if block == nil {
		return
	}
	defer util.free(block)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for at := from; at < search.end && !search.is_finished; at += u64(block_size) {
		if util.rz_interrupt_is_breaked(core.intr) || !io.rz_io_is_valid_offset(core.io, at, 0) {
			break
		}
		io.rz_io_read_at_mapped(core.io, at, block, c.size_t(block_size))
		search_block(search, at, block[:block_size])
	}
	arch.rz_asm_set_pc(core.rasm, core.offset)
}

// Returns a list of ^Asm_Hit for instructions, which are separated by semicolons, or for
// a range of numbers. Instructions which are split by the end of a block are not found.
@(export)
rz_core_asm_strsearch :: proc "c" (
	core: ^Core,
	input: cstring,
	from, to: u64,
	max_hits, regexp, every_byte, mode: c.int,
) -> ^util.List {
	if util.str_is_empty(input) {
		return nil
	}
	low, high, ok := parse_range(core, input)
	if !ok {
		return nil
	}
	if core.blocksize < 8 {
		report_error("core: block size is too small\n")
		return nil
	}
	text := util.rz_str_dup(input)
	if text == nil {
		return nil
	}
	defer util.free(rawptr(text))
	tokens: [MAX_INSTRUCTIONS]cstring = ---
	count := split_tokens(([^]u8)(text), tokens[:])
	if count == 0 {
		report_error("core: there are no instructions to search for\n")
		return nil
	}
	search := Instruction_Search {
		core       = core,
		mode       = Match_Mode(mode),
		tokens     = tokens[:count],
		low        = low,
		high       = high,
		end        = to,
		every_byte = every_byte != 0 || Match_Mode(mode) == .Esil,
		max_hits   = int(max_hits),
	}
	if regexp != 0 {
		search.regexes = compile_regexes(search.tokens)
		if search.regexes == nil {
			return nil
		}
	}
	defer free_regexes(search.regexes)
	search.hits = rz_core_asm_hit_list_new()
	if search.hits != nil {
		search_range(&search, from)
	}
	return search.hits
}
