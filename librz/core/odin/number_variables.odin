// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The names in expressions of a core: variables like $$, flags, functions, registers and memory.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Util.Num_Name_Callback of a core.
name_of_number :: proc "c" (user: rawptr, value: u64, ok: ^c.int) -> cstring {
	core := (^Core)(user)
	item := flag.rz_flag_get_i(core.flags, value) if core != nil else nil
	if ok != nil {
		ok^ = c.int(item != nil)
	}
	return item.name if item != nil else nil
}

// Util.Num_Callback of a core.
number_of_name :: proc "c" (user: rawptr, name: cstring, ok: ^c.int) -> u64 {
	value, is_known := evaluate_name((^Core)(user), name)
	if ok != nil {
		ok^ = c.int(is_known)
	}
	return value
}

@(private = "file")
evaluate_name :: proc "contextless" (core: ^Core, name: cstring) -> (value: u64, ok: bool) {
	text := ([^]u8)(name)
	switch text[0] {
	case '.':
		return evaluate_dot(core, name)
	case '[':
		return evaluate_memory(core, name)
	case '$':
		return evaluate_variable(core, name), true
	}
	// Bytes >= 0x80 are negative characters in C.
	if text[0] >= 'A' && text[0] < 0x80 {
		return evaluate_symbol(core, name)
	}
	return 0, false
}

// ..tail is the current address with other last digits, .label is a label of the function.
@(private = "file")
evaluate_dot :: proc "contextless" (core: ^Core, name: cstring) -> (value: u64, ok: bool) {
	text := ([^]u8)(name)
	if text[1] == '.' {
		return util.rz_num_tail(core.num, core.offset, cstring(text[2:])), true
	}
	state := &core.num.nc
	if state.curr_tok != '+' {
		return 0, false
	}
	origin := state.number_value.n
	if origin == 0 {
		origin = core.offset
	}
	function := arch.rz_analysis_get_function_at(core.analysis, origin)
	if function == nil {
		return 0, false
	}
	target := arch.rz_analysis_function_get_label(function, cstring(text[1:]))
	if target == max(u64) {
		target = function.addr
	}
	// The result is added to the origin.
	if i64(target - origin) < 0 {
		state.curr_tok = '-'
		return origin - target, true
	}
	return target - origin, true
}

// [address] or [size:address]
@(private = "file")
evaluate_memory :: proc "contextless" (core: ^Core, name: cstring) -> (value: u64, ok: bool) {
	text := ([^]u8)(name)
	size := arch.rz_asm_get_bits(core.rasm) / 8
	if len(name) > 5 {
		if colon := libc.strchr(cstring(text[5:]), ':'); colon != nil {
			size = libc.atoi(cstring(text[1:]))
			text = colon
		}
	}
	if text[0] == 0 || text[1] == 0 {
		return 0, false
	}
	address: u64
	if expression := util.rz_str_dup(cstring(text[1:])); expression != nil {
		defer util.free(rawptr(expression))
		// The evaluation replaces the state of the outer one.
		position := util.rz_num_calc_index(core.num, nil)
		if position != nil && util.rz_str_replace_char(([^]u8)(expression), ']', 0) > 0 {
			address = util.rz_num_math_ut64(core.num, expression)
			if core.num.nc.errors != 0 {
				return 0, false
			}
			util.rz_num_calc_index(core.num, position)
		}
	}
	value = address
	if !io.rz_io_read_i(core.io, address, &value, size, core.print.big_endian != 0) {
		value = 0
	}
	return value, true
}

// Returns an owned copy of the text before the closing brace, or nil if there is none.
@(private = "file")
text_in_braces :: proc "contextless" (text: [^]u8) -> cstring {
	copied := util.rz_str_dup(cstring(text))
	brace := libc.strchr(copied, '}') if copied != nil else nil
	if brace == nil {
		util.free(rawptr(copied))
		return nil
	}
	brace[0] = 0
	return copied
}

// $k{query} is the result of a query of the database of the core.
@(private = "file")
evaluate_query :: proc "contextless" (core: ^Core, text: [^]u8) -> u64 {
	if text[0] != '{' {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: expected '{' after 'k'.\n")
		return 0
	}
	query := text_in_braces(text[1:])
	if query == nil {
		return 0
	}
	value: u64
	output := cstring(util.sdb_querys(core.sdb, nil, 0, query))
	if !util.str_is_empty(output) {
		if libc.strstr(output, "$k{") != nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: recursivity is not permitted here\n")
		} else {
			value = util.rz_num_math_ut64(core.num, output)
		}
	}
	util.free(rawptr(query))
	util.free(rawptr(output))
	return value
}

// The start (or the size) of the map at the current address. $B is aligned to 64 KiB.
@(private = "file")
evaluate_map :: proc "contextless" (core: ^Core, kind, suffix: u8) -> u64 {
	mapped := io.rz_io_map_get(core.io, core.offset)
	if mapped == nil {
		return 0
	}
	if suffix == 'M' {
		return mapped.interval.size
	}
	start := mapped.interval.addr
	if kind == 'B' {
		start &~= 0xffff
	}
	return 0 if start == max(u64) else start
}

// Address or size of the map of the debugged process at the current address.
@(private = "file")
evaluate_debug_map :: proc "contextless" (core: ^Core, suffix: u8) -> u64 {
	for node := core.dbg.maps.head if core.dbg.maps != nil else nil; node != nil; node = node.next {
		mapped := (^debug.Debug_Map)(node.val)
		if core.offset >= mapped.addr && core.offset < mapped.addr_end {
			return mapped.size if suffix == 'D' else mapped.addr
		}
	}
	return 0
}

// The other end of the n-th reference of a type from or to the current function, or max(u64).
@(private = "file")
nth_reference :: proc "contextless" (core: ^Core, n: c.int, is_outgoing: bool, type: arch.Xref_Type) -> u64 {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function == nil {
		return max(u64)
	}
	references :=
		arch.rz_analysis_function_get_xrefs_from(function) if is_outgoing else arch.rz_analysis_function_get_xrefs_to(function)
	defer util.rz_list_free(references)
	i: c.int
	for node := references.head if references != nil else nil; node != nil; node = node.next {
		reference := (^arch.Xref)(node.val)
		if reference.type != type {
			continue
		}
		if i == n {
			return reference.to if is_outgoing else reference.from
		}
		i += 1
	}
	return max(u64)
}

@(private = "file")
block_at :: proc "contextless" (function: ^arch.Analysis_Function, addr: u64) -> ^arch.Analysis_Block {
	for pointer in util.pointers(function.bbs) {
		block := (^arch.Analysis_Block)(pointer)
		if addr >= block.addr && addr <= block.addr + block.size - 1 {
			return block
		}
	}
	return nil
}

// $F...: values of the current function, or of its basic block at the current address
@(private = "file")
evaluate_function :: proc "contextless" (core: ^Core, text: [^]u8) -> u64 {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function == nil {
		return 0
	}
	switch text[0] {
	case 'B':
		return function.addr
	case 'E':
		return arch.rz_analysis_function_max_addr(function)
	case 'S':
		if text[1] == 'S' {
			return arch.rz_analysis_function_realsize(function)
		}
		return arch.rz_analysis_function_linear_size(function)
	case 'I':
		return u64(i64(function.ninstr))
	case 'b', 'e', 'i', 's', 'j', 'f':
		return evaluate_block(block_at(function, core.offset), text[0])
	}
	return function.addr
}

@(private = "file")
evaluate_block :: proc "contextless" (block: ^arch.Analysis_Block, kind: u8) -> u64 {
	if block == nil {
		return 0 if kind == 's' else max(u64)
	}
	switch kind {
	case 'e':
		return block.addr + block.size
	case 'i':
		return u64(i64(block.ninstr))
	case 's':
		return block.size
	case 'j':
		return block.jump
	case 'f':
		return block.fail
	}
	return block.addr
}

@(private = "file")
current_section :: proc "contextless" (core: ^Core) -> ^binary.Bin_Section {
	object := binary.rz_bin_cur_object(core.bin)
	return binary.rz_bin_get_section_at(object, core.offset, true) if object != nil else nil
}

// The instruction at the current address. Its pointers are not valid.
@(private = "file")
current_instruction :: proc "contextless" (core: ^Core) -> (op: arch.Analysis_Op) {
	arch.rz_analysis_op_init(&op)
	arch.rz_analysis_op(core.analysis, &op, core.offset, loaded_block(core), u64(core.blocksize), 0)
	arch.rz_analysis_op_fini(&op)
	return
}

// Unknown variables are 0.
@(private = "file")
evaluate_variable :: proc "contextless" (core: ^Core, name: cstring) -> u64 {
	text := ([^]u8)(name)
	// Analysis can change the state of the plugin, so all variables do it.
	op := current_instruction(core)
	suffix: u8
	if text[1] != 0 {
		suffix = text[2]
	}
	switch text[1] {
	case '.':
		return debug.rz_debug_reg_get(core.dbg, cstring(text[2:]))
	case '{':
		if variable := text_in_braces(text[2:]); variable != nil {
			defer util.free(rawptr(variable))
			return config.rz_config_get_i(core.config, variable)
		}
	case '?':
		return core.num.value
	case '$':
		return core.prompt_offset if suffix == '$' else core.offset
	case 'B', 'M':
		return evaluate_map(core, text[1], suffix)
	case 'C':
		return nth_reference(core, libc.atoi(cstring(text[2:])), true, .Call)
	case 'D':
		if suffix == 'B' {
			return debug.rz_debug_get_baddr(core.dbg, nil)
		}
		if suffix >= '0' && suffix <= '9' {
			return nth_reference(core, libc.atoi(cstring(text[2:])), true, .Data)
		}
		return evaluate_debug_map(core, suffix)
	case 'F':
		return evaluate_function(core, text[2:])
	case 'J':
		return nth_reference(core, libc.atoi(cstring(text[2:])), true, .Code)
	case 'O':
		return core.offset + u64(i64(core.print.cur)) if core.print.cur_enabled else core.offset
	case 'P':
		return u64(max(core.dbg.pid, 0))
	case 'S':
		if section := current_section(core); section != nil {
			return section.size if suffix == 'S' else section.vaddr
		}
	case 'X':
		return nth_reference(core, libc.atoi(cstring(text[2:])), false, .Call)
	case 'b':
		return u64(core.blocksize)
	case 'c':
		return u64(i64(cons.rz_cons_get_size(core.cons, nil)))
	case 'e':
		return end_of_flag(core, text[3:]) if suffix == '{' else u64(arch.rz_analysis_op_is_eob(&op))
	case 'f':
		if suffix == 'l' {
			item := flag.rz_flag_get_i(core.flags, core.offset)
			return item.size if item != nil else 0
		}
		return op.fail
	case 'j':
		return op.jump
	case 'k':
		return evaluate_query(core, text[2:])
	case 'l':
		return u64(i64(op.size))
	case 'm':
		return u64(op.ptr)
	case 'o':
		section := current_section(core)
		return core.offset - section.vaddr + section.paddr if section != nil else core.offset
	case 'p':
		return u64(i64(util.rz_sys_getpid()))
	case 'r':
		return evaluate_register_or_rows(core, text[2:])
	case 's':
		return evaluate_size(core, text[2:])
	case 'v':
		return op.val
	case 'w':
		return config.rz_config_get_i(core.config, "asm.bits") / 8
	}
	return 0
}

// $e{flag}. The last character is dropped, even if it is no brace.
@(private = "file")
end_of_flag :: proc "contextless" (core: ^Core, text: [^]u8) -> u64 {
	name := ([^]u8)(util.rz_str_dup(cstring(text)))
	if name == nil {
		return max(u64)
	}
	if length := len(cstring(name)); length > 0 {
		name[length - 1] = 0
	}
	item := flag.rz_flag_get(core.flags, cstring(name))
	util.free(name)
	return item.offset + item.size if item != nil else max(u64)
}

// $r is the number of rows of the terminal and $r{name} the value of a register.
@(private = "file")
evaluate_register_or_rows :: proc "contextless" (core: ^Core, text: [^]u8) -> u64 {
	if text[0] != '{' {
		rows: c.int
		cons.rz_cons_get_size(core.cons, &rows)
		return u64(i64(rows))
	}
	name := text_in_braces(text[1:])
	if name == nil {
		return 0
	}
	defer util.free(rawptr(name))
	return rz_core_reg_getv_by_role_or_name(core, name)
}

// $s is the size of the file and $s{flag} the one of a flag.
@(private = "file")
evaluate_size :: proc "contextless" (core: ^Core, text: [^]u8) -> u64 {
	if text[0] != '{' {
		return io.rz_io_fd_size(core.io, core.file.fd) if core.file != nil else 0
	}
	name := text_in_braces(text[1:])
	if name == nil {
		return 0
	}
	defer util.free(rawptr(name))
	item := flag.rz_flag_get(core.flags, name)
	return item.size if item != nil else 0
}

// A function, a flag, a register or a role of a register, in this order.
@(private = "file")
evaluate_symbol :: proc "contextless" (core: ^Core, name: cstring) -> (value: u64, ok: bool) {
	if function := arch.rz_analysis_get_function_byname(core.analysis, name); function != nil {
		return function.addr, true
	}
	if item := flag.rz_flag_get(core.flags, name); item != nil {
		return item.offset, true
	}
	registers := rz_core_reg_default(core)
	item := reg.rz_reg_get(registers, name, -1)
	if item == nil {
		role := reg.rz_reg_get_name_idx(name)
		if role == -1 {
			return 0, false
		}
		item = reg.rz_reg_get_by_role(registers, role)
		if item == nil {
			return 0, false
		}
	}
	return reg.rz_reg_get_value(registers, item), true
}
