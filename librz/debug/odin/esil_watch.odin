// SPDX-FileCopyrightText: 2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Software watchpoints: every instruction is evaluated with ESIL to find out
// what it accesses, and compared with the expressions of the watchpoints, which
// are evaluated again each time.
//
// A watchpoint for memory or the execution has an address or an inclusive range
// (0x10..0x20). One for registers has a name, for writes also a comparison with
// the value after the step (rax>=4).

@(private = "file", default_calling_convention = "c")
foreign {
	rz_debug_reg_sync :: proc(debug: ^Debug, type: c.int, write: c.int) -> c.bool ---
	rz_debug_reg_get :: proc(debug: ^Debug, name: cstring) -> u64 ---
	rz_debug_reg_get_by_role :: proc(debug: ^Debug, role: c.uint) -> u64 ---
	rz_debug_step :: proc(debug: ^Debug, steps: c.int) -> c.int ---
}

@(private = "file")
RESET :: "\x1b[0m"
@(private = "file")
RED :: "\x1b[31m"
@(private = "file")
GREEN :: "\x1b[32m"
@(private = "file")
YELLOW :: "\x1b[33m"
@(private = "file")
MAGENTA :: "\x1b[35m"

@(private = "file")
CODE_SIZE :: 64

// Mirrors Esil_Watchpoint.dev.
@(private = "file")
DEVICE_MEMORY :: 'm'
@(private = "file")
DEVICE_REGISTER :: 'r'

// The debugger of the callbacks.
@(private = "file")
current: ^Debug
// Whether an instruction matched since rz_debug_esil_step() was called.
@(private = "file")
has_match: bool
// The address of the last instruction.
@(private = "file")
last_pc: u64
// Elements are ^Esil_Watchpoint. nil if there are none.
@(private = "file")
watchpoints: ^util.List

// Splits a copy of a text at the first separator, which is overwritten.
@(private = "file")
split :: proc "contextless" (text: cstring, separator: cstring) -> (rest: cstring, ok: bool) {
	position := util.strstr(text, separator)
	if position == nil {
		return nil, false
	}
	bytes := ([^]u8)(position)
	bytes[0] = 0
	return cstring(bytes[util.strlen(separator):]), true
}

// Also remembers the match.
@(private = "file")
matches_address :: proc "contextless" (debug: ^Debug, addr: u64, expression: cstring) -> bool {
	text := util.rz_str_dup(expression)
	if text == nil {
		return false
	}
	defer util.free(rawptr(text))
	end, is_range := split(text, "..")
	first := util.rz_num_math_ut64(debug.num, text)
	last := util.rz_num_math_ut64(debug.num, end) if is_range else first
	if addr < min(first, last) || addr > max(first, last) {
		return false
	}
	has_match = true
	return true
}

@(private = "file")
Comparison :: enum {
	Greater_Equal,
	Less_Equal,
	Equal,
	Less,
	Greater,
}

// In the order in which they are looked for.
@(rodata, private = "file")
comparisons := [Comparison]cstring {
	.Greater_Equal = ">=",
	.Less_Equal    = "<=",
	.Equal         = "==",
	.Less          = "<",
	.Greater       = ">",
}

@(private = "file")
compare :: proc "contextless" (comparison: Comparison, a, b: u64) -> bool {
	switch comparison {
	case .Greater_Equal:
		return a >= b
	case .Less_Equal:
		return a <= b
	case .Equal:
		return a == b
	case .Less:
		return a < b
	case .Greater:
		return a > b
	}
	return false
}

// Whether the text is the name of the register, apart from whitespace around it.
@(private = "file")
trim_and_compare :: proc "contextless" (name, text: cstring) -> bool {
	util.rz_str_trim(([^]u8)(text))
	return util.strcmp(name, text) == 0
}

@(private = "file")
matches_register :: proc "contextless" (debug: ^Debug, name, expression: cstring) -> bool {
	text := util.rz_str_dup(expression)
	if text == nil {
		return false
	}
	defer util.free(rawptr(text))
	if util.strcmp(name, text) == 0 {
		return true
	}
	value := rz_debug_reg_get(debug, name)
	for operator, comparison in comparisons {
		operand := split(text, operator) or_continue
		return(
			trim_and_compare(name, text) &&
			compare(comparison, value, util.rz_num_math_ut64(debug.num, operand)) \
		)
	}
	if operand, ok := split(text, " "); ok {
		return(
			trim_and_compare(name, text) &&
			matches_address(debug, util.rz_num_math_ut64(debug.num, operand), text) \
		)
	}
	return false
}

// Returns whether there is a watchpoint for the execution of pc, or of the
// current instruction if pc is 0.
@(private = "file")
matches_execution :: proc "contextless" (debug: ^Debug, pc: u64) -> bool {
	addr := pc if pc != 0 else rz_debug_reg_get_by_role(debug, ROLE_PC)
	node := first_node(watchpoints)
	for watchpoint in next_value(&node, ^Esil_Watchpoint) {
		if watchpoint.rwx & io.PERM_X != 0 && matches_address(debug, addr, watchpoint.expr) {
			return true
		}
	}
	return false
}

@(private = "file")
matches_memory :: proc "contextless" (addr: u64, perm: c.int) -> bool {
	node := first_node(watchpoints)
	for watchpoint in next_value(&node, ^Esil_Watchpoint) {
		if watchpoint.rwx & perm != 0 &&
		   watchpoint.dev == DEVICE_MEMORY &&
		   matches_address(current, addr, watchpoint.expr) {
			return true
		}
	}
	return false
}

// The hooks return whether the access is done, so that ESIL leaves it out. That
// is always the case for writes: the process does them itself.

@(private = "file")
on_memory_read :: proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	libc.fprintf(libc.stderr, GREEN + "MEM READ 0x%llx\n" + RESET, c.ulonglong(addr))
	return c.int(matches_memory(addr, io.PERM_R))
}

@(private = "file")
on_memory_write :: proc "c" (esil: ^Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	libc.fprintf(libc.stderr, RED + "MEM WRTE 0x%llx\n" + RESET, c.ulonglong(addr))
	matches_memory(addr, io.PERM_W)
	return 1
}

@(private = "file")
is_number :: proc "contextless" (name: cstring) -> bool {
	first := ([^]u8)(name)[0]
	return first >= '0' && first <= '9'
}

@(private = "file")
on_register_read :: proc "c" (esil: ^Esil, name: cstring, value: ^u64, size: ^c.int) -> c.int {
	if is_number(name) {
		return 0
	}
	libc.fprintf(libc.stderr, YELLOW + "REG READ %s\n" + RESET, name)
	node := first_node(watchpoints)
	for watchpoint in next_value(&node, ^Esil_Watchpoint) {
		if watchpoint.rwx & io.PERM_R != 0 &&
		   watchpoint.dev == DEVICE_REGISTER &&
		   util.strcmp(name, watchpoint.expr) == 0 {
			has_match = true
			return 1
		}
	}
	return 0
}

@(private = "file")
on_register_write :: proc "c" (esil: ^Esil, name: cstring, value: ^u64) -> c.int {
	if is_number(name) {
		return 0
	}
	libc.fprintf(libc.stderr, MAGENTA + "REG WRTE %s 0x%llx\n" + RESET, name, c.ulonglong(value^))
	node := first_node(watchpoints)
	for watchpoint in next_value(&node, ^Esil_Watchpoint) {
		if watchpoint.rwx & io.PERM_W != 0 &&
		   watchpoint.dev == DEVICE_REGISTER &&
		   matches_register(current, name, watchpoint.expr) {
			has_match = true
			break
		}
	}
	return 1
}

@(private = "file")
step_process :: proc "contextless" (debug: ^Debug) -> bool {
	if rz_debug_step(debug, 1) < 1 {
		libc.fprintf(libc.stderr, "Step failed\n")
		return false
	}
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Gpr), 0)
	return true
}

@(private = "file")
step_with_esil :: proc "contextless" (debug: ^Debug, esil: ^Esil) -> bool {
	rz_debug_reg_sync(debug, c.int(reg.Register_Type.Gpr), 0)
	last_pc = rz_debug_reg_get_by_role(debug, ROLE_PC)
	code: [CODE_SIZE]u8
	debug.iob.read_at(debug.iob.io, last_pc, raw_data(&code), len(code))

	esil.cb.hook_mem_read = on_memory_read
	esil.cb.hook_mem_write = on_memory_write
	esil.cb.hook_reg_read = on_register_read
	esil.cb.hook_reg_write = on_register_write

	// Comparisons need the registers after the instruction.
	if esil.config.prestep && !step_process(debug) {
		return false
	}
	proceed := true
	op: Analysis_Op
	rz_analysis_op_init(&op)
	if rz_analysis_op(debug.analysis, &op, last_pc, raw_data(&code), len(code), {.Esil}) > 0 {
		if matches_execution(debug, last_pc) {
			libc.fprintf(libc.stderr, "STOP AT 0x%08llx\n", c.ulonglong(last_pc))
			proceed = false
		} else {
			rz_analysis_esil_set_pc(esil, last_pc)
			expression := cstring(util.rz_strbuf_get(&op.esil))
			if expression == nil {
				expression = ""
			}
			libc.fprintf(libc.stderr, "0x%08llx  %s\n", c.ulonglong(last_pc), expression)
			if !util.str_is_empty(expression) {
				rz_analysis_esil_parse(esil, expression)
			}
			rz_analysis_esil_stack_free(esil)
		}
	}
	rz_analysis_op_fini(&op)
	if !esil.config.prestep && proceed && !has_match {
		return step_process(debug)
	}
	return proceed
}

// Evaluates the current instruction and steps over it. Returns 0 if the step
// failed or if there is a watchpoint for the execution of the instruction.
@(export)
rz_debug_esil_stepi :: proc "c" (debug: ^Debug) -> c.int {
	current = debug
	if esil := rz_analysis_get_esil(debug.analysis); esil != nil {
		return c.int(step_with_esil(debug, esil))
	}
	esil := rz_analysis_esil_new(rz_analysis_get_esil_config(debug.analysis))
	if esil == nil {
		return 0
	}
	rz_analysis_esil_setup(esil, debug.analysis, nil)
	proceed := step_with_esil(debug, esil)
	rz_analysis_esil_free(esil)
	return c.int(proceed)
}

// Steps until a watchpoint matches, or over count instructions. There is no
// limit if count is max(u32). Returns the address of the last instruction.
@(export)
rz_debug_esil_step :: proc "c" (debug: ^Debug, count: u32) -> u64 {
	has_match = false
	util.rz_interrupt_break_push(debug.intr, nil, nil)
	for remaining := count; !util.rz_interrupt_is_breaked(debug.intr); {
		if has_match {
			libc.fprintf(
				libc.stderr,
				"RzDebugEsilWatchpoint match at 0x%08llx\n",
				c.ulonglong(last_pc),
			)
			break
		}
		if remaining == 0 {
			break
		}
		if count != max(u32) {
			remaining -= 1
		}
		if rz_debug_esil_stepi(debug) == 0 {
			break
		}
	}
	util.rz_interrupt_break_pop(debug.intr)
	return last_pc
}

@(export)
rz_debug_esil_continue :: proc "c" (debug: ^Debug) -> u64 {
	return rz_debug_esil_step(debug, max(u32))
}

@(private = "file")
watchpoint_free :: proc "c" (value: rawptr) {
	util.free(rawptr((^Esil_Watchpoint)(value).expr))
	util.free(value)
}

// The watchpoints are the same for all debuggers.

@(export)
rz_debug_esil_watch_empty :: proc "c" (debug: ^Debug) -> c.int {
	return c.int(first_node(watchpoints) == nil)
}

// rwx is a combination of PERM_*, and dev is 'm' or 'r'.
@(export)
rz_debug_esil_watch :: proc "c" (debug: ^Debug, rwx, dev: c.int, expression: cstring) {
	if watchpoints == nil {
		watchpoints = util.rz_list_newf(watchpoint_free)
	}
	watchpoint := (^Esil_Watchpoint)(util.calloc(1, size_of(Esil_Watchpoint)))
	if watchpoints == nil || watchpoint == nil {
		util.free(watchpoint)
		return
	}
	watchpoint^ = {rwx, dev, util.rz_str_dup(expression)}
	util.rz_list_append(watchpoints, watchpoint)
}

@(export)
rz_debug_esil_watch_reset :: proc "c" (debug: ^Debug) {
	util.rz_list_free(watchpoints)
	watchpoints = nil
}

// Returns nil if there are none.
@(export)
rz_debug_esil_watch_list :: proc "c" (debug: ^Debug) -> ^util.List {
	return watchpoints
}
