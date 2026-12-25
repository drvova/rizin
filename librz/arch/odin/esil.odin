// SPDX-FileCopyrightText: 2014-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2021 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL VM: its configuration, its stack of strings and the evaluation of
// operands. The expressions are interpreted in esil_parse.odin.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

esil_analysis :: #force_inline proc "contextless" (esil: ^Esil) -> ^Analysis {
	return (^Analysis)(esil.panalysis)
}

// Counterpart of ESIL_LOG() for a message without arguments.
esil_log :: #force_no_inline proc "contextless" (esil: ^Esil, message: cstring) {
	if esil.config.verbose != 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "%s", message)
	}
}

// The mask of the bits up to and including the last one. It has all bits if there
// is no such bit in a u64.
esil_mask :: #force_inline proc "contextless" (last: c.int) -> u64 {
	if last < 0 || last >= 64 {
		return max(u64)
	}
	return (u64(2) << uint(last)) - 1
}

@(export)
rz_esil_config_fini :: proc "c" (config: ^Esil_Config) {
	if config == nil {
		return
	}
	for text in ([]^cstring {
			&config.mdev_range,
			&config.cmd_step,
			&config.cmd_stepout,
			&config.cmd_mdev,
			&config.cmd_intr,
			&config.cmd_trap,
			&config.cmd_todo,
			&config.cmd_ioer,
		}) {
		util.free(rawptr(text^))
		text^ = nil
	}
}

// Sets the default configuration, without releasing the strings of an old one.
@(export)
rz_esil_config_init :: proc "c" (config: ^Esil_Config) {
	if !util.precondition(config != nil) {
		return
	}
	// The C version does not know stack_pattern.
	config^ = Esil_Config {
		prestep       = true,
		gotolimit     = ESIL_GOTO_LIMIT,
		stack_depth   = ESIL_STACK_DEPTH_DEFAULT,
		stack_size    = ESIL_STACK_SIZE_DEFAULT,
		stack_addr    = ESIL_STACK_ADDR_DEFAULT,
		stack_pattern = config.stack_pattern,
		addr_size     = ESIL_ADDR_SIZE_DEFAULT,
		iotrap        = true,
	}
}

// Creates a VM which borrows the configuration. It needs rz_analysis_esil_setup()
// before it can evaluate expressions.
@(export)
rz_analysis_esil_new :: proc "c" (config: ^Esil_Config) -> ^Esil {
	if !util.precondition(config != nil) || config.stack_depth < 3 {
		return nil
	}
	esil := (^Esil)(util.calloc(1, size_of(Esil)))
	if esil == nil {
		return nil
	}
	esil.stack_size = c.size_t(config.stack_depth)
	esil.stack = ([^]cstring)(util.calloc(esil.stack_size, size_of(cstring)))
	if esil.stack == nil {
		util.free(esil)
		return nil
	}
	esil.config = config
	esil.ops = util.ht_sp_new(.Duplicate, nil, util.free)
	rz_analysis_esil_sources_init(esil)
	rz_analysis_esil_interrupts_init(esil)
	esil.addrmask = esil_mask(c.int(config.addr_size - 1))
	util.rz_strbuf_init(&esil.current_opstr)
	esil.esilinterstate = (^Esil_Inter_State)(util.calloc(1, size_of(Esil_Inter_State)))
	return esil
}

@(export)
rz_analysis_esil_free :: proc "c" (esil: ^Esil) {
	if esil == nil {
		return
	}
	analysis := esil_analysis(esil)
	if analysis != nil && analysis.esil == esil {
		analysis.esil = nil
	}
	util.ht_sp_free(esil.ops)
	esil.ops = nil
	esil.config = nil
	rz_analysis_esil_interrupts_fini(esil)
	rz_analysis_esil_sources_fini(esil)
	util.sdb_free(esil.stats)
	esil.stats = nil
	rz_analysis_esil_stack_free(esil)
	util.free(esil.stack)
	if analysis != nil && analysis.cur != nil && analysis.cur.esil_fini != nil {
		analysis.cur.esil_fini(esil)
	}
	util.rz_strbuf_fini(&esil.current_opstr)
	rz_analysis_esil_trace_free(esil.trace)
	esil.trace = nil
	util.free(esil.esilinterstate)
	util.free(esil)
}

// Defines an operator or replaces it.
@(export)
rz_analysis_esil_set_op :: proc "c" (
	esil: ^Esil,
	name: cstring,
	code: Esil_Op_Callback,
	push, pop, type: u32,
) -> c.bool {
	if !util.precondition(code != nil && !util.str_is_empty(name) && esil != nil && esil.ops != nil) {
		return false
	}
	operator := (^Esil_Op)(util.ht_sp_find(esil.ops, name, nil))
	if operator == nil {
		operator = (^Esil_Op)(util.calloc(1, size_of(Esil_Op)))
		if operator == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate esil-operation %s\n", name)
			return false
		}
		if !util.ht_sp_insert(esil.ops, name, operator) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot set esil-operation %s\n", name)
			util.free(operator)
			return false
		}
	}
	operator^ = {code, push, pop, type}
	return true
}

// Runs a command, unless it is empty or there is no callback for commands.
@(export)
rz_analysis_esil_call_cmd :: proc "c" (esil: ^Esil, command: cstring, arg0, arg1: u64) -> c.bool {
	if !util.precondition(esil != nil) {
		return false
	}
	if util.str_is_empty(command) || esil.cmd == nil {
		return false
	}
	return esil.cmd(esil, command, arg0, arg1)
}

@(export)
rz_analysis_esil_set_pc :: proc "c" (esil: ^Esil, addr: u64) -> c.bool {
	if esil == nil {
		return false
	}
	esil.address = addr
	return true
}

// Returns the address of a free place on the stack, or nil if it is full.
@(private = "file")
reserve_element :: #force_inline proc "contextless" (esil: ^Esil) -> ^cstring {
	index := c.size_t(esil.stackptr)
	if index >= esil.stack_size {
		return nil
	}
	return &esil.stack[index]
}

// Pushes a number as a hexadecimal literal.
@(export)
rz_analysis_esil_pushnum :: proc "c" (esil: ^Esil, number: u64) -> c.bool {
	if esil == nil {
		return false
	}
	element := reserve_element(esil)
	if element == nil {
		return false
	}
	MAX_DIGITS :: 16
	digits := 1
	for rest := number >> 4; rest != 0; rest >>= 4 {
		digits += 1
	}
	text := ([^]u8)(util.malloc(c.size_t(len("0x") + digits + 1)))
	if text != nil {
		text[0], text[1] = '0', 'x'
		rest := number
		#reverse for &character in text[2:][:digits] {
			digit := u8(rest & 0xf)
			character = digit + ('0' if digit < 10 else 'a' - 10)
			rest >>= 4
		}
		text[2 + digits] = 0
	}
	element^ = cstring(text)
	esil.stackptr += 1
	return true
}

// Pushes a copy of a literal or of the name of a register.
@(export)
rz_analysis_esil_push :: proc "c" (esil: ^Esil, text: cstring) -> c.bool {
	if esil == nil || util.str_is_empty(text) {
		return false
	}
	element := reserve_element(esil)
	if element == nil {
		return false
	}
	element^ = util.rz_str_dup(text)
	esil.stackptr += 1
	return true
}

// Returns the last element, which the caller has to free.
@(export)
rz_analysis_esil_pop :: proc "c" (esil: ^Esil) -> cstring {
	if !util.precondition(esil != nil) || esil.stackptr < 1 {
		return nil
	}
	esil.stackptr -= 1
	return esil.stack[esil.stackptr]
}

// Releases all elements, but not the stack itself.
@(export)
rz_analysis_esil_stack_free :: proc "c" (esil: ^Esil) {
	if esil == nil {
		return
	}
	for &element in esil.stack[:max(esil.stackptr, 0)] {
		util.free(rawptr(element))
		element = nil
	}
	esil.stackptr = 0
}

@(private = "file")
is_digit :: #force_inline proc "contextless" (value: u8) -> bool {
	return value - '0' < 10
}

@(private = "file")
is_number :: proc "contextless" (text: cstring) -> bool {
	characters := ([^]u8)(text)
	if characters[0] == '0' && characters[1] == 'x' {
		return true
	}
	if !is_digit(characters[0]) && characters[0] != '-' {
		return false
	}
	for i := 1; characters[i] != 0; i += 1 {
		if !is_digit(characters[i]) {
			return false
		}
	}
	return true
}

// Same as rz_num_get() without a context. Most numbers are literals which
// rz_analysis_esil_pushnum() wrote and need no evaluation of an expression.
@(private = "file")
number_value :: proc "contextless" (text: cstring) -> u64 {
	MAX_DIGITS :: 16
	characters := ([^]u8)(text)
	if characters[0] == '0' && characters[1] == 'x' && characters[2] != 0 {
		digits := characters[2:]
		value: u64
		for i in 0 ..= MAX_DIGITS {
			digit := digits[i]
			switch digit {
			case 0:
				return value
			case '0' ..= '9':
				value = value << 4 | u64(digit - '0')
				continue
			case 'a' ..= 'f':
				value = value << 4 | u64(digit - 'a' + 10)
				continue
			}
			break
		}
	}
	return util.rz_num_get(nil, text)
}

// Returns one of the ESIL_PARM_* constants.
@(export)
rz_analysis_esil_get_parm_type :: proc "c" (esil: ^Esil, text: cstring) -> c.int {
	if util.str_is_empty(text) {
		return ESIL_PARM_INVALID
	}
	if is_number(text) {
		return ESIL_PARM_NUM
	}
	if regs.rz_reg_get(esil_analysis(esil).reg, text, -1) != nil {
		return ESIL_PARM_REG
	}
	return ESIL_PARM_INVALID
}

// Evaluates a literal or a register. size, which can be nil, receives the number
// of bits. An invalid operand stops the evaluation of the expression.
@(export)
rz_analysis_esil_get_parm_size :: proc "c" (
	esil: ^Esil,
	text: cstring,
	number: ^u64,
	size: ^c.int,
) -> c.int {
	if util.str_is_empty(text) || number == nil || esil == nil {
		return 0
	}
	switch rz_analysis_esil_get_parm_type(esil, text) {
	case ESIL_PARM_NUM:
		number^ = number_value(text)
		if size != nil {
			size^ = esil_analysis(esil).bits
		}
		return 1
	case ESIL_PARM_REG:
		return c.int(rz_analysis_esil_reg_read(esil, text, number, size) != 0)
	}
	if esil.config.verbose != 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Invalid arg (%s)\n", text)
	}
	esil.parse_stop = 1
	return 0
}

@(export)
rz_analysis_esil_get_parm :: proc "c" (esil: ^Esil, text: cstring, number: ^u64) -> c.int {
	return rz_analysis_esil_get_parm_size(esil, text, number, nil)
}

// Like rz_analysis_esil_get_parm(), but does not stop the expression. Everything
// which starts with a digit is a number. The value is 0 if text is neither a
// number nor a register.
esil_register_or_number :: proc "contextless" (esil: ^Esil, text: cstring) -> (number: u64, ok: bool) {
	if rz_analysis_esil_reg_read(esil, text, &number, nil) != 0 {
		return number, true
	}
	if text == nil || !is_digit(([^]u8)(text)[0]) {
		return 0, false
	}
	return number_value(text), true
}

// Evaluates an expression and returns whether the last element is not 0, or -1 if
// the stack is empty.
@(export)
rz_analysis_esil_condition :: proc "c" (esil: ^Esil, text: cstring) -> c.int {
	if esil == nil {
		return 0
	}
	expression := ([^]u8)(text)
	for expression[0] == ' ' {
		expression = expression[1:]
	}
	rz_analysis_esil_parse(esil, cstring(expression))
	popped := rz_analysis_esil_pop(esil)
	if popped == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot pop because The ESIL stack is empty\n",
		)
		return -1
	}
	defer util.free(rawptr(popped))
	number, ok := esil_register_or_number(esil, popped)
	return c.int(ok && number != 0)
}

// Binds the VM to an analysis, sets the callbacks which its configuration
// requires and defines all operators.
@(export)
rz_analysis_esil_setup :: proc "c" (esil: ^Esil, analysis, core: rawptr) -> c.bool {
	if !util.precondition(esil != nil && esil.config != nil) {
		return false
	}
	esil.pcore = core
	esil.panalysis = analysis
	esil.trap = TRAP_NONE
	esil.trap_code = 0
	esil_set_access_callbacks(esil)
	rz_analysis_esil_stats(esil, c.int(esil.config.stats))
	if esil.config.romem {
		// This replaces the hook of the statistics.
		rz_analysis_esil_mem_ro(esil, 1)
	}
	esil_define_operators(esil)
	plugin := esil_analysis(esil).cur
	if plugin != nil && plugin.esil_init != nil {
		return plugin.esil_init(esil)
	}
	return true
}
