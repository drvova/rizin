// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Mirrors RZ_CONS_CMD_DEPTH.
@(private = "file")
COMMAND_DEPTH :: 100

// What rz_cons_push() saves.
@(private = "file")
Saved_Output :: struct {
	buffer:      [^]u8,
	buffer_len:  c.int,
	buffer_size: c.int,
	grep:        ^Grep,
	noflush:     bool,
}

// The last created console, whose interrupt rz_print_is_interrupted() checks.
@(private = "file")
interruptible_cons: ^Cons

@(export)
rz_cons_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(private = "file")
is_interrupted :: proc "c" () -> c.bool {
	return interruptible_cons != nil && util.rz_interrupt_is_breaked(interruptible_cons.intr)
}

@(private = "file")
free_saved_output :: proc "c" (element: rawptr) {
	saved := (^Saved_Output)(element)
	util.free(saved.buffer)
	if saved.grep != nil {
		util.free(rawptr(saved.grep.str))
		util.free(rawptr(saved.grep.json_path))
	}
	util.free(saved.grep)
	util.free(saved)
}

// Move the output into a new element of the stack, and copy the filter. The
// context gets an empty buffer of the same size.
@(private = "file")
save_output :: proc "contextless" (state: ^Context) -> ^Saved_Output {
	saved := (^Saved_Output)(util.calloc(1, size_of(Saved_Output)))
	if saved == nil {
		return nil
	}
	if state.buffer != nil {
		saved.buffer = state.buffer
		saved.buffer_len = c.int(state.buffer_len)
		saved.buffer_size = c.int(state.buffer_sz)
	}
	saved.noflush = state.noflush
	saved.grep = (^Grep)(util.malloc(size_of(Grep)))
	if saved.grep != nil {
		saved.grep^ = state.grep
		saved.grep.str = util.rz_str_dup(state.grep.str)
		saved.grep.json_path = util.rz_str_dup(state.grep.json_path)
		// They only exist while a filter runs and stay with the context.
		saved.grep.sorted_lines = nil
		saved.grep.unsorted_lines = nil
	}
	state.buffer = nil
	if state.buffer_sz > 0 {
		state.buffer = ([^]u8)(util.malloc(state.buffer_sz))
		reset_position(state)
		if state.buffer == nil {
			state.buffer = saved.buffer
			saved.buffer = nil
			free_saved_output(saved)
			return nil
		}
	}
	return saved
}

// Replace the output and the filter by the saved ones, which the context takes
// over. Only the rest of saved remains to be freed.
@(private = "file")
restore_output :: proc "contextless" (state: ^Context, saved: ^Saved_Output) {
	util.free(state.buffer)
	state.buffer = saved.buffer
	saved.buffer = nil
	state.buffer_len = c.size_t(saved.buffer_len)
	state.buffer_sz = c.size_t(saved.buffer_size)
	if saved.grep != nil {
		reset_grep(&state.grep)
		state.grep = saved.grep^
		util.free(saved.grep)
		saved.grep = nil
	}
	state.noflush = saved.noflush
	reset_position(state)
}

@(private = "file")
init_context :: proc "contextless" (state, parent: ^Context) {
	state.cmd_depth = COMMAND_DEPTH + 1
	state.lastEnabled = true
	state.pageable = true
	state.cons_stack = util.rz_stack_newf(6, free_saved_output)
	if parent != nil {
		state.color_mode = parent.color_mode
		rz_cons_pal_copy(state, parent)
	} else {
		state.color_mode = c.int(Color_Mode.Disabled)
		rz_cons_pal_init(state)
	}
	reset_grep(&state.grep)
}

@(private = "file")
fini_context :: proc "contextless" (state: ^Context) {
	util.rz_stack_free(state.cons_stack)
	state.cons_stack = nil
	rz_cons_pal_free(state)
	reset_grep(&state.grep)
	util.free(state.buffer)
	state.buffer = nil
	state.buffer_sz = 0
	state.buffer_len = 0
	util.free(state.lastOutput)
	state.lastOutput = nil
	state.lastLength = 0
}

@(export)
rz_cons_new :: proc "c" () -> ^Cons {
	cons := (^Cons)(util.calloc(1, size_of(Cons)))
	cons.rgbstr = rz_cons_rgb_str_off
	cons.line = rz_line_new(cons)
	cons.enable_highlight = true
	cons.is_wine = -1
	cons.blankline = 1
	cons.fdin = libc.stdin
	cons.fdout = 1
	cons.oldraw = -1

	cons.input = (^Input_Context)(util.calloc(1, size_of(Input_Context)))
	cons.input.bufactive = true
	cons.current = &cons.default_context
	init_context(cons.current, nil)

	rz_cons_get_size(cons, &cons.pagesize)
	cons.vtmode = .Complete
	init_terminal(cons)
	rz_cons_reset(cons)
	rz_cons_rgb_init()

	interruptible_cons = cons
	util.rz_print_set_is_interrupted_cb(is_interrupted)
	return cons
}

// Returns nil.
@(export)
rz_cons_free :: proc "c" (cons: ^Cons) -> ^Cons {
	if cons == nil {
		return nil
	}
	if interruptible_cons == cons {
		interruptible_cons = nil
	}
	if cons.line != nil {
		rz_line_free(cons.line)
		cons.line = nil
	}
	util.free(cons.input.readbuffer)
	util.free(cons.input)
	util.free(rawptr(cons.break_word))
	util.free(rawptr(cons.highlight))
	fini_context(&cons.default_context)
	if cons.current != &cons.default_context {
		rz_cons_context_free(cons.current)
	}
	util.rz_strbuf_free(cons.echobuf)
	util.free(rawptr(cons.pager))
	util.free(cons)
	return nil
}

// Save the output and the filter and start with an empty output, which is not
// flushed before rz_cons_pop().
@(export)
rz_cons_push :: proc "c" (cons: ^Cons) {
	state := cons.current
	if state.cons_stack == nil {
		return
	}
	saved := save_output(state)
	if saved == nil {
		return
	}
	util.rz_stack_push(state.cons_stack, saved)
	state.buffer_len = 0
	if state.buffer != nil {
		util.memset(state.buffer, 0, state.buffer_sz)
	}
	state.noflush = true
}

// Drop the output and continue with the last saved one, if there is any.
@(export)
rz_cons_pop :: proc "c" (cons: ^Cons) {
	if cons.current.cons_stack == nil {
		return
	}
	saved := (^Saved_Output)(util.rz_stack_pop(cons.current.cons_stack))
	if saved == nil {
		return
	}
	restore_output(cons.current, saved)
	free_saved_output(saved)
}

@(export)
rz_cons_context_new :: proc "c" (parent: ^Context) -> ^Context {
	state := (^Context)(util.calloc(1, size_of(Context)))
	if state == nil {
		return nil
	}
	state.intr = util.rz_interrupt_new()
	if state.intr == nil {
		util.free(state)
		return nil
	}
	init_context(state, parent)
	return state
}

@(export)
rz_cons_context_free :: proc "c" (state: ^Context) {
	if state != nil {
		fini_context(state)
		util.rz_interrupt_free(state.intr)
		util.free(state)
	}
}

// Use the context of a task, together with its state of interruptions. It has to be valid
// until another one is loaded or rz_cons_context_reset() is called.
@(export)
rz_cons_context_load :: proc "c" (cons: ^Cons, state: ^Context) {
	cons.current = state
	util.rz_interrupt_set_task(cons.intr, state.intr)
}

// Use the context of the main task again, together with its state of interruptions.
@(export)
rz_cons_context_reset :: proc "c" (cons: ^Cons) {
	cons.current = &cons.default_context
	util.rz_interrupt_set_task(cons.intr, nil)
}

@(export)
rz_cons_context_is_main :: proc "c" (cons: ^Cons) -> c.bool {
	return cons.current == &cons.default_context
}

// Call callback on the next interrupt, until rz_cons_context_break_pop().
@(export)
rz_cons_context_break_push :: proc "c" (state: ^Context, callback: util.Interrupt_Callback, user: rawptr) {
	if state != nil && state.intr != nil {
		util.rz_interrupt_break_push(state.intr, callback, user)
	}
}

@(export)
rz_cons_context_break_pop :: proc "c" (state: ^Context) {
	if state != nil && state.intr != nil {
		util.rz_interrupt_break_pop(state.intr)
	}
}

// Interrupt the task which has the context, whether it is running or not. Nothing happens for
// the context of the main task and for nil.
@(export)
rz_cons_context_break :: proc "c" (state: ^Context) {
	if state != nil && state.intr != nil {
		util.rz_interrupt_raise(state.intr)
	}
}

@(export)
rz_cons_is_interactive :: proc "c" (cons: ^Cons) -> c.bool {
	return cons.current.is_interactive
}

@(export)
rz_cons_set_interactive :: proc "c" (cons: ^Cons, interactive: c.bool) {
	cons.current.last_interactive_option = cons.current.is_interactive
	cons.current.is_interactive = interactive
}

// Undo the last rz_cons_set_interactive().
@(export)
rz_cons_set_last_interactive :: proc "c" (cons: ^Cons) {
	cons.current.is_interactive = cons.current.last_interactive_option
}

@(export)
rz_cons_set_utf8 :: proc "c" (cons: ^Cons, enable: c.bool) {
	cons.use_utf8 = enable
}

// If flush is false, rz_cons_flush() and rz_cons_visual_flush() do nothing.
@(export)
rz_cons_set_flush :: proc "c" (cons: ^Cons, flush: c.bool) {
	cons.current.noflush = !flush
}

// Interrupt the running command when word is printed. It can be the current one.
@(export)
rz_cons_breakword :: proc "c" (cons: ^Cons, word: cstring) {
	copy := util.rz_str_dup(word)
	util.free(rawptr(cons.break_word))
	cons.break_word = copy
	cons.break_word_len = c.int(len(copy))
}

@(private = "file")
is_breaked :: proc "c" (cons: rawptr) -> c.bool {
	return util.rz_interrupt_is_breaked((^Cons)(cons).intr)
}

@(export)
rz_cons_bind :: proc "c" (bind: ^Bind) {
	if bind == nil {
		return
	}
	// The callbacks take the console as rawptr.
	bind.get_size = Get_Size(rawptr(rz_cons_get_size))
	bind.get_cursor = Get_Cursor(rawptr(rz_cons_get_cursor))
	bind.cb_printf = util.Printf_Callback(rawptr(rz_cons_printf))
	bind.cb_flush = Flush_Callback(rawptr(rz_cons_flush))
	bind.cb_grep = Grep_Callback(rawptr(rz_cons_grep))
	bind.is_breaked = is_breaked
}
