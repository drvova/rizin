// SPDX-FileCopyrightText: 2014-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2021 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The interpreter of ESIL expressions. These are words which are separated by
// commas: operators, which are looked up in esil.ops, and everything else, which
// is pushed on the stack.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
MAX_WORD_LENGTH :: 62

@(private = "file")
Next_Step :: enum {
	// Evaluate the whole expression again.
	Restart,
	// Give up.
	Stop,
	// Go on at the position, which may have changed.
	Jump,
	// Go on with the next word.
	Continue,
}

// Hot. Runs an operator or pushes the word.
@(private = "file")
run_word :: proc "contextless" (esil: ^Esil, word: [^]u8) -> bool {
	esil.parse_goto_recursion_counter -= 1
	if esil.parse_goto_recursion_counter < 1 {
		esil_log(esil, "ESIL infinite loop detected\n")
		esil.trap = TRAP_UNHANDLED
		esil.parse_stop = 1
		return false
	}
	if word[0] == '}' {
		switch {
		case word[1] == 0:
			if esil.skip != 0 {
				esil.skip -= 1
			}
			return true
		case word[1] == '{' && word[2] == 0:
			// In a nested block which is skipped, both branches are.
			if esil.skip <= 1 {
				esil.skip = 1 - esil.skip
			}
			return true
		}
	}
	if esil.skip != 0 && !(word[0] == '?' && word[1] == '{' && word[2] == 0) {
		return true
	}
	text := cstring(word)
	operator := (^Esil_Op)(util.ht_sp_find(esil.ops, text, nil))
	if operator != nil {
		if esil.cb.hook_command != nil && esil.cb.hook_command(esil, text) != 0 {
			return true
		}
		// Tells the callback which operator it is.
		util.rz_strbuf_set(&esil.current_opstr, text)
		ok := operator.code(esil)
		util.rz_strbuf_fini(&esil.current_opstr)
		if !ok && esil.config.verbose != 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "%s returned 0\n", text)
		}
		return bool(ok)
	}
	if word[0] == 0 || word[0] == ',' {
		return true
	}
	if !rz_analysis_esil_push(esil, text) {
		esil_log(esil, "ESIL stack is full\n")
		esil.trap = 1
		esil.trap_code = 1
	}
	return true
}

// Returns the position of a word, or nil if there are fewer.
@(private = "file")
find_word :: proc "contextless" (expression: [^]u8, index: c.int) -> [^]u8 {
	word := expression
	count: c.int
	for i := 0; expression[i] != 0; {
		if count == index {
			return word
		}
		i += 1
		if expression[i] == ',' {
			word = expression[i + 1:]
			count += 1
		}
	}
	return nil
}

// Decides how to go on after a word, from what its operator requested.
@(private = "file")
next_step :: proc "contextless" (esil: ^Esil, expression: [^]u8, position: ^[^]u8) -> Next_Step {
	if position[0] != 0 && position[1] == ',' {
		return .Jump
	}
	if esil.repeat != 0 {
		return .Restart
	}
	if esil.parse_goto != -1 {
		target := find_word(expression, esil.parse_goto)
		if target == nil {
			if esil.config.verbose != 0 {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Warn,
					nil,
					"Cannot find word %d\n",
					esil.parse_goto,
				)
			}
			return .Stop
		}
		position^ = target
		esil.parse_goto = -1
		return .Jump
	}
	if esil.parse_stop != 0 {
		when BUILD_DEBUG {
			if esil.parse_stop == 2 {
				rest: cstring = cstring(position[1:]) if position[0] != 0 else ""
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"[esil at 0x%08llx] TODO: %s\n",
					esil.address,
					rest,
				)
			}
		}
		return .Stop
	}
	return .Continue
}

@(private = "file")
prepare_run :: proc "contextless" (esil: ^Esil) {
	esil.repeat = 0
	esil.skip = 0
	esil.parse_goto = -1
	esil.parse_stop = 0
	esil.parse_goto_recursion_counter = c.size_t(esil.config.gotolimit)
}

// Hot. The word behind a separator starts with whatever character follows, even if
// it is another separator, so ",,b" has the word ",b", which has no effect. A
// command after "#!" is only found if there is no separator before it.
@(private = "file")
interpret :: proc "contextless" (esil: ^Esil, expression, command: [^]u8) -> bool {
	prepare_run(esil)
	word: [MAX_WORD_LENGTH + 2]u8 = ---
	length := 0
	position := expression
	for {
		character := position[0]
		if character == 0 || position == command {
			if character != 0 {
				bind := &esil_analysis(esil).coreb
				if esil.panalysis != nil && bind.cmd != nil {
					bind.cmd(bind.core, cstring(position[2:]))
				}
			}
			word[length] = 0
			if word[0] == 0 {
				return true
			}
			if !run_word(esil, raw_data(&word)) {
				return false
			}
			length = 0
			switch next_step(esil, expression, &position) {
			case .Restart:
				prepare_run(esil)
				position = expression
			case .Stop:
				return false
			case .Jump:
			case .Continue:
				return true
			}
			continue
		}
		if length > MAX_WORD_LENGTH {
			esil_log(esil, "Invalid esil string\n")
			return false
		}
		if character == ',' || character == ';' {
			word[length] = 0
			if word[0] != 0 {
				if !run_word(esil, raw_data(&word)) {
					return false
				}
				length = 0
				switch next_step(esil, expression, &position) {
				case .Restart:
					prepare_run(esil)
					position = expression
					continue
				case .Stop:
					return false
				case .Jump:
					continue
				case .Continue:
				}
				if character == ';' {
					return false
				}
			}
			position = position[1:]
		}
		word[length] = position[0]
		length += 1
		if position[0] != 0 {
			position = position[1:]
		}
	}
}

@(private = "file")
call_step_command :: proc "contextless" (esil: ^Esil, command: cstring) -> bool {
	esil.in_cmd_step = true
	result := rz_analysis_esil_call_cmd(esil, command, esil.address, 0)
	esil.in_cmd_step = false
	return bool(result)
}

// Evaluates an expression. The stack keeps the elements which are left. Returns
// false if an operator failed or stopped it. If the command for steps succeeds, it
// replaces the evaluation.
@(export)
rz_analysis_esil_parse :: proc "c" (esil: ^Esil, text: cstring) -> c.bool {
	if !util.precondition(esil != nil && !util.str_is_empty(text)) {
		return false
	}
	result := true
	if !call_step_command(esil, esil.config.cmd_step) {
		expression := ([^]u8)(text)
		command := ([^]u8)(util.strstr(text, "#!"))
		esil.trap = TRAP_NONE
		if expression[0] == 'T' && expression[1] == 'O' && expression[2] == 'D' && expression[3] == 'O' {
			rz_analysis_esil_call_cmd(esil, esil.config.cmd_todo, esil.address, 0)
		}
		result = interpret(esil, expression, command)
	}
	call_step_command(esil, esil.config.cmd_stepout)
	return c.bool(result)
}

// Runs a word twice and returns the result of the second time.
@(export)
rz_analysis_esil_runword :: proc "c" (esil: ^Esil, word: cstring) -> c.bool {
	if word == nil {
		return false
	}
	run_word(esil, ([^]u8)(word))
	return c.bool(run_word(esil, ([^]u8)(word)))
}
