// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the visual mode which runs the ESIL expression of an instruction word by word.
package rz_core

import "base:runtime"
import "core:c"
import "core:c/libc"
import "core:strings"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
HELP ::
	"Vd1?: Visual Bit Editor Help:\n\n" +
	" q     - quit the bit editor\n" +
	" h/r   - reset / go back (reinitialize esil state)\n" +
	" s     - esil step in\n" +
	" j/k   - toggle bit value (same as space key)\n" +
	" :     - enter command\n"

@(private = "file")
Internal_Flag :: struct {
	name:        cstring,
	description: cstring,
}

@(private = "file", rodata)
internal_flags := [?]Internal_Flag {
	{"$$", "address"},
	{"$z", "zero"},
	{"$b", "borrow"},
	{"$c", "carry"},
	{"$o", "overflow"},
	{"$p", "parity"},
	{"$r", "regsize"},
	{"$s", "sign"},
	{"$d", "delay"},
	{"$j", "jump"},
}

@(private = "file")
Esil_Menu :: struct {
	core: ^Core,
	esil: ^arch.Esil,
	data: [size_of(u64)]u8,
	// Index of the word which runs next
	step: int,
	// A copy of this word
	word: cstring,
}

// The offset of the comma before the word with the index, 0 for the first word, or the length after the last one.
@(private = "file")
word_position :: proc "contextless" (expression: string, index: int) -> int {
	context = runtime.default_context()
	position := 0
	for _ in 0 ..< index {
		if position == len(expression) {
			break
		}
		distance := strings.index_byte(expression[position + 1:], ',')
		position = len(expression) if distance < 0 else position + 1 + distance
	}
	return position
}

@(private = "file")
print_repeated :: proc "contextless" (core: ^Core, character: u8, count: int) {
	text := util.rz_str_pad(i8(character), count)
	print_text(core, cstring(text))
	util.free(text)
}

// Prints the expression with a line below the current word. Returns false if there is no such word.
@(private = "file")
print_expression :: proc "contextless" (menu: ^Esil_Menu, text: cstring) -> bool {
	core := menu.core
	cons.rz_cons_printf(core.cons, cons.ANSI_RESET + "esil: %s\n" + cons.ANSI_RESET, text)
	expression := string(text)
	start, end := word_position(expression, menu.step), word_position(expression, menu.step + 1)
	is_finished := start == end
	if start > 0 && !is_finished {
		start += 1
	}
	util.free(rawptr(menu.word))
	word := expression[start:end]
	menu.word = util.rz_str_ndup(raw_data(word), len(word))
	// An instruction may have no expression at all
	if is_finished && menu.step > 0 {
		return false
	}
	print_text(core, cons.ANSI_RESET + "      ")
	print_repeated(core, ' ', start)
	print_repeated(core, '-', len(word))
	print_text(core, "\n" + cons.ANSI_RESET)
	return true
}

// Prints the instruction and its expression. Returns whether there is a word at the current step.
@(private = "file")
print_esil_instruction :: proc "contextless" (menu: ^Esil_Menu) -> bool {
	core := menu.core
	asm_op: arch.Asm_Op
	arch.rz_asm_set_pc(core.rasm, core.offset)
	arch.rz_asm_disassemble(core.rasm, &asm_op, raw_data(&menu.data), len(menu.data))
	defer arch.rz_asm_op_fini(&asm_op)
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	arch.rz_analysis_op(core.analysis, &op, core.offset, raw_data(&menu.data), len(menu.data), arch.OP_MASK_ESIL)
	defer arch.rz_analysis_op_fini(&op)

	print_text(core, "rizin's esil debugger:\n\n")
	cons.rz_cons_printf(core.cons, "pos: %d\n", c.int(menu.step))
	bytes := colored_menu_bytes(core, &asm_op)
	cons.rz_cons_printf(core.cons, "hex: %s\n" + cons.ANSI_RESET, bytes)
	util.free(rawptr(bytes))
	text := colored_menu_instruction(core, &asm_op, op.type)
	cons.rz_cons_printf(
		core.cons,
		cons.ANSI_RESET + "asm: %s\n" + cons.ANSI_RESET,
		cstring(util.rz_strbuf_get(text)) if text != nil else "",
	)
	util.rz_strbuf_free(text)
	return print_expression(menu, cstring(util.rz_strbuf_get(&op.esil)))
}

@(private = "file")
print_esil_state :: proc "contextless" (menu: ^Esil_Menu) {
	core := menu.core
	print_text(core, "esil regs:\n")
	for entry in internal_flags {
		cons.rz_cons_printf(core.cons, "%s 0x00000000 (0) ; %s\n", entry.name, entry.description)
	}
	print_text(core, "regs:\n")
	registers := rz_core_cmd_str(core, "dr=")
	if registers != nil {
		print_text(core, registers)
		util.free(rawptr(registers))
	}
	print_text(core, "esil stack:\n")
	rz_core_esil_dumpstack(menu.esil, core.cons)
	cons.rz_cons_newline(core.cons)
}

// Starts again after the last word.
@(private = "file")
draw_esil_menu :: proc "contextless" (menu: ^Esil_Menu) {
	cons.rz_cons_clear00(menu.core.cons)
	for !print_esil_instruction(menu) {
		libc.fprintf(libc.stderr, "Done\n")
		menu.step = 0
		util.rz_sys_sleep(1)
		cons.rz_cons_clear00(menu.core.cons)
	}
	print_esil_state(menu)
	cons.rz_cons_visual_flush(menu.core.cons)
}

@(private = "file")
run_esil_menu :: proc "contextless" (menu: ^Esil_Menu) {
	core := menu.core
	for {
		draw_esil_menu(menu)
		key := read_menu_key(core) or_break
		switch key {
		case 'Q', 'q':
			return
		case 's':
			libc.fprintf(libc.stderr, "step ((%s))\n", menu.word)
			util.rz_sys_usleep(500)
			menu.step += 1
			if !util.str_is_empty(menu.word) {
				arch.rz_analysis_esil_runword(menu.esil, menu.word)
			}
		case 'S':
			libc.fprintf(libc.stderr, "esil step over :D\n")
			util.rz_sys_usleep(500)
		case 'r', 'h':
			menu.step = 0
		case '?':
			show_menu_help(core, HELP)
		case ':':
			run_menu_command(core, .Unlogged)
		}
	}
}

rz_core_visual_esil :: proc "contextless" (core: ^Core) -> c.bool {
	menu := Esil_Menu {
		core = core,
	}
	if core.blocksize < len(menu.data) {
		return false
	}
	copy(menu.data[:], loaded_block(core)[:len(menu.data)])
	options: arch.Esil_Config
	arch.rz_esil_config_init(&options)
	defer arch.rz_esil_config_fini(&options)
	options.stack_depth = 20
	options.iotrap = false
	options.addr_size = config.rz_config_get_integer(core.config, "esil.addr.size")
	menu.esil = arch.rz_analysis_esil_new(&options)
	if menu.esil == nil {
		return false
	}
	defer arch.rz_analysis_esil_free(menu.esil)
	menu.esil.pcore = core
	menu.esil.panalysis = core.analysis
	arch.rz_analysis_esil_set_pc(menu.esil, core.offset)
	run_esil_menu(&menu)
	util.free(rawptr(menu.word))
	return true
}
