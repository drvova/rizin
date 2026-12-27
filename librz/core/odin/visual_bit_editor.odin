// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The editor of the visual mode for the bits of the 8 bytes at the cursor.
package rz_core

import "core:c"
import "core:math/bits"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import il "rz:il/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
BYTE_COUNT :: size_of(u64)
@(private = "file")
BIT_COUNT :: BYTE_COUNT * 8

@(private = "file")
HELP_INTRODUCTION ::
	"Visual bit editor: edit individual bits of the 64 bits at the\n" +
	"current offset. The screen layout is, top to bottom:\n" +
	"\n" +
	"  chr/dec/hex  per-byte views, coloured by value the way `px` does\n" +
	"  bit (1s)     the set bits of each byte, dimmed `·` where unset\n" +
	"  marker       points at the column of the cursor (`↕` between rows)\n" +
	"  bit (0s)     the unset bits of each byte, dimmed `·` where set\n" +
	"  position     summary line (see legend below)\n" +
	"  offset/hex/  the address, opcode bytes, length and shift; the\n" +
	"  len/shift/   disassembly (`asm:`), and the symbolic semantics\n" +
	"  asm/rzil     (`rzil:` if available, else `esil:`)\n" +
	"\n" +
	"Byte order on screen follows cfg.bigendian: in big-endian the\n" +
	"leftmost byte is the byte at the current offset; in little-endian\n" +
	"the displayed value is reordered so the most significant byte sits\n" +
	"on the left. Cursor and byte-write keys honour the same mapping.\n" +
	"\n"

@(private = "file")
HELP_LEGEND ::
	"\n" +
	"Position legend (the line just below the bit grid):\n" +
	"\n" +
	"  byte N      display byte index, 0 (left) .. 7 (right)\n" +
	"  nibble H|L  high (bits 0..3) or low (bits 4..7) nibble of that byte\n" +
	"  bit B       bit index inside the byte, 0..7, MSB-first\n" +
	"  [P]         global bit position across the 64-bit window, 0..63\n" +
	"  LE / BE     little-endian / big-endian, from cfg.bigendian\n"

@(private = "file", rodata)
help_keys := [?]cstring {
	"q", "", "quit the bit editor",
	"R", "", "rotate / randomize the color palette",
	"b", "", "toggle combined bit row (single row vs. split 1/0)",
	"j/k", "", "toggle bit value at cursor (same as space)",
	"h/l", "", "move cursor to previous / next bit",
	"H/L", "", "move cursor to previous / next byte (8 bits)",
	"+/-", "", "increment / decrement byte under cursor",
	"</>", "", "rotate left / right the byte under cursor",
	"i", "", "insert numeric value into byte under cursor",
	":", "", "enter a rizin command",
	"?", "", "show this help",
}

@(private = "file")
Bit_Row :: enum {
	// Only the bits with the value, and dots for the others
	Zeros,
	Ones,
	Combined,
}

@(private = "file")
Bit_Editor :: struct {
	core:          ^Core,
	// It stays the same if a command seeks
	addr:          u64,
	original:      [BYTE_COUNT]u8,
	// In the order of the memory
	bytes:         [BYTE_COUNT]u8,
	// The bit at the cursor, 0 is the leftmost one
	position:      int,
	is_combined:   bool,
	// The configuration while the editor draws
	has_color:     bool,
	has_utf8:      bool,
	is_big_endian: bool,
}

// The byte in a column of the screen: the most significant one is always on the left.
@(private = "file")
byte_in_column :: proc "contextless" (editor: ^Bit_Editor, column: int) -> ^u8 {
	return &editor.bytes[column if editor.is_big_endian else BYTE_COUNT - 1 - column]
}

@(private = "file")
byte_at_cursor :: proc "contextless" (editor: ^Bit_Editor) -> ^u8 {
	return byte_in_column(editor, editor.position / 8)
}

// Between the two halves of the bytes
@(private = "file")
print_half_separator :: proc "contextless" (editor: ^Bit_Editor) {
	console := editor.core.cons
	line: cstring = cons.RUNE_LINE_VERT if editor.has_utf8 else "|"
	if editor.has_color {
		palette := &console.current.pal
		cons.rz_cons_printf(console, " %s%s%s", palette.comment, line, palette.reset)
	} else {
		cons.rz_cons_printf(console, " %s", line)
	}
}

// Prints the byte with a format which has one conversion.
@(private = "file")
print_byte_cell :: proc "contextless" (editor: ^Bit_Editor, format: cstring, value: u8) {
	core := editor.core
	color := util.rz_print_byte_color(core.print, value) if editor.has_color else nil
	if color != nil {
		print_text(core, color)
	}
	cons.rz_cons_printf(core.cons, format, c.int(value))
	if color != nil {
		print_text(core, cons.ANSI_RESET)
	}
}

@(private = "file")
print_byte_rows :: proc "contextless" (editor: ^Bit_Editor) {
	core := editor.core
	print_text(core, "chr:")
	for column in 0 ..< BYTE_COUNT {
		if column == BYTE_COUNT / 2 {
			print_half_separator(editor)
		}
		value := byte_in_column(editor, column)^
		print_text(core, "      '")
		print_byte_cell(editor, "%c", value if util.str_is_printable(value) else '?')
		print_text(core, "'")
	}
	cons.rz_cons_newline(core.cons)
	print_number_row(editor, "dec:", " %8d")
	print_number_row(editor, "hex:", "     0x%02x")
}

@(private = "file")
print_number_row :: proc "contextless" (editor: ^Bit_Editor, label, format: cstring) {
	print_text(editor.core, label)
	for column in 0 ..< BYTE_COUNT {
		if column == BYTE_COUNT / 2 {
			print_half_separator(editor)
		}
		print_byte_cell(editor, format, byte_in_column(editor, column)^)
	}
	cons.rz_cons_newline(editor.core.cons)
}

@(private = "file")
print_bit :: proc "contextless" (editor: ^Bit_Editor, row: Bit_Row, position: int) {
	core := editor.core
	is_set := byte_in_column(editor, position / 8)^ >> uint(7 - position % 8) & 1 != 0
	is_shown := row == .Combined || is_set == (row == .Ones)
	is_dimmed := editor.has_color && !is_shown
	is_cursor := position == editor.position
	if is_cursor {
		print_text(core, cons.ANSI_INVERT)
	} else if is_dimmed {
		print_text(core, core.cons.current.pal.comment)
	}
	switch {
	case is_shown:
		print_text(core, "1" if is_set else "0")
	case editor.has_color || editor.has_utf8:
		print_text(core, "·")
	case:
		print_text(core, ".")
	}
	if is_cursor || is_dimmed {
		print_text(core, cons.ANSI_RESET)
	}
}

@(private = "file")
print_bit_row :: proc "contextless" (editor: ^Bit_Editor, row: Bit_Row) {
	console := editor.core.cons
	line: cstring = cons.RUNE_LINE_VERT if editor.has_utf8 else "|"
	print_text(editor.core, "bit: ")
	for position in 0 ..< BIT_COUNT {
		if position == BIT_COUNT / 2 {
			if editor.has_color {
				cons.rz_cons_printf(console, "%s%s" + cons.ANSI_RESET + " ", console.current.pal.comment, line)
			} else {
				cons.rz_cons_printf(console, "%s ", line)
			}
		}
		print_bit(editor, row, position)
		if position % 8 == 7 {
			print_text(editor.core, " ")
		}
	}
	cons.rz_cons_newline(console)
}

@(private = "file")
print_spaces :: proc "contextless" (core: ^Core, count: int) {
	for _ in 0 ..< count {
		print_text(core, " ")
	}
}

@(private = "file")
print_bits :: proc "contextless" (editor: ^Bit_Editor) {
	core := editor.core
	print_bit_row(editor, .Combined if editor.is_combined else .Ones)

	// The marker is below its bit: a space is behind every byte and two columns are between the halves.
	column := editor.position + editor.position / 8
	if editor.position >= BIT_COUNT / 2 {
		column += 2
	}
	marker: cstring
	switch {
	case editor.is_combined:
		marker = "▲" if editor.has_utf8 else "^"
	case:
		marker = "↕" if editor.has_utf8 else "|"
	}
	print_spaces(core, len("bit: ") + column)
	print_text(core, marker)
	cons.rz_cons_newline(core.cons)

	if !editor.is_combined {
		print_bit_row(editor, .Zeros)
	}
	cons.rz_cons_newline(core.cons)
}

// Prints where the cursor is, aligned to the right side of the bits.
@(private = "file")
print_position :: proc "contextless" (editor: ^Bit_Editor) {
	WIDTH :: 78
	// Without the digits of the position, whose separators have the same width with and without utf8
	TEXT_WIDTH :: len("byte 0 | nibble H | bit 0 [] | LE")
	position := editor.position
	separator: cstring = " · " if editor.has_utf8 else " | "
	print_spaces(editor.core, WIDTH - TEXT_WIDTH - (1 if position < 10 else 2))
	cons.rz_cons_printf(
		editor.core.cons,
		"byte %d%snibble %c%sbit %d [%d]%s%s\n",
		c.int(position / 8),
		separator,
		c.int('H' if position % 8 < 4 else 'L'),
		separator,
		c.int(position % 8),
		c.int(position),
		separator,
		cstring("BE" if editor.is_big_endian else "LE"),
	)
}

@(private = "file")
print_il_text :: proc "contextless" (editor: ^Bit_Editor, text: cstring) {
	if editor.has_color {
		rz_core_il_colorize_body(editor.core.cons.current, text, editor.core.cons)
	} else {
		print_text(editor.core, text)
	}
}

// The length of the part of the text which gets on the next line, at most width if a space is there. It ends at the
// last space with the smallest depth of parentheses, but not outside of them. The depth is the one before the text.
@(private = "file")
il_line_length :: proc "contextless" (text: string, depth, width: int) -> int {
	if len(text) <= width {
		return len(text)
	}
	depth := depth
	length := 0
	smallest_depth := max(int)
	for character, i in transmute([]u8)text {
		switch character {
		case '(':
			depth += 1
			continue
		case ')':
			depth -= 1
			continue
		}
		if i > width {
			break
		}
		if character == ' ' && depth >= 1 && depth <= smallest_depth {
			length = i
			smallest_depth = depth
		}
	}
	return length if length > 0 else len(text)
}

// Prints the effect with line breaks, so that it fits into a terminal which is not very narrow.
@(private = "file")
print_il :: proc "contextless" (editor: ^Bit_Editor, text: cstring) {
	LABEL :: "rzil: "
	core := editor.core
	columns := int(cons.rz_cons_get_size(core.cons, nil))
	width := columns - 2 - len(LABEL) if columns > len(LABEL) + 20 else max(int)
	print_text(core, LABEL)
	rest := string(text)
	depth := 0
	for is_first := true; len(rest) > 0; is_first = false {
		if !is_first {
			print_spaces(core, len(LABEL))
		}
		length := il_line_length(rest, depth, width)
		line := util.rz_str_ndup(raw_data(rest), length)
		print_il_text(editor, line)
		util.free(rawptr(line))
		cons.rz_cons_newline(core.cons)
		for character in transmute([]u8)rest[:length] {
			depth += int(character == '(') - int(character == ')')
		}
		rest = rest[length:]
		for len(rest) > 0 && rest[0] == ' ' {
			rest = rest[1:]
		}
	}
}

@(private = "file")
print_semantics :: proc "contextless" (editor: ^Bit_Editor, op: ^arch.Analysis_Op) {
	if op.il_op == nil {
		esil := cstring(util.rz_strbuf_get(&op.esil))
		if !util.str_is_empty(esil) {
			cons.rz_cons_printf(editor.core.cons, "esil: %s\n", esil)
		}
		return
	}
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	il.rz_il_op_effect_stringify(op.il_op, &text, false)
	effect := cstring(util.rz_strbuf_get(&text))
	if !util.str_is_empty(effect) {
		print_il(editor, effect)
	}
}

@(private = "file")
print_instruction :: proc "contextless" (editor: ^Bit_Editor) {
	core := editor.core
	asm_op: arch.Asm_Op
	arch.rz_asm_set_pc(core.rasm, editor.addr)
	arch.rz_asm_disassemble(core.rasm, &asm_op, raw_data(&editor.bytes), BYTE_COUNT)
	defer arch.rz_asm_op_fini(&asm_op)
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	arch.rz_analysis_op(
		core.analysis,
		&op,
		editor.addr,
		raw_data(&editor.bytes),
		BYTE_COUNT,
		arch.OP_MASK_ESIL | arch.OP_MASK_IL,
	)
	defer arch.rz_analysis_op_fini(&op)

	reset: cstring = cons.ANSI_RESET if editor.has_color else ""
	cons.rz_cons_printf(core.cons, "offset: 0x%08llx\n", editor.addr)
	bytes := colored_menu_bytes(core, &asm_op)
	cons.rz_cons_printf(core.cons, "hex: %s%s\n", text_or_empty(bytes), reset)
	util.free(rawptr(bytes))
	cons.rz_cons_printf(core.cons, "len: %d\n", asm_op.size)
	shift := c.int(editor.position % 32)
	cons.rz_cons_printf(core.cons, "shift: >> %u << %d\n", shift, asm_op.size * 8 - shift - 1)
	text := colored_menu_instruction(core, &asm_op, op.type)
	cons.rz_cons_printf(
		core.cons,
		"asm: %s%s\n",
		cstring(util.rz_strbuf_get(text)) if text != nil else "",
		reset,
	)
	util.rz_strbuf_free(text)
	print_semantics(editor, &op)
}

@(private = "file")
draw_bit_editor :: proc "contextless" (editor: ^Bit_Editor) {
	core := editor.core
	cons.rz_cons_clear00(core.cons)
	editor.has_color = is_colored(core)
	editor.has_utf8 = bool(config.rz_config_get_b(core.config, "scr.utf8"))
	editor.is_big_endian = bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	print_byte_rows(editor)
	print_bits(editor)
	print_position(editor)
	print_text(core, "\n\n")
	print_instruction(editor)
	cons.rz_cons_newline(core.cons)
	cons.rz_cons_visual_flush(core.cons)
}

@(private = "file")
show_bit_editor_help :: proc "contextless" (core: ^Core) {
	// The list ends with nil
	keys: [len(help_keys) + 1]cstring
	copy(keys[:], help_keys[:])
	help := util.rz_strbuf_new(nil)
	defer util.rz_strbuf_free(help)
	util.rz_strbuf_append(help, HELP_INTRODUCTION)
	rz_core_visual_append_help(core, help, "Keys", raw_data(&keys))
	util.rz_strbuf_append(help, HELP_LEGEND)
	show_menu_help(core, cstring(util.rz_strbuf_get(help)))
}

@(private = "file")
insert_value :: proc "contextless" (editor: ^Bit_Editor) {
	core := editor.core
	cons.rz_line_set_prompt(core.cons.line, "> ")
	line := cons.rz_line_readline(core.cons.line)
	if line == nil {
		return
	}
	value := evaluate(core, line)
	// An expression without a value is 0, too
	if value != 0 || ([^]u8)(line)[0] == '0' {
		byte_at_cursor(editor)^ = u8(value)
	}
}

// Writes from the first to the last byte which the user changed.
@(private = "file")
write_changes :: proc "contextless" (editor: ^Bit_Editor) {
	start, end := 0, BYTE_COUNT
	for start < end && editor.bytes[start] == editor.original[start] {
		start += 1
	}
	for end > start && editor.bytes[end - 1] == editor.original[end - 1] {
		end -= 1
	}
	if end > start {
		rz_core_write_at(editor.core, editor.addr + u64(start), raw_data(editor.bytes[start:]), c.int(end - start))
	}
}

@(private = "file")
handle_bit_editor_key :: proc "contextless" (editor: ^Bit_Editor, key: c.int) {
	core := editor.core
	position := editor.position
	switch key {
	case 'h':
		editor.position = max(position - 1, 0)
	case 'l':
		editor.position = min(position + 1, BIT_COUNT - 1)
	case 'H':
		editor.position = max(position / 8 - 1, 0) * 8
	case 'L', '\t':
		editor.position = min(position / 8 + 1, BYTE_COUNT - 1) * 8
	case 'j', 'k', ' ', '\n':
		byte_at_cursor(editor)^ ~= 0x80 >> uint(position % 8)
	case '>':
		value := byte_at_cursor(editor)
		value^ = bits.rotate_left8(value^, -1)
	case '<':
		value := byte_at_cursor(editor)
		value^ = bits.rotate_left8(value^, 1)
	case '+':
		byte_at_cursor(editor)^ += 1
	case '-':
		byte_at_cursor(editor)^ -= 1
	case 'i':
		insert_value(editor)
	case 'R':
		if config.rz_config_get_b(core.config, "scr.randpal") {
			cons.rz_cons_pal_random(core.cons)
		} else {
			rz_core_theme_nextpal(core, .Next)
		}
	case 'b':
		editor.is_combined = !editor.is_combined
	case '?':
		show_bit_editor_help(core)
	case ':':
		run_menu_command(core, .Logged)
	}
}

// Writes the changes only if q ends the editor. Then it returns false, and true at the end of the input.
rz_core_visual_bit_editor :: proc "contextless" (core: ^Core) -> c.bool {
	if core.blocksize < BYTE_COUNT {
		return false
	}
	editor := Bit_Editor {
		core = core,
		addr = core.offset + u64(max(core.print.cur, 0)),
	}
	io.rz_io_read_at_mapped(core.io, editor.addr, raw_data(&editor.bytes), BYTE_COUNT)
	editor.original = editor.bytes
	for {
		draw_bit_editor(&editor)
		key := cons.rz_cons_readchar(core.cons)
		if is_end_of_input(key) {
			return true
		}
		if key != '\n' {
			key = cons.rz_cons_arrow_to_hjkl(core.cons, key)
		}
		if key == 'q' || key == 'Q' {
			write_changes(&editor)
			return false
		}
		handle_bit_editor_key(&editor, key)
	}
}
