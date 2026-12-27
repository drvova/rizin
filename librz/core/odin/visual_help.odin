// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The help pages of the visual mode.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Key, arguments and description of every line.
@(private, rodata)
VISUAL_SHORT_HELP := [?]cstring {
	"?", "", "full help",
	"!", "", "enter panels",
	"a", "", "code analysis",
	"b", "", "browse mode",
	"c", "", "toggle cursor",
	"d", "", "debugger / emulator",
	"e", "", "toggle configurations",
	"i", "", "insert / write",
	"m", "", "moving around (seeking)",
	"p", "", "print commands and modes",
	"v", "", "view management",
}

@(private, rodata)
VISUAL_LONG_HELP := [?]cstring {
	"?", "", "show visual help menu",
	"??", "", "show this help",
	"$", "", "set the program counter to the current offset + cursor",
	"&", "", "rotate asm.bits between 8, 16, 32 and 64 applying hints",
	"%", "", "in cursor mode finds matching pair, otherwise toggle autoblocksz",
	"^", "", "seek to the beginning of the function",
	"!", "", "enter into the visual panels mode",
	"TAB", "", "switch to the next print mode (or element in cursor mode)",
	"_", "", "enter the flag/comment/functions/.. hud (same as VF_)",
	"=", "", "set cmd.vprompt (top row)",
	"|", "", "set cmd.cprompt (right column)",
	".", "", "seek to program counter",
	"#", "", "toggle decompiler comments in disasm (see pdd* from jsdec)",
	"\\", "", "toggle visual split mode",
	"\"", "", "toggle the column mode (uses pC..)",
	"/", "", "in cursor mode search in current block",
	")", "", "toggle emu.str",
	":cmd", "", "run rizin command",
	";[-]cmt", "", "add/remove comment",
	"0", "", "seek to beginning of current function",
	"[1-9]", "", "follow jmp/call identified by shortcut (like ;[1])",
	",file", "", "add a link to the text file",
	"/*+-[]", "", "change block size, [] = resize hex.cols",
	"<,>", "", "seek aligned to block size (in cursor slurp or dump files)",
	"a/A", "", "(a)ssemble code, visual (A)ssembler",
	"b", "", "browse evals, symbols, flags, evals, classes, ...",
	"B", "", "toggle breakpoint",
	"c/C", "", "toggle (c)ursor and (C)olors",
	"d[f?]", "", "define function, data, code, ..",
	"D", "", "enter visual diff mode (set diff.from/to)",
	"f/F", "", "set/unset or browse flags. f- to unset, F to browse, ..",
	"hjkl", "", "move around (left-down-up-right)",
	"HJKL", "", "select in cursor mode (left-down-up-right)",
	"i", "", "insert hex or string (in hexdump) use tab to toggle",
	"I", "", "insert hexpair block",
	"mK/'K", "", "mark/go to Key (any key)",
	"n/N", "", "seek next/prev function/flag/hit (scr.nkey)",
	"g", "", "go/seek to given offset (g[g/G]<enter> to seek begin/end of file)",
	"o/O", "", "rotate between different formats (next/prev)",
	"p/P", "", "rotate print modes (hex, disasm, debug, words, buf)",
	"q", "", "back to rizin shell",
	"r", "", "toggle call/jmp/lea hints",
	"R", "", "changes the theme or randomizes colors if scr.randpal option is true.",
	"sS", "", "step / step over",
	"tT", "", "tt new tab, t[1-9] switch to nth tab, t= name tab, t- close tab",
	"uU", "", "undo/redo seek",
	"v", "", "visual function/vars code analysis menu",
	"V", "", "(V)iew interactive ascii art function graph (agfv)",
	"wW", "", "seek cursor to next/prev word",
	"xX", "", "show xrefs/refs of current function from/to data/code",
	"yY", "", "copy and paste selection",
	"Enter", "", "follow address of jump/call",
}

@(private, rodata)
VISUAL_FUNCTION_KEYS_HELP := [?]cstring {
	"F2", "", "toggle breakpoint",
	"F4", "", "run to cursor",
	"F7", "", "single step",
	"F8", "", "step over",
	"F9", "", "continue",
}

@(private = "file")
Help_Topic :: struct {
	key:  c.int,
	text: cstring,
}

@(private = "file", rodata)
HELP_TOPICS := [?]Help_Topic {
	{
		'v',
		"Visual Views:\n\n" +
		" \\     toggle horizonal split mode\n" +
		" tt     create a new tab (same as t+)\n" +
		" t=     give a name to the current tab\n" +
		" t-     close current tab\n" +
		" th     select previous tab (same as tj)\n" +
		" tl     select next tab (same as tk)\n" +
		" t[1-9] select nth tab\n" +
		" C   -> rotate scr.color=0,1,2,3\n" +
		" R   -> rotate color theme with ecr command which honors scr.randpal\n",
	},
	{
		'p',
		"Visual Print Modes:\n\n" +
		" pP  -> change to the next/previous print mode (hex, dis, ..)\n" +
		" TAB -> rotate between all the configurations for the current print mode\n",
	},
	{
		'e',
		"Visual Evals:\n\n" +
		" E      toggle asm.hint.lea\n" +
		" &      rotate asm.bits=16,32,64\n",
	},
	{
		'i',
		"Visual Insertion Help:\n\n" +
		" i   -> insert bits, bytes or text depending on view\n" +
		" a   -> assemble instruction and write the bytes in the current offset\n" +
		" A   -> visual assembler\n" +
		" +   -> increment value of byte\n" +
		" -   -> decrement value of byte\n",
	},
	{
		'd',
		"Visual Debugger Help:\n\n" +
		" $   -> set the program counter (PC register)\n" +
		" s   -> step in\n" +
		" S   -> step over\n" +
		" B   -> toggle breakpoint\n" +
		" :dc -> continue\n",
	},
	{
		'm',
		"Visual Moving Around:\n\n" +
		" g        type flag/offset/register name to seek\n" +
		" hl       seek to the next/previous byte\n" +
		" jk       seek to the next row (core.offset += hex.cols)\n" +
		" JK       seek one page down\n" +
		" ^        seek to the beginning of the current map\n" +
		" $        seek to the end of the current map\n" +
		" c        toggle cursor mode (use hjkl to move and HJKL to select a range)\n" +
		" mK/'K    mark/go to Key (any key)\n",
	},
	{
		'a',
		"Visual Analysis:\n\n" +
		" df -> define function\n" +
		" du -> undefine function\n" +
		" dc -> define as code\n" +
		" dw -> define as dword (32bit)\n" +
		" dw -> define as qword (64bit)\n" +
		" dd -> define current block or selected bytes as data\n" +
		" V  -> view graph (same as press the 'space' key)\n",
	},
}

@(private)
append_visual_help :: proc "contextless" (
	core: ^Core,
	output: ^util.String_Buffer,
	title: cstring,
	help: []cstring,
) {
	console := core.cons.current
	is_colored := console.color_mode != 0
	argument_color := console.pal.args if is_colored else ""
	text_color := console.pal.help if is_colored else ""
	reset := console.pal.reset if is_colored else ""
	width := 0
	for i := 0; i < len(help); i += 3 {
		width = max(width, len(help[i]))
	}
	util.rz_strbuf_appendf(output, "|%s:\n", title)
	for i := 0; i < len(help); i += 3 {
		util.rz_strbuf_appendf(
			output,
			"| %s%s%*s  %s%s%s\n",
			argument_color,
			help[i],
			c.int(width - len(help[i])),
			cstring(""),
			text_color,
			help[i + 2],
			reset,
		)
	}
}

// Appends the lines of help, which has 3 texts per line and ends with a nil.
rz_core_visual_append_help :: proc "contextless" (
	core: ^Core,
	output: ^util.String_Buffer,
	title: cstring,
	help: [^]cstring,
) {
	count := 0
	for help[count] != nil {
		count += 3
	}
	append_visual_help(core, output, title, help[:count])
}

// Prints lines of help like those of a command.
@(private)
print_command_help :: proc "contextless" (core: ^Core, help: []cstring) {
	// The last nil ends the lines
	lines: [len(VISUAL_LONG_HELP) + 1]cstring
	copy(lines[:len(VISUAL_LONG_HELP)], help)
	rz_core_cmd_help(core, &lines[0])
}

@(private = "file")
show_key_help :: proc "contextless" (core: ^Core) -> c.int {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	append_visual_help(core, &text, "Visual mode help", VISUAL_LONG_HELP[:])
	append_visual_help(core, &text, "Function Keys: (See 'e key.'), defaults to", VISUAL_FUNCTION_KEYS_HELP[:])
	return cons.rz_cons_less_str(core.cons, cstring(util.rz_strbuf_get(&text)), "?")
}

@(private = "file")
show_topics :: proc "contextless" (core: ^Core) {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	append_visual_help(core, &text, "Visual Help", VISUAL_SHORT_HELP[:])
	cons.rz_cons_clear00(core.cons)
	print_text(core, cstring(util.rz_strbuf_get(&text)))
	cons.rz_cons_flush(core.cons)
}

// Shows the help pages which the user selects. Returns the key which left the last page.
@(private)
show_visual_help :: proc "contextless" (core: ^Core) -> c.int {
	last_key: c.int
	for {
		show_topics(core)
		key := cons.rz_cons_readchar(core.cons)
		switch key {
		case -1, 'q':
			return last_key
		case 'c':
			enable_visual_cursor(core, !core.print.cur_enabled)
			return last_key
		case '!':
			rz_core_visual_panels_root(core, visual_of(core).panels_root)
		case '?':
			last_key = show_key_help(core)
		case:
			for topic in HELP_TOPICS {
				if topic.key == key {
					last_key = cons.rz_cons_less_str(core.cons, topic.text, "?")
				}
			}
		}
	}
}
