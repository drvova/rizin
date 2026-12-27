// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The menu of the lists which the visual mode can show.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import debug "rz:debug/odin"

@(private = "file")
KEY_BACKSPACE :: 127

@(private = "file")
MENU ::
	"Browse stuff:\n" +
	"-------------\n" +
	" _  hud mode (V_)\n" +
	" 1  bit editor (vd1)\n" +
	" b  blocks\n" +
	" a  analysis classes\n" +
	" c  classes\n" +
	" C  comments\n" +
	" d  debug traces\n" +
	" e  eval var configurations\n" +
	" E  esil debugger mode\n" +
	" f  flags\n" +
	" F  functions\n" +
	" g  graph\n" +
	" h  history\n" +
	" i  imports\n" +
	" m  maps\n" +
	" p  pids/threads\n" +
	" q  quit\n" +
	" s  symbols\n" +
	" T  themes\n" +
	" v  vars\n" +
	" x  xrefs\n" +
	" X  refs\n" +
	" :  run command\n\n"

// Shows the list of the key. Returns false if the user leaves the menu.
@(private = "file")
open_list :: proc "contextless" (core: ^Core, key: u8) -> bool {
	switch key {
	case '1':
		rz_core_visual_bit_editor(core)
	case 'a':
		rz_core_visual_analysis_classes(core)
	case 'b':
		rz_core_cmd0(core, "s $(afb~...)")
	case 'c':
		rz_core_visual_classes(core)
	case 'C':
		rz_core_visual_comments(core)
	case 'd':
		rz_core_visual_debugtraces(core, nil)
	case 'e':
		rz_core_visual_config(core)
	case 'E':
		rz_core_visual_esil(core)
	case 'f':
		rz_core_visual_trackflags(core)
	case 'F':
		rz_core_visual_analysis(core, nil)
	case 'g':
		return rz_core_visual_view_graph(core) == 0
	case 'h':
		rz_core_cmd0(core, "sh~...")
	case 'i':
		rz_core_cmd0(core, "s $(ii~...)")
	case 'm':
		rz_core_cmd0(core, "s $(dm~...)")
	case 'p':
		debug.rz_debug_switch_to_first_thread(core.dbg)
	case 's':
		rz_core_cmd0(core, "s $(isq~...)")
	case 'T':
		rz_core_cmd0(core, "eco $(eco~...)")
	case 'v':
		rz_core_visual_analysis(core, "v")
	case 'x':
		rz_core_visual_xrefs(core, true, true)
	case 'X':
		rz_core_visual_xrefs(core, false, true)
	case '_':
		rz_core_visual_hudstuff(core)
	case ':':
		rz_core_visual_prompt_input(core)
	case 'q', KEY_BACKSPACE:
		return false
	}
	return true
}

// Shows the menu until the user leaves it. The first keys are those of input, which may be nil.
@(export)
rz_core_visual_browse :: proc "c" (core: ^Core, input: cstring) {
	keys := ([^]u8)(input)
	for {
		cons.rz_cons_clear00(core.cons)
		cons.rz_cons_strcat(core.cons, MENU)
		cons.rz_cons_flush(core.cons)
		key: u8
		if keys != nil && keys[0] != 0 {
			key = keys[0]
			keys = keys[1:]
		} else {
			read := cons.rz_cons_readchar(core.cons)
			if read == -1 {
				return
			}
			key = u8(read)
		}
		if !open_list(core, u8(cons.rz_cons_arrow_to_hjkl(core.cons, c.int(i8(key))))) {
			return
		}
	}
}

@(private)
press_browse :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_browse(press.core, press.next_keys)
}
