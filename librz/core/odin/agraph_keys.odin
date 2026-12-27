// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// The interactive graph (VV, agv) and its keys.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private)
DEFAULT_SPEED :: 1
@(private = "file")
ZOOM_STEP :: 10
@(private = "file")
MIN_ZOOM :: -10
// Scrolling with an uppercase key, in relation to the lowercase one
@(private = "file")
FAST_CANVAS_FACTOR :: 5
@(private = "file")
FAST_NODE_FACTOR :: 2

// Keys of rz_cons_readchar()
@(private = "file")
END_OF_INPUT :: -1
@(private = "file")
TAB :: 9
@(private = "file")
ENTER :: 13
@(private = "file")
ESCAPE :: 27

@(private = "file")
HELP ::
	"Visual Ascii Art function graph keybindings:\n" +
	" :e cmd.gprompt = agf   - show graph in one side\n" +
	" +/-/0        - zoom in/out/default\n" +
	" ;            - add comment in current basic block\n" +
	" . (dot)      - center graph to the current node\n" +
	" , (comma)    - toggle graph.few\n" +
	" ^            - seek to the first bb of the function\n" +
	" =            - set cmd.gprompt\n" +
	" :cmd         - run rizin command\n" +
	" '            - toggle graph.comments\n" +
	" \"            - toggle graph.refs\n" +
	" #            - toggle the mode which shows only the comments\n" +
	" /            - highlight text\n" +
	" \\            - scroll the graph canvas to the next highlight location\n" +
	" |            - toggle graph.layout\n" +
	" _            - enter hud selector\n" +
	" >            - show function callgraph (see graph.refs)\n" +
	" <            - show program callgraph (see graph.refs)\n" +
	" (            - reverse conditional branch of last instruction in bb\n" +
	" )            - rotate asm.emu and emu.str\n" +
	" Home/End     - go to the top/bottom of the canvas\n" +
	" Page-UP/DOWN - scroll canvas up/down\n" +
	" b            - visual browse things\n" +
	" c            - toggle graph cursor mode\n" +
	" C            - toggle scr.color\n" +
	" d            - define function, data, code, ..\n" +
	" D            - toggle the mixed graph+disasm mode\n" +
	" e            - rotate graph.edges (show/hide edges)\n" +
	" E            - rotate graph.linemode (square/diagonal lines)\n" +
	" F            - enter flag selector\n" +
	" g            - go/seek to given offset\n" +
	" G            - debug trace callgraph (generated with dtc)\n" +
	" hjkl/HJKL    - scroll canvas or node depending on graph cursor (uppercase for faster)\n" +
	" i            - select input nodes by index\n" +
	" I            - select output node by index\n" +
	" m/M          - change mouse modes\n" +
	" n/N          - next/previous scr.nkey (function/flag..)\n" +
	" o([A-Za-z]*) - follow jmp/call identified by shortcut (like ;[oa])\n" +
	" O            - toggle asm.pseudo and asm.esil\n" +
	" p/P          - rotate graph modes (normal, display offsets, minigraph, summary)\n" +
	" q            - back to Visual mode\n" +
	" r            - toggle jmphints/leahints\n" +
	" R            - randomize colors\n" +
	" s/S          - step / step over\n" +
	" tab          - select next node\n" +
	" TAB          - select previous node\n" +
	" t/f          - follow true/false edges\n" +
	" u/U          - undo/redo seek\n" +
	" V            - toggle basicblock / call graphs\n" +
	" w            - toggle between movements speed 1 and graph.scroll\n" +
	" x/X          - jump to xref/ref\n" +
	" z            - toggle node folding\n" +
	" Z            - toggle basic block folding"

@(private = "file")
Key_Result :: enum {
	Continue,
	Leave,
	// Leave the graph and stay at the current node
	Select,
}

@(private = "file")
is_option_set :: proc "contextless" (core: ^Core, name: cstring) -> bool {
	return config.rz_config_get_i(core.config, name) != 0
}

@(private = "file")
show_cursor :: proc "contextless" (core: ^Core) {
	cons.rz_cons_enable_mouse(core.cons, false)
	cons.rz_cons_show_cursor(core.cons, 1)
}

@(private = "file")
hide_cursor :: proc "contextless" (core: ^Core) {
	if is_option_set(core, "scr.wheel") {
		cons.rz_cons_enable_mouse(core.cons, true)
	}
	cons.rz_cons_show_cursor(core.cons, 0)
}

@(private = "file")
center_node :: proc "contextless" (graph: ^Ascii_Graph) {
	request_seek(graph, current_node(graph), true)
}

@(private = "file")
set_zoom :: proc "contextless" (graph: ^Ascii_Graph, zoom: c.int) {
	if zoom < MIN_ZOOM {
		return
	}
	graph.mode = AGRAPH_MODE_MINI if zoom == 0 else AGRAPH_MODE_NORMAL
	// Keeps about the same nodes on the screen
	scale: c.int : 920
	if graph.zoom < zoom {
		graph.can.sy = graph.can.sy * scale / 1000
	} else {
		graph.can.sy = graph.can.sy * 1000 / scale
	}
	graph.zoom = zoom
	graph.need_update_dim = 1
	graph.need_set_layout = true
}

@(private = "file")
toggle_callgraph :: proc "contextless" (graph: ^Ascii_Graph) {
	graph.is_callgraph = !graph.is_callgraph
	graph.need_reload_nodes = true
	graph.force_update_seek = 1
}

@(private = "file")
toggle_folding :: proc "contextless" (view: ^Graph_View) {
	graph := view.graph
	if node := current_node(graph); node != nil {
		node.is_mini = !node.is_mini
	}
	graph.need_update_dim = 1
	refresh_view(view)
	lay_out_graph(graph)
	view.scroll = 0
	center_node(graph)
}

@(private = "file")
set_mode :: proc "contextless" (graph: ^Ascii_Graph, mode: c.int) {
	graph.mode = mode
	graph.need_reload_nodes = true
	center_node(graph)
}

@(private = "file")
rotate_display_mode :: proc "contextless" (view: ^Graph_View) {
	settings := view.core.config
	switch view.display_mode {
	case .Raw:
		view.display_mode = .Pseudo
	case .Pseudo:
		view.display_mode = .Esil
	case .Esil:
		view.display_mode = .Raw
	}
	config.rz_config_set_b(settings, "asm.pseudo", view.display_mode == .Pseudo)
	config.rz_config_set_b(settings, "asm.esil", view.display_mode == .Esil)
	view.graph.need_reload_nodes = true
	update_block_bodies(view.graph, view.core, view.function)
}

@(private = "file")
rotate_emulation :: proc "contextless" (core: ^Core) {
	switch {
	case !is_option_set(core, "asm.emu"):
		config.rz_config_set(core.config, "emu.str", "true")
	case is_option_set(core, "emu.str"):
		config.rz_config_set(core.config, "emu.str", "false")
	case:
		config.rz_config_set(core.config, "asm.emu", "false")
	}
}

// Sets the option to the next value, after the last one to 0, and returns it.
@(private = "file")
rotate_option :: proc "contextless" (core: ^Core, name: cstring, last: c.int) -> c.int {
	value := c.int(config.rz_config_get_i(core.config, name)) + 1
	if value > last {
		value = 0
	}
	config.rz_config_set_i(core.config, name, u64(i64(value)))
	return value
}

@(private = "file")
rotate_line_mode :: proc "contextless" (view: ^Graph_View) {
	core := view.core
	mode := c.int(config.rz_config_get_i(core.config, "graph.linemode")) - 1
	if mode < 0 {
		mode = 1
	}
	config.rz_config_set_i(core.config, "graph.linemode", u64(mode))
	view.graph.can.linemode = mode
	update_block_bodies(view.graph, core, view.function)
}

@(private = "file")
rotate_layout :: proc "contextless" (view: ^Graph_View) {
	graph := view.graph
	rotate_option(view.core, "graph.layout", 1)
	graph.layout = c.int(config.rz_config_get_i(view.core.config, "graph.layout"))
	graph.need_update_dim = 1
	graph.need_set_layout = true
	view.scroll = 0
	center_node(graph)
}

@(private = "file")
rotate_mouse_mode :: proc "contextless" (view: ^Graph_View, step: int) {
	view.mouse_mode = Mouse_Mode((int(view.mouse_mode) + step + len(Mouse_Mode)) % len(Mouse_Mode))
}

@(private = "file")
ask_prompt_command :: proc "contextless" (core: ^Core) {
	line := core.cons.line
	show_cursor(core)
	cons.rz_line_set_prompt(line, "cmd.gprompt> ")
	line.contents = util.rz_str_dup(config.rz_config_get(core.config, "cmd.gprompt"))
	command := cons.rz_line_readline(line)
	util.free(rawptr(line.contents))
	line.contents = nil
	config.rz_config_set(core.config, "cmd.gprompt", command)
	hide_cursor(core)
}

@(private = "file")
ask_offset :: proc "contextless" (core: ^Core) {
	console, line := core.cons, core.cons.line
	show_cursor(core)
	rows: c.int
	cons.rz_cons_get_size(console, &rows)
	cons.rz_cons_gotoxy(console, 0, rows)
	cons.rz_cons_flush(console)
	line.prompt_type = .Offset
	cons.rz_line_set_hist_callback(line, rz_line_hist_offset_up, rz_line_hist_offset_down)
	cons.rz_line_set_prompt(line, "[offset]> ")
	command: [256]u8
	command[0], command[1] = 's', ' '
	input := command[2:]
	if cons.rz_cons_fgets(console, raw_data(input), c.int(len(input)), 0, nil) > 0 {
		// Commands like "s..34" have no space.
		if input[0] == '.' {
			command[1] = '.'
		}
		rz_core_cmd0(core, cstring(raw_data(&command)))
	}
	cons.rz_line_set_hist_callback(line, cons.rz_line_hist_cmd_up, cons.rz_line_hist_cmd_down)
	line.prompt_type = .Default
	hide_cursor(core)
}

@(private = "file")
ask_comment :: proc "contextless" (core: ^Core, graph: ^Ascii_Graph) {
	show_cursor(core)
	cons.rz_line_set_prompt(core.cons.line, "[comment]> ")
	text: [256]u8
	if cons.rz_cons_fgets(graph.cons, raw_data(&text), len(text), 0, nil) > 0 {
		arch.rz_meta_set_string(core.analysis, .Comment, core.offset, cstring(raw_data(&text)))
	}
	graph.need_reload_nodes = true
	hide_cursor(core)
}

@(private = "file")
request_reload :: proc "c" (user: rawptr) {
	(^Graph_View)(user).graph.need_reload_nodes = true
}

@(private = "file")
refresh_in_task :: proc "c" (user: rawptr) {
	refresh_view((^Graph_View)(user))
}

@(private = "file")
request_refresh :: proc "c" (user: rawptr) {
	rz_core_task_enqueue_oneshot(&(^Graph_View)(user).core.tasks, refresh_in_task, user)
}

@(private = "file")
run_prompt :: proc "contextless" (core: ^Core) {
	// The prompt is drawn over the graph.
	core.cons.event_resize = request_reload
	rz_core_visual_prompt_input(core)
	core.cons.event_resize = request_refresh
}

@(private = "file")
show_function_callgraph :: proc "contextless" (core: ^Core) {
	if !cons.rz_cons_yesno(core.cons, 'y', "Compute function callgraph? (Y/n)") {
		return
	}
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Info, nil, "No function found at current address\n")
		return
	}
	graph := rz_core_graph(core, .Funcall, function.addr)
	if graph == nil {
		util.rz_log(#procedure, #file, #line, .Info, nil, "failed to compute callgraph\n")
		return
	}
	defer util.rz_graph_free(graph)
	rz_core_agraph_reset(core)
	if rz_core_agraph_apply(core, graph) {
		rz_core_cmd0(core, ".axfg @$FB")
		rz_core_agraph_print_interactive(core)
	}
}

@(private = "file")
show_program_callgraph :: proc "contextless" (core: ^Core) {
	rz_core_agraph_reset(core)
	rz_core_cmd0(core, ".axtg $FB")
	rz_core_agraph_print_interactive(core)
}

// Lets the user select a reference to or from the current block.
@(private = "file")
show_references :: proc "contextless" (core: ^Core, is_incoming: bool) {
	addr := core.offset
	if block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr); block != nil {
		rz_core_seek(core, block.addr, false)
	}
	if rz_core_visual_xrefs(core, c.bool(is_incoming), true) == 0 {
		rz_core_seek(core, addr, false)
	}
}

@(private = "file")
reverse_branch :: proc "contextless" (core: ^Core, graph: ^Ascii_Graph) {
	if !rz_core_seek_bb_instruction(core, -1) {
		return
	}
	addr := core.offset
	core.tmpseek = true
	rz_core_hack(core, "recj")
	core.tmpseek = false
	rz_core_seek(core, addr, true)
	graph.need_reload_nodes = true
}

@(private = "file")
address_of_cursor :: proc "contextless" (core: ^Core) -> u64 {
	return core.offset + u64(i64(core.print.cur)) if core.print.cur_enabled else core.offset
}

@(private = "file")
Step_Kind :: enum {
	Into,
	Over,
}

@(private = "file")
step :: proc "contextless" (view: ^Graph_View, kind: Step_Kind) {
	if kind == .Into {
		rz_core_debug_single_step_in(view.core)
	} else {
		rz_core_debug_single_step_over(view.core)
	}
	view.graph.is_instep = 1
	view.graph.need_reload_nodes = true
}

// Returns whether the user has set a command for the key, which was run then.
@(private = "file")
run_key_command :: proc "contextless" (core: ^Core, name: cstring) -> bool {
	command := config.rz_config_get(core.config, name)
	if util.str_is_empty(command) {
		return false
	}
	rz_core_cmd0(core, command)
	return true
}

@(private = "file")
handle_function_key :: proc "contextless" (view: ^Graph_View, key: c.int) {
	core := view.core
	name: [16]u8
	libc.snprintf(raw_data(&name), len(name), "key.f%d", key - cons.KEY_F1 + 1)
	if run_key_command(core, cstring(raw_data(&name))) {
		return
	}
	switch key {
	case cons.KEY_F2:
		rz_core_debug_breakpoint_toggle(core, address_of_cursor(core))
	case cons.KEY_F7:
		step(view, .Into)
	case cons.KEY_F8:
		step(view, .Over)
	case cons.KEY_F9:
		rz_core_debug_continue(core)
	}
}

// The keys which move the canvas or, with the cursor, the current node. Returns false for all others.
// Keys like page down arrive as a letter with raw_key == ESCAPE.
@(private = "file")
handle_movement :: proc "contextless" (view: ^Graph_View, key, raw_key, speed: c.int) -> bool {
	direction: Move_Direction
	is_fast := false
	switch key {
	case 'h', 'H':
		direction, is_fast = .Left, key == 'H'
	case 'j', 'J':
		direction, is_fast = .Down, key == 'J'
	case 'k', 'K':
		direction, is_fast = .Up, key == 'K'
	case 'l', 'L':
		direction, is_fast = .Right, key == 'L'
	case:
		return false
	}
	is_vertical := direction == .Down || direction == .Up
	graph := view.graph
	switch {
	case graph.is_dis && is_vertical && !is_fast:
		rz_core_seek_opcode(view.core, 1 if direction == .Down else -1, false)
	case view.has_cursor:
		distance := speed
		if raw_key == ESCAPE && (is_vertical || !is_fast) {
			rows: c.int
			cons.rz_cons_get_size(graph.cons, &rows)
			distance = rows / 2
		}
		move_node(view, direction, distance * FAST_NODE_FACTOR if is_fast else distance)
	case key == 'H' && raw_key == ESCAPE:
		// Home
		graph.update_seek_on = find_next_node(graph, nil, .Forwards)
	case:
		move_canvas(view, direction, speed * FAST_CANVAS_FACTOR if is_fast else speed)
	}
	return true
}

// The keys which select another node or address. Returns false for all others.
@(private = "file")
handle_selection :: proc "contextless" (view: ^Graph_View, key, raw_key: c.int) -> bool {
	graph, core := view.graph, view.core
	switch key {
	case TAB:
		select_next_node(graph, .Forwards)
		view.scroll = 0
	case 'Z':
		if raw_key == ESCAPE {
			select_next_node(graph, .Backwards)
		}
	case 't', 'f', 'i', 'I':
		switch key {
		case 't':
			follow_edge(graph, 0)
		case 'f':
			follow_edge(graph, 1)
		case 'i':
			select_neighbor(graph, .In)
		case 'I':
			select_neighbor(graph, .Out)
		}
		if is_option_set(core, "graph.few") {
			graph.need_reload_nodes = true
		}
	case 'o':
		follow_shortcut(graph, core)
	case 'g':
		ask_offset(core)
	case 'n':
		rz_core_seek_next(core, config.rz_config_get(core.config, "scr.nkey"), true)
	case 'N':
		rz_core_seek_prev(core, config.rz_config_get(core.config, "scr.nkey"), true)
	case '^':
		if function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0); function != nil {
			rz_core_seek(core, function.addr, false)
		}
		center_node(graph)
	case '.':
		view.scroll = 0
		center_node(graph)
	case '\\':
		show_next_hit(core, graph, graph.cons.highlight)
	case 'F':
		if raw_key == ESCAPE {
			// End
			graph.update_seek_on = find_next_node(graph, nil, .Backwards)
		} else {
			rz_core_visual_trackflags(core)
		}
	case:
		return false
	}
	return true
}

// The keys which change how the graph is drawn. Returns false for all others.
@(private = "file")
handle_appearance :: proc "contextless" (view: ^Graph_View, key: c.int) -> bool {
	graph, core := view.graph, view.core
	switch key {
	case '-', '+':
		set_zoom(graph, graph.zoom + (ZOOM_STEP if key == '+' else -ZOOM_STEP))
		graph.force_update_seek = 1
	case '0':
		set_zoom(graph, ZOOM_DEFAULT)
		center_node(graph)
	case '|':
		rotate_layout(view)
	case 'e':
		graph.edgemode = rotate_option(core, "graph.edges", 2)
		graph.need_update_dim = 1
		update_block_bodies(graph, core, view.function)
	case 'E':
		rotate_line_mode(view)
	case '#':
		set_mode(graph, AGRAPH_MODE_NORMAL if graph.mode == AGRAPH_MODE_COMMENTS else AGRAPH_MODE_COMMENTS)
		view.scroll = 0
	case 'p':
		set_mode(graph, (graph.mode + 1) % AGRAPH_MODE_MAX)
	case 'C':
		rotate_option(core, "scr.color", 2)
	case 'R':
		if is_option_set(core, "scr.randpal") {
			cons.rz_cons_pal_random(graph.cons)
		} else {
			rz_core_theme_nextpal(core, .Next)
		}
		if view.function != nil {
			graph.edgemode = c.int(config.rz_config_get_i(core.config, "graph.edges"))
			update_block_bodies(graph, core, view.function)
		}
	case 'r':
		if view.function != nil {
			graph.layout = c.int(config.rz_config_get_i(core.config, "graph.layout"))
			graph.need_reload_nodes = true
		}
		rz_core_visual_toggle_hints(core)
	case 'D':
		graph.is_dis = !graph.is_dis
	case 'z':
		toggle_folding(view)
	case ',':
		config.rz_config_toggle(core.config, "graph.few")
		set_mode(graph, graph.mode)
	case '"':
		config.rz_config_toggle(core.config, "graph.refs")
	case 'c':
		view.has_cursor = !view.has_cursor
	case 'm':
		rotate_mouse_mode(view, 1)
	case 'M':
		rotate_mouse_mode(view, -1)
	case 'w':
		if graph.movspeed == DEFAULT_SPEED {
			graph.movspeed = c.int(config.rz_config_get_i(core.config, "graph.scroll"))
		} else {
			graph.movspeed = DEFAULT_SPEED
		}
	case:
		return false
	}
	return true
}

// The keys which open another view or ask for input. Returns false for all others.
@(private = "file")
handle_tool :: proc "contextless" (view: ^Graph_View, key: c.int) -> bool {
	graph, core := view.graph, view.core
	switch key {
	case '=':
		ask_prompt_command(core)
	case 'b':
		rz_core_visual_browse(core, "")
	case '>':
		show_function_callgraph(core)
	case 'G':
		rz_core_cmd0(core, "dtgi")
	case '?':
		cons.rz_cons_clear00(graph.cons)
		cons.rz_cons_strcat(graph.cons, HELP)
		cons.rz_cons_less(graph.cons)
		cons.rz_cons_any_key(graph.cons, nil)
	case '$':
		rz_core_reg_set_by_role_or_name(core, "PC", address_of_cursor(core))
		rz_core_seek_to_register(core, "PC", false)
		graph.need_reload_nodes = true
	case '!':
		rz_core_visual_panels_root(core, (^Visual)(core.visual).panels_root)
	case 'd':
		show_cursor(core)
		rz_core_visual_define(core, "", 0)
		if view.is_of_function {
			forget_deleted_function(view)
		}
		update_block_bodies(graph, core, view.function)
		hide_cursor(core)
	case 'v':
		rz_core_visual_analysis(core, nil)
	case '/':
		show_cursor(core)
		rz_core_prompt_highlight(core)
		hide_cursor(core)
	case ':':
		run_prompt(core)
	case '_':
		rz_core_visual_hudstuff(core)
	case cons.KEY_F1 ..= cons.KEY_F12:
		handle_function_key(view, key)
	case:
		return false
	}
	return true
}

// The keys which have an effect only if a function is shown
@(private = "file")
handle_function_view :: proc "contextless" (view: ^Graph_View, key: c.int) {
	graph, core := view.graph, view.core
	switch key {
	case '<':
		show_program_callgraph(core)
	case 'V':
		toggle_callgraph(graph)
	case 's':
		if !run_key_command(core, "key.s") {
			step(view, .Into)
		}
		view.scroll = 0
		center_node(graph)
	case 'S':
		step(view, .Over)
	case 'x', 'X':
		show_references(core, key == 'x')
	case 'P':
		set_mode(graph, (graph.mode + AGRAPH_MODE_MAX - 1) % AGRAPH_MODE_MAX)
	case 'O':
		rotate_display_mode(view)
	case 'u':
		if !rz_core_seek_undo(core) {
			report_error("core: cannot undo\n")
		}
		if is_option_set(core, "graph.few") {
			graph.need_reload_nodes = true
		}
	case 'U':
		if !rz_core_seek_redo(core) {
			report_error("core: cannot redo\n")
		}
	case '\'':
		config.rz_config_toggle(core.config, "graph.comments")
		graph.need_reload_nodes = true
	case ';':
		ask_comment(core, graph)
	case '(':
		reverse_branch(core, graph)
	case ')':
		rotate_emulation(core)
		graph.need_reload_nodes = true
	}
}

@(private = "file")
handle_key :: proc "contextless" (view: ^Graph_View, key, raw_key, speed: c.int) -> Key_Result {
	graph := view.graph
	switch key {
	case ENTER:
		return .Select
	case END_OF_INPUT, ' ', 'q', 'Q':
		if !graph.is_callgraph {
			return .Leave
		}
		toggle_callgraph(graph)
		return .Continue
	case ESCAPE:
		if cons.rz_cons_readchar(graph.cons) == '[' && cons.rz_cons_readchar(graph.cons) == 'Z' {
			select_next_node(graph, .Backwards)
		}
		return .Continue
	}
	is_handled :=
		handle_movement(view, key, raw_key, speed) ||
		handle_selection(view, key, raw_key) ||
		handle_appearance(view, key) ||
		handle_tool(view, key)
	if !is_handled && view.function != nil {
		handle_function_view(view, key)
	}
	return .Continue
}

// Returns the key for the direction in which the wheel moves the graph.
@(private = "file")
translate_wheel :: proc "contextless" (mode: Mouse_Mode, key: c.int) -> c.int {
	if key != 'j' && key != 'k' {
		return key
	}
	is_up := key == 'k'
	switch mode {
	case .Canvas_Y:
	case .Canvas_X:
		return 'h' if is_up else 'l'
	case .Node_Y:
		return 'J' if is_up else 'K'
	case .Node_X:
		return 'L' if is_up else 'H'
	}
	return key
}

// Shows the graph until the user leaves it. Returns false if it cannot be drawn any more.
@(private = "file")
run_view :: proc "contextless" (view: ^Graph_View) -> (is_selected: bool, ok: bool) {
	graph, core := view.graph, view.core
	for {
		refresh_view(view) or_return
		hide_cursor(core)
		raw_key := cons.rz_cons_readchar(graph.cons)
		key := cons.rz_cons_arrow_to_hjkl(graph.cons, raw_key)
		speed := graph.movspeed
		if core.cons.mouse_event != .None {
			key = translate_wheel(view.mouse_mode, key)
			speed = c.int(config.rz_config_get_i(core.config, "scr.wheel.speed"))
		}
		switch handle_key(view, key, raw_key, speed) {
		case .Continue:
		case .Leave:
			return false, true
		case .Select:
			return true, true
		}
	}
}

@(private = "file")
create_canvas_of_screen :: proc "contextless" (core: ^Core) -> ^cons.Canvas {
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	canvas := cons.rz_cons_canvas_new(columns, rows, core.cons)
	if canvas == nil {
		canvas = cons.rz_cons_canvas_new(80, 25, core.cons)
	}
	if canvas == nil {
		report_error(
			"core: cannot create RzCons.canvas context. Invalid screen size? See scr.columns + scr.rows\n",
		)
		return nil
	}
	canvas.linemode = c.int(config.rz_config_get_i(core.config, "graph.linemode"))
	canvas.color = c.int(config.rz_config_get_i(core.config, "scr.color"))
	return canvas
}

@(private = "file")
set_graph_options :: proc "contextless" (core: ^Core, graph: ^Ascii_Graph, is_interactive: bool) {
	graph.movspeed = c.int(config.rz_config_get_i(core.config, "graph.scroll"))
	graph.show_node_titles = c.bool(is_option_set(core, "graph.ntitles"))
	graph.show_node_body = config.rz_config_get_b(core.config, "graph.body")
	graph.edgemode = c.int(config.rz_config_get_i(core.config, "graph.edges"))
	graph.hints = c.bool(is_option_set(core, "graph.hints"))
	graph.on_curnode_change = seek_to_node
	graph.on_curnode_change_data = core
	graph.is_interactive = c.bool(is_interactive)
}

// The state which the view changes, and which another view needs again when this one is left
@(private = "file")
Saved_State :: struct {
	is_asmqjmps_letter: c.bool,
	vmode:              c.bool,
	has_comments:       c.bool,
	event_resize:       cons.Event_Callback,
	event_data:         rawptr,
	options:            ^config.Hold,
}

@(private = "file")
save_state :: proc "contextless" (core: ^Core) -> (state: Saved_State) {
	state = {
		is_asmqjmps_letter = core.is_asmqjmps_letter,
		vmode              = core.vmode,
		has_comments       = c.bool(is_option_set(core, "asm.comments")),
		event_resize       = core.cons.event_resize,
		event_data         = core.cons.event_data,
		options            = config.rz_config_hold_new(core.config),
	}
	config.rz_config_hold_var(
		state.options,
		cstring("asm.pseudo"),
		cstring("asm.esil"),
		cstring("asm.cmt.right"),
		cstring(nil),
	)
	return
}

@(private = "file")
restore_state :: proc "contextless" (core: ^Core, state: Saved_State) {
	config.rz_config_set_b(core.config, "asm.comments", state.has_comments)
	// The callback never sees the data of the other one.
	core.cons.event_resize = nil
	core.cons.event_data = state.event_data
	core.cons.event_resize = state.event_resize
	core.vmode = state.vmode
	core.is_asmqjmps_letter = state.is_asmqjmps_letter
	core.keep_asmqjmps = false
	config.rz_config_hold_restore_and_free(state.options)
}

@(private = "file")
show_graph :: proc "contextless" (view: ^Graph_View) -> (is_selected: bool, ok: bool) {
	core := view.core
	core.cons.event_resize = nil
	ok = refresh_view(view)
	if !ok || !view.is_interactive {
		cons.rz_cons_newline(view.graph.cons)
		return false, ok
	}
	core.cons.event_resize = request_refresh
	return run_view(view)
}

// Shows the graph, or the one of the function if there is no graph. Without a function it is the one at
// the current address, and that of another function is shown after a seek to it. If is_interactive is 0,
// the graph is only printed. Returns -1 if the user has selected a node, 1 if the graph was shown and
// otherwise 0.
@(export)
rz_core_visual_graph :: proc "c" (
	core: ^Core,
	graph: ^Ascii_Graph,
	function: ^arch.Analysis_Function,
	is_interactive: c.int,
) -> c.int {
	if is_interactive != 0 && !cons.rz_cons_is_interactive(core.cons) {
		report_error("core: interactive graph mode requires scr.interactive=true.\n")
		return 0
	}
	view := Graph_View {
		graph          = graph,
		core           = core,
		is_interactive = is_interactive == 1,
		is_following   = function == nil,
	}
	canvas := create_canvas_of_screen(core)
	if canvas == nil {
		return 0
	}
	own_canvas: ^cons.Canvas
	if graph != nil {
		own_canvas = graph.can
		graph.can = canvas
	} else {
		view.is_of_function = true
		view.function = function
		if function == nil {
			view.function = arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
		}
		if view.function == nil {
			cons.rz_cons_canvas_free(canvas)
			return 0
		}
		reanalyze_modified_function(core, view.function)
		view.graph = rz_agraph_new(canvas, core.cons)
		if view.graph == nil {
			cons.rz_cons_canvas_free(canvas)
			return 0
		}
		view.graph.layout = c.int(config.rz_config_get_i(core.config, "graph.layout"))
		view.graph.dummy = c.bool(is_option_set(core, "graph.dummy"))
	}

	state := save_state(core)
	set_graph_options(core, view.graph, is_interactive != 0)
	config.rz_config_set_b(core.config, "asm.comments", c.bool(is_option_set(core, "graph.comments")))
	core.is_asmqjmps_letter = true
	core.vmode = true
	is_selected, ok := show_graph(&view)
	restore_state(core, state)

	clear_hits(view.graph)
	if graph == nil {
		rz_agraph_free(view.graph)
	} else {
		cons.rz_cons_canvas_free(graph.can)
		graph.can = own_canvas
	}
	return -1 if is_selected else c.int(ok)
}
