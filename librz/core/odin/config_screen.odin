// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables scr.*, graph.*, hud.* and tcp.*.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors RzCoreVisualMode.
Visual_Mode :: enum c.uint {
	Hexdump     = 0,
	Disassembly = 1,
	Debug       = 2,
	Overview    = 3,
	Strings     = 4,
}

// The first members of RzCoreVisual.
Visual :: struct {
	// Of RzCoreVisualTab
	tabs:       ^util.List,
	tab:        c.int,
	print_mode: Visual_Mode,
}

#assert(offset_of(Visual, print_mode) == 12)

@(rodata, private)
GRAPH_SETTINGS := [?]Setting {
	{kind = .Boolean, name = "tcp.islocal", value = "false", description = "Bind a loopback for tcp command server"},
	{
		kind = .Boolean,
		name = "graph.aeab",
		value = "false",
		description = "Show aeab info on each basic block instead of disasm",
	},
	{kind = .Boolean, name = "graph.trace", value = "false", description = "Fold all non-traced basic blocks"},
	{
		kind = .Boolean,
		name = "graph.dummy",
		value = "true",
		description = "Create dummy nodes in the graph for better layout (20% slower)",
	},
	{kind = .Boolean, name = "graph.few", value = "false", description = "Show few basic blocks in the graph"},
	{kind = .Boolean, name = "graph.comments", value = "true", description = "Show disasm comments in graph"},
	{kind = .Boolean, name = "graph.cmtright", value = "false", description = "Show comments at right"},
	{
		name = "graph.gv.format",
		value = "gif",
		set = set_graph_gv_format,
		description = "Graph image extension when using 'w' format (png, jpg, pdf, ps, svg, json)",
	},
	{
		kind = .Boolean,
		name = "graph.refs",
		value = "false",
		description = "Graph references in callgraphs (.agc*;aggi)",
	},
	{
		kind = .Boolean,
		name = "graph.json.usenames",
		value = "true",
		description = "Use names instead of addresses in Global Call Graph (agCj)",
	},
	{kind = .Integer, name = "graph.edges", number = 2, description = "0=no edges, 1=simple edges, 2=avoid collisions"},
	{kind = .Integer, name = "graph.layout", description = "Graph layout (0=vertical, 1=horizontal)"},
	{kind = .Integer, name = "graph.linemode", number = 1, description = "Graph edges (0=diagonal, 1=square)"},
	{name = "graph.font", value = "Courier", description = "Font for dot graphs"},
	{kind = .Boolean, name = "graph.bytes", value = "false", description = "Show opcode bytes in graphs"},
	{kind = .Integer, name = "graph.from", number = -1, description = "Lower bound address when drawing global graphs"},
	{kind = .Integer, name = "graph.to", number = -1, description = "Upper bound address when drawing global graphs"},
	{kind = .Integer, name = "graph.scroll", number = 5, description = "Scroll speed in ascii-art graph"},
	{
		kind = .Boolean,
		name = "graph.invscroll",
		value = "false",
		description = "Invert scroll direction in ascii-art graph",
	},
	{name = "graph.title", value = "", description = "Title of the graph"},
	{kind = .Boolean, name = "graph.body", value = "true", description = "Show body of the nodes in the graph"},
	{kind = .Boolean, name = "graph.ntitles", value = "true", description = "Display title of node"},
	{name = "graph.gv.node", value = "", description = "Graphviz node style. (color=gray, style=filled shape=box)"},
	{name = "graph.gv.edge", value = "", description = "Graphviz edge style. (arrowhead=\"vee\")"},
	{name = "graph.gv.spline", value = "", description = "Graphviz spline style. (splines=\"ortho\")"},
	{name = "graph.gv.graph", value = "", description = "Graphviz global style attributes. (bgcolor=white)"},
	{name = "graph.gv.current", value = "false", description = "Highlight the current node in graphviz graph."},
	{kind = .Boolean, name = "graph.nodejmps", value = "true", description = "Enables shortcuts for every node."},
	{
		kind = .Boolean,
		name = "graph.hints",
		value = "true",
		description = "Show true (t) and false (f) hints for conditional edges in graph",
	},
	{
		name = "graph.dotted",
		value = "false",
		set = set_graph_dotted,
		description = "Dotted lines for conditional jumps in graph",
	},
	{name = "hud.path", value = "", description = "Set a custom path for the HUD file"},
}

@(rodata, private = "file")
SCREEN_SETTINGS := [?]Setting {
	{
		name = "scr.fgets",
		value = "false",
		set = set_scr_fgets,
		description = "Use fgets() instead of dietline for prompt input",
	},
	{
		name = "scr.echo",
		value = "false",
		set = set_scr_echo,
		description = "Show rcons output in realtime to stderr and buffer",
	},
	{
		kind = .Integer,
		name = "scr.linesleep",
		set = set_scr_linesleep,
		description = "Flush sleeping some ms in every line",
	},
	{
		kind = .Integer,
		name = "scr.maxtab",
		number = 4096,
		set = set_scr_maxtab,
		description = "Change max number of auto completion suggestions",
	},
	{
		kind = .Integer,
		name = "scr.pagesize",
		number = 1,
		set = set_scr_pagesize,
		description = "Flush in pages when scr.linesleep is != 0",
	},
	{
		name = "scr.flush",
		value = "false",
		set = set_scr_flush,
		description = "Force flush to console in realtime (breaks scripting)",
	},
	{
		kind = .Boolean,
		name = "scr.slow",
		value = "true",
		description = "Do slow stuff on visual mode like RzFlag.get_at(true)",
	},
	{
		name = "scr.prompt.popup",
		value = "false",
		set = set_scr_prompt_popup,
		description = "Show widget dropdown for autocomplete",
	},
	{
		kind = .Boolean,
		name = "scr.responsive",
		value = "false",
		description = "Auto-adjust Visual depending on screen (e.g. unset asm.bytes)",
	},
	{kind = .Integer, name = "scr.wheel.speed", number = 4, description = "Mouse wheel speed"},
	{
		kind = .Boolean,
		name = "scr.wheel.nkey",
		value = "false",
		description = "Use sn/sp and scr.nkey on wheel instead of scroll",
	},
	{
		kind = .Boolean,
		name = "scr.pf.short",
		value = "false",
		description = "Render pf offsets as +<delta> from the format base instead of absolute addresses",
	},
	{
		kind = .Boolean,
		name = "scr.wheel",
		value = "true",
		description = "Mouse wheel in Visual; temporaryly disable/reenable by right click/Enter)",
	},
	{name = "scr.layout", value = "", description = "Name of the selected layout"},
	{
		name = "scr.breakword",
		value = "",
		set = set_scr_breakword,
		description = "Emulate console break (^C) when a word is printed (useful for pD)",
	},
	{
		name = "scr.breaklines",
		value = "false",
		set = set_scr_breaklines,
		description = "Break lines in Visual instead of truncating them",
	},
	{name = "scr.gadgets", value = "true", set = set_scr_gadgets, description = "Run pg in prompt, visual and panels"},
	{
		kind = .Boolean,
		name = "scr.panelborder",
		value = "false",
		description = "Specify panels border active area (0 by default)",
	},
	{kind = .Integer, name = "scr.columns", set = set_scr_columns, description = "Force console column count (width)"},
	{kind = .Boolean, name = "scr.dumpcols", value = "false", description = "Prefer pC commands before p ones"},
	{kind = .Integer, name = "scr.rows", set = set_scr_rows, description = "Force console row count (height)"},
	{kind = .Integer, name = "scr.fix.rows", set = set_scr_fix_rows, description = "Workaround for Linux TTY"},
	{
		kind = .Integer,
		name = "scr.fix.columns",
		set = set_scr_fix_columns,
		description = "Workaround for Prompt iOS SSH client",
	},
	{name = "scr.highlight", value = "", set = set_scr_highlight, description = "Highlight that word at RzCons level"},
	{name = "scr.interactive", value = "true", set = set_scr_interactive, description = "Start in interactive mode"},
	{
		name = "scr.bgfill",
		value = "false",
		set = set_scr_bgfill,
		description = "Fill background for ascii art when possible",
	},
	{
		kind = .Integer,
		name = "scr.feedback",
		number = 1,
		description = "Set visual feedback level (1=arrow on jump, 2=every key (useful for videos))",
	},
	{name = "scr.html", value = "false", set = set_scr_html, description = "Disassembly uses HTML syntax"},
	{
		name = "scr.nkey",
		value = "flag",
		set = set_scr_nkey,
		description = "Select visual seek mode (affects n/N visual commands)",
		options = "fun,hit,flag",
	},
	{
		name = "scr.pager",
		value = "",
		set = set_scr_pager,
		description = "System program (or '..') to use when output exceeds screen boundaries",
	},
	{
		kind = .Integer,
		name = "scr.scrollbar",
		description = "Show flagzone (fz) scrollbar in visual mode (0=no,1=right,2=top,3=bottom)",
	},
	{
		kind = .Boolean,
		name = "scr.randpal",
		value = "false",
		description = "Random color palete or just get the next one from 'eco'",
	},
	{
		name = "scr.highlight.grep",
		value = "false",
		set = set_scr_highlight_grep,
		description = "Highlight (INVERT) the grepped words",
	},
	{
		kind = .Boolean,
		name = "scr.prompt.file",
		value = "false",
		description = "Show user prompt file (used by rizin -q)",
	},
	{kind = .Boolean, name = "scr.prompt.flag", value = "false", description = "Show flag name in the prompt"},
	{
		kind = .Boolean,
		name = "scr.prompt.flag.only",
		value = "false",
		description = "Show the flag name only in the prompt",
	},
	{kind = .Boolean, name = "scr.prompt.sect", value = "false", description = "Show section name in the prompt"},
	{name = "scr.hist.block", value = "true", set = set_scr_hist_block, description = "Use blocks for histogram"},
	{kind = .Boolean, name = "scr.hist.ruler", value = "true", description = "Show histogram ruler"},
	{
		kind = .Boolean,
		name = "scr.hist.minimap",
		value = "true",
		description = "Show top minimap on visual histogram (p==v); auto-hides when data fits the screen",
	},
	{
		kind = .Integer,
		name = "scr.hist.width",
		description = "Default width (in screen columns) of the horizontal histogram. 0 = auto-clamp to terminal width",
	},
	{
		kind = .Integer,
		name = "scr.hist.height",
		description = "Default height (in screen rows) of the horizontal histogram. 0 = auto-clamp to terminal height",
	},
	{name = "scr.prompt", value = "true", set = set_scr_prompt, description = "Show user prompt (used by rizin -q)"},
	{name = "scr.tee", value = "", set = set_scr_tee, description = "Pipe output to file of this name"},
	{name = "scr.seek", value = "", description = "Seek to the specified address on startup"},
}

@(rodata, private = "file")
COLOR_SETTINGS := [?]Setting {
	{
		name = "scr.color.grep",
		value = "false",
		set = set_scr_color_grep,
		description = "Enable colors when using ~grep",
	},
	{kind = .Boolean, name = "scr.color.pipe", value = "false", description = "Enable colors when using pipes"},
	{
		kind = .Boolean,
		name = "scr.color.ops",
		value = "true",
		description = "Colorize numbers and registers in opcodes",
	},
	{
		kind = .Boolean,
		name = "scr.color.args",
		value = "true",
		description = "Colorize arguments and variables of functions",
	},
	{
		kind = .Boolean,
		name = "scr.color.bytes",
		value = "true",
		description = "Colorize bytes that represent the opcodes of the instruction",
	},
	{name = "scr.null", value = "false", set = set_scr_null, description = "Show no output"},
	{
		name = "scr.utf8",
		compute = utf8_support,
		set = set_scr_utf8,
		description = "Show UTF-8 characters instead of ANSI",
	},
	{
		name = "scr.utf8.curvy",
		value = "false",
		set = set_scr_utf8_curvy,
		description = "Show curved UTF-8 corners (requires scr.utf8)",
	},
	{kind = .Boolean, name = "scr.histsave", value = "true", description = "Always save history on exit"},
	{
		name = "scr.strconv",
		value = "asciiesc",
		set = set_scr_strconv,
		description = "Convert string before display. asciiesc = Escape non-printable ASCII characters. asciidot = Replace non-printable ASCII characters with '.'.",
		options = "asciiesc,asciidot",
	},
	{kind = .Boolean, name = "scr.confirmquit", value = "false", description = "Confirm on quit"},
	{
		kind = .Integer,
		name = "scr.visual.mode",
		number = i64(Visual_Mode.Hexdump),
		set = set_scr_visual_mode,
		description = "Visual mode (0: hexdump, 1: disassembly, 2: debug, 3: color blocks, 4: strings)",
	},
}

@(private)
add_screen_settings :: proc "contextless" (core: ^Core) -> bool {
	add_settings(core, SCREEN_SETTINGS[:]) or_return
	config.rz_config_add_bind(
		core.config,
		"scr.color",
		"Enable colors (0: none, 1: ansi, 2: 256 colors, 3: truecolor)",
		u32(config.Type.Integer),
		get_scr_color,
		set_scr_color,
		nil,
		core,
	) or_return
	mode := cons.Color_Mode.Mode_16 if .Color in core.print.flags else .Disabled
	config.rz_config_set_i(core.config, "scr.color", util.rz_sys_getenv_as_unsigned("RZ_COLOR", u64(mode)))
	return add_settings(core, COLOR_SETTINGS[:])
}

@(private = "file")
utf8_support :: proc "contextless" (core: ^Core) -> cstring {
	return util.rz_str_dup(util.rz_str_bool(c.int(cons.rz_cons_is_utf8())))
}

@(private = "file")
get_scr_color :: proc "c" (user, value: rawptr) -> c.bool {
	(^u64)(value)^ = u64((^Core)(user).cons.current.color_mode)
	return true
}

@(private = "file")
set_scr_color :: proc "c" (user, value: rawptr) -> c.bool {
	core := (^Core)(user)
	mode := min((^u64)(value)^, u64(max(cons.Color_Mode)))
	if mode > 0 {
		core.print.flags += {.Color}
	} else {
		core.print.flags -= {.Color}
	}
	core.cons.current.color_mode = c.int(mode)
	cons.rz_cons_pal_update_event(core.cons)
	return true
}

@(private)
set_scr_fgets :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.cons.user_fgets = nil if node_boolean(data) else rz_core_fgets
	core.cons.user_fgets_user = core
	return true
}

@(private)
set_scr_pager :: proc "c" (user, data: rawptr) -> c.bool {
	if node_text(data) == "?" {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"usage: scr.pager must be '..' for internal less, or the path to a program in $PATH\n",
		)
		return false
	}
	replace_text(&(^Core)(user).cons.pager, node_text(data))
	return true
}

@(private)
set_scr_breakword :: proc "c" (user, data: rawptr) -> c.bool {
	cons.rz_cons_breakword((^Core)(user).cons, text_or_nil(node_text(data)))
	return true
}

@(private)
set_scr_columns :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.cons.force_columns = libc.atoi(node_text(data))
	core.dbg.regcols = core.cons.force_columns / 20
	cons.rz_cons_get_size(core.cons, nil)
	return true
}

@(private)
set_scr_fix_rows :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.fix_rows = node_integer(data)
	return true
}

@(private)
set_scr_fix_columns :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.fix_columns = libc.atoi(node_text(data))
	return true
}

@(private)
set_scr_highlight :: proc "c" (user, data: rawptr) -> c.bool {
	cons.rz_cons_highlight((^Core)(user).cons, node_text(data))
	return true
}

@(private)
set_scr_html :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.is_html = node_boolean(data)
	return true
}

@(private)
set_scr_nkey :: proc "c" (user, data: rawptr) -> c.bool {
	if node_text(data) == "help" {
		print_options((^Core)(user).cons, (^config.Node)(data))
		return false
	}
	return c.bool(!asks_for_options(user, data))
}

@(private)
set_scr_prompt :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	core.print.scr_prompt = node_boolean(data)
	core.cons.line.echo = node_integer(data)
	return true
}

@(private)
set_scr_tee :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.teefile = node_text(data)
	return true
}

@(private)
set_scr_color_grep :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.grep_color = node_boolean(data)
	return true
}

@(private)
set_scr_utf8 :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	arch.rz_asm_set_utf8(core.rasm, node_boolean(data))
	cons.rz_cons_set_utf8(core.cons, node_boolean(data))
	return true
}

@(private)
set_scr_strconv :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if node_text(data) == "?" {
		cons.rz_cons_printf(
			core.cons,
			"Valid values for scr.strconv:\n" +
			"  asciiesc  convert to ascii with non-ascii chars escaped\n" +
			"  asciidot  convert to ascii with non-ascii chars turned into a dot (except control chars stated below)\n" +
			"\n" +
			"Ascii chars are in the range 0x20-0x7e. Always escaped control chars are alert (\\a),\n" +
			"backspace (\\b), formfeed (\\f), newline (\\n), carriage return (\\r), horizontal tab (\\t)\n" +
			"and vertical tab (\\v). Also, double quotes (\\\") are always escaped, but backslashes (\\\\)\n" +
			"are only escaped if str.escbslash = true.\n",
		)
		return false
	}
	util.free(core.print.strconv_mode)
	core.print.strconv_mode = ([^]u8)(util.rz_str_dup(node_text(data)))
	return true
}

@(private)
set_scr_visual_mode :: proc "c" (user, data: rawptr) -> c.bool {
	node := (^config.Node)(data)
	if node.i_value > u64(max(Visual_Mode)) {
		node.i_value = u64(Visual_Mode.Hexdump)
	}
	(^Visual)((^Core)(user).visual).print_mode = Visual_Mode(node.i_value)
	return true
}

@(private)
set_graph_gv_format :: proc "c" (user, data: rawptr) -> c.bool {
	if node_text(data) == "?" {
		cons.rz_cons_printf((^Core)(user).cons, "png\njpg\npdf\nps\nsvg\njson\n")
		return false
	}
	return true
}

@(private)
set_graph_dotted :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.dotted_lines = node_boolean(data)
	return true
}

@(private)
set_scr_echo :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.echo = node_integer(data)
	return true
}

@(private)
set_scr_linesleep :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.linesleep = node_integer(data)
	return true
}

@(private)
set_scr_maxtab :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.line.completion.args_limit = c.size_t((^config.Node)(data).i_value)
	return true
}

@(private)
set_scr_pagesize :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.pagesize = node_integer(data)
	return true
}

@(private)
set_scr_flush :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.flush = node_boolean(data)
	return true
}

@(private)
set_scr_prompt_popup :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.show_autocomplete_widget = node_boolean(data)
	return true
}

@(private)
set_scr_breaklines :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.break_lines = node_boolean(data)
	return true
}

@(private)
set_scr_gadgets :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).scr_gadgets = node_boolean(data)
	return true
}

@(private)
set_scr_rows :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.force_rows = node_integer(data)
	return true
}

@(private)
set_scr_interactive :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.current.is_interactive = node_boolean(data)
	return true
}

@(private)
set_scr_bgfill :: proc "c" (user, data: rawptr) -> c.bool {
	return set_print_flag(user, data, .Background_Fill)
}

@(private)
set_scr_highlight_grep :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.grep_highlight = node_boolean(data)
	return true
}

@(private)
set_scr_hist_block :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).print.histblock = node_boolean(data)
	return true
}

@(private)
set_scr_null :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.null = node_integer(data)
	return true
}

@(private)
set_scr_utf8_curvy :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).cons.use_utf8_curvy = node_boolean(data)
	return true
}
