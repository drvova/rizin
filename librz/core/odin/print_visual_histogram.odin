// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The visual mode of the histograms, in which the keys select a block and change the zoom.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// tui/visual.c. The help consists of keys, arguments and descriptions and ends with nil.
	rz_core_visual_append_help :: proc(core: ^Core, output: ^util.String_Buffer, title: cstring, help: [^]cstring) ---
	rz_core_visual_prompt_input :: proc(core: ^Core) ---
}

// The number of bytes which are shown at the selected block
@(private = "file")
PREVIEW_SIZE :: 32

@(private = "file", rodata)
HELP := [?]cstring {
	"?", "", "show this help",
	"hl", "", "move cursor left / right one bar",
	"+/-", "", "zoom in / out",
	"PgUp/PgDn", "", "jump left/right by 1/10 of the histogram width",
	":cmd", "", "run a rizin command",
	"q", "", "back to Visual mode (or Q / Space)",
}

@(private = "file")
show_cursor :: proc "contextless" (core: ^Core, is_shown: bool) {
	if is_shown {
		cons.rz_cons_enable_mouse(core.cons, false)
	} else if config.rz_config_get_i(core.config, "scr.wheel") != 0 {
		cons.rz_cons_enable_mouse(core.cons, true)
	}
	cons.rz_cons_show_cursor(core.cons, 1 if is_shown else 0)
}

// A command of the prompt can change the configuration.
@(private = "file")
update_options :: proc "contextless" (core: ^Core, options: ^cons.Histogram_Options) {
	options.unicode = config.rz_config_get_b(core.config, "scr.utf8")
	options.thinline = !config.rz_config_get_b(core.config, "scr.hist.block")
	options.minimap = config.rz_config_get_b(core.config, "scr.hist.minimap")
	options.offset = config.rz_config_get_b(core.config, "hex.offset")
	options.color = config.rz_config_get_i(core.config, "scr.color") != 0
}

@(private = "file")
create_histogram :: proc "contextless" (
	core: ^Core,
	options: cons.Histogram_Options,
	range: Block_Range,
) -> ^cons.Histogram_Interactive {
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
	owned_options := cons.rz_histogram_options_new()
	if owned_options == nil {
		cons.rz_cons_canvas_free(canvas)
		return nil
	}
	owned_options^ = options
	owned_options.ruler = true
	owned_options.offpos = range.start
	owned_options.pal = &core.cons.current.pal
	histogram := cons.rz_histogram_interactive_new(canvas, owned_options)
	if histogram == nil {
		cons.rz_cons_canvas_free(canvas)
		cons.rz_histogram_options_free(owned_options)
		return nil
	}
	histogram.size = c.int(range.count)
	histogram.blocksize = u64(range.size)
	return histogram
}

@(private = "file")
draw_histogram :: proc "contextless" (
	core: ^Core,
	histogram: ^cons.Histogram_Interactive,
	data: [^]u8,
	range: Block_Range,
) -> bool {
	update_options(core, histogram.opts)
	histogram.can.color = c.int(config.rz_config_get_i(core.config, "scr.color"))
	show_cursor(core, false)
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	if cons.rz_cons_canvas_resize(histogram.can, columns, rows) == 0 {
		return false
	}
	histogram.w = columns
	histogram.h = rows
	// Bytes which are not read are shown as 0
	preview: [PREVIEW_SIZE]u8
	selected := range.start + u64(int(histogram.barnumber) * range.size)
	io.rz_io_read_at_mapped(core.io, selected, raw_data(preview[:]), len(preview))
	histogram.cursor_bytes = raw_data(preview[:])
	histogram.cursor_bytes_len = len(preview)
	text := cons.rz_histogram_interactive_horizontal(histogram, data)
	histogram.cursor_bytes = nil
	histogram.cursor_bytes_len = 0
	if text == nil {
		return false
	}
	defer util.rz_strbuf_free(text)
	cons.rz_cons_canvas_write(histogram.can, cstring(util.rz_strbuf_get(text)))
	cons.rz_cons_canvas_print_region(core.cons, histogram.can)
	cons.rz_cons_newline(core.cons)
	cons.rz_cons_visual_flush(core.cons)
	return true
}

@(private = "file")
show_help :: proc "contextless" (core: ^Core) {
	cons.rz_cons_clear00(core.cons)
	text := util.rz_strbuf_new(nil)
	if text == nil {
		return
	}
	defer util.rz_strbuf_free(text)
	help: [len(HELP) + 1]cstring
	copy(help[:], HELP[:])
	rz_core_visual_append_help(core, text, "Visual histogram keybindings", raw_data(help[:]))
	cons.rz_cons_less_str(core.cons, cstring(util.rz_strbuf_get(text)), "?")
}

@(private = "file")
select_block :: proc "contextless" (histogram: ^cons.Histogram_Interactive, distance: int) {
	count := int(histogram.size)
	histogram.barnumber = c.int((int(histogram.barnumber) + distance + count) % count)
}

// Returns whether the mode goes on.
@(private = "file")
handle_key :: proc "contextless" (core: ^Core, histogram: ^cons.Histogram_Interactive, key: c.int) -> bool {
	switch key {
	case '?':
		show_help(core)
	case ':':
		rz_core_visual_prompt_input(core)
	case 'h':
		select_block(histogram, -1)
	case 'l':
		select_block(histogram, 1)
	case 'J':
		select_block(histogram, int(histogram.size) / 10)
	case 'K':
		select_block(histogram, -int(histogram.size) / 10)
	case '+':
		cons.rz_histogram_interactive_zoom_in(histogram)
	case '-':
		cons.rz_histogram_interactive_zoom_out(histogram)
	case 'q', 'Q', ' ':
		return false
	}
	return true
}

// Shows the chart until a key ends the mode. The options are those of the values, all others are set.
@(private)
show_visual_histogram :: proc "contextless" (
	core: ^Core,
	options: cons.Histogram_Options,
	data: [^]u8,
	range: Block_Range,
) -> Command_Status {
	if !cons.rz_cons_is_interactive(core.cons) {
		report_error("core: visual mode requires scr.interactive=true.\n")
		return .Error
	}
	hold := config.rz_config_hold_new(core.config)
	if hold == nil {
		return .Error
	}
	defer config.rz_config_hold_restore_and_free(hold)
	config.rz_config_hold_var(
		hold,
		cstring("asm.pseudo"),
		cstring("asm.esil"),
		cstring("asm.cmt.right"),
		cstring(nil),
	)
	histogram := create_histogram(core, options, range)
	if histogram == nil {
		return .Error
	}
	defer cons.rz_histogram_interactive_free(histogram)

	is_running, is_drawn := true, true
	for is_running && !util.rz_interrupt_is_breaked(core.intr) {
		is_drawn = draw_histogram(core, histogram, data, range)
		if !is_drawn {
			break
		}
		key := cons.rz_cons_arrow_to_hjkl(core.cons, cons.rz_cons_readchar(core.cons))
		is_running = handle_key(core, histogram, key)
		cons.rz_cons_clear00(core.cons)
	}
	core.cons.event_resize = nil
	core.cons.event_data = nil
	core.keep_asmqjmps = false
	show_cursor(core, true)
	return status_of(is_drawn)
}
