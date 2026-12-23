// SPDX-FileCopyrightText: 2022 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2026 Ashish <15678ashishk@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import util "rz:util/odin"

@(private = "file")
DEFAULT_ZOOM :: 1

@(private = "file")
DEFAULT_SPEED :: 1

// Used if the terminal reports no size.
@(private = "file")
DEFAULT_WIDTH :: 80

// The minimap can be followed by two rows with the bytes at the cursor.
@(private = "file")
HEX_ROW_SIZE :: 16

@(private = "file")
HEX_MARGIN :: 3

// Two digits for each byte, a space between pairs and one at the end, because a
// canvas can cut the last column.
@(private = "file")
HEX_WIDTH :: HEX_MARGIN + HEX_ROW_SIZE * 2 + HEX_ROW_SIZE / 2

@(private = "file")
HEX_MIN_SCREEN_WIDTH :: 200

@(private = "file")
HEX_MIN_MAP_WIDTH :: 40

@(private = "file")
DENSITY_LEVELS :: 9

@(private = "file", rodata)
DENSITY_ASCII := [DENSITY_LEVELS]string{" ", ".", ":", "-", "=", "+", "*", "#", "@"}

@(private = "file", rodata)
DENSITY_UTF8 := [DENSITY_LEVELS]string {
	" ",
	UTF_BLOCK_LOWER_EIGHTH,
	UTF_BLOCK_LOWER_QUARTER,
	UTF_BLOCK_LOWER_THREE_EIGHTHS,
	UTF_BLOCK_LOWER_HALF,
	UTF_BLOCK_LOWER_FIVE_EIGHTHS,
	UTF_BLOCK_LOWER_THREE_QUARTERS,
	UTF_BLOCK_LOWER_SEVEN_EIGHTHS,
	UTF_BLOCK,
}

// Takes ownership of the canvas and the options.
@(export)
rz_histogram_interactive_new :: proc "c" (canvas: ^Canvas, options: ^Histogram_Options) -> ^Histogram_Interactive {
	histogram := (^Histogram_Interactive)(util.calloc(1, size_of(Histogram_Interactive)))
	if histogram == nil {
		return nil
	}
	histogram.opts = options
	histogram.can = canvas
	histogram.zoom = DEFAULT_ZOOM
	histogram.movspeed = DEFAULT_SPEED
	return histogram
}

@(export)
rz_histogram_interactive_free :: proc "c" (histogram: ^Histogram_Interactive) {
	if histogram == nil {
		return
	}
	rz_cons_canvas_free(histogram.can)
	rz_histogram_options_free(histogram.opts)
	util.free(histogram)
}

@(private = "file")
screen_width :: proc "contextless" (histogram: ^Histogram_Interactive) -> c.int {
	return histogram.w if histogram.w > 0 else DEFAULT_WIDTH
}

@(export)
rz_histogram_interactive_zoom_in :: proc "c" (histogram: ^Histogram_Interactive) {
	width := screen_width(histogram)
	log2_width: c.int
	for u64(1) << uint(log2_width + 1) <= u64(width) {
		log2_width += 1
	}
	if histogram.zoom + 1 <= histogram.size / width + log2_width {
		histogram.zoom += 1
	}
}

@(export)
rz_histogram_interactive_zoom_out :: proc "c" (histogram: ^Histogram_Interactive) {
	histogram.zoom -= 1
	if histogram.zoom == 0 {
		histogram.zoom = DEFAULT_ZOOM
	}
}

// The part of the data which is visible in the chart.
@(private = "file")
View :: struct {
	histogram: ^Histogram_Interactive,
	options:   ^Histogram_Options,
	data:      []u8,
	// The first visible index and the number of visible ones.
	first:     c.int,
	span:      c.int,
	// Number of bars, and the columns of each one. A bar has the average of
	// several values if it takes only one column.
	bars:      u32,
	bar_width: c.int,
}

@(private = "file")
make_view :: proc "contextless" (histogram: ^Histogram_Interactive, data: [^]u8, width: c.int) -> View {
	size := histogram.size
	zoom := histogram.zoom
	view := View {
		histogram = histogram,
		options   = histogram.opts,
		data      = data[:size],
		bar_width = max(zoom - size / width, 1),
	}
	view.bars = u32(width / view.bar_width)
	if view.bar_width > 1 {
		view.span = c.int(view.bars)
		view.first = histogram.barnumber + 1 - view.span / 2
	} else {
		view.span = max(size / zoom if zoom > 0 else size, 1)
		view.first = histogram.barnumber - view.span / 2
	}
	view.first = max(min(view.first, size - view.span), 0)
	view.span = min(view.span, size)
	return view
}

// Returns the first of the columns which show index of count values. A column
// shows the values from column * count / columns to the next column, or one
// value if there are fewer values than columns.
@(private = "file")
index_column :: proc "contextless" (index, count, columns: u64) -> u64 {
	if count >= columns {
		return ((index + 1) * columns - 1) / count
	}
	return (index * columns + count - 1) / count
}

// Append a row of bytes as pairs. Bytes behind the end become spaces.
@(private = "file")
append_hex_row :: proc "contextless" (buffer: ^util.String_Buffer, options: ^Histogram_Options, bytes: []u8) {
	append_spaces(buffer, HEX_MARGIN)
	for i in 0 ..< HEX_ROW_SIZE {
		if i < len(bytes) {
			color := util.rz_print_byte_color_pal((^util.Palette)(options.pal), bytes[i], options.color)
			digits := "0123456789abcdef"
			text := [2]u8{digits[bytes[i] >> 4], digits[bytes[i] & 0xf]}
			if options.color && len(color) > 0 {
				append_colored(buffer, string(color), string(text[:]))
			} else {
				util.print_text(buffer, string(text[:]))
			}
		} else {
			append_spaces(buffer, 2)
		}
		if i % 2 == 1 {
			append_spaces(buffer, 1)
		}
	}
}

// Append a row which marks the visible part and the cursor, and one with the
// average values of all data. Both are followed by the bytes of preview unless
// it is empty.
@(private = "file")
append_minimap :: proc "contextless" (buffer: ^util.String_Buffer, view: ^View, width: u32, indent: c.int, preview: []u8) {
	left, right, middle, marker := "[", "]", "-", "v"
	levels := &DENSITY_ASCII
	if view.options.unicode {
		left, right = RUNE_CORNER_TL_HEAVY, RUNE_CORNER_TR_HEAVY
		middle, marker = RUNE_LINE_HORIZ_HEAVY, UTF_TRIANGLE_DOWN
		levels = &DENSITY_UTF8
	}
	size := u64(len(view.data))
	columns := u64(width)
	// The view may end inside of a column.
	start := index_column(u64(view.first), size, columns)
	end := (u64(view.first + view.span) * columns + size - 1) / size
	end = min(max(end, start + 1), columns)
	cursor := index_column(u64(view.histogram.barnumber), size, columns)
	is_wide := end > start + 1

	append_spaces(buffer, indent)
	for column in 0 ..< columns {
		text := middle
		switch {
		case column == cursor:
			text = marker
		case column < start || column >= end:
			text = " "
		case is_wide && column == start:
			text = left
		case is_wide && column == end - 1:
			text = right
		}
		util.print_text(buffer, text)
	}
	if len(preview) > 0 {
		append_hex_row(buffer, view.options, preview)
	}
	util.print_text(buffer, "\n")

	append_spaces(buffer, indent)
	for column in 0 ..< columns {
		first := column * size / columns
		last := min(max((column + 1) * size / columns, first + 1), size)
		sum: u64
		for value in view.data[first:last] {
			sum += u64(value)
		}
		util.print_text(buffer, levels[sum / (last - first) * (DENSITY_LEVELS - 1) / HISTOGRAM_DATA_MAX])
	}
	if len(preview) > 0 {
		append_hex_row(buffer, view.options, preview[min(HEX_ROW_SIZE, len(preview)):])
	}
	util.print_text(buffer, "\n")
}

// A bar shows value if it stands for data.
@(private = "file")
Bar :: struct {
	value:    u8,
	has_data: bool,
}

@(private = "file")
make_bar :: proc "contextless" (view: ^View, index: u32) -> Bar {
	size := c.int(len(view.data))
	if view.bar_width > 1 {
		position := view.first + c.int(index)
		return {view.data[position], true} if position < size else {}
	}
	scale := u64(u32(view.histogram.zoom) * view.bars)
	first := view.first + c.int(u64(index) * u64(size) / scale)
	last := view.first + c.int((u64(index) + 1) * u64(size) / scale)
	last = max(last, first + 1)
	if cursor := view.histogram.barnumber; first <= cursor && cursor < last {
		return {view.data[cursor], true}
	}
	if first >= size {
		return {}
	}
	last = min(last, size)
	sum: u64
	for value in view.data[first:last] {
		sum += u64(value)
	}
	return {u8(sum / u64(last - first)), true}
}

// Returns the bar at which the cursor is drawn, or -1. This is a single one even
// if several bars show the same value.
@(private = "file")
cursor_bar :: proc "contextless" (view: ^View) -> i64 {
	distance := view.histogram.barnumber - view.first
	bar := i64(distance)
	if view.bar_width == 1 {
		columns := u64(view.histogram.zoom) * u64(view.bars)
		bar = i64(c.int(index_column(u64(max(distance, 0)), u64(len(view.data)), columns)))
	}
	return bar if bar >= 0 && bar < i64(view.bars) else -1
}

// Append the rows of the chart with the ruler. Nothing is appended if there is
// not enough memory.
@(private = "file")
append_chart :: proc "contextless" (buffer: ^util.String_Buffer, view: ^View, ruler: ^Histogram_Ruler, rows: u32) {
	options := view.options
	bars := ([^]Bar)(util.malloc((c.size_t(view.bars) + 1) * size_of(Bar)))
	if bars == nil {
		return
	}
	defer util.free(bars)
	for i in 0 ..< view.bars {
		bars[i] = make_bar(view, i)
	}

	glyphs := histogram_glyphs(options)
	colors: [HISTOGRAM_COLORS]string = ANSI_BG_GRAY
	cursor_color: string
	if options.color {
		colors = histogram_colors(options.pal)
		cursor_color = string(options.pal.wordhl)
	}
	top, bottom := "v", "^"
	if options.unicode {
		top, bottom = UTF_TRIANGLE_DOWN, UTF_TRIANGLE_UP
	}
	cursor := cursor_bar(view)
	for row in 0 ..< rows {
		threshold := u64(row) * u64(HISTOGRAM_DATA_MAX / rows)
		color := colors[u64(row) * HISTOGRAM_COLORS / u64(rows)]
		is_last_row := row + 1 == rows
		append_ruler(buffer, ruler, row, glyphs.line)
		for bar, i in bars[:view.bars] {
			columns := view.bar_width
			if i64(i) == cursor {
				switch {
				case row == 0:
					util.print_text(buffer, top)
				case is_last_row:
					util.print_text(buffer, bottom)
				case options.color:
					append_colored(buffer, cursor_color, glyphs.bar)
				case:
					util.print_text(buffer, glyphs.bar)
				}
				columns -= 1
			}
			if bar.has_data && (HISTOGRAM_DATA_MAX - u64(bar.value) < threshold || is_last_row) {
				for _ in 0 ..< columns {
					append_colored(buffer, color, glyphs.bar)
				}
			} else {
				append_spaces(buffer, columns)
			}
		}
		util.print_text(buffer, "\n")
	}
}

// Append a row with ticks and one with their offsets, which are cut before the
// next tick.
@(private = "file")
append_visual_offsets :: proc "contextless" (buffer: ^util.String_Buffer, view: ^View, columns: u32, indent: c.int) {
	LABEL_MARGIN :: 3
	histogram := view.histogram
	options := view.options
	size := histogram.size
	label: [32]u8
	last_offset := options.offpos + u64(size - 1) * histogram.blocksize
	label_width := u32(util.snprintf(raw_data(&label), len(label), "0x%llx", last_offset))
	ticks := min(max(columns / (label_width + LABEL_MARGIN), 2), columns)
	space := u64(columns - label_width if columns > label_width else 1)
	tick_column :: proc "contextless" (tick, ticks: u32, space: u64) -> c.int {
		return c.int(u64(tick) * space / u64(ticks - 1)) if ticks > 1 else 0
	}

	append_spaces(buffer, indent)
	next: u32
	for column in 0 ..< columns {
		is_tick := next < ticks && c.int(column) == tick_column(next, ticks, space)
		util.print_text(buffer, "^" if is_tick else " ")
		if is_tick {
			next += 1
		}
	}
	util.print_text(buffer, "\n")

	append_spaces(buffer, indent)
	column: c.int
	for tick in 0 ..< ticks {
		start := tick_column(tick, ticks, space)
		if column < start {
			append_spaces(buffer, start - column)
			column = start
		}
		index := view.first
		if view.bar_width > 1 {
			index += column / view.bar_width
		} else {
			index += c.int(u64(column) * u64(size) / (u64(histogram.zoom) * u64(columns)))
		}
		index = clamp(index, 0, size - 1)
		offset := options.offpos + u64(index) * histogram.blocksize
		length := util.snprintf(raw_data(&label), len(label), "0x%llx", offset)
		room := c.int(columns) - start
		if tick + 1 < ticks {
			room = tick_column(tick + 1, ticks, space) - start - 1
		}
		length = min(length, max(room, 1))
		util.print_text(buffer, string(label[:length]))
		column += length
	}
	util.print_text(buffer, "\n")
}

// Append the index and value of the cursor, and at the right side its offset and
// position in percent.
@(private = "file")
append_status :: proc "contextless" (buffer: ^util.String_Buffer, histogram: ^Histogram_Interactive, data: [^]u8) {
	options := histogram.opts
	cursor := histogram.barnumber
	value: [64]u8 = ---
	if options.data_f != nil {
		// The bytes are scaled, show the value in the unit of the ruler.
		format_value(options, options.data_f[cursor], value[:])
	} else {
		util.snprintf(raw_data(&value), len(value), "%d", c.int(data[cursor]))
	}
	percentage: c.int
	if histogram.size > 1 {
		percentage = c.int(u64(cursor) * 100 / u64(histogram.size - 1))
	}
	offset := options.offpos + u64(cursor) * histogram.blocksize
	left: [128]u8 = ---
	right: [64]u8 = ---
	left_length := util.snprintf(raw_data(&left), len(left), "Index %d data %s", cursor, cstring(raw_data(&value)))
	right_length := util.snprintf(raw_data(&right), len(right), "0x%llx  %3d%%", offset, percentage)
	util.print_text(buffer, string(left[:left_length]))
	// At least one space separates them.
	append_spaces(buffer, max(screen_width(histogram) - left_length - right_length, 1))
	util.print_text(buffer, string(right[:right_length]))
}

// Returns the chart of the visual mode for the values in data, which are scaled
// to 0..255, and the options of the histogram:
//
// - minimap: the visible part, the cursor and the average values of all data,
//   with the bytes at the cursor on wide screens
// - the bars with the ruler and the cursor
// - ruler: ticks with offsets
// - the index, value, offset and position of the cursor
//
// The histogram has at least one value. data_f is only used for the value of the
// cursor.
@(export)
rz_histogram_interactive_horizontal :: proc "c" (histogram: ^Histogram_Interactive, data: [^]u8) -> ^util.String_Buffer {
	if !util.precondition(histogram != nil && data != nil && histogram.size > 0) {
		return nil
	}
	buffer := util.rz_strbuf_new("")
	if buffer == nil {
		return nil
	}
	options := histogram.opts
	rows := (u32(histogram.h) if histogram.h > 0 else DEFAULT_HISTOGRAM_ROWS) - 1
	if options.ruler && rows > 4 {
		// The two rows of the offsets.
		rows -= 2
	}
	width := screen_width(histogram)
	ruler := make_histogram_ruler(options, rows)
	if width <= ruler.width + 1 {
		ruler.width = 0
	}
	width -= ruler.width

	view := make_view(histogram, data, width)
	columns := view.bars * u32(view.bar_width)
	if options.minimap && rows > 6 {
		rows -= 2
		ruler.rows = rows
		map_width := max(columns, 1)
		preview: []u8
		if histogram.cursor_bytes != nil &&
		   histogram.w > HEX_MIN_SCREEN_WIDTH &&
		   map_width > HEX_WIDTH + HEX_MIN_MAP_WIDTH {
			preview = histogram.cursor_bytes[:histogram.cursor_bytes_len]
		}
		if len(preview) > 0 {
			map_width -= HEX_WIDTH
		}
		append_minimap(buffer, &view, map_width, ruler.width, preview)
	}
	append_chart(buffer, &view, &ruler, rows)
	if options.ruler && columns > 0 {
		append_visual_offsets(buffer, &view, columns, ruler.width)
	}
	append_status(buffer, histogram, data)
	return buffer
}
