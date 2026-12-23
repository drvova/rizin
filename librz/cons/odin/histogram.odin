// SPDX-FileCopyrightText: 2022 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2026 Ashish <15678ashishk@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import util "rz:util/odin"

DEFAULT_HISTOGRAM_COLUMNS :: 78
DEFAULT_HISTOGRAM_ROWS :: 10

// The largest value of the data.
HISTOGRAM_DATA_MAX :: 255

@(private = "file")
RULER_MAX_LABELS :: 5

@(private = "file")
LABEL_SIZE :: 64

// Number of colors between the highest and the lowest row.
HISTOGRAM_COLORS :: 5

// The glyphs of the chart.
Histogram_Glyphs :: struct {
	// Separates the ruler from the chart.
	line: string,
	// Fills the chart.
	bar:  string,
}

histogram_glyphs :: proc "contextless" (options: ^Histogram_Options) -> (glyphs: Histogram_Glyphs) {
	glyphs.line = RUNE_LINE_VERT if options.unicode else "|"
	block := UTF_BLOCK if options.unicode else "#"
	glyphs.bar = glyphs.line if options.thinline else block
	return
}

// The colors of the rows, from the highest to the lowest values.
histogram_colors :: proc "contextless" (palette: ^Printable_Palette) -> [HISTOGRAM_COLORS]string {
	return {
		string(palette.call),
		string(palette.jmp),
		string(palette.cjmp),
		string(palette.mov),
		string(palette.nop),
	}
}

append_spaces :: proc "contextless" (buffer: ^util.String_Buffer, #any_int count: int) {
	spaces := "                                                                "
	rest := count
	for rest > 0 {
		size := min(rest, len(spaces))
		util.print_text(buffer, spaces[:size])
		rest -= size
	}
}

append_colored :: proc "contextless" (buffer: ^util.String_Buffer, color, text: string) {
	util.print_text(buffer, color)
	util.print_text(buffer, text)
	util.print_text(buffer, ANSI_RESET)
}

// The values at the left side of a chart.
Histogram_Ruler :: struct {
	options:              ^Histogram_Options,
	unit:                 cstring,
	minimum, maximum:     c.int,
	rows:                 u32,
	// Columns of the labels and the line behind them, 0 for no ruler.
	width:                c.int,
}

make_histogram_ruler :: proc "contextless" (options: ^Histogram_Options, rows: u32) -> Histogram_Ruler {
	ruler := Histogram_Ruler {
		options = options,
		unit    = options.value_unit if options.value_unit != nil else "",
		maximum = HISTOGRAM_DATA_MAX,
		rows    = rows,
	}
	if options.value_max > 0 {
		ruler.minimum = options.value_min
		ruler.maximum = options.value_max
	}
	if ruler.maximum <= ruler.minimum {
		ruler.maximum = ruler.minimum + 1
	}
	if options.ruler {
		label: [LABEL_SIZE]u8 = ---
		for row in 0 ..< rows {
			ruler.width = max(ruler.width, format_value(options, label_value(&ruler, row), label[:]))
		}
		ruler.width += 2
	}
	return ruler
}

// Format a value like the labels. Returns the length before it was truncated.
format_value :: proc "contextless" (options: ^Histogram_Options, value: f64, output: []u8) -> c.int {
	unit := options.value_unit if options.value_unit != nil else ""
	length: c.int
	if options.value_precision > 0 {
		scale := options.value_scale if options.value_scale != 0 else 1
		length = util.snprintf(raw_data(output), len(output), "%.*f%s", options.value_precision, value * scale, unit)
	} else {
		length = util.snprintf(raw_data(output), len(output), "%d%s", c.int(value), unit)
	}
	return max(length, 0)
}

// Returns the value of a row, whose first one is the maximum and the last one
// the minimum. It is an integer unless there are decimals.
@(private = "file")
label_value :: proc "contextless" (ruler: ^Histogram_Ruler, row: u32) -> f64 {
	if ruler.rows <= 1 {
		return f64(ruler.maximum)
	}
	range := ruler.maximum - ruler.minimum
	if ruler.options.value_precision > 0 {
		return f64(ruler.maximum) - f64(row) * f64(range) / f64(ruler.rows - 1)
	}
	return f64(ruler.maximum - c.int(u64(row) * u64(range) / u64(ruler.rows - 1)))
}

// Check if a row has one of the labels, which are evenly spaced.
@(private = "file")
has_label :: proc "contextless" (ruler: ^Histogram_Ruler, row: u32) -> bool {
	count := u64(min(RULER_MAX_LABELS, ruler.rows))
	if count <= 1 {
		return row == 0
	}
	for i in 0 ..< count {
		if u64(row) == i * u64(ruler.rows - 1) / (count - 1) {
			return true
		}
	}
	return false
}

append_ruler :: proc "contextless" (buffer: ^util.String_Buffer, ruler: ^Histogram_Ruler, row: u32, line: string) {
	if ruler.width <= 0 {
		return
	}
	if has_label(ruler, row) {
		label: [LABEL_SIZE]u8 = ---
		length := format_value(ruler.options, label_value(ruler, row), label[:])
		append_spaces(buffer, max(ruler.width - 1 - length, 1))
		util.rz_strbuf_append(buffer, cstring(raw_data(&label)))
	} else {
		append_spaces(buffer, ruler.width - 1)
	}
	util.print_text(buffer, line)
}

@(private = "file")
Bar_Threshold :: struct {
	options:  ^Histogram_Options,
	minimum:  c.int,
	range:    c.int,
	// The lowest value which reaches the row, with and without decimals.
	fraction: f64,
	integer:  c.int,
}

@(private = "file")
is_filled :: #force_inline proc "contextless" (threshold: ^Bar_Threshold, data: [^]u8, index: int) -> bool {
	if threshold.options.value_precision > 0 {
		if threshold.options.data_f != nil {
			return threshold.options.data_f[index] >= threshold.fraction
		}
		value := f64(threshold.minimum) + f64(data[index]) * f64(threshold.range) / HISTOGRAM_DATA_MAX
		return value >= threshold.fraction
	}
	return threshold.minimum + c.int(data[index]) * threshold.range / HISTOGRAM_DATA_MAX >= threshold.integer
}

// Append the offsets of the first, the middle and the last column.
@(private = "file")
append_offsets :: proc "contextless" (
	buffer: ^util.String_Buffer,
	options: ^Histogram_Options,
	columns, width: u32,
	indent: c.int,
) {
	if !options.ruler || options.blocksize == 0 || columns < 4 {
		return
	}
	last := width - 1 if width > 0 else 0
	labels: [3][32]u8 = ---
	lengths: [3]c.int
	for index, i in ([3]u32{0, last / 2, last}) {
		offset := options.offpos + u64(index) * options.blocksize
		lengths[i] = util.snprintf(raw_data(&labels[i]), len(labels[i]), "0x%llx", offset)
	}
	total := c.int(columns)
	middle := total / 2
	// The middle label must not overlap the others.
	has_middle :=
		lengths[0] + 2 < middle && lengths[1] + 2 + middle < total && lengths[2] + 2 < total - middle

	append_spaces(buffer, indent)
	for column in 0 ..< columns {
		is_tick := column == 0 || column + 1 == columns || has_middle && c.int(column) == middle
		util.print_text(buffer, "^" if is_tick else " ")
	}
	util.print_text(buffer, "\n")

	append_spaces(buffer, indent)
	util.rz_strbuf_append(buffer, cstring(raw_data(&labels[0])))
	written := lengths[0]
	if has_middle {
		append_spaces(buffer, middle - written)
		util.rz_strbuf_append(buffer, cstring(raw_data(&labels[1])))
		written = middle + lengths[1]
	}
	append_spaces(buffer, total - lengths[2] - written)
	util.rz_strbuf_append(buffer, cstring(raw_data(&labels[2])))
	util.print_text(buffer, "\n")
}

// Returns a chart of the width values in data, with height rows and the values
// from left to right. If the options have decimals and data_f, these values are
// used instead of data. The labels of the ruler include both ends of the range.
@(export)
rz_histogram_horizontal :: proc "c" (options: ^Histogram_Options, data: [^]u8, width, height: u32) -> ^util.String_Buffer {
	if !util.precondition(options != nil && data != nil) {
		return nil
	}
	buffer := util.rz_strbuf_new("")
	if buffer == nil {
		return nil
	}
	columns := options.cols if options.cols > 0 else DEFAULT_HISTOGRAM_COLUMNS
	rows := height if height > 0 else DEFAULT_HISTOGRAM_ROWS
	glyphs := histogram_glyphs(options)
	ruler := make_histogram_ruler(options, rows)
	threshold := Bar_Threshold {
		options = options,
		minimum = ruler.minimum,
		range   = ruler.maximum - ruler.minimum,
	}
	colors: [HISTOGRAM_COLORS]string
	if options.color {
		colors = histogram_colors(options.pal)
	}

	for row in 0 ..< rows {
		threshold.integer = ruler.maximum - c.int(u64(row) * u64(threshold.range) / u64(rows))
		if options.value_precision > 0 && rows > 1 {
			threshold.fraction = f64(ruler.maximum) - f64(row) * f64(threshold.range) / f64(rows - 1)
		}
		color := colors[u64(row) * HISTOGRAM_COLORS / u64(rows)]
		is_last_row := row + 1 == rows
		append_ruler(buffer, &ruler, row, glyphs.line)
		for column in 0 ..< columns {
			filled := width > 0 && is_filled(&threshold, data, int(u64(column) * u64(width) / u64(columns)))
			switch {
			case options.color && (filled || is_last_row):
				append_colored(buffer, color, glyphs.bar)
			case filled:
				util.print_text(buffer, glyphs.bar)
			case is_last_row:
				util.print_text(buffer, "_")
			case:
				util.print_text(buffer, " ")
			}
		}
		util.print_text(buffer, "\n")
	}
	append_offsets(buffer, options, columns, width, ruler.width)
	return buffer
}

// The blocks of one row of a vertical histogram.
@(private = "file")
Block_Row :: struct {
	buffer:  ^util.String_Buffer,
	options: ^Histogram_Options,
	glyph:   string,
	// From the lowest to the highest values.
	colors:  [HISTOGRAM_COLORS]string,
	// Number of blocks of the highest value.
	columns: c.int,
	// Number of blocks which were appended to the current row.
	count:   c.int,
}

// Append a block for each step from first to last, without the latter.
@(private = "file")
append_blocks :: proc "contextless" (row: ^Block_Row, first, last: c.int) {
	for value := first; value < last; value += VERTICAL_STEP {
		if row.options.color {
			index := row.count * (HISTOGRAM_COLORS - 1) / row.columns
			if index < HISTOGRAM_COLORS {
				append_colored(row.buffer, row.colors[index], row.glyph)
			}
		} else {
			util.print_text(row.buffer, row.glyph)
		}
		row.count += 1
	}
}

// The value which one block of a vertical histogram stands for.
@(private = "file")
VERTICAL_STEP :: 5

// Returns a chart with one row for each of the width values in data. A step
// above 0 adds the index, the value and, if enabled, the offset to each row.
@(export)
rz_histogram_vertical :: proc "c" (options: ^Histogram_Options, data: [^]u8, width, step: c.int) -> ^util.String_Buffer {
	if !util.precondition(options != nil && data != nil) {
		return nil
	}
	buffer := util.rz_strbuf_new("")
	if buffer == nil {
		return nil
	}
	line: cstring = RUNE_LINE_VERT if options.unicode else "|"
	long_line := RUNE_LONG_LINE_HORIZ if options.unicode else "-"
	block := UTF_BLOCK if options.unicode else "#"
	values := data[:max(width, 0)]
	highest: u8
	for value in values {
		highest = max(highest, value)
	}
	row := Block_Row {
		buffer  = buffer,
		options = options,
		glyph   = long_line if options.thinline else block,
		columns = max(c.int(highest) / VERTICAL_STEP, 1),
	}
	if options.color {
		colors := histogram_colors(options.pal)
		for color, i in colors {
			row.colors[HISTOGRAM_COLORS - 1 - i] = color
		}
	}

	for data_value, i in values {
		value := c.int(data_value)
		if step > 0 {
			if options.offset {
				offset := options.offpos + u64(i) * u64(step)
				if !options.cursor {
					util.rz_strbuf_appendf(buffer, "0x%08llx ", offset)
				} else if u64(i) == options.curpos {
					util.rz_strbuf_appendf(buffer, ANSI_INVERT + "> 0x%08llx " + ANSI_RESET, offset)
				} else {
					util.rz_strbuf_appendf(buffer, "  0x%08llx ", offset)
				}
			}
			util.rz_strbuf_appendf(buffer, "%03x %04x %s", c.int(i), value, line)
		} else {
			util.print_text(buffer, string(line))
		}

		next := c.int(values[i + 1]) if i + 1 < len(values) else 0
		base: c.int = 1 if next < VERTICAL_STEP else 0
		row.count = 0
		if next < value {
			if value > VERTICAL_STEP {
				append_blocks(&row, 0, next + base)
			}
			append_blocks(&row, next + VERTICAL_STEP, value - base)
		} else {
			append_blocks(&row, 0, 1)
		}
		append_blocks(&row, value + VERTICAL_STEP + base, next - base)
		util.print_text(buffer, ANSI_RESET + "\n" if options.color else "\n")
	}
	return buffer
}

@(export)
rz_histogram_options_new :: proc "c" () -> ^Histogram_Options {
	return (^Histogram_Options)(util.calloc(1, size_of(Histogram_Options)))
}

@(export)
rz_histogram_options_free :: proc "c" (options: ^Histogram_Options) {
	util.free(options)
}
