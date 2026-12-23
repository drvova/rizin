// SPDX-FileCopyrightText: 2022 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import util "rz:util/odin"

@(private = "file")
DEFAULT_WIDTH :: 78

// Columns for the brackets, the legend and a margin.
@(private = "file")
RESERVED_WIDTH :: 15

@(private = "file")
append_repeated :: proc "contextless" (buffer: ^util.String_Buffer, text: string, count: c.int) {
	for _ in 0 ..< count {
		util.print_text(buffer, text)
	}
}

// Returns a bar which is filled to percent, limited to 0..100. A width of -1 is
// the default one, and one without room for the bar leaves the brackets empty.
@(export)
rz_progressbar :: proc "c" (options: ^Bar_Options, percent, width: c.int) -> ^util.String_Buffer {
	if !util.precondition(options != nil) {
		return nil
	}
	buffer := util.rz_strbuf_new("")
	if buffer == nil {
		return nil
	}
	filled_percent := clamp(percent, 0, 100)
	if options.legend {
		util.rz_strbuf_appendf(buffer, "%4d%% ", filled_percent)
	}
	columns := DEFAULT_WIDTH if width == -1 else width
	columns = columns - RESERVED_WIDTH if columns > RESERVED_WIDTH else 0
	filled := columns * filled_percent / 100
	util.print_text(buffer, "[")
	append_repeated(buffer, UTF_BLOCK if options.unicode else "#", filled)
	append_repeated(buffer, RUNE_LONG_LINE_HORIZ if options.unicode else "-", columns - filled)
	util.print_text(buffer, "]")
	return buffer
}

// Returns a bar for the values minimum..maximum, which is filled where a column
// overlaps the range start..end. A width of -1 is the default one.
@(export)
rz_rangebar :: proc "c" (
	options: ^Bar_Options,
	start, end, minimum, maximum: u64,
	width: c.int,
) -> ^util.String_Buffer {
	if !util.precondition(options != nil) {
		return nil
	}
	buffer := util.rz_strbuf_new("|")
	if buffer == nil {
		return nil
	}
	columns := DEFAULT_WIDTH if width == -1 else width
	line := RUNE_LONG_LINE_HORIZ if options.unicode else "-"
	block := UTF_BLOCK if options.unicode else "#"
	step := (maximum - minimum) / u64(columns) if columns > 0 else 0
	was_colored, is_colored: bool
	for column in 0 ..< columns {
		column_start := minimum + u64(column) * step
		column_end := minimum + (u64(column) + 1) * step
		if start <= column_end && end >= column_start {
			if options.color && !was_colored {
				util.print_text(buffer, ANSI_GREEN)
				was_colored, is_colored = true, true
			}
			util.print_text(buffer, block)
		} else {
			if was_colored {
				util.print_text(buffer, ANSI_RESET)
				is_colored = false
			}
			util.print_text(buffer, line)
		}
	}
	if is_colored {
		util.print_text(buffer, ANSI_RESET)
	}
	util.print_text(buffer, "|")
	return buffer
}
