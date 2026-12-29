// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Charts of what the blocks of the mapped range contain.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
Direction :: enum {
	Vertical,
	Horizontal,
	Interactive,
}

@(private = "file")
Measure :: enum {
	// The first byte of the block
	Byte,
	// Numbers
	Flags,
	Statistics,
	Blocks,
	Calls,
	Jumps,
	Privileged,
	Invalid,
	// Parts of the block
	Zeros,
	Full_Bytes,
	Printable,
	Strings,
}

@(private = "file")
is_part :: proc "contextless" (measure: Measure) -> bool {
	return measure >= .Zeros
}

@(private = "file")
Metric :: struct {
	measure:      proc "c" (data: [^]u8, length: u64) -> f64,
	range_min:    f64,
	// 0 uses the largest value of the blocks
	range_max:    f64,
	// Decimal digits of the ruler
	precision:    c.int,
}

@(private = "file", rodata)
entropy_metric := Metric{hash.rz_hash_entropy, 0, 8, 1}
@(private = "file", rodata)
chi_square_metric := Metric{hash.rz_hash_chisquare, 0, 0, 1}
@(private = "file", rodata)
coincidence_metric := Metric{hash.rz_hash_ioc, 0, 1, 4}
@(private = "file", rodata)
min_entropy_metric := Metric{hash.rz_hash_min_entropy, 0, 8, 2}
@(private = "file", rodata)
serial_correlation_metric := Metric{hash.rz_hash_serial_correlation, -1, 1, 2}

@(private = "file")
range_of_arguments :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> (
	range: Block_Range,
	ok: bool,
) {
	count := clamped_argument(core, argc, argv, 1, -1)
	total_size := evaluate_argument(core, argc, argv, 2, max(u64))
	skipped := clamped_argument(core, argc, argv, 3, -1)
	range, ok = calculate_block_range(core, total_size, count, skipped)
	if !ok {
		report_error("Cannot calculate blocks range\n")
	}
	return
}

// The columns and rows of a chart, so that its rulers and the prompt fit on the screen too
@(private = "file")
chart_size :: proc "contextless" (core: ^Core) -> (columns, rows: u32) {
	screen_rows: c.int
	screen_columns := cons.rz_cons_get_size(core.cons, &screen_rows)
	if screen_columns <= 0 {
		screen_columns = 80
	}
	if screen_rows <= 0 {
		screen_rows = 24
	}
	usable_columns := screen_columns - 8 if screen_columns > 10 else screen_columns
	usable_rows := screen_rows - 4 if screen_rows > 6 else screen_rows
	columns, rows = 78, 14
	if width := config.rz_config_get_i(core.config, "scr.hist.width"); width != 0 {
		columns = max(u32(min(width, u64(usable_columns))), 4)
	}
	if height := config.rz_config_get_i(core.config, "scr.hist.height"); height != 0 {
		rows = max(u32(min(height, u64(usable_rows))), 2)
	}
	return
}

@(private = "file")
print_chart :: proc "contextless" (
	core: ^Core,
	options: ^cons.Histogram_Options,
	data: [^]u8,
	range: Block_Range,
	direction: Direction,
) -> Command_Status {
	values := core.config
	shows_offset := config.rz_config_get_i(values, "hex.offset") != 0
	core.print.num = core.num
	if shows_offset {
		core.print.flags += {.Offset}
	} else {
		core.print.flags -= {.Offset}
	}
	columns, rows := chart_size(core)
	options.unicode = config.rz_config_get_b(values, "scr.utf8")
	options.thinline = !config.rz_config_get_b(values, "scr.hist.block")
	options.ruler = config.rz_config_get_b(values, "scr.hist.ruler")
	options.offset = config.rz_config_get_b(values, "hex.offset")
	options.color = config.rz_config_get_i(values, "scr.color") != 0
	options.offpos = range.start
	options.pal = &core.cons.current.pal
	options.cols = columns
	step := c.int(range.size)
	if step > 0 {
		options.blocksize = u64(step)
	}
	text: ^util.String_Buffer
	if direction == .Vertical {
		text = cons.rz_histogram_vertical(options, data, c.int(range.count), step)
	} else {
		text = cons.rz_histogram_horizontal(options, data, u32(range.count), rows)
	}
	if text == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot generate %s histogram\n",
			cstring("vertical" if direction == .Vertical else "horizontal"),
		)
		return .Error
	}
	return print_owned_text(core, util.rz_strbuf_drain(text))
}

@(private = "file")
show_chart :: proc "contextless" (
	core: ^Core,
	options: cons.Histogram_Options,
	data: [^]u8,
	range: Block_Range,
	direction: Direction,
) -> Command_Status {
	options := options
	if direction != .Interactive {
		return print_chart(core, &options, data, range, direction)
	}
	if show_visual_histogram(core, options, data, range) != .Ok {
		report_error("Cannot generate interactive histogram\n")
		return .Error
	}
	return .Ok
}

@(private = "file")
count_bytes :: proc "contextless" (data: []u8, measure: Measure) -> (count: int) {
	for byte in data {
		#partial switch measure {
		case .Zeros:
			count += int(byte == 0)
		case .Full_Bytes:
			count += int(byte == 0xff)
		case .Printable:
			count += int(byte >= ' ' && byte <= '~')
		}
	}
	return
}

// Weighs the characters which are in a string. A run of them continues in the next block.
@(private = "file")
count_string_bytes :: proc "contextless" (data: []u8, run: ^int) -> (count: int) {
	for i := 0; i < len(data); i += 1 {
		if data[i] < ' ' || data[i] > '~' {
			run^ = 0
			continue
		}
		if i + 1 < len(data) && data[i + 1] == 0 {
			count += 1
			i += 1
		}
		if run^ > 8 {
			count += 1
		}
		run^ += 1
	}
	return
}

@(private = "file")
measure_parts :: proc "contextless" (core: ^Core, data: []u8, range: Block_Range, measure: Measure) -> bool {
	block := ([^]u8)(util.malloc(c.size_t(range.size)))
	if block == nil {
		report_error("core: failed to malloc memory\n")
		return false
	}
	defer util.free(block)
	run := 0
	for &value, i in data {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		io.rz_io_read_at_mapped(core.io, block_start(range, i), block, c.size_t(range.size))
		bytes := block[:range.size]
		count := count_string_bytes(bytes, &run) if measure == .Strings else count_bytes(bytes, measure)
		value = u8(min(256 * i64(count) / i64(range.size), 255))
	}
	return true
}

// Whether the measure counts an instruction, or bytes which are not one if op is nil
@(private = "file")
is_counted :: proc "contextless" (op: ^arch.Analysis_Op, measure: Measure) -> bool {
	if op == nil || op.size < 1 {
		return measure == .Invalid
	}
	#partial switch measure {
	case .Calls:
		return op.type == arch.OP_TYPE_CALL || op.type == arch.OP_TYPE_UCALL || op.type == arch.OP_TYPE_RCALL
	case .Jumps:
		return op.type == arch.OP_TYPE_JMP || op.type == arch.OP_TYPE_CJMP
	case .Privileged:
		return op.family == .Priv || op.type == arch.OP_TYPE_SWI
	case .Invalid:
		return op.type == arch.OP_TYPE_TRAP || op.type == arch.OP_TYPE_ILL
	}
	return false
}

@(private = "file")
count_ops :: proc "contextless" (core: ^Core, start: u64, size: int, measure: Measure) -> u8 {
	count := 0
	for offset := 0; offset < size && !util.rz_interrupt_is_breaked(core.intr); offset += 1 {
		op := rz_core_analysis_op(core, start + u64(offset), arch.OP_MASK_BASIC)
		if is_counted(op, measure) {
			count += 1
		}
		if op != nil && op.size > 0 {
			offset += int(op.size) - 1
		}
		arch.rz_analysis_op_free(op)
	}
	return u8(min(count, 255))
}

// The number of basic blocks of the last function in the range
@(private = "file")
count_blocks :: proc "contextless" (core: ^Core, start: u64, size: int) -> u8 {
	for offset := size - 1; offset >= 0 && !util.rz_interrupt_is_breaked(core.intr); offset -= 1 {
		function := arch.rz_analysis_get_fcn_in(core.analysis, start + u64(offset), arch.FCN_TYPE_NULL)
		if function != nil {
			return u8(min(function.bbs.v.len, 255))
		}
	}
	return 0
}

@(private = "file")
count_flags :: proc "contextless" (core: ^Core, start: u64, size: int) -> u8 {
	count := 0
	for offset := 0; offset < size && !util.rz_interrupt_is_breaked(core.intr); offset += 1 {
		if flag.rz_flag_get_at(core.flags, start + u64(offset), false) != nil {
			count += 1
		}
	}
	return u8(min(count, 255))
}

@(private = "file")
measure_statistics :: proc "contextless" (core: ^Core, data: []u8, range: Block_Range) -> bool {
	end := range.start + u64(range.size * range.count) - 1
	if end < range.start {
		return false
	}
	statistics := rz_core_analysis_get_stats(core, range.start, end, u64(range.size))
	if statistics == nil {
		return false
	}
	defer rz_core_analysis_stats_free(statistics)
	for item, i in elements_of(&statistics.blocks, Statistics_Item) {
		if i >= len(data) {
			break
		}
		total :=
			item.functions +
			item.in_functions +
			item.comments +
			item.symbols +
			item.flags +
			item.strings +
			item.blocks
		data[i] = u8(min(total, 255))
	}
	return true
}

// Measures until a SIGINT arrives.
@(private = "file")
measure_blocks :: proc "contextless" (core: ^Core, data: []u8, range: Block_Range, measure: Measure) -> bool {
	switch measure {
	case .Zeros, .Full_Bytes, .Printable, .Strings:
		return measure_parts(core, data, range, measure)
	case .Statistics:
		if !measure_statistics(core, data, range) {
			report_error("core: failed to access analysis stats")
			return false
		}
	case .Byte:
		for &value, i in data {
			if util.rz_interrupt_is_breaked(core.intr) {
				break
			}
			if !io.rz_io_read_at_mapped(core.io, range.start + u64(i * range.size), &value, 1) {
				value = 0
			}
		}
	case .Flags:
		for &value, i in data {
			if util.rz_interrupt_is_breaked(core.intr) {
				break
			}
			value = count_flags(core, block_start(range, i), range.size)
		}
	case .Blocks, .Calls, .Jumps, .Privileged, .Invalid:
		for &value, i in data {
			if util.rz_interrupt_is_breaked(core.intr) {
				break
			}
			start := block_start(range, i)
			value =
				count_blocks(core, start, range.size) if measure == .Blocks else count_ops(core, start, range.size, measure)
		}
	}
	return true
}

// Ends the break scope in which the blocks were measured and tells whether a SIGINT ended it. The
// blocks after it have no value then, so no chart must be drawn.
@(private = "file")
measuring_was_interrupted :: proc "contextless" (core: ^Core) -> bool {
	defer util.rz_interrupt_break_pop(core.intr)
	return util.rz_interrupt_is_breaked(core.intr)
}

@(private = "file")
print_histogram :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	measure: Measure,
	direction: Direction,
) -> Command_Status {
	range, is_valid := range_of_arguments(core, argc, argv)
	if !is_valid {
		return .Error
	}
	data := ([^]u8)(util.calloc(1, c.size_t(range.count)))
	if data == nil {
		report_error("core: failed to malloc memory\n")
		return .Error
	}
	defer util.free(data)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	is_measured := measure_blocks(core, data[:range.count], range, measure)
	if measuring_was_interrupted(core) {
		return .Ok
	}
	if !is_measured {
		return .Error
	}
	options := cons.Histogram_Options {
		value_max = 255,
	}
	if is_part(measure) && direction != .Interactive {
		options.value_max = 100
		options.value_unit = "%"
	}
	return show_chart(core, options, data, range, direction)
}

// The values of the blocks as floating point numbers, up to a SIGINT. The result is released with free().
@(private = "file")
metric_values :: proc "contextless" (core: ^Core, range: Block_Range, metric: ^Metric) -> [^]f64 {
	values := ([^]f64)(util.calloc(c.size_t(range.count), size_of(f64)))
	block := ([^]u8)(util.malloc(c.size_t(range.size)))
	defer util.free(block)
	if values == nil || block == nil {
		report_error("core: failed to malloc memory\n")
		util.free(values)
		return nil
	}
	for &value, i in values[:range.count] {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		io.rz_io_read_at_mapped(core.io, block_start(range, i), block, c.size_t(range.size))
		value = metric.measure(block, u64(range.size))
	}
	return values
}

@(private = "file")
rounded_down :: proc "contextless" (value: f64) -> c.int {
	result := c.int(value)
	return result - 1 if f64(result) > value else result
}

@(private = "file")
rounded_up :: proc "contextless" (value: f64) -> c.int {
	result := c.int(value)
	return result + 1 if f64(result) < value else result
}

@(private = "file")
print_metric :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	metric: ^Metric,
	direction: Direction,
) -> Command_Status {
	range, is_valid := range_of_arguments(core, argc, argv)
	if !is_valid {
		return .Error
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	values := metric_values(core, range, metric)
	defer util.free(values)
	if measuring_was_interrupted(core) {
		return .Ok
	}
	if values == nil {
		return .Error
	}
	data := ([^]u8)(util.calloc(1, c.size_t(range.count)))
	if data == nil {
		report_error("core: failed to malloc memory\n")
		return .Error
	}
	defer util.free(data)
	lowest, highest := metric.range_min, metric.range_max
	if highest == 0 {
		for value in values[:range.count] {
			highest = max(highest, value)
		}
		if highest == 0 {
			highest = 1
		}
	}
	for value, i in values[:range.count] {
		data[i] = u8(255 * clamp((value - lowest) / (highest - lowest), 0, 1))
	}
	options := cons.Histogram_Options {
		value_min       = rounded_down(lowest),
		value_max       = rounded_up(highest),
		value_precision = metric.precision,
		// The vertical chart only shows bytes
		data_f          = values if direction != .Vertical else nil,
	}
	return show_chart(core, options, data, range, direction)
}

rz_print_equal_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Byte, .Vertical)
}

rz_print_equal_equal_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Byte, .Horizontal)
}

rz_print_equal_equal_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Byte, .Interactive)
}

rz_print_equal_entropy_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &entropy_metric, .Vertical)
}

rz_print_equal_equal_entropy_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &entropy_metric, .Horizontal)
}

rz_print_equal_equal_entropy_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &entropy_metric, .Interactive)
}

rz_print_equal_chisquare_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &chi_square_metric, .Vertical)
}

rz_print_equal_equal_chisquare_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &chi_square_metric, .Horizontal)
}

rz_print_equal_equal_chisquare_visual_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_metric(core, argc, argv, &chi_square_metric, .Interactive)
}

rz_print_equal_ioc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &coincidence_metric, .Vertical)
}

rz_print_equal_equal_ioc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &coincidence_metric, .Horizontal)
}

rz_print_equal_equal_ioc_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &coincidence_metric, .Interactive)
}

rz_print_equal_minentropy_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &min_entropy_metric, .Vertical)
}

rz_print_equal_equal_minentropy_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &min_entropy_metric, .Horizontal)
}

rz_print_equal_equal_minentropy_visual_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_metric(core, argc, argv, &min_entropy_metric, .Interactive)
}

rz_print_equal_serialcorr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &serial_correlation_metric, .Vertical)
}

rz_print_equal_equal_serialcorr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_metric(core, argc, argv, &serial_correlation_metric, .Horizontal)
}

rz_print_equal_equal_serialcorr_visual_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_metric(core, argc, argv, &serial_correlation_metric, .Interactive)
}

rz_print_equal_m_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Flags, .Vertical)
}

rz_print_equal_equal_m_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Flags, .Horizontal)
}

rz_print_equal_equal_m_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Flags, .Interactive)
}

rz_print_equal_0x00_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Zeros, .Vertical)
}

rz_print_equal_equal_0x00_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Zeros, .Horizontal)
}

rz_print_equal_equal_0x00_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Zeros, .Interactive)
}

rz_print_equal_0xff_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Full_Bytes, .Vertical)
}

rz_print_equal_equal_0xff_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Full_Bytes, .Horizontal)
}

rz_print_equal_equal_0xff_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Full_Bytes, .Interactive)
}

rz_print_equal_printable_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Printable, .Vertical)
}

rz_print_equal_equal_printable_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Printable, .Horizontal)
}

rz_print_equal_equal_printable_visual_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_histogram(core, argc, argv, .Printable, .Interactive)
}

rz_print_equal_z_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Strings, .Vertical)
}

rz_print_equal_equal_z_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Strings, .Horizontal)
}

rz_print_equal_equal_z_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Strings, .Interactive)
}

rz_print_equal_stats_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Statistics, .Vertical)
}

rz_print_equal_equal_stats_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Statistics, .Horizontal)
}

rz_print_equal_equal_stats_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Statistics, .Interactive)
}

rz_print_equal_bbs_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Blocks, .Vertical)
}

rz_print_equal_equal_bbs_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Blocks, .Horizontal)
}

rz_print_equal_equal_bbs_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Blocks, .Interactive)
}

rz_print_equal_call_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Calls, .Vertical)
}

rz_print_equal_equal_call_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Calls, .Horizontal)
}

rz_print_equal_equal_call_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Calls, .Interactive)
}

rz_print_equal_jump_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Jumps, .Vertical)
}

rz_print_equal_equal_jump_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Jumps, .Horizontal)
}

rz_print_equal_equal_jump_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Jumps, .Interactive)
}

rz_print_equal_priv_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Privileged, .Vertical)
}

rz_print_equal_equal_priv_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Privileged, .Horizontal)
}

rz_print_equal_equal_priv_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Privileged, .Interactive)
}

rz_print_equal_invalid_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Invalid, .Vertical)
}

rz_print_equal_equal_invalid_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Invalid, .Horizontal)
}

rz_print_equal_equal_invalid_visual_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_histogram(core, argc, argv, .Invalid, .Interactive)
}

@(private = "file")
print_number :: proc "contextless" (core: ^Core, name: cstring, number: c.int) {
	cons.rz_cons_printf(core.cons, "%-18s%d  0x%x\n", name, number, number)
}

// Describes the values of the bytes in the block.
rz_print_equal_d_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	is_used: [256]bool
	for byte in loaded_block(core)[:core.blocksize] {
		is_used[byte] = true
	}
	lowest, highest, count: c.int = -1, 0, 0
	for used, value in is_used {
		if !used {
			continue
		}
		if lowest == -1 {
			lowest = c.int(value)
		}
		highest = c.int(value)
		count += 1
	}
	print_number(core, "min:", lowest)
	print_number(core, "max:", highest)
	print_number(core, "unique (count):", count)
	print_number(core, "range (max-min):", highest - lowest)
	print_number(core, "size (of block):", c.int(core.blocksize))
	return .Ok
}

// Shows the words of the block with a bar, and the difference to the previous one.
rz_print_equal_two_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	skipped := int(clamped_argument(core, argc, argv, 1, 0))
	if skipped < 0 {
		report_error("core: the number of words to skip cannot be negative\n")
		return .Error
	}
	options := cons.Bar_Options {
		unicode  = config.rz_config_get_b(core.config, "scr.utf8"),
		thinline = !config.rz_config_get_b(core.config, "scr.hist.block"),
		offset   = config.rz_config_get_b(core.config, "hex.offset"),
		color    = config.rz_config_get_i(core.config, "scr.color") != 0,
	}
	previous: i64
	for i := 0; i < int(core.blocksize / 2); i += skipped + 1 {
		word := i16(read_word(loaded_block(core)[i * 2:][:2], false))
		height := max(i64(word) + i64(max(i16)), 0)
		cons.rz_cons_printf(core.cons, "0x%08llx %8d  ", core.offset + u64(i * 2), c.int(word))
		bar := cons.rz_progressbar(&options, c.int(height * 100 / i64(max(u16))), 60)
		if bar == nil {
			report_error("Cannot generate vertical histogram\n")
		} else {
			print_owned_text(core, util.rz_strbuf_drain(bar))
		}
		cons.rz_cons_printf(core.cons, " %lld\n", height - previous)
		previous = height
	}
	return .Ok
}
