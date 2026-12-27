// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The calculator, conversions of numbers and texts, and commands which depend on the last
// result, which is core.num.value (%).
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Enough for the digits of a number in any base, and for a double with one fractional
// digit. Longer texts are cut.
@(private = "file")
NUMBER_TEXT_SIZE :: 128

@(private = "file")
number_argument :: #force_inline proc "contextless" (core: ^Core, argument: cstring) -> u64 {
	return util.rz_num_math_ut64(core.num, argument)
}

// Prints a floating point number, a big number or a bit vector.
@(private = "file")
print_typed_value :: proc "contextless" (core: ^Core, value: ^util.Num_Value, pj: ^util.Pj) {
	if pj != nil {
		util.pj_o(pj)
		text := util.rz_num_value_tostring(value)
		if text != nil {
			util.pj_ks(pj, "value", text)
			util.free(rawptr(text))
		}
		kind: cstring = "none"
		#partial switch value.kind {
		case .Float:
			kind = "float"
		case .Big:
			kind = "big"
		case .Bit_Vector:
			kind = "bitvector"
		}
		util.pj_ks(pj, "kind", kind)
		util.pj_end(pj)
		return
	}
	buffer := util.rz_strbuf_new(nil)
	if buffer == nil {
		return
	}
	options := util.Num_Print_Options {
		utf8 = config.rz_config_get_b(core.config, "scr.utf8"),
	}
	util.rz_num_value_print_ex(value, &options, buffer)
	text := util.rz_strbuf_drain(buffer)
	if text != nil {
		print_text(core, cstring(text))
		util.free(text)
	}
}

@(private = "file")
Number_Texts :: struct {
	unit:    [8]u8,
	bits:    [NUMBER_TEXT_SIZE]u8,
	trits:   [NUMBER_TEXT_SIZE]u8,
	segment: u32,
	offset:  u32,
	double:  f64,
	// Of single precision
	float:   f64,
}

@(private = "file")
number_texts :: proc "contextless" (core: ^Core, number: u64) -> (texts: Number_Texts) {
	util.rz_num_units(raw_data(&texts.unit), len(texts.unit), number)
	util.rz_str_bits64(raw_data(&texts.bits), number)
	util.rz_num_to_trits(raw_data(&texts.trits), number)
	// Real mode address
	texts.segment = u32(number >> 16) << 12
	texts.offset = u32(number & 0xfff)
	texts.double = core.num.fvalue
	if texts.double != texts.double {
		// Without the sign, which printf() shows
		texts.double = transmute(f64)(transmute(u64)texts.double & u64(max(i64)))
	}
	texts.float = f64(f32(texts.double))
	return
}

@(private = "file")
print_number_json :: proc "contextless" (core: ^Core, number: u64, pj: ^util.Pj) {
	add :: proc "contextless" (pj: ^util.Pj, key, format: cstring, value: $T) {
		text: [NUMBER_TEXT_SIZE]u8 = ---
		libc.snprintf(raw_data(&text), len(text), format, value)
		util.pj_ks(pj, key, cstring(raw_data(&text)))
	}
	texts := number_texts(core, number)
	util.pj_o(pj)
	if number >> 32 != 0 {
		add(pj, "int64", "%lld", i64(number))
		add(pj, "uint64", "%llu", number)
	} else {
		add(pj, "int32", "%d", c.int(u32(number)))
		add(pj, "uint32", "%u", c.uint(number))
	}
	add(pj, "hex", "0x%08llx", number)
	add(pj, "octal", "0%llo", number)
	util.pj_ks(pj, "unit", cstring(raw_data(&texts.unit)))
	segment: [NUMBER_TEXT_SIZE]u8 = ---
	libc.snprintf(raw_data(&segment), len(segment), "%04x:%04x", texts.segment, texts.offset)
	util.pj_ks(pj, "segment", cstring(raw_data(&segment)))
	add(pj, "fvalue", "%.1lf", core.num.fvalue)
	add(pj, "float", "%ff", texts.float)
	add(pj, "double", "%lf", texts.double)
	add(pj, "binary", "0b%s", cstring(raw_data(&texts.bits)))
	add(pj, "trits", "0t%s", cstring(raw_data(&texts.trits)))
	util.pj_ks(pj, "kind", "ut64")
	util.pj_end(pj)
}

@(private = "file")
print_number :: proc "contextless" (core: ^Core, number: u64) {
	console := core.cons
	texts := number_texts(core, number)
	if number >> 32 != 0 {
		cons.rz_cons_printf(console, "int64   %lld\n", i64(number))
		cons.rz_cons_printf(console, "uint64  %llu\n", number)
	} else {
		cons.rz_cons_printf(console, "int32   %d\n", c.int(u32(number)))
		cons.rz_cons_printf(console, "uint32  %u\n", c.uint(number))
	}
	cons.rz_cons_printf(console, "hex     0x%llx\n", number)
	cons.rz_cons_printf(console, "octal   0%llo\n", number)
	cons.rz_cons_printf(console, "unit    %s\n", cstring(raw_data(&texts.unit)))
	cons.rz_cons_printf(console, "segment %04x:%04x\n", texts.segment, texts.offset)
	characters := util.rz_num_as_string(nil, number, false)
	if characters != nil {
		cons.rz_cons_printf(console, "string  \"%s\"\n", characters)
		util.free(rawptr(characters))
	}
	cons.rz_cons_printf(console, "fvalue  %.1lf\n", core.num.fvalue)
	cons.rz_cons_printf(console, "float   %ff\n", texts.float)
	cons.rz_cons_printf(console, "double  %lf\n", texts.double)
	cons.rz_cons_printf(console, "binary  0b%s\n", cstring(raw_data(&texts.bits)))
	cons.rz_cons_printf(console, "trits   0t%s\n", cstring(raw_data(&texts.trits)))
}

// Evaluates the expression and prints the result, as JSON if pj is not nil.
@(export)
rz_core_cmd_calculate_expr :: proc "c" (core: ^Core, input: cstring, pj: ^util.Pj) -> c.bool {
	if !util.precondition(core != nil && input != nil) {
		return false
	}
	value: util.Num_Value
	defer util.num_value_fini(&value)
	message: cstring
	defer util.free(rawptr(message))
	if !rz_core_math(core, input, nil, &value, &message) {
		if value.err == .Div_Zero {
			report_error("core: RzNum ERROR: Division by Zero\n")
			core.num.dbz = 0
		} else {
			reason := message if message != nil else "evaluation failed"
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: %s\n", reason)
		}
		return false
	}
	switch {
	case value.kind != .Ut64:
		print_typed_value(core, &value, pj)
	case pj != nil:
		print_number_json(core, value.val.n, pj)
	case:
		print_number(core, value.val.n)
	}
	return true
}

@(export)
rz_calculate_expr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return status_of(rz_core_cmd_calculate_expr(core, argv[1], state.d.pj if state.mode == .Json else nil))
}

@(export)
rz_set_active_tab_zero_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	core.curtab = 0
	return .Ok
}

@(export)
rz_set_active_tab_next_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	core.curtab = max(core.curtab, 0) + 1
	return .Ok
}

@(export)
rz_generate_random_number_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	low := number_argument(core, argv[1])
	high := number_argument(core, argv[2])
	if low >= high {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core : Invalid arguments passed to %s : low-limit shouldn't be more then high-limit\n",
			argv[0],
		)
		return .Error
	}
	core.num.value = low + util.rz_num_rand64(high - low)
	cons.rz_cons_printf(core.cons, "0x%llx\n", core.num.value)
	return .Ok
}

@(export)
rz_print_binary_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	bits: [NUMBER_TEXT_SIZE]u8
	util.rz_num_to_bits(raw_data(&bits), number_argument(core, argv[1]))
	cons.rz_cons_printf(core.cons, "%sb\n", cstring(raw_data(&bits)))
	return .Ok
}

@(export)
rz_base64_encode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	text := util.rz_base64_encode_dyn(([^]u8)(argv[1]), c.size_t(len(argv[1])))
	if text == nil {
		report_error("Out of memory!\n")
		return .Error
	}
	cons.rz_cons_println(core.cons, cstring(text))
	util.free(text)
	return .Ok
}

@(export)
rz_base64_decode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	text := util.rz_base64_decode_dyn(([^]u8)(argv[1]), -1)
	if text == nil {
		report_error("Base64 string is invalid\n")
		return .Error
	}
	cons.rz_cons_println(core.cons, cstring(text))
	util.free(text)
	return .Ok
}

@(export)
rz_check_between_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	low := i64(number_argument(core, argv[1]))
	value := i64(number_argument(core, argv[2]))
	high := i64(number_argument(core, argv[3]))
	core.num.value = u64(low <= value && value <= high)
	return .Ok
}

// Prints the address ranges which the search commands use.
@(export)
rz_print_boundaries_prot_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	maps := rz_core_get_boundaries_select(core, "search.from", "search.to", "search.in")
	if maps == nil {
		report_error("Failed to get boundaries protection values in RzList\n")
		return .Error
	}
	defer util.rz_list_free(maps)
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"xxns",
		cstring("from"),
		cstring("to"),
		cstring("size"),
		cstring("perms"),
	)
	node := maps.head
	for part in next_list_value(&node, ^io.Map) {
		from, size := part.interval.addr, part.interval.size
		to := from + size
		permissions := util.rz_str_rwx_i(part.perm)
		#partial switch state.mode {
		case .Json:
			pj := state.d.pj
			util.pj_o(pj)
			util.pj_kn(pj, "from", from)
			util.pj_kn(pj, "to", to)
			util.pj_kn(pj, "size", size)
			util.pj_ks(pj, "perms", permissions)
			util.pj_end(pj)
		case .Table:
			util.rz_table_add_rowf(state.d.t, "xxns", from, to, size, permissions)
		case:
			cons.rz_cons_printf(core.cons, "0x%llx 0x%llx\n", from, to)
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_print_djb2_hash_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "0x%08x\n", c.uint(util.rz_str_djb2_hash(argv[1])))
	return .Ok
}

// Prints the names, one per bit, of the bits which are set.
@(export)
rz_print_bitstring_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	number := util.rz_num_get(core.num, argv[1])
	text: [NUMBER_TEXT_SIZE]u8
	util.rz_str_bits(raw_data(&text), ([^]u8)(&number), size_of(number) * 8, argv[2])
	cons.rz_cons_println(core.cons, cstring(raw_data(&text)))
	return .Ok
}

@(export)
rz_eval_expr_print_octal_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "0%llo\n", number_argument(core, argv[1]))
	return .Ok
}

@(export)
rz_num_to_units_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	unit: [8]u8
	util.rz_num_units(raw_data(&unit), len(unit), number_argument(core, argv[1]))
	cons.rz_cons_println(core.cons, cstring(raw_data(&unit)))
	return .Ok
}

@(export)
rz_set_last_eval_expr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	number_argument(core, argv[1])
	return .Ok
}

// Prints the value of the argument, or the last one, converted to T.
@(private = "file")
show_value :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	format: cstring,
	$T: typeid,
) -> Command_Status {
	number := core.num.value if argc < 2 else number_argument(core, argv[1])
	if core.num.dbz != 0 {
		report_error("core: RzNum ERROR: Division by Zero\n")
		return .Error
	}
	// 64 bits for all variadic arguments
	when T == u64 {
		cons.rz_cons_printf(core.cons, format, number)
	} else {
		cons.rz_cons_printf(core.cons, format, i64(T(number)))
	}
	return .Ok
}

@(export)
rz_show_value_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return show_value(core, argc, argv, "0x%llx\n", u64)
}

@(export)
rz_show_value_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return show_value(core, argc, argv, "0x%08llx\n", u64)
}

@(export)
rz_show_value_i1_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return show_value(core, argc, argv, "%lld\n", i8)
}

@(export)
rz_show_value_i2_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return show_value(core, argc, argv, "%lld\n", i16)
}

@(export)
rz_show_value_i4_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return show_value(core, argc, argv, "%lld\n", i32)
}

@(export)
rz_show_value_i8_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return show_value(core, argc, argv, "%lld\n", i64)
}

@(export)
rz_show_value_int_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return show_value(core, argc, argv, "%lld\n", i64)
}

@(export)
rz_compare_and_set_core_num_value_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	core.num.value = u64(i64(libc.strcmp(argv[1], argv[2])))
	return .Ok
}

@(export)
rz_exec_cmd_if_core_num_value_positive_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if i64(core.num.value) > 0 {
		rz_core_cmd(core, argv[1], 0)
	}
	return .Ok
}

@(export)
rz_exec_cmd_if_core_num_value_negative_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if i64(core.num.value) < 0 {
		rz_core_cmd(core, argv[1], 0)
	}
	return .Ok
}

@(export)
rz_exec_cmd_if_core_num_value_zero_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if core.num.value == 0 {
		core.num.value = u64(i64(rz_core_cmd(core, argv[1], 0)))
	}
	return .Ok
}

@(export)
rz_exec_cmd_if_core_num_value_nonzero_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if core.num.value != 0 {
		core.num.value = u64(i64(rz_core_cmd(core, argv[1], 0)))
	}
	return .Ok
}

@(export)
rz_calculate_string_length_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	core.num.value = u64(len(argv[1]))
	if state.mode == .Standard {
		cons.rz_cons_printf(core.cons, "%lld\n", i64(core.num.value))
	}
	return .Ok
}

@(export)
rz_calc_expr_show_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%llx\n", number_argument(core, argv[1]))
	return .Ok
}

@(export)
rz_ascii_to_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	text := string(argv[1])
	for i in 0 ..< len(text) {
		cons.rz_cons_printf(core.cons, "%02x", c.uint(text[i]))
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

// Prints the bytes of the number in little endian order.
@(export)
rz_numeric_expr_to_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	number := number_argument(core, argv[1])
	size := int(util.rz_num_to_bits(nil, number)) / 8
	for i in 0 ..< size {
		cons.rz_cons_printf(core.cons, "%02x", c.uint(u8(number >> (uint(i) * 8))))
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

@(export)
rz_hex_to_ascii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	text := ([^]u8)(util.malloc(c.size_t(len(argv[1])) + 1))
	if text == nil {
		return .Ok
	}
	length := util.rz_hex_str2bin(([^]u8)(argv[1]), text)
	if length >= 0 {
		text[length] = 0
		cons.rz_cons_println(core.cons, cstring(text))
	} else {
		report_error("core: Error parsing the hexpair string\n")
	}
	util.free(text)
	return .Ok
}

@(export)
rz_generate_sequence_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	number := number_argument(core, argv[1])
	last := number_argument(core, argv[2])
	step := max(number_argument(core, argv[3]), 1) if argc == 4 else 1
	for number <= last {
		cons.rz_cons_printf(core.cons, "%lld ", i64(number))
		if last - number < step {
			break
		}
		number += step
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

@(private = "file")
print_translated_address :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	translate: proc "c" (io: ^io.Io, addr: u64) -> u64,
) -> Command_Status {
	addr := number_argument(core, argv[1]) if argc == 2 else core.offset
	result := translate(core.io, addr)
	if result == max(u64) {
		cons.rz_cons_printf(core.cons, "no map at 0x%08llx\n", addr)
	} else {
		cons.rz_cons_printf(core.cons, "0x%08llx\n", result)
	}
	return .Ok
}

@(export)
rz_phys2virt_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_translated_address(core, argc, argv, io.rz_io_p2v)
}

@(export)
rz_virt2phys_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_translated_address(core, argc, argv, io.rz_io_v2p)
}

@(export)
rz_yank_hud_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	rz_core_yank_hud_file(core, argv[1])
	return .Ok
}

// Prints the references to the address and what is there.
@(export)
rz_get_addr_references_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := number_argument(core, argv[1])
	text := core.print.hasrefs(core.print.user, addr, c.int(Output_Mode.Standard))
	if text == nil {
		report_error("core: Cannot get refs\n")
		return .Error
	}
	cons.rz_cons_println(core.cons, text)
	util.free(rawptr(text))
	return .Ok
}
