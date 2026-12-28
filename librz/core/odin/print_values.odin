// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the numbers at the seek.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Removes the "\xNN" sequences from a text.
@(private = "file")
remove_escaped_bytes :: proc "contextless" (text: [^]u8) {
	source, target := 0, 0
	length := len(cstring(text))
	for source < length {
		if text[source] == '\\' && text[source + 1] == 'x' {
			source += min(4, length - source)
			continue
		}
		text[target] = text[source]
		source += 1
		target += 1
	}
	text[target] = 0
}

@(private = "file")
add_value :: proc "contextless" (core: ^Core, value: u64, size: int, pj: ^util.Pj) {
	text := ([^]u8)(rz_core_cmd_str(core, "ps"))
	defer util.free(text)
	if text != nil {
		util.rz_str_trim(text)
		remove_escaped_bytes(text)
	}
	util.pj_o(pj)
	util.pj_kn(pj, "value", value)
	util.pj_ks(pj, "string", cstring(text))
	util.pj_end(pj)
}

@(private = "file")
print_values :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	size: int,
	state: ^Command_Output,
) -> Command_Status {
	count := i64(util.rz_num_math_ut64(nil, argv[1])) if argc > 1 else 1
	if count <= 0 || count > i64(max(c.int)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the number of values %lld is not between 1 and %d\n",
			count,
			max(c.int),
		)
		return .Error
	}
	switch size {
	case 1, 2, 4, 8:
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot print values of %d bits\n",
			arch.rz_asm_get_bits(core.rasm),
		)
		return .Error
	}
	bytes := bytes_at_seek(core, count * i64(size))
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	rz_cmd_state_output_array_start(state)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for i in 0 ..< int(count) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		value := read_word(bytes[i * size:][:size], is_big_endian)
		#partial switch state.mode {
		case .Standard:
			cons.rz_cons_printf(core.cons, "0x%0*llx\n", c.int(size * 2), value)
		case .Json:
			add_value(core, value, size, state.d.pj)
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

rz_print_value_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_values(core, argc, argv, int(arch.rz_asm_get_bits(core.rasm)) / 8, state)
}

rz_print_value1_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_values(core, argc, argv, 1, state)
}

rz_print_value2_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_values(core, argc, argv, 2, state)
}

rz_print_value4_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_values(core, argc, argv, 4, state)
}

rz_print_value8_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_values(core, argc, argv, 8, state)
}
