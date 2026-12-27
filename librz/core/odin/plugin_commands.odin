// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands L.
package rz_core

import "core:c"
import config "rz:config/odin"
import util "rz:util/odin"

@(export)
rz_plugins_load_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(util.rz_lib_open(core.lib, util.rz_str_trim_head_ro(argv[1]))))
}

@(export)
rz_plugins_unload_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(util.rz_lib_close(core.lib, util.rz_str_trim_head_ro(argv[1]))))
}

@(export)
rz_plugins_lang_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_lang_plugins_print(core.lang, state, core.cons)
}

@(export)
rz_plugins_asm_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_asm_plugins_print(core, state, data_argument(argc, argv, 1))
}

@(export)
rz_plugins_asm_cpu_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_asm_cpu_plugin_print(core, state, argv[1])
}

@(export)
rz_plugins_core_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_core_plugins_print(core, state)
}

@(export)
rz_plugins_crypto_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_crypto_plugins_print(core.crypto, state, core.cons)
}

@(export)
rz_plugins_debug_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc > 1 {
		return data_status(config.rz_config_set(core.config, "dbg.backend", argv[1]) != nil)
	}
	return rz_core_debug_plugins_print(core, state)
}

@(export)
rz_plugins_hash_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_hash_plugins_print(core.hash, state, core.cons)
}

@(export)
rz_plugins_bin_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_bin_plugins_print(core.bin, state, core.cons)
}

@(export)
rz_plugins_io_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc == 1 {
		return rz_core_io_plugins_print(core.io, state, core.cons)
	}
	if !util.rz_lib_open(core.lib, argv[1]) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not load an IO plugin from '%s'\n", argv[1])
		return .Error
	}
	return .Ok
}

@(export)
rz_plugins_parser_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_parser_plugins_print(core.parser, state, core.cons)
}

// The same as iDl.
@(export)
rz_plugins_demanglers_print_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_cmd_info_demangle_list_handler(core, argc, argv, state)
}
