// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints bytes in the encoding of URLs.
package rz_core

import "core:c"
import util "rz:util/odin"

@(private = "file")
print_url :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	options: util.Stringify_Options,
) -> Command_Status {
	options := options
	length := length_argument(core, argc, argv)
	if length == 0 {
		return .Ok
	}
	bytes := bytes_at_seek(core, length)
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	options.buffer = bytes
	options.length = u32(length)
	options.urlencode = true
	print_stringified(core, &options)
	return .Ok
}

@(export)
rz_print_url_encode_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_url(core, argc, argv, {encoding = .Ascii})
}

@(export)
rz_print_url_encode_wide_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_url(core, argc, argv, {encoding = .Utf16_LE})
}

@(export)
rz_print_url_encode_zero_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_url(core, argc, argv, {encoding = .Ascii, stop_at_nil = true, stop_at_unprintable = true})
}
