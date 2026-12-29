// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The help of rz-find.
package rz_main

import "core:c/libc"
import util "rz:util/odin"

@(rodata, private = "file")
OPTIONS := [?]cstring {
	"-a", "align", "Only accept aligned hits",
	"-b", "size", "Set block size",
	"-B", "", "Force to load the files as raw buffers",
	"-C", "", "Disable colors",
	"-e", "regex", "Search for regex matches (can be used multiple times)",
	"-E", "cmd", "Execute shell command for each file found.",
	"-R", "cmd", "Execute Rizin command for each search hit.",
	"-f", "from", "Start searching from address 'from'",
	"-F", "file", "Read the contents of the file and use it as keyword",
	"-h", "", "Show this help",
	"-i", "", "Identify filetype (magic signatures)",
	"-j", "", "Output in JSON",
	"-m", "", "Magic search, file-type carver",
	"-M", "str", "Set a binary mask to be applied on keywords",
	"-n", "", "Do not stop on read errors",
	"-r", "", "Print the hits of -e, -m, -s, -w and -x as rizin commands",
	"-s", "str", "Search for a specific string (can be used multiple times)",
	"-w", "str", "Search for a specific wide string (can be used multiple times). Assumes str is UTF-8.",
	"-I", "str", "Search for an entry in import table.",
	"-S", "str", "Search for a symbol in symbol table.",
	"-t", "to", "Stop search at address 'to'",
	"-q", "", "Quiet - do not show headings (filenames) above matching contents (default for searching a single file)",
	"-v", "", "Show version information",
	"-V", "", "Verbose: prints each file scanned",
	"-x", "hex", "Search for hexpair string (909090) (can be used multiple times)",
	"-X", "", "Show hexdump of search results",
	"-z", "", "Search for zero-terminated strings",
	"-Z", "", "Show string found on each search hit",
}

print_find_usage :: proc "contextless" () {
	libc.printf(
		TITLE_COLOR +
		"Usage: " +
		TITLE_RESET +
		"rz-find [-mXnrzZhqvCBV] [-a align] [-b sz] [-f/t from/to] [-[e|s|w|S|I] str] [-x hex] [-R cmd] -|file|dir ..\n",
	)
}

print_find_help :: proc "contextless" () {
	print_find_usage()
	util.rz_print_colored_help(&OPTIONS[0], len(OPTIONS), false)
}
