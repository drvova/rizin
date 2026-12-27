// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The help of rz-gg.
package rz_main

import "core:c/libc"
import util "rz:util/odin"

@(rodata, private = "file")
OPTIONS := [?]cstring {
	"-a", "arch", "Select architecture (x86, mips, arm)",
	"-b", "bits", "Set Register size (32, 64, ..)",
	"-B", "hexpairs", "Append some hexpair bytes",
	"-c", "k=v", "Set configuration options",
	"-C", "file", "Append contents of file",
	"-d", "off:dword", "Patch dword (4 bytes) at given offset",
	"-D", "off:qword", "Patch qword (8 bytes) at given offset",
	"-e", "encoder", "Use specific encoder. see -L",
	"-f", "format", "Output format (raw, c, pe, elf, mach0, python, javascript)",
	"-F", "", "Output native format (osx=mach0, linux=elf, ..)",
	"-h", "", "Show this help",
	"-i", "shellcode", "Include shellcode plugin, uses options. see -L",
	"-I", "path", "Add include path",
	"-k", "kernel", "Operating system's kernel (linux,bsd,osx,w32)",
	"-L", "", "List all plugins (shellcodes and encoders)",
	"-n", "dword", "Append 32bit number (4 bytes)",
	"-N", "qword", "Append 64bit number (8 bytes)",
	"-o", "file", "Output file",
	"-O", "", "Use default output file (filename without extension or a.out)",
	"-p", "padding", "Add padding after compilation (padding=n10s32)",
	"", "", "ntas : begin nop, trap, 'a', sequence",
	"", "", "NTAS : same as above, but at the end",
	"-P", "size", "Prepend debruijn sequence of given length",
	"-q", "fragment", "Debruijn pattern offset",
	"-r", "", "Show raw bytes instead of hexpairs",
	"-s", "", "Show assembler",
	"-S", "string", "Append a string",
	"-v", "", "Show version information",
	"-V", "", "Increase the verbosity",
	"-w", "off:hex", "Patch hexpairs at given offset",
	"-x", "", "Execute",
	"-X", "", "Execute rop chain, using the stack provided",
	"-z", "", "Output in C string syntax",
}

print_gg_usage :: proc "contextless" () {
	libc.printf(
		TITLE_COLOR +
		"Usage: " +
		TITLE_RESET +
		"rz-gg [-FOLsrxhvz] [-a arch] [-b bits] [-k os] [-o file] [-I path]\n" +
		"             [-i sc] [-e enc] [-B hex] [-c k=v] [-C file] [-p pad] [-q off]\n" +
		"             [-S string] [-f fmt] [-nN dword] [-dDw off:hex] file|f.asm|-\n",
	)
}

print_gg_help :: proc "contextless" () {
	print_gg_usage()
	util.rz_print_colored_help(&OPTIONS[0], len(OPTIONS), false)
}
