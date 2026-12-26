// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The help of rz-ax.
package rz_main

import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
FLAG :: util.COLOR_GREEN
@(private = "file")
VALUE :: util.COLOR_YELLOW
@(private = "file")
PLAIN :: util.COLOR_RESET_ALL

// The example of an option can be empty.
@(private = "file")
Help_Row :: struct {
	flag, argument, description, example: cstring,
}

@(rodata, private = "file")
CONVERSIONS := [?]Help_Row {
	{description = "int     -> hex", example = "rz-ax 10"},
	{description = "hex     -> int", example = "rz-ax 0xa"},
	{description = "-int    -> hex", example = "rz-ax -77"},
	{description = "-int    -> bits", example = "rz-ax '-77 & 0xffffffffffffffff'"},
	{description = "-hex    -> int", example = "rz-ax 0xffffffb3"},
	{description = "int     -> bin", example = "rz-ax b30"},
	{description = "int     -> ternary", example = "rz-ax t42"},
	{description = "int     -> oct", example = "rz-ax Ox12"},
	{description = "bin     -> int", example = "rz-ax 0b1010"},
	{description = "oct     -> int", example = "rz-ax 0o17"},
	{description = "ternary -> int", example = "rz-ax 0t212"},
	{description = "float   -> hex", example = "rz-ax 3.33f"},
	{description = "hex     -> float", example = "rz-ax Fx40551ed8"},
	{description = "hex     -> bin", example = "rz-ax Bx63"},
	{description = "hex     -> ternary", example = "rz-ax Tx23"},
	{description = "raw     -> hex", example = "rz-ax " + FLAG + "-S" + PLAIN + " < /binfile"},
	{description = "hex     -> raw", example = "rz-ax " + FLAG + "-s" + PLAIN + " 414141"},
}

@(rodata, private = "file")
EXPRESSIONS := [?]Help_Row {
	{description = "arithmetic", example = "rz-ax '3 * (10 + 2)'"},
	{description = "bit-vector width", example = "rz-ax 5u8+3u8"},
	{description = "automatic big number", example = "rz-ax 2**64"},
	{description = "built-in function", example = "rz-ax min(0x10,0x20)"},
	{description = "variable binding", example = "rz-ax 'x=10;x*4'"},
}

@(rodata, private = "file")
OPTIONS := [?]Help_Row {
	{"=N", "", "print the result in base N", "rz-ax " + FLAG + "=" + VALUE + "10" + PLAIN + " 0x46"},
	{"-a", "", "show the ascii table", "rz-ax " + FLAG + "-a" + PLAIN},
	{"-b", "", "bin -> str", "rz-ax " + FLAG + "-b" + PLAIN + " 01000101 01110110"},
	{"-B", "", "str -> bin", "rz-ax " + FLAG + "-B" + PLAIN + " hello"},
	{"-d", "", "print integers in base 10", "rz-ax " + FLAG + "-d" + PLAIN + " 3           # 3, not 0x3"},
	{"-D", "", "base64 decode", "rz-ax " + FLAG + "-D" + PLAIN + " cml6aW4="},
	{"-e", "", "swap endianness", "rz-ax " + FLAG + "-e" + PLAIN + " 0x33"},
	{"-E", "", "base64 encode", "rz-ax " + FLAG + "-E" + PLAIN + " rizin"},
	{"-f", "", "keep the fractional part", "rz-ax " + FLAG + "-f" + PLAIN + " 6.3+2.1"},
	{"-F", "", "slurp code from stdin as hex", "rz-ax " + FLAG + "-F" + PLAIN + " < shellcode.[c/py/js]"},
	{"-h", "", "show this help", ""},
	{"-H", "", "show the long help", "conversions, syntax, operators"},
	{"-i", "", "dump as a C byte array", "rz-ax " + FLAG + "-i" + PLAIN + " < bytes"},
	{"-I", "", "IP address <-> LONG", "rz-ax " + FLAG + "-I" + PLAIN + " 3530468537"},
	{"-k", "", "keep the input base", "rz-ax " + FLAG + "-k" + PLAIN + " 33+3       # 36"},
	{"-l", "", "append a newline to output", "for " + FLAG + "-E" + PLAIN + " / " + FLAG + "-D" + PLAIN + " / " + FLAG + "-r" + PLAIN + " / ..."},
	{"-L", "", "bin -> hex (big number)", "rz-ax " + FLAG + "-L" + PLAIN + " 111111111  # 0x1ff"},
	{"-m", "", "MS-DOS timestamp -> str", "rz-ax " + FLAG + "-m" + PLAIN + " 1234567890"},
	{"-n", "", "int -> hex pairs", "rz-ax " + FLAG + "-n" + PLAIN + " 0x1234     # 34120000"},
	{"-N", "", "int -> escaped raw bytes", "rz-ax " + FLAG + "-N" + PLAIN + " 0x1234     # \\x34\\x12\\x00\\x00"},
	{"-o", "", "octal str -> raw", "rz-ax " + FLAG + "-o" + PLAIN + " \\162 \\172   # rz"},
	{"-p", "", "positions of the set bits", "rz-ax " + FLAG + "-p" + PLAIN + " 0xb3"},
	{"-r", "", "rizin command output", "rz-ax " + FLAG + "-r" + PLAIN + " 0x1234"},
	{"-s", "", "hex str -> raw", "rz-ax " + FLAG + "-s" + PLAIN + " 43 4a 50"},
	{"-S", "", "raw -> hex str", "rz-ax " + FLAG + "-S" + PLAIN + " < /bin/ls > ls.hex"},
	{"-t", "", "Unix timestamp -> str", "rz-ax " + FLAG + "-t" + PLAIN + " 1234567890"},
	{"-u", "", "human readable units", "rz-ax " + FLAG + "-u" + PLAIN + " 389289238  # 371.3M"},
	{"-v", "", "show the version", ""},
	{"-w", "", "sign-extend a signed word", "rz-ax " + FLAG + "-w" + PLAIN + " 16 0xffff"},
	{"-W", "", "Win32 timestamp -> str", "rz-ax " + FLAG + "-W" + PLAIN + " 1234567890"},
	{"-x", "", "djb2 hash of a string", "rz-ax " + FLAG + "-x" + PLAIN + " linux osx"},
}

@(private = "file")
print_rows :: proc "contextless" (rows: []Help_Row) {
	COLUMNS :: 4
	cells: [len(OPTIONS) * COLUMNS]cstring
	for row, i in rows {
		cells[i * COLUMNS] = row.flag
		cells[i * COLUMNS + 1] = row.argument
		cells[i * COLUMNS + 2] = row.description
		cells[i * COLUMNS + 3] = nil if row.example == "" else row.example
	}
	util.rz_print_colored_help(&cells[0], uint(len(rows) * COLUMNS), true)
}

@(private = "file")
OPERATORS ::
	"\n" + TITLE_COLOR + "Operators" + PLAIN + " (C precedence)\n" +
	"  **                power     (2**10; note ^ is XOR, not power)\n" +
	"  * / %             multiply, divide, modulo\n" +
	"  sdiv smod         signed divide, signed modulo\n" +
	"  + -               add, subtract (unary - negates)\n" +
	"  << >>             logical shift left, right\n" +
	"  sar               arithmetic (sign-extending) shift right\n" +
	"  <<< >>>           rotate left, right\n" +
	"  & | ^ ~           and, or, xor, not\n" +
	"  < <= > >= == !=   comparisons, yielding 0 or 1\n" +
	"  ?:                ternary   (cond ? a : b)\n"

@(private = "file")
LITERALS ::
	"\n" + TITLE_COLOR + "Literals" + PLAIN + "\n" +
	"  0x 0o 0t 0b       hex, octal, ternary, binary\n" +
	"  uN                bit-vector of N bits   (5u8, 1u32, 3u1024)\n" +
	"  KiB MiB GiB ...   size units             (4KiB)\n" +
	"  fn(...)           built-ins: min max gcd sqrt log2 popcount clz ctz ...\n"

ax_print_help :: proc "contextless" (is_long: bool) {
	libc.printf(
		TITLE_COLOR + "Usage:" + PLAIN + " rz-ax [options] [expression ...]\n" +
		"\n" +
		"Converts numbers between bases and evaluates RzNum expressions.\n" +
		"Without an expression, reads one per line from stdin.\n",
	)
	libc.printf("\n" + TITLE_COLOR + "Options" + PLAIN + "\n")
	print_rows(OPTIONS[:])
	if !is_long {
		libc.printf(
			"\nRun " + FLAG + "rz-ax -H" + PLAIN + " for the conversion table, the expression\n" +
			"syntax and the operator list, or see the rz-ax(1) man page.\n",
		)
		return
	}
	libc.printf("\n" + TITLE_COLOR + "Conversions" + PLAIN + "\n")
	print_rows(CONVERSIONS[:])
	libc.printf(
		" Trailing base suffixes (101b, 35o, 212t) still work but are\n" +
		" deprecated; prefer the 0b / 0o / 0t prefixes.\n",
	)
	libc.printf("\n" + TITLE_COLOR + "Expressions" + PLAIN + "\n")
	print_rows(EXPRESSIONS[:])
	libc.printf(
		" Quote an expression containing spaces so it stays a single\n" +
		" argument; otherwise every argument is converted on its own.\n",
	)
	libc.printf("%s", cstring(OPERATORS + LITERALS))
	libc.printf("\nSee the rz-ax(1) man page for the complete reference.\n")
}
