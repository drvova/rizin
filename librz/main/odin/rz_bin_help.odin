// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The help of rz-bin.
package rz_main

import "core:c/libc"
import util "rz:util/odin"

// Flag, argument and description of each option.
@(rodata, private = "file")
OPTIONS := [?]cstring {
	"-@", "addr", "Show section, symbol, or import at the given address",
	"-A", "", "List sub-binaries and their arch-bits pairs",
	"-a", "arch", "Set arch (x86, arm, .. or <arch>_<bits>)",
	"-b", "bits", "Set bits (32, 64 ...)",
	"-B", "addr", "Override base address (pie bins)",
	"-c", "", "List classes",
	"-cc", "", "List classes in header format",
	"-C", "fmt:C:D", "Create [elf,mach0,pe] with Code and Data hexpairs (see -a)",
	"-d", "", "Show debug/dwarf information",
	"-dd", "", "Load debug/dwarf information from debuginfod server",
	"-D", "lang name", "Demangle symbol name (-D all for bin.demangle=true)",
	"-e", "", "Entrypoint",
	"-ee", "", "Constructor/destructor entrypoints",
	"-E", "", "Globally exportable symbols",
	"-f", "mach", "Select sub-binary for the machine [mach].",
	"-F", "binfmt", "Force to use that bin plugin (ignore header check)",
	"-g", "", "Same as -SMZIHVResizcld -SS -SSS -ee (show all info)",
	"-G", "addr", "Load address . offset to header",
	"-h", "", "Show this help",
	"-H", "", "Header fields",
	"-i", "", "Import (symbols imported from libraries)",
	"-I", "", "Binary info",
	"-j", "", "Output in JSON",
	"-k", "sdb-query", "Run sdb query. for example: '*'",
	"-K", "algo", "Calculate checksums (md5, sha1, ..)",
	"-l", "", "Linked libraries",
	"-L", "[plugin]", "List supported bin plugins or plugin details",
	"-m", "addr", "Show source line at addr",
	"-M", "", "Main (show address of main symbol)",
	"-n", "str", "Show section, symbol or import named str",
	"-N", "min:max", "Force min:max number of chars per string (see -z and -zz)",
	"-o", "str", "Output file/folder for write operations (out by default)",
	"-O", "str", "Write/extract operations (-O help)",
	"-p", "", "Show physical addresses",
	"-P", "", "Show debug/pdb information",
	"-PP", "", "Download pdb file for binary",
	"-q", "", "Quiet mode, just show fewer data",
	"-qq", "", "Show less info (no offset/size for -z for ex.)",
	"-Q", "", "Show load address used by dlopen (non-aslr libs)",
	"-r", "", "Show output in rizin format",
	"-R", "", "Show relocations",
	"-s", "", "Symbols",
	"-S", "", "Sections",
	"-SS", "", "Segments",
	"-SSS", "", "Sections mapping to segments",
	"-T", "", "Display file signature",
	"-u", "", "Unfiltered (no rename duplicated symbols/sections)",
	"-U", "", "Resources",
	"-v", "", "Show version information",
	"-V", "", "Show binary version information",
	"-w", "", "Display try/catch blocks",
	"-x", "", "Extract bins contained in file",
	"-Y", "", "Calculate all the possibles base address candidates of a firmware bin",
	"-z", "", "Show strings (from data section)",
	"-zz", "", "Show strings (from raw strings from bin)",
	"-zzz", "", "Dump raw strings to stdout (for huge files)",
	"-Z", "", "Guess size of binary program",
}

print_bin_usage :: proc "contextless" () {
	libc.printf(
		TITLE_COLOR + "Usage: " + TITLE_RESET +
		"rz-bin [-AcdeEghHiIjlLMqrRsSUvVxzZ] [-@ at] [-a arch] [-b bits] [-B addr]\n" +
		"              [-C F:C:D] [-f str] [-m addr] [-n str] [-N m:M] [-P pdb]\n" +
		"              [-o str] [-O str] [-k query] [-D lang symname] file\n",
	)
}

print_bin_help :: proc "contextless" () {
	print_bin_usage()
	options := OPTIONS
	util.rz_print_colored_help(&options[0], len(options), false)
	libc.printf(
		"Environment:\n" +
		" RZ_BIN_CODESIGN_VERBOSE:                               # make code signatures verbose\n" +
		" RZ_BIN_DEBUGINFOD_URLS:  e bin.dbginfo.debuginfod_urls # use alternative debuginfod server\n" +
		" RZ_BIN_DEMANGLE=0:       e bin.demangle                # do not demangle symbols\n" +
		" RZ_BIN_LANG:             e bin.lang                    # assume lang for demangling\n" +
		" RZ_BIN_MAXSTRBUF:        e search.str.max_length       # specify maximum buffer size\n" +
		" RZ_BIN_PDBSERVER:        e pdb.server                  # use alternative PDB server\n" +
		" RZ_BIN_PREFIX:           e bin.prefix                  # prefix symbols/sections/relocs with a specific string\n" +
		" RZ_BIN_STRFILTER:        e bin.str.filter              # rizin -qc 'e bin.str.filter=?' -\n" +
		" RZ_BIN_STRPURGE:         e bin.str.purge               # try to purge false positives\n" +
		" RZ_BIN_SYMSTORE:         e pdb.symstore                # path to downstream PDB symbol store\n" +
		" RZ_CONFIG:                                             # config file\n" +
		" RZ_COLOR:                                              # enables/disables colors support\n" +
		" RZ_UTF8:                                               # enables/disables utf8 support\n" +
		" RZ_NOPLUGINS:                                          # do not load plugins\n",
	)
}
