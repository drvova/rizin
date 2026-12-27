// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// What rizin prints about itself: the help, the paths and the versions.
package rz_main

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import crypto "rz:crypto/odin"
import debug "rz:debug/odin"
import demangler "rz:demangler/odin"
import diff "rz:diff/odin"
import egg "rz:egg/odin"
import flag "rz:flag/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import magic "rz:magic/odin"
import reg "rz:reg/odin"
import search "rz:search/odin"
import sign "rz:sign/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// Mirror RZ_SDB and RZ_SIGDB of rz_userconf.h, directories below a prefix. Mirrors
// RZ_DATADIR as well, which is the same directory as RZ_SDB.
@(private = "file")
DATA_DIRECTORY :: #config(RZ_SDB, "share/rizin")
@(private = "file")
SIGNATURE_DIRECTORY :: #config(RZ_SIGDB, "share/rizin/sigdb")
// Mirrors RZ_SDB_MAGIC.
@(private = "file")
MAGIC_DIRECTORY :: DATA_DIRECTORY + "/magic"
// Mirrors RZ_BINRC.
@(private = "file")
FORMAT_SCRIPT_DIRECTORY :: DATA_DIRECTORY + "/rc.d"
// Mirrors RZ_IS_PORTABLE.
@(private = "file")
IS_PORTABLE :: #config(RZ_IS_PORTABLE, false)

// Whether libmagic of the system is used instead of rz_magic.
@(private = "file")
USE_LIB_MAGIC :: #config(USE_LIB_MAGIC, false)

// Flag, argument and description of each option.
@(rodata, private = "file")
OPTIONS := [?]cstring {
	"--", "", "Run rizin without opening any file",
	"=", "", "Same as 'rizin malloc://512'",
	"- ", "", "Read file from stdin",
	"-=", "", "Perform R=! command to run all commands remotely",
	"-0", "", "Print \\x00 after init and every command",
	"-1", "", "Redirect stderr to stdout",
	"-2", "", "Close stderr file descriptor (silent warning messages)",
	"-a", "arch", "Set asm.arch",
	"-A", "", "Run 'aaa' command to analyze all referenced code",
	"-b", "bits", "Set asm.bits",
	"-B", "baddr", "Set base address for PIE binaries",
	"-c", "'cmd..'", "Execute rizin command",
	"-C", "", "File is host:port (alias for -cR+http://%s/cmd/)",
	"--cmd-catalog", "[json]", "Print command tree catalog and exit",
	"-d", "", "Debug the executable 'file' or running process 'pid'",
	"-D", "backend", "Enable debug mode (e cfg.debug=true)",
	"-e", "k=v", "Evaluate config var",
	"-E", "endian", "Endianness -E big or -E little",
	"-f", "", "Block size = file size",
	"-F", "binplug", "Force to use that rbin plugin",
	"-h, -hh", "", "Show help message, -hh for long",
	"-H", "[var]", "Display variable",
	"-i", "file", "Run script file",
	"-I", "file", "Run script file before the file is opened",
	"-k", "OS/kern", "Set asm.os (linux, macos, w32, netbsd, ...)",
	"-l", "lib", "Load plugin file",
	"-L", "", "List supported IO plugins",
	"-m", "addr", "Map file at given address (loadaddr)",
	"-M", "", "Do not demangle symbol names",
	"-n, -nn", "", "Do not load RzBin info (-nn only load bin structures)",
	"-N", "", "Do not load user settings and scripts",
	"-NN", "", "Do not load any script or plugin",
	"-q", "", "Quiet mode (no prompt) and quit after -i and -c",
	"-qq", "", "Quiet mode (no prompt) and force quit",
	"-p", "p.rzdb", "Load project file",
	"-r", "rz-run", "Specify rz-run profile to load (same as -e dbg.profile=X)",
	"-R", "rule", "Specify custom rz-run directive",
	"-s", "addr", "Initial seek",
	"-T", "", "Do not compute file hashes",
	"-u", "", "Set bin.filter=false to get raw sym/sec/cls names",
	"-v, -V", "", "Show rizin version (-V show lib versions)",
	"-w", "", "Open file in write mode",
	"-x", "", "Open without exec-flag (asm.emu will not work), See io.exec",
	"-X", "", "Same as -e bin.usextr=false (useful for dyldcache)",
	"-z, -zz", "", "Do not load strings or load them even in raw",
}

@(private = "file")
Path_Variable :: enum {
	Version,
	Prefix,
	Extra_Prefix,
	Magic,
	Include,
	Library,
	Signatures,
	Extra_Signatures,
	Library_Extension,
	Config,
	Data,
	Cache,
	Plugins,
	Extra_Plugins,
	User_Plugins,
	Is_Portable,
}

@(rodata, private = "file")
VARIABLE_NAMES := [Path_Variable]cstring {
	.Version           = "RZ_VERSION",
	.Prefix            = "RZ_PREFIX",
	.Extra_Prefix      = "RZ_EXTRA_PREFIX",
	.Magic             = "RZ_MAGICPATH",
	.Include           = "RZ_INCDIR",
	.Library           = "RZ_LIBDIR",
	.Signatures        = "RZ_SIGDB",
	.Extra_Signatures  = "RZ_EXTRA_SIGDB",
	.Library_Extension = "RZ_LIBEXT",
	.Config            = "RZ_CONFIGHOME",
	.Data              = "RZ_DATAHOME",
	.Cache             = "RZ_CACHEHOME",
	.Plugins           = "RZ_LIB_PLUGINS",
	.Extra_Plugins     = "RZ_EXTRA_PLUGINS",
	.User_Plugins      = "RZ_USER_PLUGINS",
	.Is_Portable       = "RZ_IS_PORTABLE",
}

// Returns the value for the caller to free, or nil if there is none.
@(private = "file")
path_variable :: proc "contextless" (sys_path: ^util.Path, variable: Path_Variable) -> cstring {
	switch variable {
	case .Version:
		return util.rz_str_dup(util.RZ_VERSION)
	case .Prefix:
		return util.rz_str_dup(util.rz_path_prefix(sys_path))
	case .Extra_Prefix:
		return cstring(util.rz_path_extra(nil))
	case .Magic:
		return cstring(util.rz_path_system(sys_path, MAGIC_DIRECTORY))
	case .Include:
		return cstring(util.rz_path_incdir(sys_path))
	case .Library:
		return cstring(util.rz_path_libdir(sys_path))
	case .Signatures:
		return cstring(util.rz_path_system(sys_path, SIGNATURE_DIRECTORY))
	case .Extra_Signatures:
		return cstring(util.rz_path_extra(SIGNATURE_DIRECTORY))
	case .Library_Extension:
		return util.rz_str_dup("so")
	case .Config:
		return cstring(util.rz_path_home_config())
	case .Data:
		return cstring(util.rz_path_home_prefix(DATA_DIRECTORY))
	case .Cache:
		return cstring(util.rz_path_home_cache())
	case .Plugins:
		return cstring(util.rz_path_system(sys_path, PLUGIN_DIRECTORY))
	case .Extra_Plugins:
		return cstring(util.rz_path_extra(PLUGIN_DIRECTORY))
	case .User_Plugins:
		return cstring(util.rz_path_home_prefix(PLUGIN_DIRECTORY))
	case .Is_Portable:
		return util.rz_str_dup("1" when IS_PORTABLE else "0")
	}
	return nil
}

// Prints the value of the variable name, of which the prefix "RZ_" can be missing, or
// nothing if it is unknown. Prints all variables if name is nil.
print_path_variables :: proc "contextless" (sys_path: ^util.Path, name: cstring) {
	print_value :: proc "contextless" (sys_path: ^util.Path, variable: Path_Variable, format: cstring) {
		value := path_variable(sys_path, variable)
		libc.printf(format, value if value != nil else "")
		util.free(rawptr(value))
	}
	names := VARIABLE_NAMES
	for variable_name, variable in names {
		if name == nil {
			libc.printf("%s=", variable_name)
			print_value(sys_path, variable, "%s\n")
			continue
		}
		start := 0 if util.rz_str_startswith(name, "RZ_") else len("RZ_")
		if cstring(([^]u8)(variable_name)[start:]) == name {
			print_value(sys_path, variable, "%s\n")
			return
		}
	}
}

@(private = "file")
print_environment_help :: proc "contextless" (sys_path: ^util.Path) {
	get :: proc "contextless" (values: ^[Path_Variable]cstring, variable: Path_Variable) -> cstring {
		return values[variable] if values[variable] != nil else ""
	}
	values: [Path_Variable]cstring
	for &value, variable in values {
		value = path_variable(sys_path, variable)
	}
	system_rc := util.rz_path_system_rc(sys_path)
	home_rc := util.rz_path_home_rc()
	config_rc := util.rz_path_home_config_rc()
	config_directory := util.rz_path_home_config_rcdir()
	format_directory := util.rz_path_home_prefix(FORMAT_SCRIPT_DIRECTORY)
	format_script := util.rz_file_path_join(cstring(format_directory), "bin-<format>")
	libc.printf(
		"Scripts:\n" +
		" system       %s\n" +
		" user         %s %s (and %s)\n" +
		" file         ${filename}.rz\n" +
		"Plugins:\n" +
		" binrc            %s (elf, elf64, mach0, ..)\n" +
		" RZ_USER_PLUGINS  %s\n" +
		" RZ_LIB_PLUGINS   %s\n" +
		" RZ_EXTRA_PLUGINS %s\n" +
		"Environment:\n" +
		" ANSICON             ansicon's W & H of the buffer and w & h of the window in the form of: \"WxH (wxh)\"\n" +
		" DEBUGINFOD_URLS     e bin.dbginfo.debuginfod_urls - use alternative debuginfod server\n" +
		" COLUMNS             terminal columns to use\n" +
		" RZ_ABORTLEVEL       target log level/severity when to abort (0:DEBUG, 1:VERBOSE, 2:INFO, 3:WARN, 4:ERROR, 5:FATAL)\n" +
		" RZ_COLOR            enables/disables colors support (0: none, 1: ansi, 2: 256, 3: truecolor)\n" +
		" RZ_CURL             whether to use curl (for SSL support)\n" +
		" RZ_DEBUG            if defined, show error messages and crash signal\n" +
		" RZ_DEBUG_ASSERT     set a breakpoint when hitting an assert\n" +
		" RZ_DEBUG_TOOL       debug tool to use when showing error messages and crash signal\n" +
		" RZ_DYLDCACHE_FILTER dyld cache filter (MacOS dynamic libraries location(s) at runtime)\n" +
		" RZ_HTTP_AUTHFILE    HTTP Authentification user file\n" +
		" RZ_LOGCOLORS        should the log output use colors\n" +
		" RZ_LOGFILE          logging output filename/path\n" +
		" RZ_LOGLEVEL         target log level/severity (0:DEBUG, 1:VERBOSE, 2:INFO, 3:WARN, 4:ERROR, 5:FATAL)\n" +
		" RZ_LOGSHOWSOURCES   should the log output contain src info (filename:lineno)\n" +
		" RZ_PIPE_IN          rzpipe cmd input (file descriptor)\n" +
		" RZ_PIPE_OUT         rzpipe cmd output (file descriptor)\n" +
		" RZ_MAGICPATH        %s\n" +
		" RZ_NOPLUGINS        do not load rizin shared plugins\n" +
		" RZ_RCFILE           %s (user preferences, batch script)\n" +
		" RZ_DATAHOME         %s\n" +
		" RZ_VERSION          contains the current version of rizin\n" +
		" SFLIBPATH           SFLib syscall library path\n" +
		"Paths:\n" +
		" RZ_PREFIX       %s\n" +
		" RZ_EXTRA_PREFIX %s\n" +
		" RZ_INCDIR       %s\n" +
		" RZ_LIBDIR       %s\n" +
		" RZ_SIGDB        %s\n" +
		" RZ_EXTRA_SIGDB  %s\n" +
		" RZ_LIBEXT       so\n",
		system_rc,
		home_rc,
		config_rc,
		config_directory,
		format_script,
		get(&values, .User_Plugins),
		get(&values, .Plugins),
		get(&values, .Extra_Plugins),
		get(&values, .Magic),
		home_rc,
		get(&values, .Data),
		get(&values, .Prefix),
		get(&values, .Extra_Prefix),
		get(&values, .Include),
		get(&values, .Library),
		get(&values, .Signatures),
		get(&values, .Extra_Signatures),
	)
	for value in values {
		util.free(rawptr(value))
	}
	util.free(system_rc)
	util.free(home_rc)
	util.free(config_rc)
	util.free(config_directory)
	util.free(format_directory)
	util.free(format_script)
}

print_rizin_help :: proc "contextless" (sys_path: ^util.Path, is_long: bool) {
	if !is_long {
		libc.printf(
			TITLE_COLOR + "Usage: " + TITLE_RESET +
			"rizin [-ACdfLMnNqStuvwzX] [-P patch] [-p prj] [-a arch] [-b bits] [-i file]\n" +
			"             [-s addr] [-B baddr] [-m maddr] [-c cmd] [-e k=v] file|pid|-|--|=\n",
		)
	}
	options := OPTIONS
	util.rz_print_colored_help(&options[0], len(options), false)
	if is_long {
		print_environment_help(sys_path)
	}
}

@(private = "file")
Library :: struct {
	name:    cstring,
	version: proc "c" () -> cstring,
}

// Compares the versions of all libraries with the one of this program and warns if one
// differs. Returns the exit code.
verify_library_versions :: proc "contextless" (is_printed: bool) -> (code: c.int) {
	libraries := [?]Library {
		{"rz_lib", util.rz_lib_version},
		{"rz_egg", egg.rz_egg_version},
		{"rz_arch", arch.rz_arch_version},
		{"rz_bin", binary.rz_bin_version},
		{"rz_cons", cons.rz_cons_version},
		{"rz_flag", flag.rz_flag_version},
		{"rz_core", core.rz_core_version},
		{"rz_crypto", crypto.rz_crypto_version},
		{"rz_debug", debug.rz_debug_version},
		{"rz_main", rz_main_version},
		{"rz_hash", hash.rz_hash_version},
		{"rz_io", io.rz_io_version},
		{"rz_magic", nil when USE_LIB_MAGIC else magic.rz_magic_version},
		{"rz_reg", reg.rz_reg_version},
		{"rz_sign", sign.rz_sign_version},
		{"rz_search", search.rz_search_version},
		{"rz_syscall", syscall.rz_syscall_version},
		{"rz_util", util.rz_util_version},
		{"rz_diff", diff.rz_diff_version},
		{"rz_demangler", demangler.rz_demangler_version},
	}
	if is_printed {
		libc.printf("%s  rizin\n", cstring(util.RZ_VERSION))
	}
	for library in libraries {
		if library.version == nil {
			continue
		}
		version := library.version()
		if version != util.RZ_VERSION {
			code = 1
		}
		if is_printed {
			libc.printf("%s  %s\n", version, library.name)
		}
	}
	if code != 0 {
		libc.fprintf(
			libc.stderr,
			"WARNING: rizin library versions mismatch!%s\n",
			cstring("" if is_printed else " See rizin -V"),
		)
	}
	return
}
