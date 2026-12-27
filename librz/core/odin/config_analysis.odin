// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables analysis.* and flirt.*.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// Mirrors RZ_ANALYSIS_BLOCK_MAX_SIZE.
@(private = "file")
BLOCK_MAX_SIZE :: 0xffff

@(rodata, private)
ANALYSIS_SETTINGS := [?]Setting {
	{
		kind = .Boolean,
		name = "analysis.detectwrites",
		value = "false",
		description = "Automatically reanalyze function after a write",
	},
	{name = "analysis.fcnprefix", value = "fcn", description = "Prefix new function names with this"},
	{
		name = "analysis.cc",
		compute = default_calling_convention,
		set = set_analysis_cc,
		description = "Specify default calling convention",
	},
	{
		name = "analysis.syscc",
		compute = default_syscall_convention,
		set = set_analysis_syscc,
		description = "Specify default syscall calling convention",
	},
	{
		name = "analysis.roregs",
		value = "gp,zero",
		set = set_analysis_roregs,
		description = "Comma separated list of register names to be readonly",
	},
	{
		kind = .Integer,
		name = "analysis.gp",
		set = set_analysis_gp,
		description = "Set the value of the GP register (MIPS)",
	},
	{
		kind = .Boolean,
		name = "analysis.gpfixed",
		value = "true",
		description = "Set gp register to analysis.gp before emulating each instruction in aae",
	},
	{
		name = "analysis.rnr",
		value = "false",
		set = set_analysis_rnr,
		description = "Recursive no return checks (EXPERIMENTAL)",
	},
	{
		name = "analysis.limits",
		value = "false",
		set = set_analysis_limits,
		description = "Restrict analysis to address range [analysis.from:analysis.to]",
	},
	{
		kind = .Integer,
		name = "analysis.from",
		number = -1,
		set = set_analysis_from,
		description = "Lower limit on the address range for analysis",
	},
	{
		kind = .Integer,
		name = "analysis.to",
		number = -1,
		set = set_analysis_to,
		description = "Upper limit on the address range for analysis",
	},
	{
		name = "analysis.in",
		value = "io.maps.x",
		set = set_analysis_in,
		description = "Specify search boundaries for analysis",
		options = "range,block,bin.segment,bin.segments,bin.segments.x,bin.segments.r,bin.section,bin.sections," +
		"bin.sections.rwx,bin.sections.r,bin.sections.rw,bin.sections.rx,bin.sections.wx,bin.sections.x," +
		"io.map,io.maps,io.maps.rwx,io.maps.r,io.maps.rw,io.maps.rx,io.maps.wx,io.maps.x,dbg.stack,dbg.heap," +
		"dbg.map,dbg.maps,dbg.maps.rwx,dbg.maps.r,dbg.maps.rw,dbg.maps.rx,dbg.maps.wx,dbg.maps.x,analysis.fcn," +
		"analysis.bb",
	},
	{kind = .Integer, name = "analysis.timeout", description = "Stop analyzing after a couple of seconds"},
	{
		name = "analysis.jmp.retpoline",
		value = "true",
		set = set_analysis_jmp_retpoline,
		description = "Analyze retpolines, may be slower if not needed",
	},
	{
		name = "analysis.armthumb",
		value = "false",
		set = set_analysis_armthumb,
		description = "aae computes arm/thumb changes (lot of false positives ahead)",
	},
	{
		name = "analysis.jmp.after",
		value = "true",
		set = set_analysis_jmp_after,
		description = "Continue analysis after jmp/ujmp",
	},
	{
		name = "analysis.trap.after",
		value = "false",
		set = set_analysis_trap_after,
		description = "Continue analysis after trap instructions.",
	},
	{
		name = "analysis.delay",
		value = "true",
		set = set_analysis_delay,
		description = "Enable delay slot analysis if supported by the architecture",
	},
	{
		kind = .Integer,
		name = "analysis.depth",
		number = 64,
		set = set_analysis_depth,
		description = "Max depth at code analysis",
	},
	{
		kind = .Integer,
		name = "analysis.graph_depth",
		number = 256,
		set = set_analysis_graph_depth,
		description = "Max depth for path search",
	},
	{
		kind = .Integer,
		name = "analysis.sleep",
		set = set_analysis_sleep,
		description = "Sleep N usecs every so often during analysis. Avoid 100% CPU usage",
	},
	{
		name = "analysis.ignbithints",
		value = "false",
		set = set_analysis_ignbithints,
		description = "Ignore the ahb hints (only obey asm.bits)",
	},
	{kind = .Boolean, name = "analysis.calls", value = "false", description = "Make basic af analysis walk into calls"},
	{
		kind = .Boolean,
		name = "analysis.golang.fcns",
		value = "true",
		description = "Analyze all recovered sym.go.* functions during Golang recovery",
	},
	{
		kind = .Boolean,
		name = "analysis.autoname",
		value = "false",
		description = "Speculatively set a name for the functions, may result in some false positives",
	},
	{
		kind = .Boolean,
		name = "analysis.hasnext",
		value = "false",
		description = "Continue analysis after each function",
	},
	{
		kind = .Integer,
		name = "analysis.nonull",
		set = set_analysis_nonull,
		description = "Do not analyze regions of N null bytes",
	},
	{kind = .Boolean, name = "analysis.esil", value = "false", description = "Use the new ESIL code analysis"},
	{
		name = "analysis.strings",
		value = "false",
		set = set_analysis_strings,
		description = "Identify and register strings during analysis (aar only)",
	},
	{
		name = "analysis.types.spec",
		value = "gcc",
		description = "Set profile for specifying format chars used in type analysis",
	},
	{
		kind = .Boolean,
		name = "analysis.types.verbose",
		value = "false",
		description = "Verbose output from type analysis",
	},
	{
		kind = .Boolean,
		name = "analysis.types.constraint",
		value = "true",
		description = "Enable constraint types analysis for variables",
	},
	{
		name = "analysis.vars",
		value = "true",
		set = set_analysis_vars,
		description = "Analyze local variables and arguments",
	},
	{
		kind = .Boolean,
		name = "analysis.vinfun",
		value = "true",
		description = "Search values in functions (aav) (false by default to only find on non-code)",
	},
	{
		kind = .Boolean,
		name = "analysis.vinfunrange",
		value = "false",
		description = "Search values outside function ranges (requires analysis.vinfun=false)\n",
	},
	{
		name = "analysis.norevisit",
		value = "false",
		set = set_analysis_norevisit,
		description = "Do not visit function analysis twice (EXPERIMENTAL)",
	},
	{
		name = "analysis.nopskip",
		value = "true",
		set = set_analysis_nopskip,
		description = "Skip nops at the beginning of functions",
	},
	{
		name = "analysis.hpskip",
		value = "false",
		set = set_analysis_hpskip,
		description = "Skip `mov reg, reg` and `lea reg, [reg] at the beginning of functions",
	},
	{
		name = "analysis.arch",
		value = syscall.SYSTEM_ARCH,
		set = set_asm_arch,
		description = "Select the architecture to use",
		refresh_options = refresh_analysis_archs,
	},
	{
		name = "analysis.cpu",
		value = syscall.SYSTEM_ARCH,
		set = set_asm_cpu,
		description = "Specify the analysis.cpu to use",
	},
	{name = "analysis.prelude", value = "", description = "Specify an hexpair to find preludes in code"},
	{
		kind = .Integer,
		name = "analysis.prelude.limit",
		number = 20 * 1024 * 1024,
		description = "Maximum size of the range to scan for preludes",
	},
	{
		name = "analysis.recont",
		value = "false",
		set = set_analysis_recont,
		description = "End block after splitting a basic block instead of error",
	},
	{
		name = "analysis.jmp.indir",
		value = "false",
		set = set_analysis_jmp_indir,
		description = "Follow the indirect jumps in function analysis",
	},
	{
		kind = .Integer,
		name = "analysis.ptrdepth",
		number = 3,
		description = "Maximum number of nested pointers to follow in analysis",
	},
	{
		kind = .Integer,
		name = "asm.lines.maxref",
		set = set_asm_lines_maxref,
		description = "Maximum number of reflines to be analyzed and displayed in asm.lines with pd",
	},
	{
		name = "analysis.jmp.tbl",
		value = "true",
		set = set_analysis_jmp_tbl,
		description = "Analyze jump tables in switch statements",
	},
	{
		kind = .Integer,
		name = "analysis.jmp.tblmax",
		number = 512,
		set = set_analysis_jmp_tblmax,
		description = "Maximum amount of entries to analyze in jump tables",
	},
	{
		kind = .Integer,
		name = "analysis.jmp.tblmaxoffset",
		number = 4096,
		set = set_analysis_jmp_tblmaxoffset,
		description = "Maximum offset from the jump table jump instruction to consider it valid",
	},
	{
		name = "analysis.jmp.cref",
		value = "false",
		set = set_analysis_jmp_cref,
		description = "Create references for conditional jumps",
	},
	{
		name = "analysis.jmp.ref",
		value = "true",
		set = set_analysis_jmp_ref,
		description = "Create references for unconditional jumps",
	},
	{
		name = "analysis.jmp.above",
		value = "true",
		set = set_analysis_jmp_above,
		description = "Jump above function pointer",
	},
	{
		name = "analysis.loads",
		value = "false",
		set = set_analysis_loads,
		description = "Define as dword/string/qword when analyzing load instructions",
	},
	{
		name = "analysis.datarefs",
		value = "false",
		set = set_analysis_datarefs,
		description = "Follow data references for code coverage",
	},
	{
		name = "analysis.brokenrefs",
		value = "false",
		set = set_analysis_brokenrefs,
		description = "Follow function references as well if function analysis was failed",
	},
	{
		name = "analysis.jmp.mid",
		value = "true",
		set = set_analysis_jmp_mid,
		description = "Continue analysis after jump to middle of instruction (x86 only)",
	},
	{
		name = "analysis.refstr",
		value = "false",
		set = set_analysis_refstr,
		description = "Search string references in data references",
	},
	{
		name = "analysis.trycatch",
		value = "true",
		set = set_analysis_trycatch,
		description = "Honor try.X.Y.{from,to,catch} flags",
	},
	{
		name = "analysis.bb.maxsize",
		value = "63K",
		set = set_analysis_bb_maxsize,
		description = "Maximum basic block size",
	},
	{
		name = "analysis.fcn_max_size",
		value = "256K",
		set = set_analysis_fcn_max_size,
		description = "Maximum function size (unspecified units)",
	},
	{name = "analysis.pushret", value = "false", set = set_analysis_pushret, description = "Analyze push+ret as jmp"},
	{
		name = "analysis.cpp.abi",
		value = "itanium",
		set = set_analysis_cpp_abi,
		description = "Select C++ ABI (Compiler)",
		options = "itanium,msvc",
	},
	{
		kind = .Plain_Boolean,
		name = "analysis.apply.signature",
		value = "true",
		description = "enables/disables auto-applying signatures to the loaded binary (see also flirt.sigdb.path)",
	},
	{
		kind = .Plain_Boolean,
		name = "analysis.resolve.pointers",
		value = "true",
		description = "enables/disables analysis of pointers to data sections.",
	},
}

@(rodata, private)
FLIRT_SETTINGS := [?]Setting {
	{
		name = "flirt.sig.library",
		value = "Built with rizin " + util.RZ_VERSION,
		description = "FLIRT library name for sig format",
	},
	{kind = .Integer, name = "flirt.sig.version", number = 10, description = "FLIRT version for sig format"},
	{
		name = "flirt.sig.file",
		value = "all",
		set = set_or_print_options,
		description = "FLIRT file list (comma separated) for sig format",
		options = "msdos,win,os2,netware,unix,other,all,none",
	},
	{
		name = "flirt.sig.os",
		value = "all",
		set = set_or_print_options,
		description = "FLIRT operating system list (comma separated) for sig format",
		options = "aixar,aout,ar,bin,coff,dos:com,dos:com:old,dos:exe,dos:exe:old,dosdrv,elf,intelhex,le,loader,lx," +
		"moshex,ne,nlm,omf,omflib,pe,pilot,srec,w32run,zip,all,none",
	},
	{
		kind = .Plain_Boolean,
		name = "flirt.sig.deflate",
		value = "false",
		description = "Enables/disables FLIRT zlib compression when creating a signature file (available only for .sig files)",
	},
	{
		kind = .Integer,
		name = "flirt.node.optimize",
		number = 2,
		description = "FLIRT optimization option when creating a signature file (none: 0, normal: 1, smallest: 2)",
	},
	{
		kind = .Plain_Boolean,
		name = "flirt.ignore.unknown",
		value = "true",
		description = "When enabled, on FLIRT creation it will ignore any function starting with `fcn.`",
	},
	{
		name = "flirt.sigdb.path",
		value = "",
		description = "Additional user defined rizin sigdb location to load on the filesystem.",
	},
	{
		kind = .Plain_Boolean,
		name = "flirt.sigdb.load.system",
		value = "true",
		description = "Load signatures from the system path",
	},
	{
		kind = .Plain_Boolean,
		name = "flirt.sigdb.load.extra",
		value = "true",
		description = "Load signatures from the extra path",
	},
	{
		kind = .Plain_Boolean,
		name = "flirt.sigdb.load.home",
		value = "true",
		description = "Load signatures from the home path",
	},
}

@(private = "file")
default_calling_convention :: proc "contextless" (core: ^Core) -> cstring {
	convention := arch.rz_analysis_cc_default(core.analysis)
	return util.rz_str_dup(convention if convention != nil else "")
}

@(private = "file")
default_syscall_convention :: proc "contextless" (core: ^Core) -> cstring {
	convention := arch.rz_analysis_syscc_default(core.analysis)
	return util.rz_str_dup(convention if convention != nil else "")
}

@(private = "file")
refresh_analysis_archs :: proc "contextless" (core: ^Core, node: ^config.Node) {
	iterator: util.Iterator
	if !arch.rz_analysis_plugin_iterator(core.analysis, &iterator) {
		return
	}
	defer util.rz_iterator_fini(&iterator)
	util.rz_set_s_clear(node.options)
	for plugin := (^^arch.Analysis_Plugin)(util.rz_iterator_next(&iterator));
	    plugin != nil;
	    plugin = (^^arch.Analysis_Plugin)(util.rz_iterator_next(&iterator)) {
		util.rz_set_s_add(node.options, plugin^.name)
	}
}

// Whether the value is "?", then this prints the calling conventions.
@(private = "file")
asks_for_conventions :: proc "contextless" (core: ^Core, value: cstring) -> bool {
	if value != "?" {
		return false
	}
	rz_core_types_calling_conventions_print(core, .Standard)
	return true
}

@(private)
set_analysis_cc :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if asks_for_conventions(core, node_text(data)) {
		return false
	}
	arch.rz_analysis_set_cc_default(core.analysis, node_text(data))
	return true
}

@(private)
set_analysis_syscc :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if asks_for_conventions(core, node_text(data)) {
		return false
	}
	arch.rz_analysis_set_syscc_default(core.analysis, node_text(data))
	return true
}

@(private)
set_analysis_roregs :: proc "c" (user, data: rawptr) -> c.bool {
	if registers := arch.rz_analysis_get_reg((^Core)(user).analysis); registers != nil {
		util.rz_list_free(registers.readonly)
		registers.readonly = util.rz_str_split_duplist(node_text(data), ",", true)
	}
	return true
}

@(private)
set_analysis_gp :: proc "c" (user, data: rawptr) -> c.bool {
	arch.rz_analysis_set_gp((^Core)(user).analysis, (^config.Node)(data).i_value)
	return true
}

@(private)
set_analysis_limits :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	from, to := max(u64), max(u64)
	if node_boolean(data) {
		from = config.rz_config_get_i(core.config, "analysis.from")
		to = config.rz_config_get_i(core.config, "analysis.to")
	}
	arch.rz_analysis_set_limits(core.analysis, from, to)
	return true
}

@(private)
set_analysis_from :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if config.rz_config_get_i(core.config, "analysis.limits") != 0 {
		to := config.rz_config_get_i(core.config, "analysis.to")
		arch.rz_analysis_set_limits(core.analysis, (^config.Node)(data).i_value, to)
	}
	return true
}

@(private)
set_analysis_to :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if config.rz_config_get_i(core.config, "analysis.limits") != 0 {
		from := config.rz_config_get_i(core.config, "analysis.from")
		arch.rz_analysis_set_limits(core.analysis, from, (^config.Node)(data).i_value)
	}
	return true
}

@(private)
set_analysis_rnr :: proc "c" (user, data: rawptr) -> c.bool {
	arch.rz_analysis_set_recursive_noreturn((^Core)(user).analysis, node_boolean(data))
	return true
}

@(private)
set_analysis_in :: proc "c" (user, data: rawptr) -> c.bool {
	value := node_text(data)
	if value == "?" {
		print_regions((^Core)(user).cons, "analysis.in")
		return false
	}
	if ([^]u8)(value)[0] == '?' {
		return false
	}
	analysis_options(user).noncode = c.int(libc.strchr(value, 'x') == nil)
	return true
}

@(private)
set_analysis_sleep :: proc "c" (user, data: rawptr) -> c.bool {
	arch.rz_analysis_set_sleep((^Core)(user).analysis, (^config.Node)(data).i_value)
	return true
}

@(private)
set_analysis_strings :: proc "c" (user, data: rawptr) -> c.bool {
	if node_boolean(data) {
		config.rz_config_set((^Core)(user).config, "bin.strings", "false")
	}
	return true
}

@(private)
set_asm_lines_maxref :: proc "c" (user, data: rawptr) -> c.bool {
	arch.rz_analysis_set_max_reflines((^Core)(user).analysis, node_integer(data))
	return true
}

@(private)
set_analysis_jmp_tblmaxoffset :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).jmptbl_maxoffset = u32(min((^config.Node)(data).i_value, u64(max(u32))))
	return true
}

@(private)
set_analysis_bb_maxsize :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).bb_max_size = c.int(min((^config.Node)(data).i_value, BLOCK_MAX_SIZE))
	return true
}

@(private)
set_analysis_cpp_abi :: proc "c" (user, data: rawptr) -> c.bool {
	if asks_for_options(user, data) {
		return false
	}
	core := (^Core)(user)
	switch value := node_text(data); value {
	case "itanium":
		arch.rz_analysis_set_cpp_abi(core.analysis, .Itanium)
		return true
	case "msvc":
		arch.rz_analysis_set_cpp_abi(core.analysis, .Msvc)
		return true
	case "":
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: analysis.cpp.abi: cannot find '%s'\n", value)
	}
	return false
}

@(private)
set_analysis_jmp_retpoline :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).retpoline = node_boolean(data)
	return true
}

@(private)
set_analysis_armthumb :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).armthumb = node_boolean(data)
	return true
}

@(private)
set_analysis_jmp_after :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).afterjmp = node_integer(data)
	return true
}

@(private)
set_analysis_trap_after :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).aftertrap = node_integer(data)
	return true
}

@(private)
set_analysis_delay :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).delay = node_boolean(data)
	return true
}

@(private)
set_analysis_depth :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).depth = node_integer(data)
	return true
}

@(private)
set_analysis_graph_depth :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).graph_depth = node_integer(data)
	return true
}

@(private)
set_analysis_ignbithints :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).ignbithints = node_boolean(data)
	return true
}

@(private)
set_analysis_nonull :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).nonull = node_integer(data)
	return true
}

@(private)
set_analysis_vars :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).vars = node_boolean(data)
	return true
}

@(private)
set_analysis_norevisit :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).norevisit = node_boolean(data)
	return true
}

@(private)
set_analysis_nopskip :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).nopskip = node_integer(data)
	return true
}

@(private)
set_analysis_hpskip :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).hpskip = node_integer(data)
	return true
}

@(private)
set_analysis_recont :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).recont = node_integer(data)
	return true
}

@(private)
set_analysis_jmp_indir :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).ijmp = node_boolean(data)
	return true
}

@(private)
set_analysis_jmp_tbl :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).jmptbl = node_integer(data)
	return true
}

@(private)
set_analysis_jmp_tblmax :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).jmptbl_maxcount = node_integer(data)
	return true
}

@(private)
set_analysis_jmp_cref :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).cjmpref = node_integer(data)
	return true
}

@(private)
set_analysis_jmp_ref :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).jmpref = node_integer(data)
	return true
}

@(private)
set_analysis_jmp_above :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).jmpabove = node_integer(data)
	return true
}

@(private)
set_analysis_loads :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).loads = node_boolean(data)
	return true
}

@(private)
set_analysis_datarefs :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).followdatarefs = node_integer(data)
	return true
}

@(private)
set_analysis_brokenrefs :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).followbrokenfcnsrefs = node_integer(data)
	return true
}

@(private)
set_analysis_jmp_mid :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).jmpmid = node_boolean(data)
	return true
}

@(private)
set_analysis_refstr :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).searchstringrefs = node_integer(data)
	return true
}

@(private)
set_analysis_trycatch :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).trycatch = node_boolean(data)
	return true
}

@(private)
set_analysis_fcn_max_size :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).fcn_max_size = node_integer(data)
	return true
}

@(private)
set_analysis_pushret :: proc "c" (user, data: rawptr) -> c.bool {
	analysis_options(user).pushret = node_boolean(data)
	return true
}
