// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import egg "rz:egg/odin"
import syscall "rz:syscall/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Mirrors RZ_SYS_ARCH, and RZ_SYS_OS.
when ODIN_ARCH == .amd64 || ODIN_ARCH == .i386 {
	SYSTEM_ARCH :: "x86"
} else when ODIN_ARCH == .arm64 || ODIN_ARCH == .arm32 {
	SYSTEM_ARCH :: "arm"
} else when ODIN_ARCH == .riscv64 {
	SYSTEM_ARCH :: "riscv"
} else {
	#panic("RZ_SYS_ARCH is not known for this architecture")
}

SYSTEM_OS :: "linux"

// Mirrors RZ_SDB_ARCH_CPUS and RZ_SDB_ARCH_PLATFORMS.
@(private = "file")
CPUS_DIRECTORY :: arch.RZ_SDB + "/asm/cpus"
@(private = "file")
PLATFORMS_DIRECTORY :: arch.RZ_SDB + "/arch/platforms"

// The bits if the plugin has none: 64 only where RZ_SYS_BITS has no other size.
@(private = "file")
DEFAULT_BITS :: 32

@(export)
rz_core_get_arch :: proc "c" (core: ^Core) -> cstring {
	if !util.precondition(core != nil && core.rasm != nil) {
		return SYSTEM_ARCH
	}
	return arch.rz_asm_get_arch(core.rasm)
}

@(export)
rz_core_get_bits :: proc "c" (core: ^Core) -> u32 {
	if !util.precondition(core != nil && core.rasm != nil) {
		return DEFAULT_BITS
	}
	bits := u32(arch.rz_asm_get_bits(core.rasm))
	return bits if bits > 0 else DEFAULT_BITS
}

@(export)
rz_core_get_cpu :: proc "c" (core: ^Core) -> cstring {
	if !util.precondition(core != nil && core.rasm != nil) {
		return SYSTEM_ARCH
	}
	cpu := arch.rz_asm_get_cpu(core.rasm)
	return rz_core_get_arch(core) if util.str_is_empty(cpu) else cpu
}

@(export)
rz_core_get_os :: proc "c" (core: ^Core) -> cstring {
	if !util.precondition(core != nil && core.analysis != nil) {
		return SYSTEM_OS
	}
	os := arch.rz_analysis_get_os(core.analysis)
	return SYSTEM_OS if util.str_is_empty(os) else os
}

@(private = "file")
current_parser :: proc "contextless" (core: ^Core) -> cstring {
	plugin := core.parser.cur
	if plugin != nil && !util.str_is_empty(plugin.name) {
		return plugin.name
	}
	return SYSTEM_ARCH + ".pseudo"
}

@(private = "file")
update_bits_options :: proc "contextless" (core: ^Core, name: cstring) {
	node := config.rz_config_node_get(core.config, name)
	if node == nil {
		return
	}
	util.rz_set_s_clear(node.options)
	bits := u32(arch.rz_asm_get_plugin_bits(core.rasm))
	for i in uint(0) ..< 32 {
		if bits & (1 << i) != 0 {
			text := util.rz_str_newf("%u", u32(1) << i)
			util.rz_set_s_add(node.options, text)
			util.free(rawptr(text))
		}
	}
}

@(private = "file")
update_options :: proc "contextless" (core: ^Core, name, comma_separated: cstring) {
	node := config.rz_config_node_get(core.config, name)
	if node == nil {
		return
	}
	if util.str_is_empty(comma_separated) {
		util.rz_set_s_clear(node.options)
		return
	}
	util.rz_set_s_free(node.options)
	node.options = util.rz_str_split_dupset(comma_separated, ",", true)
}

// Information of the first open binary with this architecture, or nil.
@(private = "file")
find_bin_info :: proc "contextless" (core: ^Core, name: cstring) -> ^binary.Bin_Info {
	if util.str_is_empty(name) {
		return nil
	}
	for node := core.files.head if core.files != nil else nil; node != nil; node = node.next {
		for pointer in util.pointers(&(^Core_File)(node.val).binfiles) {
			info := binary.rz_bin_object_get_info((^binary.Bin_File)(pointer).o)
			if info != nil && info.arch != nil && info.arch == name {
				return info
			}
		}
	}
	return nil
}

// The binary has priority over the setting of the plugin, as long as the plugin supports it.
@(private = "file")
is_big_endian_by_default :: proc "contextless" (core: ^Core) -> bool {
	big_endian := bool(arch.rz_asm_is_big_endian_set(core.rasm))
	if info := find_bin_info(core, rz_core_get_arch(core)); info != nil {
		big_endian = bool(info.big_endian)
	}
	supported := arch.rz_asm_get_endianness(core.rasm)
	if supported == arch.SYSTEM_ENDIAN_NONE || supported == arch.SYSTEM_ENDIAN_BI {
		return big_endian
	}
	return big_endian && supported & arch.SYSTEM_ENDIAN_BIG != 0
}

@(private = "file")
set_endianness :: proc "contextless" (core: ^Core, big_endian: bool) {
	arch.rz_asm_set_big_endian(core.rasm, c.bool(big_endian))
	arch.rz_analysis_set_big_endian(core.analysis, c.int(big_endian))
	// Not every architecture has an analysis plugin, which sets it for the types, but types and
	// the printing commands need it in any case.
	types.rz_type_db_set_endian(arch.rz_analysis_get_type_db(core.analysis), c.bool(big_endian))
	core.print.big_endian = c.int(big_endian)
	if core.dbg != nil && core.dbg.bp != nil {
		core.dbg.bp.endian = c.int(big_endian)
	}
}

@(private = "file")
update_syscall_database :: proc "contextless" (core: ^Core) {
	calls := arch.rz_analysis_get_syscall(core.analysis)
	if calls.db != nil {
		util.sdb_ns_set(core.sdb, "syscall", calls.db)
	} else {
		util.sdb_ns_unset(core.sdb, "syscall", nil)
	}
}

@(private = "file")
set_os :: proc "contextless" (core: ^Core, name: cstring, bits: u32, cpu, os: cstring) {
	arch.rz_analysis_set_os(core.analysis, os)
	cpu := rz_core_get_cpu(core) if util.str_is_empty(cpu) else cpu
	calls := arch.rz_analysis_get_syscall(core.analysis)
	syscall.rz_syscall_setup(calls, core.sys_path, name, c.int(bits), cpu, os)
	update_syscall_database(core)
	is_segmented := bits == 16 && name != nil && name == "x86"
	config.rz_config_set_b(core.config, "asm.segoff", c.bool(is_segmented))
	rz_core_analysis_cc_init(core)
}

@(private = "file")
update_text_alignment :: proc "contextless" (core: ^Core) {
	alignment := max(u32(arch.rz_analysis_archinfo(core.analysis, .Text_Align)), 1)
	arch.rz_asm_set_pc_align(core.rasm, alignment)
	arch.rz_analysis_set_pc_align(core.analysis, alignment)
}

// Returns an owned path, or nil after a warning.
@(private = "file")
system_directory :: proc "contextless" (core: ^Core, name: cstring) -> cstring {
	directory := cstring(util.rz_path_system(core.sys_path, name))
	if directory == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: failed to get %s via sys path\n", name)
	}
	return directory
}

@(private = "file")
set_cpu :: proc "contextless" (core: ^Core, name, cpu, platform: cstring) {
	cpu, platform := cpu, platform
	if util.str_is_empty(cpu) {
		cpu = rz_core_get_cpu(core)
	} else {
		arch.rz_asm_set_cpu(core.rasm, cpu)
		arch.rz_analysis_set_cpu(core.analysis, cpu)
	}
	update_text_alignment(core)

	cpus := system_directory(core, CPUS_DIRECTORY)
	if cpus == nil {
		return
	}
	arch.rz_platform_profiles_init(arch.rz_analysis_get_arch_target(core.analysis), cpu, name, cpus)
	util.free(rawptr(cpus))

	if util.str_is_empty(platform) {
		platform = arch.rz_asm_get_platforms(core.rasm)
	} else {
		arch.rz_asm_set_platforms(core.rasm, platform)
	}

	platforms := system_directory(core, PLATFORMS_DIRECTORY)
	if platforms == nil {
		return
	}
	index := arch.rz_analysis_get_platform_target(core.analysis)
	arch.rz_platform_target_index_init(index, name, cpu, platform, platforms)
	util.free(rawptr(platforms))
}

@(private = "file")
default_bits :: proc "contextless" (core: ^Core, name: cstring) -> u32 {
	info := find_bin_info(core, name)
	if info == nil || info.bits < 1 {
		return u32(arch.rz_asm_get_bits(core.rasm))
	}
	return u32(info.bits)
}

@(private = "file")
add_plugin_config :: proc "contextless" (core: ^Core) {
	name := rz_core_get_arch(core)
	settings := arch.rz_asm_get_new_config(core.rasm)
	if settings == nil {
		return
	}
	if !util.ht_sp_insert(core.plugin_configs, name, settings) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: plugin '%s' was already added.\n", name)
		config.rz_config_free(settings)
	}
}

// Some architectures, like m68k, have no analysis plugin, so that is not an error.
@(private = "file")
use_plugins :: proc "contextless" (core: ^Core, name: cstring) -> bool {
	util.ht_sp_delete(core.plugin_configs, rz_core_get_arch(core))
	is_used := bool(arch.rz_asm_use(core.rasm, name))
	if !is_used {
		add_plugin_config(core)
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: asm.arch: cannot set '%s'\n", name)
		return false
	}
	if !arch.rz_analysis_use(core.analysis, name) {
		util.rz_log(#procedure, #file, #line, .Info, nil, "core: analysis.arch: cannot set '%s'\n", name)
	}
	add_plugin_config(core)
	return true
}

@(private = "file")
set_bits :: proc "contextless" (core: ^Core, bits: u32) -> bool {
	if arch.rz_asm_set_bits(core.rasm, c.int(bits)) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: asm.bits: cannot set '%u'\n", bits)
		return false
	}
	if !arch.rz_analysis_set_bits(core.analysis, c.int(bits)) {
		util.rz_log(#procedure, #file, #line, .Info, nil, "core: analysis.bits: cannot set '%u'\n", bits)
	}
	return true
}

@(private = "file")
update_arch :: proc "contextless" (core: ^Core, new_arch: cstring, new_bits: u32, cpu, new_os, platform: cstring) -> bool {
	name, bits, os := new_arch, new_bits, new_os
	parser: [32]u8
	if !util.str_is_empty(name) {
		use_plugins(core, name) or_return
		if bits == 0 {
			bits = default_bits(core, name)
		}
		libc.snprintf(raw_data(&parser), len(parser), "%s.pseudo", name)
	}
	if bits > 0 {
		set_bits(core, bits) or_return
	} else {
		bits = rz_core_get_bits(core)
	}
	set_endianness(core, is_big_endian_by_default(core))

	if util.str_is_empty(name) {
		name = rz_core_get_arch(core)
	}
	if util.str_is_empty(os) {
		os = rz_core_get_os(core)
	}
	egg.rz_egg_setup(core.egg, name, c.int(bits), 0, os)
	if parser[0] != 0 {
		arch.rz_parse_use(core.parser, cstring(raw_data(&parser)))
	}
	debug.rz_debug_set_arch(core.dbg, name, c.int(bits))
	set_cpu(core, name, cpu, platform)
	if arch.rz_analysis_get_type_db(core.analysis) == nil {
		rz_core_analysis_type_init(core)
	}
	set_os(core, name, bits, cpu, os)
	return true
}

// Sets a variable without its callback, which would configure the core again.
@(private = "file")
set_variable :: proc "contextless" (core: ^Core, name: cstring, value: union {
		cstring,
		u64,
		bool,
	}) {
	node := config.rz_config_node_get(core.config, name)
	setter: config.Node_Setter
	if node != nil {
		if text, is_text := value.(cstring); is_text && rawptr(text) == rawptr(node.value) {
			return
		}
		setter = node.setter
		node.setter = nil
	}
	switch v in value {
	case cstring:
		config.rz_config_set(core.config, name, v)
	case u64:
		config.rz_config_set_i(core.config, name, v)
	case bool:
		config.rz_config_set_b(core.config, name, c.bool(v))
	}
	if node != nil {
		node.setter = setter
	}
}

@(private = "file")
update_config :: proc "contextless" (core: ^Core, is_new_arch: bool) {
	// All values are read before the first variable changes.
	name := rz_core_get_arch(core)
	bits := u64(rz_core_get_bits(core))
	alignment := u64(arch.rz_asm_get_pc_align(core.rasm))
	cpu := rz_core_get_cpu(core)
	platform := arch.rz_asm_get_platforms(core.rasm)
	features := arch.rz_asm_get_features(core.rasm)
	os := rz_core_get_os(core)
	parser := current_parser(core)

	set_variable(core, "asm.arch", name)
	set_variable(core, "asm.cpu", cpu)
	set_variable(core, "asm.os", os)
	set_variable(core, "asm.bits", bits)
	set_variable(core, "asm.platform", platform)
	set_variable(core, "asm.features", features)
	set_variable(core, "asm.parser", parser)
	set_variable(core, "asm.pcalign", alignment)
	set_variable(core, "analysis.arch", name)
	set_variable(core, "analysis.cpu", cpu)
	set_variable(core, "analysis.bits", bits)
	set_variable(core, "cfg.bigendian", bool(arch.rz_asm_is_big_endian_set(core.rasm)))

	if is_new_arch {
		update_bits_options(core, "asm.bits")
		update_bits_options(core, "analysis.bits")
		update_options(core, "asm.cpu", arch.rz_asm_get_plugin_cpus(core.rasm))
		update_options(core, "analysis.cpu", arch.rz_asm_get_plugin_cpus(core.rasm))
		update_options(core, "asm.platform", arch.rz_asm_get_plugin_platforms(core.rasm))
		update_options(core, "asm.features", arch.rz_asm_get_plugin_features(core.rasm))
	}
}

@(private = "file")
can_update_value :: proc "contextless" (new_value, old_value: cstring) -> bool {
	if util.str_is_empty(old_value) {
		return true
	}
	// Not even the same value is skipped, since plugins may depend on being set again.
	return util.rz_str_cmp(new_value, old_value, -1) != 0 || !util.str_is_empty(new_value)
}

@(private = "file")
is_configurable :: proc "contextless" (core: ^Core) -> bool {
	return(
		core != nil &&
		core.config != nil &&
		core.bin != nil &&
		core.rasm != nil &&
		core.analysis != nil &&
		core.parser != nil &&
		core.dbg != nil &&
		core.egg != nil \
	)
}

// Sets everything which depends on the given values, in the right order, and the variables of the
// configuration. nil, empty texts and bits < 1 keep the current value.
@(export)
rz_core_arch_configure :: proc "c" (core: ^Core, name: cstring, bits: c.int, cpu, os, platform: cstring) -> c.bool {
	if !util.precondition(is_configurable(core)) {
		return false
	}
	bits := u32(max(bits, 0))
	is_new_arch := !util.str_is_empty(name)
	if !is_new_arch &&
	   util.str_is_empty(cpu) &&
	   util.str_is_empty(os) &&
	   util.str_is_empty(platform) &&
	   bits < 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"core: cannot configure core when no information is provided\n",
		)
		return false
	}
	is_change :=
		can_update_value(name, rz_core_get_arch(core)) ||
		can_update_value(cpu, rz_core_get_cpu(core)) ||
		can_update_value(platform, arch.rz_asm_get_platforms(core.rasm)) ||
		can_update_value(os, rz_core_get_os(core)) ||
		bits > rz_core_get_bits(core)
	if !is_change {
		return true
	}
	if !update_arch(core, name, bits, cpu, os, platform) {
		return false
	}
	update_config(core, is_new_arch)
	return true
}

// Returns false if the architecture does not support this endianness.
@(export)
rz_core_set_endianness :: proc "c" (core: ^Core, big_endian: c.bool) -> c.bool {
	if !util.precondition(is_configurable(core)) {
		return false
	}
	endianness := u32(arch.SYSTEM_ENDIAN_BIG if big_endian else arch.SYSTEM_ENDIAN_LITTLE)
	if !arch.rz_asm_support_endianness(core.rasm, endianness) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot change to %s endian (arch '%s' supports only %s endian)\n",
			cstring("big") if big_endian else cstring("little"),
			rz_core_get_arch(core),
			cstring("little") if big_endian else cstring("big"),
		)
		return false
	}
	set_endianness(core, bool(big_endian))
	set_variable(core, "cfg.bigendian", bool(arch.rz_asm_is_big_endian_set(core.rasm)))
	return true
}
