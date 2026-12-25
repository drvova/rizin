// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The state of the assembler and disassembler, its plugins and its options.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// Mirrors RZ_SYS_ENDIAN_*.
@(private = "file")
SYSTEM_ENDIAN_NONE :: 0
@(private = "file")
SYSTEM_ENDIAN_LITTLE :: 1
@(private = "file")
SYSTEM_ENDIAN_BIG :: 2
@(private = "file")
SYSTEM_ENDIAN_BI :: 3

// Mirrors RZ_SYS_ARCH and RZ_SYS_BITS in rz_types.h. The bits are a set of sizes
// in bytes.
when ODIN_ARCH == .amd64 {
	@(private = "file")
	SYSTEM_ARCH :: "x86"
	@(private = "file")
	SYSTEM_SIZES :: 4 | 8
} else when ODIN_ARCH == .i386 {
	@(private = "file")
	SYSTEM_ARCH :: "x86"
	@(private = "file")
	SYSTEM_SIZES :: 4
} else when ODIN_ARCH == .arm64 {
	@(private = "file")
	SYSTEM_ARCH :: "arm"
	@(private = "file")
	SYSTEM_SIZES :: 4 | 8
} else when ODIN_ARCH == .arm32 {
	@(private = "file")
	SYSTEM_ARCH :: "arm"
	@(private = "file")
	SYSTEM_SIZES :: 4
} else when ODIN_ARCH == .riscv64 {
	@(private = "file")
	SYSTEM_ARCH :: "riscv"
	@(private = "file")
	SYSTEM_SIZES :: 4 | 8
} else {
	#panic("RZ_SYS_ARCH is not known for this architecture")
}

// Calls to rz_asm_mnemonics_byname() try the identifiers below this one.
@(private = "file")
MNEMONIC_LIMIT :: 1024

// Mirrors rz_str_get().
@(private = "file")
text_or_empty :: #force_inline proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else ""
}

@(private = "file")
finish_asm_plugin :: proc "contextless" (a: ^Asm) {
	if a.cur != nil && a.cur.fini != nil && !a.cur.fini(a.plugin_data) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "asm plugin '%s' failed to terminate.\n", a.cur.name)
	}
	a.plugin_data = nil
}

@(private = "file")
replace_text :: proc "contextless" (field: ^cstring, text: cstring) {
	util.free(rawptr(field^))
	field^ = util.rz_str_dup(text)
}

@(export)
rz_asm_new :: proc "c" () -> ^Asm {
	a := (^Asm)(util.calloc(1, size_of(Asm)))
	if a == nil {
		return nil
	}
	a.bits = SYSTEM_SIZES << 3
	a.syntax = c.int(Asm_Syntax.Intel)
	a.sdb_opcodes_path = util.rz_path_new()
	if a.sdb_opcodes_path == nil {
		util.free(a)
		return nil
	}
	a.plugins = util.ht_sp_new(.Duplicate, nil, nil)
	if a.plugins == nil {
		util.rz_path_free(a.sdb_opcodes_path)
		util.free(a)
		return nil
	}
	count := rz_arch_get_n_plugins()
	for index in 0 ..< count {
		if plugin := rz_arch_get_asm_plugin(index); plugin != nil {
			rz_asm_plugin_add(a, plugin)
		}
	}
	return a
}

@(export)
rz_asm_free :: proc "c" (a: ^Asm) {
	if a == nil {
		return
	}
	finish_asm_plugin(a)
	util.ht_sp_free(a.plugins)
	syscall.rz_syscall_free(a.syscall)
	util.free(rawptr(a.cpu))
	util.free(rawptr(a.features))
	util.free(rawptr(a.platforms))
	rz_parse_free(a.ifilter)
	rz_parse_free(a.ofilter)
	util.sdb_free(a.pair)
	util.ht_ss_free(a.flags)
	util.rz_path_free(a.sdb_opcodes_path)
	util.free(a)
}

// Returns whether the architecture or the bits could not be set.
@(export)
rz_asm_setup :: proc "c" (a: ^Asm, arch: cstring, bits, big_endian: c.int) -> c.bool {
	if !util.precondition(a != nil && arch != nil) {
		return false
	}
	is_arch_unknown := !rz_asm_use(a, arch)
	return rz_asm_set_bits(a, bits) == 0 || is_arch_unknown
}

@(private = "file")
use_filter :: proc "contextless" (filter: ^^Parse, name: cstring) -> c.int {
	if filter^ == nil {
		filter^ = rz_parse_new()
	}
	if !rz_parse_use(filter^, name) {
		rz_parse_free(filter^)
		filter^ = nil
		return 0
	}
	return 1
}

@(export)
rz_asm_sub_names_input :: proc "c" (a: ^Asm, name: cstring) -> c.int {
	if !util.precondition(a != nil && name != nil) {
		return 0
	}
	return use_filter(&a.ifilter, name)
}

@(export)
rz_asm_sub_names_output :: proc "c" (a: ^Asm, name: cstring) -> c.int {
	return use_filter(&a.ofilter, name)
}

// Add plugin, which must outlive a. Returns false if there is one of this name.
@(export)
rz_asm_plugin_add :: proc "c" (a: ^Asm, plugin: ^Asm_Plugin) -> c.bool {
	if !util.precondition(a != nil && plugin != nil) {
		return false
	}
	if plugin.name == nil || rz_asm_is_valid(a, plugin.name) {
		return false
	}
	if !util.ht_sp_insert(a.plugins, plugin.name, plugin) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Plugin '%s' was already added.\n", plugin.name)
	}
	return true
}

@(export)
rz_asm_plugin_del :: proc "c" (a: ^Asm, plugin: ^Asm_Plugin) -> c.bool {
	if !util.precondition(a != nil && plugin != nil) {
		return false
	}
	if a.cur == plugin {
		finish_asm_plugin(a)
		a.cur = nil
	}
	if a.acur == plugin {
		a.acur = nil
	}
	return util.ht_sp_delete(a.plugins, plugin.name)
}

@(export)
rz_asm_plugin_current :: proc "c" (a: ^Asm) -> ^Asm_Plugin {
	if !util.precondition(a != nil) {
		return nil
	}
	return a.cur
}

@(export)
rz_asm_plugin_iterator :: proc "c" (a: ^Asm, iterator: ^util.Iterator) -> c.bool {
	if !util.precondition(a != nil) {
		return false
	}
	return util.ht_sp_as_iter(a.plugins, iterator)
}

@(export)
rz_asm_plugin_find :: proc "c" (a: ^Asm, name: cstring) -> ^Asm_Plugin {
	if !util.precondition(a != nil && !util.str_is_empty(name)) {
		return nil
	}
	return (^Asm_Plugin)(util.ht_sp_find(a.plugins, name, nil))
}

@(export)
rz_asm_is_valid :: proc "c" (a: ^Asm, name: cstring) -> c.bool {
	return !util.str_is_empty(name) && util.ht_sp_find(a.plugins, name, nil) != nil
}

// Assemble with the plugin called name instead of the current one. An empty name
// resets this.
@(export)
rz_asm_use_assembler :: proc "c" (a: ^Asm, name: cstring) -> c.bool {
	if a == nil {
		return false
	}
	a.acur = nil
	if name == nil {
		return false
	}
	plugin := (^Asm_Plugin)(util.ht_sp_find(a.plugins, name, nil))
	if plugin == nil || plugin.assemble == nil {
		return false
	}
	a.acur = plugin
	return true
}

@(private = "file")
default_bits :: proc "contextless" (plugin: ^Asm_Plugin) -> c.int {
	switch {
	case plugin.bits & 32 != 0:
		return 32
	case plugin.bits & 64 != 0:
		return 64
	case plugin.bits & 16 != 0:
		return 16
	case plugin.bits & 8 != 0:
		return 8
	}
	return SYSTEM_SIZES << 3
}

// Returns the new configuration of the plugin, or nil if it has none.
@(export)
rz_asm_get_new_config :: proc "c" (a: ^Asm) -> ^config.Config {
	if !util.precondition(a != nil) {
		return nil
	}
	if a.cur == nil || a.cur.get_config == nil {
		return nil
	}
	return a.cur.get_config(a.plugin_data)
}

@(export)
rz_asm_get_sys_opcode_path :: proc "c" (a: ^Asm, path: cstring) -> cstring {
	if !util.precondition(a != nil && path != nil) {
		return nil
	}
	return cstring(util.rz_path_system(a.sdb_opcodes_path, path))
}

// Open the descriptions of the instructions of arch.
@(private = "file")
load_descriptions :: proc "contextless" (a: ^Asm, arch: cstring) -> bool {
	directory := util.rz_path_system(a.sdb_opcodes_path, RZ_SDB + "/opcodes")
	if directory == nil {
		return false
	}
	defer util.free(directory)
	file := util.rz_str_newf("%s/%s.sdb", directory, arch)
	if file != nil {
		util.sdb_free(a.pair)
		a.pair = util.sdb_new(nil, file, 0)
		util.free(rawptr(file))
	}
	return true
}

// Replace the current plugin by the one called name. The name of the current
// architecture keeps the plugin, even if name is the name of another one.
@(export)
rz_asm_use :: proc "c" (a: ^Asm, name: cstring) -> c.bool {
	if !util.precondition(a != nil) {
		return false
	}
	if name == nil {
		return false
	}
	if a.cur != nil && a.cur.arch == name {
		return true
	}
	plugin := (^Asm_Plugin)(util.ht_sp_find(a.plugins, name, nil))
	if plugin == nil || plugin.arch == nil {
		util.sdb_free(a.pair)
		a.pair = nil
		return false
	}
	is_new_arch := a.cur == nil || a.cur.arch != plugin.arch
	finish_asm_plugin(a)
	a.cur = nil
	if is_new_arch && !load_descriptions(a, plugin.arch) {
		return false
	}
	rz_asm_set_cpu(a, nil)
	if plugin.init != nil && !plugin.init(&a.plugin_data) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "asm plugin '%s' failed to initialize.\n", plugin.name)
		return false
	}
	a.cur = plugin
	replace_text(&a.features, nil)
	replace_text(&a.platforms, nil)
	a.bits = default_bits(plugin)
	return true
}

@(export)
rz_asm_set_cpu :: proc "c" (a: ^Asm, cpu: cstring) {
	if a != nil {
		replace_text(&a.cpu, cpu)
	}
}

@(export)
rz_asm_get_cpu :: proc "c" (a: ^Asm) -> cstring {
	if !util.precondition(a != nil) {
		return ""
	}
	return a.cpu
}

@(export)
rz_asm_get_platforms :: proc "c" (a: ^Asm) -> cstring {
	if !util.precondition(a != nil) {
		return ""
	}
	return text_or_empty(a.platforms)
}

@(export)
rz_asm_set_platforms :: proc "c" (a: ^Asm, platforms: cstring) {
	if util.precondition(a != nil) {
		replace_text(&a.platforms, platforms)
	}
}

@(export)
rz_asm_set_features :: proc "c" (a: ^Asm, features: cstring) {
	if util.precondition(a != nil) {
		replace_text(&a.features, features)
	}
}

@(export)
rz_asm_get_features :: proc "c" (a: ^Asm) -> cstring {
	if !util.precondition(a != nil) {
		return ""
	}
	return text_or_empty(a.features)
}

@(export)
rz_asm_set_pseudo :: proc "c" (a: ^Asm, enable: c.bool) {
	if util.precondition(a != nil) {
		a.pseudo = enable
	}
}

@(export)
rz_asm_get_pseudo :: proc "c" (a: ^Asm) -> c.bool {
	if !util.precondition(a != nil) {
		return true
	}
	return a.pseudo
}

@(export)
rz_asm_set_utf8 :: proc "c" (a: ^Asm, utf8: c.bool) {
	if util.precondition(a != nil) {
		a.utf8 = utf8
	}
}

@(export)
rz_asm_get_utf8 :: proc "c" (a: ^Asm) -> c.bool {
	if !util.precondition(a != nil) {
		return false
	}
	return a.utf8
}

@(export)
rz_asm_set_segment_granularity :: proc "c" (a: ^Asm, granularity: c.int) {
	if util.precondition(a != nil) {
		a.seggrn = granularity
	}
}

@(export)
rz_asm_get_segment_granularity :: proc "c" (a: ^Asm) -> c.int {
	if !util.precondition(a != nil) {
		return 0
	}
	return a.seggrn
}

@(export)
rz_asm_set_pc_align :: proc "c" (a: ^Asm, alignment: u32) {
	if util.precondition(a != nil) {
		a.pcalign = c.int(max(alignment, 1))
	}
}

@(export)
rz_asm_get_pc_align :: proc "c" (a: ^Asm) -> u32 {
	if !util.precondition(a != nil) {
		return 1
	}
	return u32(max(a.pcalign, 1))
}

// Give calls to a, which releases it. The one which was set before is not
// released.
@(export)
rz_asm_set_syscall :: proc "c" (a: ^Asm, calls: ^syscall.Syscall) {
	if util.precondition(a != nil) {
		a.syscall = calls
	}
}

@(export)
rz_asm_get_syscall :: proc "c" (a: ^Asm) -> ^syscall.Syscall {
	if !util.precondition(a != nil) {
		return nil
	}
	return a.syscall
}

@(export)
rz_asm_set_invalid_as_hex_flag :: proc "c" (a: ^Asm, enable: c.bool) {
	if util.precondition(a != nil) {
		a.invhex = c.int(enable)
	}
}

@(export)
rz_asm_get_invalid_as_hex_flag :: proc "c" (a: ^Asm) -> c.bool {
	if !util.precondition(a != nil) {
		return false
	}
	return a.invhex != 0
}

@(export)
rz_asm_set_show_immediate_hashtag :: proc "c" (a: ^Asm, show: c.bool) {
	if util.precondition(a != nil) {
		a.immdisp = show
	}
}

@(export)
rz_asm_get_show_immediate_hashtag :: proc "c" (a: ^Asm) -> c.bool {
	if !util.precondition(a != nil) {
		return false
	}
	return a.immdisp
}

asm_plugin_has_bits :: proc "contextless" (plugin: ^Asm_Plugin, bits: c.int) -> bool {
	return plugin != nil && bits & plugin.bits != 0
}

@(export)
rz_asm_set_core :: proc "c" (a: ^Asm, core: rawptr) {
	if util.precondition(a != nil) {
		a.core = core
	}
}

@(export)
rz_asm_get_bin_bind :: proc "c" (a: ^Asm) -> ^binary.Bin_Bind {
	if !util.precondition(a != nil) {
		return nil
	}
	return &a.binb
}

// Returns 0 if the current plugin does not support bits.
@(export)
rz_asm_set_bits :: proc "c" (a: ^Asm, bits: c.int) -> c.int {
	if !asm_plugin_has_bits(a.cur, bits) {
		return 0
	}
	a.bits = bits
	return 1
}

@(export)
rz_asm_get_bits :: proc "c" (a: ^Asm) -> c.int {
	if !util.precondition(a != nil) {
		return 0
	}
	return a.bits
}

@(export)
rz_asm_is_bits :: proc "c" (a: ^Asm, bits: c.int) -> c.bool {
	if !util.precondition(a != nil) {
		return false
	}
	return a.bits == bits
}

@(export)
rz_asm_get_plugin_bits :: proc "c" (a: ^Asm) -> c.int {
	if !util.precondition(a != nil) {
		return 0
	}
	return a.cur.bits if a.cur != nil else 0
}

@(export)
rz_asm_get_plugin_cpus :: proc "c" (a: ^Asm) -> cstring {
	if !util.precondition(a != nil) {
		return nil
	}
	return text_or_empty(a.cur.cpus) if a.cur != nil else ""
}

@(export)
rz_asm_get_plugin_platforms :: proc "c" (a: ^Asm) -> cstring {
	if !util.precondition(a != nil) {
		return nil
	}
	return text_or_empty(a.cur.platforms) if a.cur != nil else ""
}

@(export)
rz_asm_get_plugin_features :: proc "c" (a: ^Asm) -> cstring {
	if !util.precondition(a != nil) {
		return nil
	}
	return text_or_empty(a.cur.features) if a.cur != nil else ""
}

@(export)
rz_asm_get_endianness :: proc "c" (a: ^Asm) -> u32 {
	if !util.precondition(a != nil && a.cur != nil) {
		return SYSTEM_ENDIAN_NONE
	}
	return u32(a.cur.endian)
}

@(export)
rz_asm_is_big_endian_set :: proc "c" (a: ^Asm) -> c.bool {
	if !util.precondition(a != nil) {
		return false
	}
	return a.big_endian != 0
}

@(export)
rz_asm_support_endianness :: proc "c" (a: ^Asm, endian: u32) -> c.bool {
	if !util.precondition(a != nil && a.cur != nil) {
		return false
	}
	switch a.cur.endian {
	case SYSTEM_ENDIAN_NONE, SYSTEM_ENDIAN_BI:
		return true
	}
	return endian & u32(a.cur.endian) != 0
}

// Set the endianness as far as the plugin supports it. Returns whether it is big
// endian now.
@(export)
rz_asm_set_big_endian :: proc "c" (a: ^Asm, enable: c.bool) -> c.bool {
	if !util.precondition(a != nil && a.cur != nil) {
		return false
	}
	is_big := false
	switch a.cur.endian {
	case SYSTEM_ENDIAN_NONE, SYSTEM_ENDIAN_BI:
		is_big = bool(enable)
	case SYSTEM_ENDIAN_LITTLE:
	case SYSTEM_ENDIAN_BIG:
		is_big = true
	case:
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "The asm plugin doesn't specify endianness.\n")
		}
	}
	a.big_endian = c.int(is_big)
	return c.bool(is_big)
}

@(export)
rz_asm_set_syntax :: proc "c" (a: ^Asm, syntax: Asm_Syntax) {
	if util.precondition(a != nil && u32(syntax) < u32(Asm_Syntax.Enum_Size)) {
		a.syntax = c.int(syntax)
	}
}

@(export)
rz_asm_get_syntax :: proc "c" (a: ^Asm) -> Asm_Syntax {
	if !util.precondition(a != nil) {
		return .None
	}
	return Asm_Syntax(a.syntax)
}

@(export)
rz_asm_is_syntax :: proc "c" (a: ^Asm, syntax: Asm_Syntax) -> c.bool {
	if !util.precondition(a != nil) {
		return false
	}
	return a.syntax == c.int(syntax)
}

// Returns -1 if there is no syntax of this name.
@(export)
rz_asm_syntax_from_string :: proc "c" (name: cstring) -> c.int {
	if !util.precondition(name != nil) {
		return -1
	}
	switch string(name) {
	case "regnum":
		return c.int(Asm_Syntax.Regnum)
	case "jz":
		return c.int(Asm_Syntax.Jz)
	case "intel":
		return c.int(Asm_Syntax.Intel)
	case "masm":
		return c.int(Asm_Syntax.Masm)
	case "att":
		return c.int(Asm_Syntax.Att)
	}
	return -1
}

@(export)
rz_asm_get_pc :: proc "c" (a: ^Asm) -> u64 {
	if !util.precondition(a != nil) {
		return 0
	}
	return a.pc
}

@(export)
rz_asm_set_pc :: proc "c" (a: ^Asm, pc: u64) {
	if util.precondition(a != nil) {
		a.pc = pc
	}
}

// The result is cut to the type of the C function.
@(export)
rz_asm_get_offset :: proc "c" (a: ^Asm, type, index: c.int) -> c.int {
	if a == nil || a.binb.bin == nil || a.binb.get_offset == nil {
		return -1
	}
	return c.int(a.binb.get_offset(a.binb.bin, type, index))
}

// Returns a copy of the description of an instruction, or nil if it has none.
@(export)
rz_asm_describe :: proc "c" (a: ^Asm, mnemonic: cstring) -> cstring {
	return util.sdb_get(a.pair, mnemonic) if a != nil && a.pair != nil else nil
}

@(export)
rz_asm_describe_iterate :: proc "c" (a: ^Asm, callback: util.SdbKv_Callback, user: rawptr) {
	if util.precondition(a != nil) {
		util.sdb_foreach(a.pair, callback, user)
	}
}

@(export)
rz_asm_get_plugins :: proc "c" (a: ^Asm) -> ^util.HtSP {
	if !util.precondition(a != nil) {
		return nil
	}
	return a.plugins
}

@(export)
rz_asm_set_arch :: proc "c" (a: ^Asm, name: cstring, bits: c.int) -> c.bool {
	return rz_asm_use(a, name) && rz_asm_set_bits(a, bits) != 0
}

@(export)
rz_asm_get_arch :: proc "c" (a: ^Asm) -> cstring {
	if !util.precondition(a != nil) {
		return SYSTEM_ARCH
	}
	return a.cur.name if a.cur != nil else SYSTEM_ARCH
}

@(export)
rz_asm_is_arch :: proc "c" (a: ^Asm, name: cstring) -> c.bool {
	if !util.precondition(a != nil && !util.str_is_empty(name)) {
		return false
	}
	return a.cur != nil && util.rz_str_cmp(a.cur.name, name, -1) == 0
}

@(export)
rz_asm_mnemonics :: proc "c" (a: ^Asm, id: c.int, json: c.bool) -> cstring {
	if !util.precondition(a != nil && a.cur != nil) {
		return nil
	}
	return a.cur.mnemonics(a, id, json) if a.cur.mnemonics != nil else nil
}

// Returns 0 if name is unknown.
@(export)
rz_asm_mnemonics_byname :: proc "c" (a: ^Asm, name: cstring) -> c.int {
	if !util.precondition(a != nil && a.cur != nil) {
		return 0
	}
	if a.cur.mnemonics == nil {
		return 0
	}
	for id in c.int(0) ..< MNEMONIC_LIMIT {
		mnemonic := a.cur.mnemonics(a, id, false)
		if mnemonic == nil {
			continue
		}
		is_equal := mnemonic == name
		util.free(rawptr(mnemonic))
		if is_equal {
			return id
		}
	}
	return 0
}
