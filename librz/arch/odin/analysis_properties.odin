// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Access to the members of Analysis for the other libraries. Pointers which are
// returned are borrowed, unless noted otherwise.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import syscall "rz:syscall/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
GADGET_TYPE_COUNT :: len(Analysis{}.gadget_cache)

@(export)
rz_analysis_guessed_mem_access_width :: proc "c" (analysis: ^Analysis) -> u32 {
	if analysis.bits == 16 && analysis.cur != nil && util.rz_str_cmp(analysis.cur.arch, "arm", -1) == 0 {
		// Thumb instructions usually access 4 bytes.
		return 4
	}
	return u32(analysis.bits / 8)
}

@(export)
rz_analysis_set_limits :: proc "c" (analysis: ^Analysis, from, to: u64) {
	if util.precondition(analysis != nil) {
		analysis.limit = {from, to - from}
	}
}

@(export)
rz_analysis_get_limits :: proc "c" (analysis: ^Analysis, from, to: ^u64) {
	if !util.precondition(analysis != nil) {
		return
	}
	if from != nil {
		from^ = analysis.limit.addr
	}
	if to != nil {
		to^ = analysis.limit.addr + analysis.limit.size
	}
}

// The end of an interval may be 2^64, which wraps to 0.
@(private = "file")
is_in_limits :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	end := analysis.limit.addr + analysis.limit.size
	return analysis.limit.addr <= addr && (end == 0 || addr < end)
}

// Same as !rz_analysis_is_beyond_limits(), except that both are false without limits.
@(export)
rz_analysis_is_within_limits :: proc "c" (analysis: ^Analysis, addr: u64) -> c.bool {
	return util.precondition(analysis != nil) && analysis.limit.size > 0 && is_in_limits(analysis, addr)
}

@(export)
rz_analysis_is_beyond_limits :: proc "c" (analysis: ^Analysis, addr: u64) -> c.bool {
	return util.precondition(analysis != nil) && analysis.limit.size > 0 && !is_in_limits(analysis, addr)
}

@(export)
rz_analysis_has_valid_limits :: proc "c" (analysis: ^Analysis) -> c.bool {
	return util.precondition(analysis != nil) && analysis.limit.size > 0
}

@(export)
rz_analysis_set_pc_align :: proc "c" (analysis: ^Analysis, pc_align: u32) {
	if util.precondition(analysis != nil) {
		analysis.pcalign = max(pc_align, 1)
	}
}

@(export)
rz_analysis_get_pc_align :: proc "c" (analysis: ^Analysis) -> u32 {
	if !util.precondition(analysis != nil) {
		return 1
	}
	return max(analysis.pcalign, 1)
}

@(export)
rz_analysis_get_arch :: proc "c" (analysis: ^Analysis) -> cstring {
	if !util.precondition(analysis != nil) || analysis.cur == nil {
		return syscall.SYSTEM_ARCH
	}
	return analysis.cur.name
}

@(export)
rz_analysis_is_big_endian_set :: proc "c" (analysis: ^Analysis) -> c.bool {
	return util.precondition(analysis != nil) && analysis.big_endian != 0
}

// Returns nil for an invalid type.
@(export)
rz_analysis_get_gadget_cache :: proc "c" (analysis: ^Analysis, type: c.uint) -> ^Gadget_Cache {
	if !util.precondition(analysis != nil) || type >= GADGET_TYPE_COUNT {
		return nil
	}
	return analysis.gadget_cache[type]
}

// Takes the ownership of cache and frees the previous one.
@(export)
rz_analysis_set_gadget_cache :: proc "c" (analysis: ^Analysis, cache: ^Gadget_Cache, type: c.uint) {
	if !util.precondition(analysis != nil) || type >= GADGET_TYPE_COUNT || analysis.gadget_cache[type] == cache {
		return
	}
	gadget_cache_free(analysis.gadget_cache[type])
	analysis.gadget_cache[type] = cache
}

@(export)
rz_analysis_get_io_bind :: proc "c" (analysis: ^Analysis) -> ^io.Io_Bind {
	return &analysis.iob if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_core_bind :: proc "c" (analysis: ^Analysis) -> ^util.Core_Bind {
	return &analysis.coreb if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_flag_bind :: proc "c" (analysis: ^Analysis) -> ^flag.Flag_Bind {
	return &analysis.flb if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_bin_bind :: proc "c" (analysis: ^Analysis) -> ^binary.Bin_Bind {
	return &analysis.binb if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_type_db :: proc "c" (analysis: ^Analysis) -> ^types.Type_DB {
	return analysis.typedb if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_reg :: proc "c" (analysis: ^Analysis) -> ^regs.Reg {
	return analysis.reg if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_sdb_formats :: proc "c" (analysis: ^Analysis) -> ^util.Sdb {
	return analysis.sdb_fmts if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_sdb_cc :: proc "c" (analysis: ^Analysis) -> ^util.Sdb {
	return analysis.sdb_cc if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_sdb_root :: proc "c" (analysis: ^Analysis) -> ^util.Sdb {
	return analysis.sdb if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_arch_target :: proc "c" (analysis: ^Analysis) -> ^Platform_Target {
	return analysis.arch_target if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_platform_target :: proc "c" (analysis: ^Analysis) -> ^Platform_Target_Index {
	return analysis.platform_target if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_global_var_tree :: proc "c" (analysis: ^Analysis) -> ^^util.RB_Node {
	return &analysis.global_var_tree if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_bb_tree :: proc "c" (analysis: ^Analysis) -> ^^util.RB_Node {
	return &analysis.bb_tree if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_meta :: proc "c" (analysis: ^Analysis) -> ^util.Interval_Tree {
	return &analysis.meta if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_meta_spaces :: proc "c" (analysis: ^Analysis) -> ^util.Spaces {
	return &analysis.meta_spaces if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_sdb_types_path :: proc "c" (analysis: ^Analysis) -> cstring {
	return analysis.sdb_types_path if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_debug_info :: proc "c" (analysis: ^Analysis, debug_info: ^Analysis_Debug_Info) {
	if util.precondition(analysis != nil) {
		analysis.debug_info = debug_info
	}
}

@(export)
rz_analysis_get_debug_info :: proc "c" (analysis: ^Analysis) -> ^Analysis_Debug_Info {
	return analysis.debug_info if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_il_vm :: proc "c" (analysis: ^Analysis, il_vm: ^Analysis_IL_VM) {
	if util.precondition(analysis != nil) {
		analysis.il_vm = il_vm
	}
}

@(export)
rz_analysis_get_il_vm :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_VM {
	return analysis.il_vm if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_options :: proc "c" (analysis: ^Analysis) -> ^Analysis_Options {
	return &analysis.opt if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_virtual_xrefs :: proc "c" (analysis: ^Analysis) -> ^util.HtSP {
	return analysis.ht_virtual_xrefs if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_xrefs_from :: proc "c" (analysis: ^Analysis, xrefs_from: ^util.HtUP) {
	if util.precondition(analysis != nil) {
		analysis.ht_xrefs_from = xrefs_from
	}
}

@(export)
rz_analysis_get_xrefs_from :: proc "c" (analysis: ^Analysis) -> ^util.HtUP {
	return analysis.ht_xrefs_from if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_xrefs_to :: proc "c" (analysis: ^Analysis, xrefs_to: ^util.HtUP) {
	if util.precondition(analysis != nil) {
		analysis.ht_xrefs_to = xrefs_to
	}
}

@(export)
rz_analysis_get_xrefs_to :: proc "c" (analysis: ^Analysis) -> ^util.HtUP {
	return analysis.ht_xrefs_to if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_gadget_semantics :: proc "c" (analysis: ^Analysis, gadget_semantics: ^util.HtUP) {
	if util.precondition(analysis != nil) {
		analysis.ht_gadget_semantics = gadget_semantics
	}
}

@(export)
rz_analysis_get_gadget_semantics :: proc "c" (analysis: ^Analysis) -> ^util.HtUP {
	return analysis.ht_gadget_semantics if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_callbacks :: proc "c" (analysis: ^Analysis) -> ^Analysis_Callbacks {
	return &analysis.cb if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_os :: proc "c" (analysis: ^Analysis) -> cstring {
	return analysis.os if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_cpu :: proc "c" (analysis: ^Analysis) -> cstring {
	return analysis.cpu if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_syscall :: proc "c" (analysis: ^Analysis, sysc: ^syscall.Syscall) {
	if util.precondition(analysis != nil) {
		analysis.syscall = sysc
	}
}

@(export)
rz_analysis_get_syscall :: proc "c" (analysis: ^Analysis) -> ^syscall.Syscall {
	return analysis.syscall if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_column_sort :: proc "c" (analysis: ^Analysis, column_sort: util.List_Compare) {
	if util.precondition(analysis != nil) {
		analysis.column_sort = column_sort
	}
}

@(export)
rz_analysis_get_column_sort :: proc "c" (analysis: ^Analysis) -> util.List_Compare {
	return analysis.column_sort if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_sleep :: proc "c" (analysis: ^Analysis, usecs: u64) {
	if util.precondition(analysis != nil) {
		analysis.sleep = usecs
	}
}

@(export)
rz_analysis_get_sleep :: proc "c" (analysis: ^Analysis) -> u64 {
	return analysis.sleep if util.precondition(analysis != nil) else 0
}

@(export)
rz_analysis_set_segment_granularity :: proc "c" (analysis: ^Analysis, seggrn: c.int) {
	if util.precondition(analysis != nil) {
		analysis.seggrn = seggrn
	}
}

@(export)
rz_analysis_get_segment_granularity :: proc "c" (analysis: ^Analysis) -> c.int {
	return analysis.seggrn if util.precondition(analysis != nil) else 0
}

@(export)
rz_analysis_set_imports :: proc "c" (analysis: ^Analysis, imports: ^util.List) {
	if util.precondition(analysis != nil) {
		analysis.imports = imports
	}
}

@(export)
rz_analysis_get_imports :: proc "c" (analysis: ^Analysis) -> ^util.List {
	return analysis.imports if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_reflines :: proc "c" (analysis: ^Analysis, reflines: ^util.Pointer_Vector) {
	if util.precondition(analysis != nil) {
		analysis.reflines = reflines
	}
}

@(export)
rz_analysis_get_reflines :: proc "c" (analysis: ^Analysis) -> ^util.Pointer_Vector {
	return analysis.reflines if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_max_reflines :: proc "c" (analysis: ^Analysis, maxreflines: c.int) {
	if util.precondition(analysis != nil) {
		analysis.maxreflines = maxreflines
	}
}

@(export)
rz_analysis_get_max_reflines :: proc "c" (analysis: ^Analysis) -> c.int {
	return analysis.maxreflines if util.precondition(analysis != nil) else 0
}

@(export)
rz_analysis_set_lines_width :: proc "c" (analysis: ^Analysis, lineswidth: c.int) {
	if util.precondition(analysis != nil) {
		analysis.lineswidth = lineswidth
	}
}

@(export)
rz_analysis_get_lines_width :: proc "c" (analysis: ^Analysis) -> c.int {
	return analysis.lineswidth if util.precondition(analysis != nil) else 0
}

@(export)
rz_analysis_set_gp :: proc "c" (analysis: ^Analysis, gp: u64) {
	if util.precondition(analysis != nil) {
		analysis.gp = gp
	}
}

@(export)
rz_analysis_get_gp :: proc "c" (analysis: ^Analysis) -> u64 {
	return analysis.gp if util.precondition(analysis != nil) else 0
}

@(export)
rz_analysis_set_cpp_abi :: proc "c" (analysis: ^Analysis, cpp_abi: Analysis_Cpp_Abi) {
	if util.precondition(analysis != nil) {
		analysis.cpp_abi = cpp_abi
	}
}

@(export)
rz_analysis_get_cpp_abi :: proc "c" (analysis: ^Analysis) -> Analysis_Cpp_Abi {
	return analysis.cpp_abi if util.precondition(analysis != nil) else .Itanium
}

@(export)
rz_analysis_set_recursive_noreturn :: proc "c" (analysis: ^Analysis, enable: c.bool) {
	if util.precondition(analysis != nil) {
		analysis.recursive_noreturn = enable
	}
}

@(export)
rz_analysis_get_recursive_noreturn :: proc "c" (analysis: ^Analysis) -> c.bool {
	return analysis.recursive_noreturn if util.precondition(analysis != nil) else false
}

@(export)
rz_analysis_set_gnu_thumb1_case_uqi_addr :: proc "c" (analysis: ^Analysis, addr: u64) {
	if util.precondition(analysis != nil) {
		analysis.gnu_thumb1_case_uqi_addr = addr
	}
}

@(export)
rz_analysis_get_gnu_thumb1_case_uqi_addr :: proc "c" (analysis: ^Analysis) -> u64 {
	return analysis.gnu_thumb1_case_uqi_addr if util.precondition(analysis != nil) else max(u64)
}

@(export)
rz_analysis_set_core :: proc "c" (analysis: ^Analysis, core: rawptr) {
	if util.precondition(analysis != nil) {
		analysis.core = core
	}
}

@(export)
rz_analysis_set_event :: proc "c" (analysis: ^Analysis, ev: ^util.Event) {
	if util.precondition(analysis != nil) {
		analysis.ev = ev
	}
}

@(export)
rz_analysis_get_bits :: proc "c" (analysis: ^Analysis) -> c.int {
	return analysis.bits if util.precondition(analysis != nil) else 0
}

// Sets the general purpose registers after the last emulated disassembly, which
// rz_reg_arena_peek() returned, and their size in bytes, which depends on the register
// profile. The caller has to free the previous ones.
@(export)
rz_analysis_set_last_disasm_reg :: proc "c" (analysis: ^Analysis, last_disasm_reg: [^]u8, size: c.int) {
	if util.precondition(analysis != nil) {
		analysis.last_disasm_reg = last_disasm_reg
		analysis.last_disasm_reg_size = size if last_disasm_reg != nil else 0
	}
}

// Returns the registers of rz_analysis_set_last_disasm_reg(). size is optional.
@(export)
rz_analysis_get_last_disasm_reg :: proc "c" (analysis: ^Analysis, size: ^c.int) -> [^]u8 {
	if !util.precondition(analysis != nil) {
		return nil
	}
	if size != nil {
		size^ = analysis.last_disasm_reg_size
	}
	return analysis.last_disasm_reg
}

@(export)
rz_analysis_get_const_pool :: proc "c" (analysis: ^Analysis) -> ^util.String_Const_Pool {
	return &analysis.constpool if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_esil :: proc "c" (analysis: ^Analysis, esil: ^Esil) {
	if util.precondition(analysis != nil) {
		analysis.esil = esil
	}
}

@(export)
rz_analysis_get_esil :: proc "c" (analysis: ^Analysis) -> ^Esil {
	return analysis.esil if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_get_esil_config :: proc "c" (analysis: ^Analysis) -> ^Esil_Config {
	return &analysis.esil_config if util.precondition(analysis != nil) else nil
}

@(export)
rz_analysis_set_interrupt :: proc "c" (analysis: ^Analysis, intr: ^util.Interrupt) {
	if util.precondition(analysis != nil) {
		analysis.intr = intr
	}
}

@(export)
rz_analysis_get_plugins :: proc "c" (analysis: ^Analysis) -> ^util.HtSP {
	return analysis.plugins if util.precondition(analysis != nil) else nil
}
