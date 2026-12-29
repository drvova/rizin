// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of functions.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors RZ_ANALYSIS_RET_*, the reasons why a basic block ended.
@(private = "file")
RESULT_ERROR :: -1
@(private = "file")
RESULT_END :: -4
@(private = "file")
RESULT_BRANCH :: -5
@(private = "file")
RESULT_COND :: -6

// Counterpart of rz_core_analysis_op(): decodes the instruction. The caller owns it.
@(export)
rz_core_analysis_op :: proc "c" (core: ^Core, addr: u64, mask: c.int) -> ^arch.Analysis_Op {
	if !util.precondition(core != nil) || addr == max(u64) {
		return nil
	}
	op := arch.rz_analysis_op_new()
	if op == nil {
		return nil
	}
	buffer: [32]u8
	data := buffer[:]
	block := loaded_block(core)[:core.blocksize]
	delta := i32(addr - core.offset)
	is_in_block :=
		delta > 0 &&
		int(delta) + 8 < len(block) &&
		addr >= core.offset &&
		addr + 16 < core.offset + u64(len(block))
	if is_in_block {
		data = block[delta:]
	} else if !io.rz_io_read_at_mapped(core.io, addr, &buffer[0], len(buffer)) {
		arch.rz_analysis_op_free(op)
		return nil
	}
	if arch.rz_analysis_op(core.analysis, op, addr, raw_data(data), u64(len(data)), c.uint(mask)) < 1 {
		arch.rz_analysis_op_free(op)
		return nil
	}
	if op.mnemonic == nil && c.uint(mask) & arch.OP_MASK_DISASM != 0 {
		op.mnemonic = disassemble(core, addr, data)
	}
	return op
}

// For plugins whose analysis does not give the mnemonic.
@(private = "file")
disassemble :: proc "contextless" (core: ^Core, addr: u64, data: []u8) -> (text: cstring) {
	when LOG_DEBUG_MESSAGES {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"Unimplemented RZ_ANALYSIS_OP_MASK_DISASM for current analysis.arch. Using the RzAsmOp as fallback for now.\n",
		)
	}
	op: arch.Asm_Op
	arch.rz_asm_set_pc(core.rasm, addr)
	arch.rz_asm_op_init(&op)
	if arch.rz_asm_disassemble(core.rasm, &op, raw_data(data), c.int(len(data))) > 0 {
		text = util.rz_str_dup(cstring(util.rz_strbuf_get(&op.buf_asm)))
	}
	arch.rz_asm_op_fini(&op)
	return
}

// Turns the references to known strings into references of that type.
@(private = "file")
mark_string_references :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return
	}
	is_virtual := core.io.va != 0
	xrefs := arch.rz_analysis_function_get_xrefs_from(fcn)
	defer util.rz_list_free(xrefs)
	for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
		xref := xref_of(node)
		if xref.type == .Data &&
		   binary.rz_bin_object_get_string_at(object, xref.to, is_virtual) != nil {
			arch.rz_analysis_xrefs_set(core.analysis, xref.from, xref.to, .String)
		}
	}
}

// Analyzes the function at the target of a reference to data, or the ones to which the pointers
// at the target lead.
@(private = "file")
follow_data_reference :: proc "contextless" (
	core: ^Core,
	xref: arch.Xref,
	depth: c.int,
	pointer_depth: int,
) {
	TABLE_SIZE :: 1024
	if pointer_depth == 0 {
		return
	}
	mapping := io.rz_io_map_get(core.io, xref.to)
	if mapping == nil {
		return
	}
	if mapping.perm & io.PERM_X != 0 {
		code: [64]u8
		start := mapping.interval.addr
		io.rz_io_read_at_mapped(core.io, xref.to, &code[0], len(code))
		if arch.rz_analysis_check_fcn(
			   core.analysis,
			   &code[0],
			   len(code),
			   xref.to,
			   start,
			   start + mapping.interval.size,
		   ) &&
		   !arch.rz_analysis_is_beyond_limits(core.analysis, xref.to) {
			rz_core_analysis_fcn(core, xref.to, xref.from, c.int(xref.type), depth - 1)
		}
		return
	}
	size := u64(arch.rz_analysis_get_bits(core.analysis) >> 3)
	is_big_endian := bool(arch.rz_analysis_is_big_endian_set(core.analysis))
	for offset := u64(0); offset < TABLE_SIZE; offset += size {
		data: [8]u8
		io.rz_io_read_at_mapped(core.io, xref.to + offset, &data[0], c.size_t(min(size, len(data))))
		pointer := arch.Xref {
			from = xref.to + offset,
			type = .Data,
		}
		switch size {
		case 1, 2, 4, 8:
			pointer.to = read_word(data[:size], is_big_endian)
		}
		follow_data_reference(core, pointer, depth, pointer_depth - 1)
	}
}

@(private = "file")
follow_references :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function, depth: c.int) {
	options := arch.rz_analysis_get_options(core.analysis)
	xrefs := arch.rz_analysis_function_get_xrefs_from(fcn)
	defer util.rz_list_free(xrefs)
	for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
		xref := xref_of(node)
		if xref.to == max(u64) {
			continue
		}
		#partial switch xref.type {
		case .Data:
			if options.followdatarefs != 0 {
				follow_data_reference(core, xref^, depth, 2)
			}
		case .Code, .Call:
			rz_core_analysis_fcn(core, xref.to, xref.from, c.int(xref.type), depth - 1)
		}
	}
}

// Turns a function whose name starts with loc. into a proper one, as something calls it.
@(private = "file")
promote_location :: proc "contextless" (flags: ^flag.Flag, fcn: ^arch.Analysis_Function) {
	if !has_prefix(fcn.name, "loc.") {
		return
	}
	fcn.type = arch.FCN_TYPE_FCN
	name := util.rz_str_newf(
		"%s.%s",
		arch.rz_analysis_fcntype_tostring(fcn.type),
		text_after(fcn.name, len("loc.")),
	)
	arch.rz_analysis_function_force_rename(fcn, name)
	util.free(rawptr(name))
	if item := flag.rz_flag_get_i(flags, fcn.addr); item != nil {
		flag.rz_flag_rename(flags, item, fcn.name)
	}
}

// Names a function which only jumps to an import after the import.
@(private = "file")
name_import_trampoline :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) {
	blocks := util.pointers(fcn.bbs)
	if len(blocks) != 1 || (^arch.Analysis_Block)(blocks[0]).ninstr != 1 {
		return
	}
	xrefs := arch.rz_analysis_function_get_xrefs_from(fcn)
	defer util.rz_list_free(xrefs)
	if list_length(xrefs) != 1 {
		return
	}
	xref := (^arch.Xref)(list_first(xrefs))
	if xref.type == .Call {
		return
	}
	item := flag.rz_flag_get_i(core.flags, xref.to)
	if item != nil && has_prefix(item.name, "sym.imp.") {
		util.free(rawptr(fcn.name))
		fcn.name = util.rz_str_newf("sub.%s", text_after(item.name, len("sym.imp.")))
	}
}

@(private = "file")
name_after_flag :: proc "contextless" (
	fcn: ^arch.Analysis_Function,
	item: ^flag.Flag_Item,
	prefix: cstring,
) {
	if item != nil && item.name != nil {
		has_generated_name := has_prefix(fcn.name, "loc.") || has_prefix(fcn.name, "fcn.")
		if has_generated_name || !has_prefix(item.name, "sect") {
			arch.rz_analysis_function_rename(fcn, item.name)
			return
		}
	}
	name: [128]u8
	util.snprintf(&name[0], len(name), "%s.%08llx", prefix, fcn.addr)
	arch.rz_analysis_function_rename(fcn, cstring(&name[0]))
}

// The name of the function symbol at the entry point, or nil.
@(private = "file")
entry_symbol_name :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) -> cstring {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return nil
	}
	base := config.rz_config_get_i(core.config, "bin.baddr")
	for item in util.pointers(binary.rz_bin_object_get_symbols(object)) {
		symbol := (^binary.Bin_Symbol)(item)
		if symbol.paddr + base == fcn.addr && symbol.type == "FUNC" {
			return symbol.name
		}
	}
	return nil
}

// Gives the function its final name, from the flag there or with a new flag.
@(private = "file")
name_analyzed_function :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) {
	item := rz_core_flag_get_by_spaces(core.flags, fcn.addr)
	if item != nil && item.name != nil && !has_prefix(item.name, "sect") {
		name: cstring
		if flag_is_in_space(item, FLAG_SPACE_SYMBOLS) && has_prefix(item.name, "entry.") {
			if symbol := entry_symbol_name(core, fcn); symbol != nil {
				name = util.rz_str_newf("sym.%s", symbol)
			}
		}
		if name == nil {
			name = util.rz_str_dup(item.name)
		}
		util.free(rawptr(fcn.name))
		fcn.name = name
		return
	}
	// Skipped nops can lead to a known function
	if arch.rz_analysis_get_function_at(core.analysis, fcn.addr) != nil {
		return
	}
	prefix := arch.rz_analysis_fcntype_tostring(fcn.type)
	if util.str_is_empty(prefix) || prefix == "fcn" {
		prefix = config.rz_config_get(core.config, "analysis.fcnprefix")
	}
	util.free(rawptr(fcn.name))
	fcn.name = util.rz_str_newf("%s.%08llx", prefix, fcn.addr)
	name_import_trampoline(core, fcn)
	// Before the flag, which must not take the name from the other function
	arch.rz_analysis_function_force_rename(fcn, fcn.name)
	set_function_flag(core.flags, fcn.name, fcn.addr, arch.rz_analysis_function_linear_size(fcn))
}

// Returns the address after the function and its metadata if it can have code.
@(private = "file")
address_after :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) -> (addr: u64, ok: bool) {
	addr = arch.rz_analysis_function_max_addr(fcn)
	mapping := io.rz_io_map_get(core.io, addr)
	if mapping != nil && mapping.perm & io.PERM_X == 0 {
		return
	}
	for {
		size: u64
		if arch.rz_meta_get_at(core.analysis, addr, .Any, &size) == nil {
			return addr, true
		}
		addr += size
	}
}

@(private = "file")
default_convention :: proc "contextless" (core: ^Core, addr: u64) -> cstring {
	convention := arch.rz_analysis_cc_default(core.analysis)
	if convention != nil &&
	   convention == "golang" &&
	   rz_core_analysis_is_golang_abi0_addr(core, addr) &&
	   arch.rz_analysis_cc_exist(core.analysis, "golang_abi0") {
		return "golang_abi0"
	}
	return convention
}

@(private = "file")
new_function :: proc "contextless" (core: ^Core, addr: u64, prefix: cstring) -> ^arch.Analysis_Function {
	analysis := core.analysis
	fcn := arch.rz_analysis_function_new(analysis)
	if fcn == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot allocate RzAnalysisFunction struct.\n",
		)
		return nil
	}
	pool := arch.rz_analysis_get_const_pool(analysis)
	fcn.cc = util.rz_str_constpool_get(pool, default_convention(core, addr))
	util.precondition(arch.rz_analysis_get_sdb_cc(analysis).path == nil || fcn.cc != nil)
	hint := arch.rz_analysis_hint_get(analysis, addr)
	fcn.bits = 16 if hint != nil && hint.bits == 16 else arch.rz_analysis_get_bits(analysis)
	arch.rz_analysis_hint_free(hint)
	fcn.addr = addr
	fcn.name = known_function_name(core, addr)
	if fcn.name == nil {
		fcn.name = util.rz_str_newf("%s.%08llx", prefix, addr)
	}
	return fcn
}

@(private = "file")
check_base_pointer :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) {
	if arch.rz_analysis_plugin_is_arch(core.analysis, "x86") ||
	   (arch.rz_analysis_plugin_is_arch(core.analysis, "arm") && fcn.bits <= 32) {
		arch.rz_analysis_function_check_bp_use(fcn)
	}
}

// Decodes the blocks of the function until it ends. Returns the result of the last step, or
// false if the function is not usable.
@(private = "file")
decode_function :: proc "contextless" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	reftype: c.int,
	depth: c.int,
	prefix: cstring,
) -> (
	is_interrupted: bool,
	ok: bool,
) {
	options := arch.rz_analysis_get_options(core.analysis)
	addr := fcn.addr
	for {
		start := addr + arch.rz_analysis_function_linear_size(fcn)
		if !io.rz_io_is_valid_offset(core.io, start, c.int(options.noncode == 0)) {
			return false, false
		}
		if util.rz_interrupt_is_breaked(core.intr) {
			return true, true
		}
		result := arch.rz_analysis_fcn(core.analysis, fcn, start, u64(options.bb_max_size), reftype)
		// Skipped nops move the start
		addr = fcn.addr
		if options.searchstringrefs != 0 {
			mark_string_references(core, fcn)
		}
		if result == 0 {
			when LOG_DEBUG_MESSAGES {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"Analyzed function has size of 0 at 0x%08llx\n",
					fcn.addr,
				)
			}
			return false, false
		}
		if result < 0 && result != RESULT_ERROR && result != RESULT_END {
			if result != RESULT_COND && result != RESULT_BRANCH {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"Found negative function size at 0x%08llx (%d)\n",
					addr,
					result,
				)
			}
			continue
		}
		name_after_flag(fcn, rz_core_flag_get_by_spaces(core.flags, fcn.addr), prefix)
		if result == RESULT_ERROR ||
		   (result == RESULT_END && arch.rz_analysis_function_realsize(fcn) == 0) {
			if options.followbrokenfcnsrefs != 0 {
				follow_references(core, fcn, depth)
			}
			return false, false
		}
		if result == RESULT_END {
			return false, true
		}
	}
}

// Adds a decoded function, with its address as a suffix of the name if another function has the
// name. Returns false if there is already a function at the address, then the caller has to free it.
@(private = "file")
add_decoded_function :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) -> bool {
	if existing := arch.rz_analysis_get_function_at(core.analysis, fcn.addr); existing != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Function '%s' already defined at specified address 0x%08llx\n",
			existing.name,
			fcn.addr,
		)
		return false
	}
	arch.rz_analysis_function_force_rename(fcn, fcn.name)
	return bool(arch.rz_analysis_add_function(core.analysis, fcn))
}

// Adds a function which could not be decoded to its end, or drops it if it has no code at all.
@(private = "file")
keep_partial_function :: proc "contextless" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	depth: c.int,
	has_next: bool,
) {
	if arch.rz_analysis_function_realsize(fcn) == 0 || fcn.addr == max(u64) {
		arch.rz_analysis_function_free(fcn)
		return
	}
	is_added := add_decoded_function(core, fcn)
	if has_next {
		next := arch.rz_analysis_function_max_addr(fcn)
		mapping := io.rz_io_map_get(core.io, next)
		if mapping == nil || mapping.perm & io.PERM_X != 0 {
			rz_core_analysis_fcn(core, next, next, 0, depth - 1)
		}
	}
	check_base_pointer(core, fcn)
	if !is_added {
		arch.rz_analysis_function_free(fcn)
	}
}

@(private = "file")
analyze_new_function :: proc "contextless" (
	core: ^Core,
	at, from: u64,
	reftype: c.int,
	depth: c.int,
) -> bool {
	if depth < 0 {
		return false
	}
	has_next := config.rz_config_get_i(core.config, "analysis.hasnext") != 0
	prefix := config.rz_config_get(core.config, "analysis.fcnprefix")
	if prefix == nil {
		prefix = "fcn"
	}
	fcn := new_function(core, at, prefix)
	if fcn == nil {
		return false
	}
	is_interrupted, ok := decode_function(core, fcn, reftype, depth, prefix)
	if !ok {
		arch.rz_analysis_le_addr_pair_reset(core.analysis)
		keep_partial_function(core, fcn, depth, has_next)
		return false
	}
	next: u64
	next_ok, is_added: bool
	if !is_interrupted {
		name_analyzed_function(core, fcn)
		if from != max(u64) {
			arch.rz_analysis_xrefs_set(core.analysis, from, fcn.addr, arch.Xref_Type(reftype))
		}
		is_added = add_decoded_function(core, fcn)
		if has_next {
			if next, next_ok = address_after(core, fcn); next_ok {
				print_progress(core.cons, fcn.addr, next, 10000 - depth)
			}
		}
		follow_references(core, fcn, depth)
	}
	arch.rz_analysis_le_addr_pair_reset(core.analysis)
	if next_ok &&
	   next != max(u64) &&
	   arch.rz_analysis_get_fcn_in(core.analysis, next, arch.FCN_TYPE_NULL) == nil {
		rz_core_analysis_fcn(core, next, from, 0, depth - 1)
	}
	check_base_pointer(core, fcn)
	if !is_added {
		arch.rz_analysis_function_free(fcn)
	}
	return is_added
}

// Prints the ESIL of the first instruction only: the analysis with it was never written.
@(export)
rz_core_analysis_esil_fcn :: proc "c" (
	core: ^Core,
	at, from: u64,
	reftype, depth: c.int,
) -> c.int {
	libc.fprintf(libc.stderr, "TODO\n")
	op := rz_core_analysis_op(core, at, arch.OP_MASK_ESIL)
	if op != nil {
		esil := text_or_empty(cstring(util.rz_strbuf_get(&op.esil)))
		libc.fprintf(libc.stderr, "0x%08llx %d %s\n", at, op.size, esil)
		arch.rz_analysis_op_free(op)
	}
	return 0
}

// Whether the address is in a function and has no symbol of its own.
@(private = "file")
is_known_code :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	fcn := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL)
	if fcn == nil {
		return false
	}
	if fcn.addr == addr {
		return true
	}
	items := flag.rz_flag_get_list(core.flags, addr)
	for node := items.head if items != nil else nil; node != nil; node = node.next {
		if flag_is_in_space((^flag.Flag_Item)(node.val), FLAG_SPACE_SYMBOLS) {
			return false
		}
	}
	return true
}

// Whether a call to a part of the function outside of its linear range shows that the part is
// a function of its own.
@(private = "file")
is_separate_function :: proc "contextless" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	reftype: c.int,
	at, from: u64,
) -> bool {
	if arch.Xref_Type(reftype) != .Call || from == max(u64) {
		return false
	}
	if at >= fcn.addr && at <= fcn.addr + arch.rz_analysis_function_linear_size(fcn) {
		return false
	}
	item := flag.rz_flag_get_at(core.flags, at, true)
	return item != nil && has_prefix(item.name, "sym.")
}

// Analyzes the function at the address. If it is known already, it only adds the reference.
@(export)
rz_core_analysis_fcn :: proc "c" (
	core: ^Core,
	at, from: u64,
	reftype, depth: c.int,
) -> c.int {
	if from == max(u64) && is_known_code(core, at) {
		when LOG_DEBUG_MESSAGES {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "invalid address for function 0x%08llx\n", at)
		}
		return 0
	}
	use_esil := config.rz_config_get_i(core.config, "analysis.esil") != 0
	options := arch.rz_analysis_get_options(core.analysis)
	// Else the bits of the last function would remain
	rz_core_seek_arch_bits(core, at)
	if core.io.va != 0 &&
	   !io.rz_io_is_valid_offset(core.io, at, c.int(options.noncode == 0)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"Address not mapped or not executable at 0x%llx.\n",
			at,
		)
		return 0
	}
	if use_esil {
		return rz_core_analysis_esil_fcn(core, at, from, reftype, depth)
	}
	if (from != max(u64) && at == 0) || at == max(u64) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "invalid address from 0x%08llx\n", from)
		return 0
	}
	if depth < 0 {
		when LOG_DEBUG_MESSAGES {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "analysis depth reached\n")
		}
		return 0
	}
	if util.rz_interrupt_is_breaked(core.intr) {
		return 0
	}
	outer := arch.rz_analysis_get_fcn_in(core.analysis, at, arch.FCN_TYPE_NULL)
	if outer != nil && outer.addr == at {
		if arch.Xref_Type(reftype) == .Call && outer.type == arch.FCN_TYPE_LOC {
			promote_location(core.flags, outer)
		}
		return 0
	}
	if outer != nil &&
	   arch.rz_analysis_function_contains(outer, from) &&
	   !is_separate_function(core, outer, reftype, at, from) {
		callers := arch.rz_analysis_xrefs_get_to(core.analysis, from)
		if list_is_empty(callers) && from != max(u64) {
			arch.rz_analysis_xrefs_set(core.analysis, from, at, arch.Xref_Type(reftype))
		}
		util.rz_list_free(callers)
		return 1
	}
	if !analyze_new_function(core, at, from, reftype, depth - 1) {
		return 0
	}
	if outer != nil {
		// The new function overlaps the end of the other one
		arch.rz_analysis_function_resize(outer, c.int(at - outer.addr))
	}
	return 1
}

// Removes the function at the address, or all functions for 0.
@(export)
rz_core_analysis_fcn_clean :: proc "c" (core: ^Core, addr: u64) -> c.int {
	if addr == 0 {
		arch.rz_analysis_function_delete_all(core.analysis)
	} else {
		arch.rz_analysis_function_delete_address(core.analysis, addr)
	}
	return 1
}

// The references of the function which are calls. The caller owns the list.
@(export)
rz_core_analysis_fcn_get_calls :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
) -> ^util.List {
	xrefs := arch.rz_analysis_function_get_xrefs_from(fcn)
	next: ^util.List_Node
	for node := xrefs.head if xrefs != nil else nil; node != nil; node = next {
		next = node.next
		if xref_of(node).type != .Call {
			util.rz_list_delete(xrefs, node)
		}
	}
	return xrefs
}
