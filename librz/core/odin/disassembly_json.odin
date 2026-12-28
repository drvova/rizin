// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The disassembly as JSON objects, as pdj prints them.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import il "rz:il/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
add_switch :: proc "contextless" (pj: ^util.Pj, switch_op: ^arch.Analysis_Switch_Op) {
	if switch_op == nil || list_is_empty(switch_op.cases) {
		return
	}
	util.pj_ka(pj, "switch")
	node := switch_op.cases.head
	for item in next_list_value(&node, ^arch.Analysis_Case_Op) {
		util.pj_o(pj)
		util.pj_kn(pj, "addr", item.addr)
		util.pj_kN(pj, "value", i64(item.value))
		util.pj_kn(pj, "jump", item.jump)
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

@(private = "file")
add_flags :: proc "contextless" (core: ^Core, pj: ^util.Pj, addr: u64) {
	flags := flag.rz_flag_get_list(core.flags, addr)
	if list_is_empty(flags) {
		return
	}
	util.pj_ka(pj, "flags")
	node := flags.head
	for item in next_list_value(&node, ^flag.Flag_Item) {
		util.pj_s(pj, item.name)
	}
	util.pj_end(pj)
}

@(private = "file")
add_comment :: proc "contextless" (core: ^Core, pj: ^util.Pj, addr: u64) {
	comment := arch.rz_meta_get_string(core.analysis, .Comment, addr)
	if comment == nil {
		return
	}
	encoded := util.sdb_encode(([^]u8)(comment), -1)
	util.pj_ks(pj, "comment", cstring(encoded))
	util.free(encoded)
}

// Adds references and releases them.
@(private = "file")
add_references :: proc "contextless" (pj: ^util.Pj, key: cstring, references: ^util.List, is_from: bool) {
	defer util.rz_list_free(references)
	if list_is_empty(references) {
		return
	}
	util.pj_ka(pj, key)
	node := references.head
	for reference in next_list_value(&node, ^arch.Xref) {
		util.pj_o(pj)
		util.pj_kn(pj, "addr", reference.to if is_from else reference.from)
		util.pj_ks(pj, "type", arch.rz_analysis_xrefs_type_tostring(reference.type))
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

@(private = "file")
add_operation :: proc "contextless" (
	core: ^Core,
	pj: ^util.Pj,
	decoded: ^Decoded_Bytes,
	has_il, is_pseudo: bool,
) {
	op := &decoded.an_op
	util.pj_o(pj)
	defer util.pj_end(pj)
	util.pj_kn(pj, "offset", op.addr)
	if op.type == arch.OP_TYPE_ILL {
		util.pj_ki(pj, "size", 1)
		util.pj_ks(pj, "bytes", decoded.bytes)
		util.pj_ks(pj, "opcode", "invalid")
		return
	}
	if u64(op.ptr) != max(u64) {
		util.pj_kn(pj, "ptr", u64(op.ptr))
	}
	if op.val != max(u64) {
		util.pj_kn(pj, "val", op.val)
	}
	// pj_ks() would leave out empty texts
	hint := decoded.hint
	util.pj_k(pj, "esil")
	util.pj_s(pj, hint.esil if hint != nil && hint.esil != nil else esil_of(op))
	if has_il && op.il_op != nil {
		util.pj_k(pj, "rzil")
		il.rz_il_op_effect_json((^il.Effect)(op.il_op), pj)
	}
	util.pj_kb(pj, "refptr", op.refptr != 0)

	function := arch.rz_analysis_get_fcn_in(
		core.analysis,
		op.addr,
		arch.FCN_TYPE_FCN | arch.FCN_TYPE_SYM | arch.FCN_TYPE_LOC,
	)
	start, last: u64
	if function != nil {
		start = function.addr
		last = arch.rz_analysis_function_max_addr(function) - u64(decoded.oplen)
	}
	util.pj_kn(pj, "fcn_addr", start)
	util.pj_kn(pj, "fcn_last", last)
	util.pj_ki(pj, "size", op.size)
	util.pj_ks(pj, "opcode", decoded.pseudo if is_pseudo else decoded.opcode)
	util.pj_ks(pj, "disasm", decoded.disasm)
	util.pj_k(pj, "bytes")
	util.pj_s(pj, decoded.bytes)
	util.pj_ks(pj, "family", arch.rz_analysis_op_family_to_string(c.int(op.family)))
	util.pj_ks(pj, "type", arch.rz_analysis_optype_to_string(c.int(op.type)))
	util.pj_kb(pj, "reloc", rz_core_getreloc(core, op.addr, op.size) != nil)
	util.pj_kn(pj, "type_num", u64(op.type))
	util.pj_kn(pj, "type2_num", u64(op.type2))
	add_switch(pj, op.switch_op)
	if op.jump != max(u64) {
		util.pj_kN(pj, "jump", i64(op.jump))
		if op.fail != max(u64) {
			util.pj_kn(pj, "fail", op.fail)
		}
	}
	add_flags(core, pj, op.addr)
	add_comment(core, pj, op.addr)
	add_references(pj, "xrefs_from", references_at(core.analysis, op.addr, .From), true)
	add_references(pj, "xrefs_to", references_at(core.analysis, op.addr, .To), false)
}

@(private = "file")
add_disassembly :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	byte_count, op_count: c.int,
	has_il: bool,
	pj: ^util.Pj,
) -> c.int {
	byte_count, op_count := byte_count, op_count
	is_backward := op_count < 0 || byte_count < 0
	start := rz_core_backward_offset(core, addr, &op_count, &byte_count)
	if is_backward && op_count == 0 && byte_count == 0 {
		return 1
	}
	iterator: util.Iterator
	defer util.rz_iterator_fini(&iterator)
	if !rz_core_analysis_bytes(core, start, bytes, u64(i64(byte_count)), u64(i64(op_count)), &iterator) {
		return 0
	}
	is_pseudo := config.rz_config_get_i(core.config, "asm.pseudo") != 0
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for item := util.rz_iterator_next(&iterator); item != nil; item = util.rz_iterator_next(&iterator) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		add_operation(core, pj, (^Decoded_Bytes)(item), has_il, is_pseudo)
	}
	return 1
}

// Adds an object for each instruction, limited by a number of bytes or instructions, of which 0
// means no limit. Negative ones are before the address. Reads the bytes if there are none.
// Returns 0 if that is not possible.
@(export)
rz_core_print_disasm_json :: proc "c" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	byte_count, op_count: c.int,
	pj: ^util.Pj,
) -> c.int {
	return add_disassembly(core, addr, bytes, byte_count, op_count, false, pj)
}

// Like rz_core_print_disasm_json(), but adds the RzIL of the instructions.
@(private)
rz_core_print_disasm_json_il :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	byte_count, op_count: c.int,
	pj: ^util.Pj,
) -> c.int {
	return add_disassembly(core, addr, bytes, byte_count, op_count, true, pj)
}

// Adds an object with the instructions of all blocks of a function.
@(export)
rz_core_print_function_disasm_json :: proc "c" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	pj: ^util.Pj,
) -> c.bool {
	size := u32(arch.rz_analysis_function_realsize(function))
	in_middle := config.rz_config_get_b(core.config, "asm.bb.middle")
	config.rz_config_set_b(core.config, "asm.bb.middle", false)
	defer config.rz_config_set_b(core.config, "asm.bb.middle", in_middle)
	util.pj_o(pj)
	util.pj_ks(pj, "name", function.name)
	util.pj_kn(pj, "size", u64(size))
	util.pj_kn(pj, "addr", function.addr)
	util.pj_ka(pj, "ops")
	util.rz_pvector_sort(function.bbs, bb_cmpaddr, nil)
	for block in pointers_of(function.bbs, ^arch.Analysis_Block) {
		data := ([^]u8)(util.malloc(uint(block.size)))
		if data == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: cannot allocate %llu byte(s)\n",
				block.size,
			)
			return false
		}
		io.rz_io_read_at_mapped(core.io, block.addr, data, uint(block.size))
		rz_core_print_disasm_json(core, block.addr, data, c.int(block.size), 0, pj)
		util.free(data)
	}
	util.pj_end(pj)
	util.pj_end(pj)
	return true
}
