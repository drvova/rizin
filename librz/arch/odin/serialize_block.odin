// SPDX-FileCopyrightText: 2020-2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_block_unref :: proc(block: ^Analysis_Block) ---
	rz_analysis_create_block :: proc(analysis: ^Analysis, addr, size: u64) -> ^Analysis_Block ---
	rz_analysis_switch_op_add_case :: proc(op: ^Analysis_Switch_Op, addr, value, jump: u64) -> ^Analysis_Case_Op ---
	rz_analysis_switch_op_free :: proc(op: ^Analysis_Switch_Op) ---
	rz_analysis_switch_op_new :: proc(addr, min_val, max_val, def_val: u64) -> ^Analysis_Switch_Op ---
}

@(export)
rz_serialize_analysis_case_op_save :: proc "c" (j: ^util.Pj, op: ^Analysis_Case_Op) {
	util.pj_o(j)
	util.pj_kn(j, "addr", op.addr)
	util.pj_kn(j, "jump", op.jump)
	util.pj_kn(j, "value", op.value)
	util.pj_end(j)
}

@(export)
rz_serialize_analysis_switch_op_save :: proc "c" (j: ^util.Pj, op: ^Analysis_Switch_Op) {
	util.pj_o(j)
	util.pj_kn(j, "addr", op.addr)
	util.pj_kn(j, "min", op.min_val)
	util.pj_kn(j, "max", op.max_val)
	util.pj_kn(j, "def", op.def_val)
	util.pj_ka(j, "cases")
	for node := op.cases.head if op.cases != nil else nil; node != nil; node = node.next {
		rz_serialize_analysis_case_op_save(j, (^Analysis_Case_Op)(node.val))
	}
	util.pj_end(j)
	util.pj_end(j)
}

@(private = "file")
load_case :: proc "contextless" (op: ^Analysis_Switch_Op, json: ^util.Json) {
	if json.type != .Object {
		return
	}
	loaded := Analysis_Case_Op{max(u64), max(u64), max(u64)}
	for child := json.children.first; child != nil; child = child.next {
		if child.type != .Integer {
			continue
		}
		switch string(child.key) {
		case "addr":
			loaded.addr = child.number.unsigned
		case "jump":
			loaded.jump = child.number.unsigned
		case "value":
			loaded.value = child.number.unsigned
		}
	}
	rz_analysis_switch_op_add_case(op, loaded.addr, loaded.value, loaded.jump)
}

@(export)
rz_serialize_analysis_switch_op_load :: proc "c" (json: ^util.Json) -> ^Analysis_Switch_Op {
	if json.type != .Object {
		return nil
	}
	op := rz_analysis_switch_op_new(0, 0, 0, 0)
	if op == nil {
		return nil
	}
	for child := json.children.first; child != nil; child = child.next {
		#partial switch child.type {
		case .Integer:
			switch string(child.key) {
			case "addr":
				op.addr = child.number.unsigned
			case "min":
				op.min_val = child.number.unsigned
			case "max":
				op.max_val = child.number.unsigned
			case "def":
				op.def_val = child.number.unsigned
			}
		case .Array:
			if string(child.key) == "cases" {
				for element := child.children.first; element != nil; element = element.next {
					load_case(op, element)
				}
			}
		}
	}
	return op
}

@(private = "file")
save_block :: proc "contextless" (db: ^util.Sdb, block: ^Analysis_Block) {
	j := util.pj_new()
	if j == nil {
		return
	}
	util.pj_o(j)
	util.pj_kn(j, "size", block.size)
	if block.jump != max(u64) {
		util.pj_kn(j, "jump", block.jump)
	}
	if block.fail != max(u64) {
		util.pj_kn(j, "fail", block.fail)
	}
	if block.traced {
		util.pj_kb(j, "traced", true)
	}
	if block.colorize != 0 {
		util.pj_kn(j, "colorize", u64(block.colorize))
	}
	if block.switch_op != nil {
		util.pj_k(j, "switch_op")
		rz_serialize_analysis_switch_op_save(j, block.switch_op)
	}
	if block.ninstr != 0 {
		util.pj_ki(j, "ninstr", block.ninstr)
	}
	if block.ninstr > 1 {
		if block.op_pos != nil {
			util.pj_ka(j, "op_pos")
			for position in block.op_pos[:block.ninstr - 1] {
				util.pj_n(j, u64(position))
			}
			util.pj_end(j)
		}
		if block.sp_delta.len != 0 {
			// The changes of the stack pointer and its value at the entry are mostly
			// negative, they are saved negated to spare the sign
			count := min(int(block.sp_delta.len), int(block.ninstr))
			util.pj_ka(j, "sp_delta")
			for delta in ([^]i16)(block.sp_delta.a)[:count] {
				util.pj_N(j, -i64(delta))
			}
			util.pj_end(j)
		}
	}
	if block.sp_entry != STACK_ADDR_INVALID {
		util.pj_kN(j, "sp", -block.sp_entry)
	}
	if block.cmpval != max(u64) {
		util.pj_kn(j, "cmpval", block.cmpval)
	}
	if block.cmpreg != nil {
		util.pj_ks(j, "cmpreg", block.cmpreg)
	}
	util.pj_end(j)
	key: [32]u8 = ---
	serialize_store(db, serialize_address_key(&key, block.addr), j)
}

@(export)
rz_serialize_analysis_blocks_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	iterator := util.rz_rbtree_first(analysis.bb_tree)
	for node in serialize_next_node(&iterator) {
		save_block(db, container_of(node, Analysis_Block, "_rb"))
	}
}

@(private = "file")
load_op_pos :: proc "contextless" (block: ^Analysis_Block, json: ^util.Json) {
	util.free(block.op_pos)
	block.op_pos = ([^]u16)(util.calloc(json.children.count, size_of(u16)))
	block.op_pos_size = 0
	if block.op_pos == nil {
		return
	}
	for element := json.children.first; element != nil; element = element.next {
		if element.type != .Integer {
			util.free(block.op_pos)
			block.op_pos = nil
			block.op_pos_size = 0
			return
		}
		block.op_pos[block.op_pos_size] = u16(element.number.unsigned)
		block.op_pos_size += 1
	}
}

@(private = "file")
load_sp_delta :: proc "contextless" (block: ^Analysis_Block, json: ^util.Json) {
	util.rz_vector_clear(&block.sp_delta)
	util.rz_vector_reserve(&block.sp_delta, json.children.count)
	for element := json.children.first; element != nil && element.type == .Integer; element = element.next {
		delta := i16(0 - element.number.unsigned)
		util.rz_vector_push(&block.sp_delta, &delta)
	}
}

// Only sets what the document contains. The block may be incomplete.
// Hot: called for each block of the project.
@(private = "file")
load_fields :: proc "contextless" (analysis: ^Analysis, block: ^Analysis_Block, json: ^util.Json) {
	for child := json.children.first; child != nil; child = child.next {
		key := string(child.key)
		#partial switch child.type {
		case .Integer:
			switch key {
			case "size":
				block.size = child.number.unsigned
			case "jump":
				block.jump = child.number.unsigned
			case "fail":
				block.fail = child.number.unsigned
			case "colorize":
				block.colorize = u32(child.number.unsigned)
			case "ninstr":
				block.ninstr = c.int(child.number.signed)
			case "sp":
				block.sp_entry = Stack_Addr(0 - child.number.unsigned)
			case "cmpval":
				block.cmpval = child.number.unsigned
			}
		case .Boolean:
			if key == "traced" {
				block.traced = child.number.unsigned != 0
			}
		case .String:
			if key == "cmpreg" {
				block.cmpreg = util.rz_str_constpool_get(&analysis.constpool, child.text)
			}
		case .Array:
			switch key {
			case "op_pos":
				load_op_pos(block, child)
			case "sp_delta":
				load_sp_delta(block, child)
			}
		}
		if key == "switch_op" {
			rz_analysis_switch_op_free(block.switch_op)
			block.switch_op = rz_serialize_analysis_switch_op_load(child)
		}
	}
}

// Create a block with the loaded fields, which it takes only on success.
@(private = "file")
create_block :: proc "contextless" (analysis: ^Analysis, addr: u64, loaded: ^Analysis_Block) -> bool {
	// More positions than needed would be legal, but the format requires the exact number
	if loaded.size == max(u64) ||
	   loaded.ninstr < 0 ||
	   loaded.op_pos != nil && loaded.op_pos_size != loaded.ninstr - 1 {
		return false
	}
	block := rz_analysis_create_block(analysis, addr, loaded.size)
	if block == nil {
		return false
	}
	// There must be a position for each instruction except for the first one
	if loaded.op_pos == nil && loaded.ninstr - 1 > block.op_pos_size {
		rz_analysis_block_unref(block)
		return false
	}
	block.jump = loaded.jump
	block.fail = loaded.fail
	block.traced = loaded.traced
	block.colorize = loaded.colorize
	block.switch_op = loaded.switch_op
	block.ninstr = loaded.ninstr
	if loaded.op_pos != nil {
		util.free(block.op_pos)
		block.op_pos = loaded.op_pos
		block.op_pos_size = loaded.op_pos_size
	}
	block.sp_entry = loaded.sp_entry
	util.rz_vector_fini(&block.sp_delta)
	block.sp_delta = loaded.sp_delta
	block.cmpval = loaded.cmpval
	block.cmpreg = loaded.cmpreg
	return true
}

@(private = "file")
load_block :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	analysis := (^Analysis)(user)
	document, is_valid := serialize_open(pair, .Object)
	defer serialize_close(&document)
	if !is_valid {
		return document.text == nil
	}
	addr, has_addr := serialize_parse_address(pair.key)
	if !has_addr {
		return false
	}
	loaded := Analysis_Block {
		size     = max(u64),
		jump     = max(u64),
		fail     = max(u64),
		sp_entry = STACK_ADDR_INVALID,
		cmpval   = max(u64),
	}
	util.rz_vector_init(&loaded.sp_delta, size_of(i16), nil, nil)
	load_fields(analysis, &loaded, document.json)
	if !create_block(analysis, addr, &loaded) {
		rz_analysis_switch_op_free(loaded.switch_op)
		util.free(loaded.op_pos)
		util.rz_vector_fini(&loaded.sp_delta)
		return false
	}
	return true
}

// The analysis must not have any blocks. All loaded ones have one reference, which
// should be given up after the functions are loaded.
@(export)
rz_serialize_analysis_blocks_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	if !util.sdb_foreach(db, load_block, analysis) {
		serialize_report(result, "basic blocks parsing failed")
		return false
	}
	return true
}
