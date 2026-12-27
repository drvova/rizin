// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// The nodes of the graph of a function: its basic blocks, or the function and those which it calls.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private)
Address_Title :: [32]u8

// The title of the node for an address. It is borrowed from the buffer.
@(private)
address_title :: proc "contextless" (buffer: ^Address_Title, addr: u64) -> cstring {
	libc.snprintf(raw_data(buffer), len(buffer), "0x%llx", addr)
	return cstring(raw_data(buffer))
}

@(private)
node_at_address :: proc "contextless" (graph: ^Ascii_Graph, addr: u64) -> ^Ascii_Node {
	title: Address_Title
	return rz_agraph_get_node(graph, address_title(&title, addr))
}

@(private = "file")
print_comments :: proc "contextless" (core: ^Core, addr: u64, size: c.int) -> cstring {
	rz_core_visual_toggle_decompiler_disasm(core, true, false)
	defer rz_core_visual_toggle_decompiler_disasm(core, true, false)
	text := ([^]u8)(rz_core_cmd_strf(core, "pD %d @ 0x%08llx", size, addr))
	text = util.rz_str_replace(text, "; ", "", 1)
	util.rz_str_trim(text)
	return cstring(util.rz_str_trim_lines(text))
}

// Returns the text of a node, which the caller owns.
@(private = "file")
create_body :: proc "contextless" (core: ^Core, mode: c.int, addr: u64, size: c.int) -> cstring {
	settings := core.config
	hold := config.rz_config_hold_new(settings)
	if hold == nil {
		return nil
	}
	defer config.rz_config_hold_restore_and_free(hold)
	config.rz_config_hold_var(
		hold,
		cstring("asm.lines"),
		cstring("asm.bytes"),
		cstring("asm.cmt.col"),
		cstring("asm.marks"),
		cstring("asm.offset"),
		cstring("asm.comments"),
		cstring("asm.cmt.right"),
		cstring("asm.bb.line"),
		cstring("asm.bb.middle"),
		cstring(nil),
	)
	if mode == AGRAPH_MODE_COMMENTS {
		return print_comments(core, addr, size)
	}

	is_enabled :: proc "contextless" (settings: ^config.Config, name: cstring) -> bool {
		return config.rz_config_get_i(settings, name) != 0
	}
	is_summary := mode == AGRAPH_MODE_SUMMARY
	has_offsets := is_summary || mode == AGRAPH_MODE_OFFSET
	has_offsets_set := is_enabled(settings, "asm.offset")
	has_bytes := is_enabled(settings, "graph.bytes") || is_enabled(settings, "asm.flags.inbytes")
	config.rz_config_set_i(settings, "asm.bb.line", 0)
	config.rz_config_set_i(settings, "asm.lines", 0)
	config.rz_config_set_i(settings, "asm.cmt.col", 0)
	config.rz_config_set_i(settings, "asm.marks", 0)
	config.rz_config_set_i(settings, "asm.cmt.right", u64(is_summary || is_enabled(settings, "graph.cmtright")))
	config.rz_config_set_i(settings, "asm.comments", u64(is_summary || is_enabled(settings, "graph.comments")))
	config.rz_config_set_i(settings, "asm.bytes", u64(has_offsets || has_bytes))
	config.rz_config_set_i(settings, "asm.bb.middle", 0)
	config.rz_config_set_b(settings, "asm.offset", c.bool(has_offsets || has_offsets_set))

	is_html := config.rz_config_get_i(settings, "scr.html")
	config.rz_config_set_i(settings, "scr.html", 0)
	defer config.rz_config_set_i(settings, "scr.html", is_html)
	has_cursor := core.print.cur_enabled
	core.print.cur_enabled = false
	defer core.print.cur_enabled = has_cursor
	if is_enabled(settings, "graph.aeab") {
		return rz_core_cmd_strf(core, "aeab 0x%08llx", addr)
	}
	return rz_core_cmd_strf(core, "%s %d @ 0x%08llx", cstring("pds" if is_summary else "pD"), size, addr)
}

// The state of the emulation for asm.emu, which is passed from a block to its successors.
@(private = "file")
Block_Emulation :: struct {
	is_enabled: bool,
	gp:         u64,
	registers:  [^]u8,
}

@(private = "file")
begin_emulation :: proc "contextless" (core: ^Core) -> (emulation: Block_Emulation) {
	emulation.is_enabled = config.rz_config_get_i(core.config, "asm.emu") != 0
	if emulation.is_enabled {
		emulation.gp = arch.rz_analysis_get_gp(core.analysis)
		emulation.registers = regs.rz_reg_arena_peek(arch.rz_analysis_get_reg(core.analysis))
	}
	return
}

@(private = "file")
end_emulation :: proc "contextless" (core: ^Core, emulation: Block_Emulation) {
	if !emulation.is_enabled {
		return
	}
	arch.rz_analysis_set_gp(core.analysis, emulation.gp)
	if emulation.registers != nil {
		regs.rz_reg_arena_poke(arch.rz_analysis_get_reg(core.analysis), emulation.registers)
		util.free(emulation.registers)
	}
}

@(private = "file")
restore_registers :: proc "contextless" (core: ^Core, block: ^arch.Analysis_Block, emulation: Block_Emulation) {
	registers := arch.rz_analysis_get_reg(core.analysis)
	arch.rz_analysis_set_gp(core.analysis, emulation.gp)
	if block.parent_reg_arena == nil {
		regs.rz_reg_arena_poke(registers, emulation.registers)
		return
	}
	regs.rz_reg_arena_poke(registers, block.parent_reg_arena)
	util.free(block.parent_reg_arena)
	block.parent_reg_arena = nil
	if gp := regs.rz_reg_getv(registers, "gp"); gp != 0 {
		arch.rz_analysis_set_gp(core.analysis, gp)
	}
}

@(private = "file")
pass_registers :: proc "contextless" (
	core: ^Core,
	block: ^arch.Analysis_Block,
	target: u64,
	function: ^arch.Analysis_Function,
) {
	if target == max(u64) || target <= block.addr {
		return
	}
	successor := arch.rz_analysis_get_block_at(block.analysis, target)
	if successor == nil || successor.parent_reg_arena != nil || !util.rz_list_contains(successor.fcns, function) {
		return
	}
	if registers := arch.rz_analysis_get_last_disasm_reg(core.analysis); registers != nil {
		successor.parent_reg_arena = regs.rz_reg_arena_dup(arch.rz_analysis_get_reg(core.analysis), registers)
	}
}

// Blocks which are not shown get registers, too. These are only valid until the register profile changes.
@(private = "file")
drop_passed_registers :: proc "contextless" (blocks: []^arch.Analysis_Block) {
	for block in blocks {
		util.free(block.parent_reg_arena)
		block.parent_reg_arena = nil
	}
}

@(private = "file")
create_block_body :: proc "contextless" (
	core: ^Core,
	mode: c.int,
	block: ^arch.Analysis_Block,
	function: ^arch.Analysis_Function,
	emulation: Block_Emulation,
) -> cstring {
	if emulation.is_enabled {
		restore_registers(core, block, emulation)
	}
	body := create_body(core, mode, block.addr, c.int(block.size))
	if emulation.is_enabled {
		pass_registers(core, block, block.jump, function)
		pass_registers(core, block, block.fail, function)
	}
	return body
}

// Creates the texts of the blocks again.
@(private)
update_block_bodies :: proc "contextless" (graph: ^Ascii_Graph, core: ^Core, function: ^arch.Analysis_Function) {
	core.keep_asmqjmps = false
	if function == nil {
		return
	}
	emulation := begin_emulation(core)
	defer end_emulation(core, emulation)
	util.rz_pvector_sort(function.bbs, bb_cmpaddr, nil)
	has_shortcuts := config.rz_config_get_i(core.config, "graph.nodejmps") != 0
	for block in pointers_of(function.bbs, ^arch.Analysis_Block) {
		if block.addr == max(u64) {
			continue
		}
		body := create_block_body(core, graph.mode, block, function, emulation)
		if has_shortcuts {
			if shortcut := rz_core_add_asmqjmp(core, block.addr); shortcut != nil {
				title: Address_Title
				key: Node_Key
				util.sdb_set(graph.db, node_key(&key, address_title(&title, block.addr), "shortcut"), shortcut)
				util.free(rawptr(shortcut))
			}
		}
		if node := node_at_address(graph, block.addr); node != nil {
			util.free(rawptr(node.body))
			node.body = body
		} else {
			util.free(rawptr(body))
		}
		core.keep_asmqjmps = true
	}
}

// Folds the nodes which were not executed.
@(private)
fold_untraced_nodes :: proc "contextless" (core: ^Core, graph: ^Ascii_Graph) {
	index: int
	for node in next_ascii_node(graph, &index) {
		if node.gnode == graph.curnode {
			node.is_mini = false
			graph.need_reload_nodes = true
			continue
		}
		addr := util.rz_num_get(nil, node.title)
		node.is_mini = debug.rz_debug_trace_get(core.dbg, addr) == nil
	}
	graph.need_update_dim = 1
}

// The block at the current address and otherwise the first one
@(private = "file")
current_block :: proc "contextless" (core: ^Core, blocks: []^arch.Analysis_Block) -> ^arch.Analysis_Block {
	for block in blocks {
		if block_contains(block, core.offset) {
			return block
		}
	}
	return blocks[0] if len(blocks) > 0 else nil
}

// Whether the block is the current one or one of its successors.
@(private = "file")
is_close :: proc "contextless" (current, block: ^arch.Analysis_Block) -> bool {
	if block.addr == current.addr || block.addr == current.jump || block.addr == current.fail {
		return true
	}
	if current.switch_op == nil {
		return false
	}
	list_node := current.switch_op.cases.head if current.switch_op.cases != nil else nil
	for switch_case in next_list_value(&list_node, ^arch.Analysis_Case_Op) {
		// The address of the instruction, the target is not a criterion
		if switch_case.addr == block.addr {
			return true
		}
	}
	return false
}

@(private = "file")
find_target :: proc "contextless" (graph: ^Ascii_Graph, addr: u64, format: cstring) -> ^Ascii_Node {
	node := node_at_address(graph, addr)
	if node == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, format, addr)
	}
	return node
}

@(private = "file")
add_block_edges :: proc "contextless" (graph: ^Ascii_Graph, block: ^arch.Analysis_Block) {
	from := find_target(graph, block.addr, "Failed to find node for block 0x%08llx")
	if from == nil {
		return
	}
	if block.jump != max(u64) {
		to := find_target(graph, block.jump, "Failed to find node for jump target 0x%08llx")
		if to == nil {
			return
		}
		rz_agraph_add_edge_at(graph, from, to, 0)
		set_edge_kind(graph, from, to, .True)
	}
	if block.fail != max(u64) {
		to := find_target(graph, block.fail, "Failed to find node for fail target 0x%08llx")
		if to == nil {
			return
		}
		rz_agraph_add_edge_at(graph, from, to, 1)
		set_edge_kind(graph, from, to, .False)
	}
	if block.switch_op == nil || block.switch_op.cases == nil {
		return
	}
	list_node := block.switch_op.cases.head
	for switch_case in next_list_value(&list_node, ^arch.Analysis_Case_Op) {
		to := find_target(graph, switch_case.addr, "Failed to find node for switch case target 0x%08llx")
		if to != nil {
			rz_agraph_add_edge(graph, from, to)
		}
	}
}

@(private = "file")
add_block_nodes :: proc "contextless" (graph: ^Ascii_Graph, core: ^Core, function: ^arch.Analysis_Function) -> bool {
	core.keep_asmqjmps = false
	if function == nil {
		return false
	}
	util.rz_pvector_sort(function.bbs, bb_cmpaddr, nil)
	blocks := pointers_of(function.bbs, ^arch.Analysis_Block)
	center: ^arch.Analysis_Block
	if config.rz_config_get_i(core.config, "graph.few") != 0 {
		center = current_block(core, blocks)
	}
	is_shown :: proc "contextless" (center, block: ^arch.Analysis_Block) -> bool {
		return block.addr != max(u64) && (center == nil || is_close(center, block))
	}

	emulation := begin_emulation(core)
	defer end_emulation(core, emulation)
	defer if emulation.is_enabled {
		drop_passed_registers(blocks)
	}
	has_shortcuts := rz_core_agraph_is_shortcuts(core, graph)
	for block in blocks {
		if !is_shown(center, block) {
			continue
		}
		body := create_block_body(core, graph.mode, block, function, emulation)
		defer util.free(rawptr(body))
		buffer: Address_Title
		title := address_title(&buffer, block.addr)
		node := rz_agraph_add_node(graph, title, body)
		if node == nil {
			return false
		}
		if has_shortcuts {
			rz_core_agraph_add_shortcut(core, graph, node, block.addr, title)
		}
		core.keep_asmqjmps = true
	}
	for block in blocks {
		if is_shown(center, block) {
			add_block_edges(graph, block)
		}
	}
	return true
}

// Seeks to the function at the current address.
@(private = "file")
add_call_nodes :: proc "contextless" (graph: ^Ascii_Graph, core: ^Core, function: ^arch.Analysis_Function) -> bool {
	current := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if current == nil {
		return false
	}
	caller := function if function != nil else current
	rz_core_seek(core, current.addr, true)
	title: Address_Title
	caller_node := rz_agraph_add_node(graph, address_title(&title, caller.addr), "")
	if caller_node == nil {
		return false
	}

	xrefs := arch.rz_analysis_function_get_xrefs_from(caller)
	defer util.rz_list_free(xrefs)
	list_node := xrefs.head if xrefs != nil else nil
	for xref in next_list_value(&list_node, ^arch.Xref) {
		if node_at_address(graph, xref.to) != nil {
			continue
		}
		block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, xref.to)
		body := create_body(core, graph.mode, xref.to, c.int(block.size) if block != nil else 0)
		node := rz_agraph_add_node(graph, address_title(&title, xref.to), body)
		util.free(rawptr(body))
		if node == nil {
			return false
		}
		rz_agraph_add_edge(graph, caller_node, node)
	}
	return true
}

@(private)
reload_nodes :: proc "contextless" (graph: ^Ascii_Graph, core: ^Core, function: ^arch.Analysis_Function) -> bool {
	rz_agraph_reset(graph)
	return(
		add_call_nodes(graph, core, function) if graph.is_callgraph else add_block_nodes(graph, core, function) \
	)
}
