// SPDX-FileCopyrightText: 2022 imbillow <billow.fun@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2023 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Graphs of the basic blocks of functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_print_disasm :: proc(core: ^Core, addr: u64, data: [^]u8, length, lines: c.int, state: ^Command_Output, options: ^Disassembly_Options) -> c.int ---
}

// Returns the text of a node, which is released with free(). The block is nil if it is
// only known as the target of another one.
@(private = "file")
Block_Text :: proc "contextless" (core: ^Core, addr: u64, block: ^arch.Analysis_Block) -> cstring

@(private = "file")
disassembly_of :: proc "contextless" (core: ^Core, addr: u64, block: ^arch.Analysis_Block) -> cstring {
	block := block
	if block == nil {
		block = arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr)
		if block == nil {
			// Such a target is still useful as a node
			return nil
		}
	}
	data := ([^]u8)(util.malloc(c.size_t(block.size + 1)))
	if data == nil {
		report_error("Cannot allocate buffer\n")
		return nil
	}
	defer util.free(data)
	cons.rz_cons_push(core.cons)
	io.rz_io_read_at_mapped(core.io, block.addr, data, c.size_t(block.size))
	options := Disassembly_Options {
		cbytes = 2,
	}
	rz_core_print_disasm(core, block.addr, data, c.int(block.size), 9999, nil, &options)
	cons.rz_cons_filter(core.cons)
	text := util.rz_str_dup(text_or_empty(cstring(cons.rz_cons_get_buffer(core.cons))))
	cons.rz_cons_pop(core.cons)
	cons.rz_cons_echo(core.cons, nil)
	return text
}

@(private = "file")
source_lines_of :: proc "contextless" (core: ^Core, addr: u64, block: ^arch.Analysis_Block) -> cstring {
	block := block
	if block == nil {
		block = arch.rz_analysis_get_block_at(core.analysis, addr)
		if block == nil {
			return nil
		}
	}
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil || object.lines == nil {
		return nil
	}
	separator := cstring("<br />") if core.cons.is_html else cstring("\\l")
	text: util.String_Buffer
	defer util.rz_strbuf_fini(&text)
	file: [1024]u8
	line, last_line: c.int
	for offset := u64(0); offset + 2 < block.size; offset += 2 {
		binary.rz_bin_source_line_addr2line(object.lines, block.addr + offset, &file[0], len(file) - 1, &line)
		if line != 0 && line != last_line && cstring(&file[0]) != "??" {
			source := util.rz_file_slurp_line(cstring(&file[0]), line, 0)
			if source != nil {
				util.rz_strbuf_append(&text, cstring(source))
				util.rz_strbuf_append(&text, separator)
				util.free(source)
			}
		}
		last_line = line
	}
	if util.rz_strbuf_length(&text) == 0 {
		return nil
	}
	return cstring(util.rz_str_escape_dot(cstring(util.rz_strbuf_get(&text))))
}

@(private = "file")
Block_Graph :: struct {
	core:  ^Core,
	graph: ^util.Graph,
	// Address to ^util.Graph_Node
	nodes: ^util.HtUP,
	text:  Block_Text,
}

@(private = "file")
add_block_node :: proc "contextless" (
	blocks: ^Block_Graph,
	addr: u64,
	block: ^arch.Analysis_Block,
) -> ^util.Graph_Node {
	node := (^util.Graph_Node)(util.ht_up_find(blocks.nodes, addr, nil))
	if node != nil {
		return node
	}
	title := util.rz_str_newf("0x%llx", addr)
	defer util.free(rawptr(title))
	body := blocks.text(blocks.core, addr, block) if blocks.text != nil else nil
	defer util.free(rawptr(body))
	node = util.rz_graph_add_node_info(blocks.graph, title, body, addr)
	util.ht_up_insert(blocks.nodes, addr, node)
	return node
}

@(private = "file")
add_block_edge :: proc "contextless" (blocks: ^Block_Graph, from: ^util.Graph_Node, target: u64) {
	if target == max(u64) {
		return
	}
	to := add_block_node(blocks, target, nil)
	if to != nil {
		util.rz_graph_add_edge(blocks.graph, from, to, nil)
	}
}

@(private = "file")
add_function_blocks :: proc "contextless" (blocks: ^Block_Graph, function: ^arch.Analysis_Function) {
	if function == nil || function.bbs == nil {
		return
	}
	for block in pointers_of(function.bbs, ^arch.Analysis_Block) {
		if block.addr == max(u64) {
			continue
		}
		block_node := add_block_node(blocks, block.addr, block)
		if block_node == nil {
			continue
		}
		add_block_edge(blocks, block_node, block.jump)
		add_block_edge(blocks, block_node, block.fail)
		if block.switch_op == nil {
			continue
		}
		node := block.switch_op.cases.head
		for case_op in next_list_value(&node, ^arch.Analysis_Case_Op) {
			add_block_edge(blocks, block_node, case_op.jump)
		}
	}
}

@(private = "file")
Setting :: struct {
	name:  cstring,
	value: u64,
}

@(private = "file", rodata)
DISASSEMBLY_SETTINGS := [?]Setting {
	{"asm.xrefs.max", 3},
	{"asm.lines", 0},
	{"asm.lines.fcn", 0},
	{"asm.bytes", 0},
	{"asm.debuginfo", 0},
	{"asm.offset", 0},
	{"asm.marks", 0},
	{"asm.cmt.right", 0},
	{"asm.cmt.col", 0},
	{"asm.bb.middle", 0},
}

// The function at the address, or all if it is max(u64). Returns nil if there are no
// functions.
@(private = "file")
block_graph :: proc "contextless" (core: ^Core, addr: u64, text: Block_Text) -> ^util.Graph {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	if arch.rz_analysis_function_list_size(core.analysis) < 1 {
		return nil
	}
	hold := config.rz_config_hold_new(core.config)
	if hold == nil {
		return nil
	}
	defer config.rz_config_hold_free(hold)
	blocks := Block_Graph {
		core  = core,
		graph = new_info_graph(),
		nodes = util.ht_up_new(nil, nil),
		text  = text,
	}
	defer util.ht_up_free(blocks.nodes)
	if blocks.graph == nil || blocks.nodes == nil {
		util.rz_graph_free(blocks.graph)
		return nil
	}
	for i in 0 ..< len(DISASSEMBLY_SETTINGS) {
		config.rz_config_hold_var(hold, DISASSEMBLY_SETTINGS[i].name, cstring(nil))
	}
	defer config.rz_config_hold_restore(hold)
	for i in 0 ..< len(DISASSEMBLY_SETTINGS) {
		config.rz_config_set_i(core.config, DISASSEMBLY_SETTINGS[i].name, DISASSEMBLY_SETTINGS[i].value)
	}

	if addr != max(u64) {
		add_function_blocks(&blocks, arch.rz_analysis_get_fcn_in(core.analysis, addr, -1))
		return blocks.graph
	}
	TYPES :: arch.FCN_TYPE_SYM | arch.FCN_TYPE_FCN | arch.FCN_TYPE_LOC
	range := graph_range(core)
	node := arch.rz_analysis_function_list(core.analysis).head
	for function in next_list_value(&node, ^arch.Analysis_Function) {
		if in_graph_range(range, function.addr) && function.type & TYPES != 0 {
			add_function_blocks(&blocks, function)
		}
	}
	return blocks.graph
}

// Returns the graph of the blocks with their disassembly.
@(export)
rz_core_graph_function :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	return block_graph(core, addr, disassembly_of)
}

// Returns the graph of the blocks with their source code.
@(export)
rz_core_graph_line :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	return block_graph(core, addr, source_lines_of)
}

// Returns the graph of the blocks without texts.
@(export)
rz_core_graph_normal :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	return block_graph(core, addr, nil)
}
