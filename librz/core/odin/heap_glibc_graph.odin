// SPDX-FileCopyrightText: 2016-2020 n4x0r <kalianon2816@gmail.com>
// SPDX-FileCopyrightText: 2016-2020 soez <soez@amn3s1a.com>
// SPDX-FileCopyrightText: 2016-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 bubblepipe <bubblepipe42@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Checks and prints the double linked lists of the bins of glibc, also as a graph.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors the first fields of RzAGraph.
Heap_Graph :: struct {
	console:     ^cons.Cons,
	canvas:      ^cons.Canvas,
	graph:       rawptr,
	curnode:     rawptr,
	title:       cstring,
	db:          rawptr,
	nodes:       rawptr,
	dummy_nodes: rawptr,
	layout:      c.int,
}

#assert(offset_of(Heap_Graph, layout) == 64)

// RzANode
Heap_Graph_Node :: distinct rawptr

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_agraph_new :: proc(canvas: ^cons.Canvas, console: ^cons.Cons) -> ^Heap_Graph ---
	rz_agraph_free :: proc(graph: ^Heap_Graph) ---
	rz_agraph_set_title :: proc(graph: ^Heap_Graph, title: cstring) ---
	rz_agraph_add_node :: proc(graph: ^Heap_Graph, title, body: cstring) -> Heap_Graph_Node ---
	rz_agraph_add_edge :: proc(graph: ^Heap_Graph, from, to: Heap_Graph_Node) ---
	rz_agraph_print :: proc(graph: ^Heap_Graph) ---
}

// Two of the lines of a node and an address each fit.
@(private = "file")
Node_Text :: [96]u8

@(private = "file")
new_graph :: proc "contextless" (core: ^Core, w, h: c.int) -> ^Heap_Graph {
	canvas := cons.rz_cons_canvas_new(w, h, core.cons)
	if canvas == nil {
		return nil
	}
	graph := rz_agraph_new(canvas, core.cons)
	if graph == nil {
		cons.rz_cons_canvas_free(canvas)
	}
	return graph
}

// The memory of an arena in which the chunks of its bins have to be.
Glibc_Chunk_Bounds :: struct {
	low: u64,
	top: u64,
}

@(private = "file")
Direction :: enum u8 {
	Forward,
	Backward,
}

@(private = "file")
Chunk_Link :: struct {
	next:     u64,
	previous: u64,
}

@(private = "file")
read_link :: proc "contextless" (
	core: ^Core,
	addr: u64,
	direction: Direction,
	layout: ^Glibc_Layout,
) -> (
	link: Chunk_Link,
	ok: bool,
) {
	chunk: Glibc_Chunk
	if !glibc_read_chunk(core.io, addr, &chunk, layout) {
		return
	}
	if direction == .Forward {
		return {chunk.fd, chunk.bk}, true
	}
	return {chunk.bk, chunk.fd}, true
}

// Reads the link of the chunk at addr. It has to lead back to the previous one: therefore a
// cycle without the head of the bin ends too.
@(private = "file")
follow_link :: proc "contextless" (
	core: ^Core,
	addr, previous: u64,
	bounds: Glibc_Chunk_Bounds,
	direction: Direction,
	layout: ^Glibc_Layout,
) -> (
	link: Chunk_Link,
	ok: bool,
) {
	if addr < bounds.low || addr > bounds.top {
		return
	}
	link = read_link(core, addr, direction, layout) or_return
	return link, link.previous == previous
}

@(private = "file")
log_damaged_list :: proc "contextless" (addr: u64) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: Corrupted double linked list at 0x%llx\n", addr)
}

// Prints the addresses in the list of a bin and returns false at the first one which is wrong.
@(private = "file")
print_list :: proc "contextless" (
	core: ^Core,
	head: u64,
	bounds: Glibc_Chunk_Bounds,
	direction: Direction,
	json: ^util.Pj,
	layout: ^Glibc_Layout,
) -> bool {
	palette := heap_palette(core)
	link := read_link(core, head, direction, layout) or_return
	last := link.previous
	format: cstring = "->fd = 0x%llx" if direction == .Forward else "->bk = 0x%llx"
	if json != nil {
		util.pj_a(json)
	} else {
		heap_print_values(core, palette.args, "    0x%llx", head)
	}
	previous := head
	for link.next != head {
		addr := link.next
		if json != nil {
			util.pj_n(json, addr)
		} else {
			heap_print_values(core, palette.num, format, addr)
		}
		ok: bool
		link, ok = follow_link(core, addr, previous, bounds, direction, layout)
		if !ok {
			log_damaged_list(addr)
			return false
		}
		previous = addr
	}
	if previous != last {
		log_damaged_list(head)
		return false
	}
	if json != nil {
		util.pj_end(json)
	} else {
		heap_print_values(core, palette.args, format, head)
	}
	return true
}

@(private = "file")
add_bin_node :: proc "contextless" (
	graph: ^Heap_Graph,
	title_format: cstring,
	addr: u64,
	link: Chunk_Link,
) -> Heap_Graph_Node {
	title, body: Node_Text
	util.rz_snprintf(raw_data(&title), size_of(title), title_format, addr)
	// The list is followed backwards
	util.rz_snprintf(raw_data(&body), size_of(body), "fd: 0x%llx\nbk: 0x%llx\n", link.previous, link.next)
	return rz_agraph_add_node(graph, cstring(raw_data(&title)), cstring(raw_data(&body)))
}

@(private = "file")
connect_both :: proc "contextless" (graph: ^Heap_Graph, first, second: Heap_Graph_Node) {
	rz_agraph_add_edge(graph, first, second)
	rz_agraph_add_edge(graph, second, first)
}

@(private = "file")
print_list_graph :: proc "contextless" (
	core: ^Core,
	head: u64,
	bounds: Glibc_Chunk_Bounds,
	layout: ^Glibc_Layout,
) -> bool {
	graph := new_graph(core, 1, 1)
	if graph == nil {
		return false
	}
	defer rz_agraph_free(graph)
	graph.canvas.color = heap_config_int(core, "scr.color")

	link := read_link(core, head, .Backward, layout) or_return
	first_node := add_bin_node(graph, "bin @ 0x%llx\n", head, link)
	previous_node := first_node
	previous := head
	for link.next != head {
		addr := link.next
		ok: bool
		link, ok = follow_link(core, addr, previous, bounds, .Backward, layout)
		if !ok {
			heap_print(core, heap_palette(core).invalid, "Double linked list corrupted\n")
			return false
		}
		node := add_bin_node(graph, "Chunk @ 0x%llx\n", addr, link)
		connect_both(graph, previous_node, node)
		previous_node = node
		previous = addr
	}
	connect_both(graph, previous_node, first_node)
	rz_agraph_print(graph)
	return true
}

@(private = "file")
print_bin_json :: proc "contextless" (
	core: ^Core,
	index: int,
	head: u64,
	bounds: Glibc_Chunk_Bounds,
	json: ^util.Pj,
	layout: ^Glibc_Layout,
) -> bool {
	type: cstring = "unsorted" if index == 0 else "small" if index < GLIBC_SMALL_BIN_COUNT else "large"
	util.pj_o(json)
	util.pj_kn(json, "bin_num", u64(index))
	util.pj_ks(json, "bin_type", type)
	util.pj_kn(json, "addr", head)
	util.pj_k(json, "forward")
	print_list(core, head, bounds, .Forward, json, layout) or_return
	util.pj_k(json, "backward")
	print_list(core, head, bounds, .Backward, json, layout) or_return
	util.pj_end(json)
	return true
}

// How the lists of the bins are printed. The JSON output is used if there is one.
Glibc_Bin_Style :: struct {
	is_graph: bool,
	json:     ^util.Pj,
}

@(private = "file")
print_bin_list :: proc "contextless" (
	core: ^Core,
	addr: u64,
	arena: ^Glibc_Arena,
	index: int,
	style: Glibc_Bin_Style,
	layout: ^Glibc_Layout,
) -> (
	ok: bool,
) {
	if core.dbg.maps == nil || arena.bins[2 * index] == 0 {
		return false
	}
	heap, has_heap := glibc_find_heap(core)
	if !has_heap {
		glibc_log_error("core: no heap section\n")
		return false
	}
	bounds := Glibc_Chunk_Bounds {
		low = glibc_first_chunk_limit(core, heap),
		top = arena.top,
	}
	head := glibc_bin_head(addr, index, layout)
	if style.json != nil {
		return print_bin_json(core, index, head, bounds, style.json, layout)
	}

	palette := heap_palette(core)
	title: cstring = "  double linked list large bin {\n"
	if index == 0 {
		title = "  double linked list unsorted bin {\n"
	} else if index < GLIBC_SMALL_BIN_COUNT {
		title = "  double linked list small bin {\n"
	}
	heap_print(core, palette.args, title)
	if style.is_graph {
		ok = print_list_graph(core, head, bounds, layout)
	} else {
		ok = print_list(core, head, bounds, .Forward, nil, layout)
		if ok {
			cons.rz_cons_newline(core.cons)
			ok = print_list(core, head, bounds, .Backward, nil, layout)
		}
	}
	heap_print(core, palette.args, "\n  }\n")
	return ok
}

// Prints the lists of all bins, or of the one with the number in the text. Stops and returns
// false at a damaged one.
glibc_print_bin_lists :: proc "contextless" (
	core: ^Core,
	addr: u64,
	arena: ^Glibc_Arena,
	number: cstring,
	style: Glibc_Bin_Style,
	layout: ^Glibc_Layout,
) -> bool {
	LAST_BIN :: GLIBC_BIN_COUNT - 2
	palette := heap_palette(core)
	json := style.json
	if json != nil {
		util.pj_a(json)
	}
	if !util.str_is_empty(number) {
		index := util.rz_num_get(nil, number)
		if index > LAST_BIN {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"The number of bins is greater than %d\n",
				c.int(LAST_BIN),
			)
			return false
		}
		if json == nil {
			heap_print_values(core, palette.offset, "  Bin %03llu:\n", index)
		}
		print_bin_list(core, addr, arena, int(index), style, layout) or_return
	} else {
		if json == nil {
			heap_print(core, palette.offset, "Bins {\n")
		}
		for index in 0 ..= LAST_BIN {
			if json == nil {
				heap_print_values(core, palette.offset, " Bin %03llu:\n", u64(index))
			}
			print_bin_list(core, addr, arena, index, style, layout) or_return
		}
		if json == nil {
			heap_print(core, palette.offset, "\n}\n")
		}
	}
	if json != nil {
		util.pj_end(json)
	}
	return true
}

@(private = "file")
add_chunk_node :: proc "contextless" (graph: ^Heap_Graph, item: ^Glibc_Chunk_Item) -> Heap_Graph_Node {
	title, body: Node_Text
	util.rz_snprintf(raw_data(&title), size_of(title), "  Malloc chunk @ 0x%llx ", item.addr)
	util.rz_snprintf(raw_data(&body), size_of(body), "size: 0x%llx status: %s\n", item.size, item.status)
	return rz_agraph_add_node(graph, cstring(raw_data(&title)), cstring(raw_data(&body)))
}

// Prints a list of ^Glibc_Chunk_Item and the top chunk as graph.
glibc_print_chunk_graph :: proc "contextless" (core: ^Core, chunks: ^util.List, top: u64) -> bool {
	h: c.int
	w := cons.rz_cons_get_size(core.cons, &h)
	graph := new_graph(core, w, h)
	if graph == nil {
		return false
	}
	defer rz_agraph_free(graph)
	graph.canvas.linemode = heap_config_int(core, "graph.linemode")
	graph.canvas.color = heap_config_int(core, "scr.color")
	core.cons.use_utf8 = config.rz_config_get_i(core.config, "scr.utf8") != 0
	graph.layout = heap_config_int(core, "graph.layout")
	rz_agraph_set_title(graph, "Heap Layout")

	previous: Heap_Graph_Node
	for node := chunks.head; node != nil; node = node.next {
		current := add_chunk_node(graph, (^Glibc_Chunk_Item)(node.val))
		if previous != nil {
			rz_agraph_add_edge(graph, previous, current)
		}
		previous = current
	}
	title: Node_Text
	util.rz_snprintf(raw_data(&title), size_of(title), "Top chunk @ 0x%llx\n", top)
	top_node := rz_agraph_add_node(graph, cstring(raw_data(&title)), "")
	if previous != nil {
		rz_agraph_add_edge(graph, previous, top_node)
	}
	rz_agraph_print(graph)
	return true
}
