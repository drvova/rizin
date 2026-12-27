// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The types of rz_agraph.h. test_core_layout.c checks the C side.
package rz_core

import "core:c"
import console "rz:cons/odin"
import util "rz:util/odin"

// Mirrors RzANode.
Ascii_Node :: struct {
	gnode:        ^util.Graph_Node,
	title:        cstring,
	body:         cstring,
	x:            c.int,
	y:            c.int,
	w:            c.int,
	h:            c.int,
	layer:        c.int,
	layer_height: c.int,
	layer_width:  c.int,
	pos_in_layer: c.int,
	is_dummy:     c.int,
	is_reversed:  c.int,
	klass:        c.int,
	// Width of the shortcut which follows the title
	shortcut_w:   u32,
	is_mini:      c.bool,
	offset:       u64,
}

#assert(offset_of(Ascii_Node, x) == 24)
#assert(offset_of(Ascii_Node, shortcut_w) == 68)
#assert(offset_of(Ascii_Node, offset) == 80)
#assert(size_of(Ascii_Node) == 88)

// Mirrors RzAGraphHits. word_list is of struct rz_agraph_location.
Ascii_Graph_Hits :: struct {
	old_word:  cstring,
	word_list: util.Vector,
	word_nth:  c.int,
}

#assert(offset_of(Ascii_Graph_Hits, word_nth) == 64)
#assert(size_of(Ascii_Graph_Hits) == 72)

// Mirrors RZ_AGRAPH_MODE_*.
AGRAPH_MODE_NORMAL :: 0
AGRAPH_MODE_OFFSET :: 1
AGRAPH_MODE_MINI :: 2
AGRAPH_MODE_SUMMARY :: 3
AGRAPH_MODE_COMMENTS :: 4
AGRAPH_MODE_MAX :: 5

// Mirrors RzANodeCallback.
Ascii_Node_Callback :: proc "c" (node: ^Ascii_Node, user: rawptr)
// Mirrors RAEdgeCallback.
Ascii_Edge_Callback :: proc "c" (from, to: ^Ascii_Node, user: rawptr)

// Mirrors RzAGraph.
Ascii_Graph :: struct {
	cons:                     ^console.Cons,
	can:                      ^console.Canvas,
	// The data of the nodes is ^Ascii_Node
	graph:                    ^util.Graph,
	curnode:                  ^util.Graph_Node,
	title:                    cstring,
	db:                       ^util.Sdb,
	// Title => ^Ascii_Node
	nodes:                    ^util.HtSP,
	// Of ^Ascii_Node
	dummy_nodes:              ^util.List,
	layout:                   c.int,
	is_instep:                c.int,
	is_dis:                   c.bool,
	edgemode:                 c.int,
	mode:                     c.int,
	is_callgraph:             c.bool,
	is_il:                    c.bool,
	is_interactive:           c.bool,
	zoom:                     c.int,
	movspeed:                 c.int,
	hints:                    c.bool,
	update_seek_on:           ^Ascii_Node,
	need_reload_nodes:        c.bool,
	need_set_layout:          c.bool,
	need_update_dim:          c.int,
	force_update_seek:        c.int,
	on_curnode_change:        Ascii_Node_Callback,
	on_curnode_change_data:   rawptr,
	// Lay out edges over several layers with dummy nodes
	dummy:                    c.bool,
	show_node_titles:         c.bool,
	show_node_body:           c.bool,
	// Whether graph has the dummy nodes of the last layout
	has_dummy_nodes:          c.bool,
	x:                        c.int,
	y:                        c.int,
	w:                        c.int,
	h:                        c.int,
	// Of ^util.Graph_Edge
	back_edges:               ^util.List,
	// Of ^util.Graph_Edge
	long_edges:               ^util.List,
	// Array of struct layer_t of agraph.c
	layers:                   rawptr,
	n_layers:                 c.uint,
	// Of struct dist_t of agraph.c
	dists:                    ^util.List,
	// Of AEdge of agraph.c
	edges:                    ^util.List,
	next_edge_creation_order: u64,
	ghits:                    Ascii_Graph_Hits,
	intr:                     ^util.Interrupt,
}

#assert(offset_of(Ascii_Graph, layout) == 64)
#assert(offset_of(Ascii_Graph, is_interactive) == 86)
#assert(offset_of(Ascii_Graph, update_seek_on) == 104)
#assert(offset_of(Ascii_Graph, on_curnode_change) == 128)
#assert(offset_of(Ascii_Graph, has_dummy_nodes) == 147)
#assert(offset_of(Ascii_Graph, back_edges) == 168)
#assert(offset_of(Ascii_Graph, ghits) == 224)
#assert(size_of(Ascii_Graph) == 304)
