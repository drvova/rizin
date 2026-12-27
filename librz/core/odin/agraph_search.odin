// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// Moves the interactive graph to the places where the highlighted text is.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors struct rz_agraph_location of agraph.c.
@(private)
Text_Location :: struct {
	x, y: c.int,
}

@(private = "file")
MAX_HITS :: 4096

// Returns the text of the whole graph, which the caller owns.
@(private = "file")
draw_to_text :: proc "contextless" (core: ^Core, graph: ^Ascii_Graph) -> cstring {
	color := config.rz_config_get_i(core.config, "scr.color")
	utf8 := config.rz_config_get_i(core.config, "scr.utf8")
	config.rz_config_set_i(core.config, "scr.color", 0)
	config.rz_config_set_i(core.config, "scr.utf8", 0)
	rz_core_visual_graph(core, graph, nil, 0)
	text := cons.rz_cons_get_buffer_dup(graph.cons)
	cons.rz_cons_reset(graph.cons)
	config.rz_config_set_i(core.config, "scr.color", color)
	config.rz_config_set_i(core.config, "scr.utf8", utf8)
	return text
}

@(private = "file")
find_hits :: proc "contextless" (core: ^Core, graph: ^Ascii_Graph, word: cstring) {
	hits := &graph.ghits
	util.rz_vector_clear(&hits.word_list)
	text := draw_to_text(core, graph)
	cons.rz_cons_clear00(graph.cons)
	cons.rz_cons_flush(graph.cons)
	match: cstring
	x, y: c.int
	for _ in 0 ..< MAX_HITS {
		match = util.rz_str_str_xy(text, word, match, &x, &y)
		if match == nil {
			break
		}
		util.rz_vector_push(&hits.word_list, &Text_Location{x + graph.x, y + graph.y})
	}
	util.free(rawptr(text))
	util.free(rawptr(hits.old_word))
	hits.old_word = util.rz_str_dup(word)
	hits.word_nth = 0
}

// Shows the next place of the word, after the last one the first again.
@(private)
show_next_hit :: proc "contextless" (core: ^Core, graph: ^Ascii_Graph, word: cstring) {
	if util.str_is_empty(word) {
		return
	}
	hits := &graph.ghits
	is_same_word := hits.old_word != nil && util.strcmp(word, hits.old_word) == 0
	if hits.word_list.len == 0 || !is_same_word {
		find_hits(core, graph, word)
	}
	locations := elements_of(&hits.word_list, Text_Location)
	if len(locations) == 0 {
		return
	}
	index := int(hits.word_nth) if int(hits.word_nth) < len(locations) else 0
	hits.word_nth = c.int(index + 1)
	canvas := graph.can
	canvas.sx = canvas.w / 2 - locations[index].x
	canvas.sy = canvas.h / 2 - locations[index].y
}

@(private)
clear_hits :: proc "contextless" (graph: ^Ascii_Graph) {
	util.rz_vector_fini(&graph.ghits.word_list)
	util.free(rawptr(graph.ghits.old_word))
	graph.ghits.old_word = nil
}
