// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the file formats which are recognized at the seek.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
add_hits :: proc "contextless" (hits: ^util.List, pj: ^util.Pj) {
	util.pj_a(pj)
	node := hits.head
	for hit in next_list_value(&node, ^search.Hit) {
		detail := search.rz_search_hit_detail_as_string(hit)
		defer util.free(rawptr(detail))
		util.pj_o(pj)
		util.pj_kn(pj, "address", hit.address)
		util.pj_ks(pj, "magic", text_or_empty(detail))
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

rz_cmd_print_magic_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	hits := rz_core_search_magic(core, nil, argv[1] if argc > 1 else nil)
	util.rz_interrupt_break_pop(core.intr)
	if hits == nil {
		report_error("Searching for magics failed.\n")
		return .Error
	}
	defer util.rz_list_free(hits)
	if mode == .Json {
		pj := util.pj_new()
		defer util.pj_free(pj)
		add_hits(hits, pj)
		print_line(core, cstring(util.pj_string(pj)))
		return .Ok
	}
	node := hits.head
	for hit in next_list_value(&node, ^search.Hit) {
		detail := search.rz_search_hit_detail_as_string(hit)
		defer util.free(rawptr(detail))
		cons.rz_cons_printf(core.cons, "0x%08llx %s\n", hit.address, text_or_empty(detail))
	}
	return .Ok
}
