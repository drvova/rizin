// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The marks of the visual mode, which are addresses with a key as their name.
package rz_core

import "core:c"
import cons "rz:cons/odin"

// Marks from here on are printed as numbers.
@(private = "file")
FIRST_NUMBERED_MARK :: 128

@(private = "file")
NO_MARK :: max(u64)

@(private = "file")
set_visual_mark :: proc "contextless" (core: ^Core, key: u8, addr: u64) {
	if !core.vmarks_init {
		for &mark in core.vmarks {
			mark = NO_MARK
		}
		core.vmarks_init = true
	}
	core.vmarks[key] = addr
}

// Returns whether there is a mark.
rz_core_visual_mark_dump :: proc "contextless" (core: ^Core) -> c.bool {
	if !core.vmarks_init {
		return false
	}
	has_mark := false
	for addr, key in core.vmarks {
		if addr == NO_MARK {
			continue
		}
		has_mark = true
		if key >= FIRST_NUMBERED_MARK {
			cons.rz_cons_printf(core.cons, "fV %zu 0x%llx\n", uint(key - FIRST_NUMBERED_MARK), addr)
		} else {
			cons.rz_cons_printf(core.cons, "fV %c 0x%llx\n", c.int(key), addr)
		}
	}
	return c.bool(has_mark)
}

rz_core_visual_mark_del :: proc "contextless" (core: ^Core, key: u8) {
	if core.vmarks_init {
		core.vmarks[key] = NO_MARK
	}
}

rz_core_visual_mark :: proc "contextless" (core: ^Core, key: u8) {
	set_visual_mark(core, key, core.offset)
}

rz_core_visual_mark_seek :: proc "contextless" (core: ^Core, key: u8) {
	if core.vmarks_init && core.vmarks[key] != NO_MARK {
		rz_core_seek(core, core.vmarks[key], true)
	}
}
