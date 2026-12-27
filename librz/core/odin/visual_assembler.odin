// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The visual assembler, which shows the code while the user types it.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The number of bytes behind the address which are shown
@(private = "file")
SHOWN_SIZE :: 128

@(private = "file")
HEX_SIZE :: 1024

@(private = "file")
Assembler_Session :: struct {
	core:      ^Core,
	addr:      u64,
	code:      ^arch.Asm_Code,
	// Hexpairs of the bytes in the file
	old_bytes: [HEX_SIZE]u8,
	// The same with the start replaced by the code. Empty until something was assembled.
	new_bytes: [HEX_SIZE]u8,
}

@(private = "file")
code_length :: proc "contextless" (session: ^Assembler_Session) -> c.int {
	return session.code.len if session.code != nil else 0
}

@(private = "file")
assemble :: proc "contextless" (session: ^Assembler_Session, text: cstring) {
	console := session.core.cons
	arch.rz_asm_code_free(session.code)
	arch.rz_asm_set_pc(session.core.rasm, session.addr)
	session.code = arch.rz_asm_massemble(session.core.rasm, text)
	if session.code == nil {
		cons.rz_cons_printf(console, "[VA:0]> %s\n* ?\n\n", text)
		return
	}
	hex := arch.rz_asm_code_get_hex(session.code)
	defer util.free(rawptr(hex))
	cons.rz_cons_printf(console, "[VA:%d]> %s\n", session.code.len, text)
	if session.code.len != 0 {
		cons.rz_cons_printf(console, "* %s\n\n", hex)
	} else {
		cons.rz_cons_strcat(console, "\n\n")
	}
	length := min(len(hex), HEX_SIZE - 2)
	old_length := len(cstring(&session.old_bytes[0]))
	session.new_bytes = session.old_bytes
	copy(session.new_bytes[:], (cast([^]u8)hex)[:length])
	if length >= old_length {
		session.new_bytes[length] = 0
	}
}

@(private = "file")
show_disassembly :: proc "contextless" (session: ^Assembler_Session) {
	core := session.core
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	// The cursor selects the new bytes
	core.print.cur_enabled = true
	core.print.ocur = 0
	core.print.cur = max(code_length(session), 1) - 1
	text := rz_core_cmd_strf(
		core,
		"pd %d @x:%s @ 0x%llx",
		rows - 11,
		cstring(&session.new_bytes[0]),
		session.addr,
	)
	defer util.free(rawptr(text))
	cropped := util.rz_str_ansi_crop(text, 0, 0, u32(columns - 2), u32(rows - 5))
	defer util.free(cropped)
	cons.rz_cons_printf(core.cons, "%s\n", cropped)
}

@(private = "file")
update :: proc "c" (user: rawptr, text: cstring) -> c.int {
	session := (^Assembler_Session)(user)
	core := session.core
	cons.rz_cons_clear00(core.cons)
	cons.rz_cons_printf(
		core.cons,
		"Write some %s-%lld assembly...\n\n",
		config.rz_config_get(core.config, "asm.arch"),
		config.rz_config_get_i(core.config, "asm.bits"),
	)
	if (cast([^]u8)text)[0] == '?' {
		cons.rz_cons_printf(
			core.cons,
			"0> ?\n\n" +
			"Visual assembler help:\n\n" +
			"  assemble input while typing using asm.arch, asm.bits and cfg.bigendian\n" +
			"  press enter to quit (prompt if there are bytes to be written)\n" +
			"  this assembler supports various directives like .hex ...\n",
		)
	} else {
		assemble(session, text)
		show_disassembly(session)
	}
	cons.rz_cons_flush(core.cons)
	return 1
}

// Writes the code which the user types to addr, if the user confirms it.
@(export)
rz_core_visual_asm :: proc "c" (core: ^Core, addr: u64) {
	session := Assembler_Session{core = core, addr = addr}
	bytes: [SHOWN_SIZE]u8
	io.rz_io_read_at_mapped(core.io, addr, &bytes[0], len(bytes))
	util.rz_hex_bin2str(&bytes[0], len(bytes), &session.old_bytes[0])

	cons.rz_line_readline_cb(core.cons.line, update, &session)
	defer arch.rz_asm_code_free(session.code)

	if code_length(&session) <= 0 || !cons.rz_cons_yesno(core.cons, 'y', "Save changes? (Y/n)") {
		return
	}
	if !io.rz_io_write_at(core.io, addr, session.code.bytes, c.size_t(session.code.len)) {
		report_error("core: Cannot write in here, check map permissions or reopen the file with oo+\n")
		cons.rz_cons_any_key(core.cons, nil)
	}
}
