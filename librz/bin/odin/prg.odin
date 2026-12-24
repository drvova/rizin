// SPDX-FileCopyrightText: 2019 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the programs (PRG) of the Commodore 64. The file consists of the
// load address and the content.

@(private = "file")
CONTENT_OFFSET :: 2

// There is no magic.
@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	return false
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return true
}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	address: u16le
	return u64(address) if buffer_read(file.buf, 0, &address) else 0
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	return console_new_file_info(file, {"PRG", "Commodore 64", "c64", "6502", 8})
}

@(private = "file")
sections :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := console_new_sections()
	if result == nil {
		return nil
	}
	if size := util.rz_buf_size(file.buf); size >= CONTENT_OFFSET {
		size -= CONTENT_OFFSET
		console_add_section(result, "prg", CONTENT_OFFSET, size, baddr(file), size, CONSOLE_PERM_RWX)
	}
	return result
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return console_new_entry({paddr = CONTENT_OFFSET, vaddr = baddr(file)})
}

@(export)
rz_bin_plugin_prg: Bin_Plugin = {
	name         = "prg",
	desc         = "C64 PRG (Commodore 64)",
	license      = "LGPL3",
	author       = "thestr4ng3r",
	load_buffer  = load_buffer,
	baddr        = baddr,
	check_buffer = check_buffer,
	entries      = entries,
	maps         = rz_bin_maps_of_file_sections,
	sections     = sections,
	info         = info,
}
