// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the values of the block as dates.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
SECONDS_PER_HOUR :: 60 * 60

@(private = "file")
Time_Format :: enum {
	Unix,
	Dos,
	Hfs,
	Ntfs,
}

@(private = "file")
date_text :: proc "contextless" (format: Time_Format, value: u64, zone: u32) -> cstring {
	switch format {
	case .Unix:
		return util.rz_time_stamp_to_str(u32(value) + zone * SECONDS_PER_HOUR)
	case .Dos:
		return util.rz_time_date_dos_to_string(u32(value))
	case .Hfs:
		return util.rz_time_date_hfs_to_string(u32(value) + zone * SECONDS_PER_HOUR)
	case .Ntfs:
		return util.rz_time_date_w32_to_string(value)
	}
	return nil
}

@(private = "file")
print_dates :: proc "contextless" (core: ^Core, format: Time_Format) -> Command_Status {
	size := 8 if format == .Ntfs else 4
	is_big_endian := format != .Dos && bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	zone := u32(config.rz_config_get_i(core.config, "time.zone"))
	block := loaded_block(core)[:core.blocksize]
	if len(block) < size {
		util.rz_log(#procedure, #file, #line, .Error, nil, "The block size is less than %d.\n", c.int(size))
		return .Error
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for ; len(block) >= size && !util.rz_interrupt_is_breaked(core.intr); block = block[size:] {
		date := date_text(format, read_word(block[:size], is_big_endian), zone)
		defer util.free(rawptr(date))
		cons.rz_cons_printf(core.cons, "%s\n", date)
	}
	return .Ok
}

rz_cmd_print_timestamp_unix_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_dates(core, .Unix)
}

rz_cmd_print_timestamp_dos_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_dates(core, .Dos)
}

rz_cmd_print_timestamp_hfs_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_dates(core, .Hfs)
}

rz_cmd_print_timestamp_ntfs_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_dates(core, .Ntfs)
}

rz_cmd_print_timestamp_current_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	now := util.rz_time_date_now_to_string()
	defer util.free(rawptr(now))
	cons.rz_cons_printf(core.cons, "%s\n", now)
	return .Ok
}
