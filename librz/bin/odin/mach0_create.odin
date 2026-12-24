// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Creates tiny executables. The load commands fill a page, the code and the
// data are after it.

@(private = "file")
PAGE_SIZE :: 0x1000
@(private = "file")
DYLD_PATH :: "/usr/lib/dyld"
@(private = "file")
LIBSYSTEM_PATH :: "/usr/lib/libSystem.B.dylib"

@(private = "file")
Page :: struct {
	bytes:  [PAGE_SIZE]u8,
	length: int,
}

@(private = "file")
put :: #force_inline proc "contextless" (page: ^Page, value: $T) {
	value := value
	intrinsics.mem_copy_non_overlapping(raw_data(page.bytes[page.length:]), &value, size_of(T))
	page.length += size_of(T)
}

@(private = "file")
put_path :: proc "contextless" (page: ^Page, path: string) {
	page.length += copy(page.bytes[page.length:], path) + 1
}

@(private = "file")
fixed_name :: proc "contextless" (name: string) -> (text: [16]u8) {
	copy(text[:], name)
	return
}

@(private = "file")
new_segment :: proc "contextless" (
	$W: typeid,
	name: string,
	address, size, offset, file_size: W,
	max_protection, protection: u32,
	section_count: u32 = 0,
) -> Mach0_Segment_Command(W) {
	return {
		cmd = .Segment_64 if W == u64 else .Segment,
		cmdsize = size_of(Mach0_Segment_Command(W)) + section_count * size_of(Mach0_Section_Header(W)),
		segname = fixed_name(name),
		vmaddr = address,
		vmsize = size,
		fileoff = offset,
		filesize = file_size,
		maxprot = max_protection,
		initprot = protection,
		nsects = section_count,
	}
}

mach0_create :: proc "contextless" (
	$W: typeid,
	base: W,
	cputype: Mach0_Cpu_Type,
	cpusubtype: u32,
	code: [^]u8,
	code_length: c.int,
	data: [^]u8,
	data_length: c.int,
) -> ^util.Buffer {
	has_data := data != nil && data_length > 0
	file_size := W(PAGE_SIZE + u32(code_length) + u32(data_length))
	data_offset := PAGE_SIZE + W(i64(code_length))
	page: Page
	put(
		&page,
		Mach0_Header(W) {
			magic = .Mach_64 if W == u64 else .Mach_32,
			cputype = cputype,
			cpusubtype = cpusubtype,
			filetype = .Execute,
			ncmds = 9 if has_data else 8,
			sizeofcmds = PAGE_SIZE - size_of(Mach0_Header(W)),
		},
	)
	put(&page, new_segment(W, "__PAGEZERO", 0, PAGE_SIZE, 0, 0, 0, 0))
	put(&page, new_segment(W, "__TEXT", base, file_size, 0, file_size, 7, 5, 1))
	put(
		&page,
		Mach0_Section_Header(W) {
			sectname = fixed_name("__text"),
			segname = fixed_name("__TEXT"),
			addr = base + PAGE_SIZE,
			size = W(i64(code_length)),
			offset = PAGE_SIZE,
		},
	)
	if has_data {
		put(&page, new_segment(W, "__TEXT", 0x2000, PAGE_SIZE, 0, file_size, 6, 6, 1))
		put(
			&page,
			Mach0_Section_Header(W) {
				sectname = fixed_name("__data"),
				segname = fixed_name("__DATA"),
				addr = base + data_offset,
				size = W(data_length),
				offset = u32(data_offset),
				align = 0 if W == u64 else 2,
			},
		)
	}
	put(&page, new_segment(W, "__LINKEDIT", 0x3000, PAGE_SIZE, PAGE_SIZE, 0, 7, 3 if W == u64 else 1))
	put(
		&page,
		Mach0_Symtab_Command {
			cmd = .Symtab,
			cmdsize = size_of(Mach0_Symtab_Command),
			symoff = PAGE_SIZE,
			stroff = PAGE_SIZE,
		},
	)
	put(&page, Mach0_Dysymtab_Command{cmd = .Dysymtab, cmdsize = size_of(Mach0_Dysymtab_Command)})
	put(
		&page,
		Mach0_String_Command {
			cmd = .Load_Dylinker,
			cmdsize = size_of(Mach0_String_Command) + len(DYLD_PATH) + 1,
			name = size_of(Mach0_String_Command),
		},
	)
	put_path(&page, DYLD_PATH)
	put(
		&page,
		Mach0_Command_Header {
			.Load_Dylib,
			size_of(Mach0_Command_Header) + size_of(Mach0_Dylib) + len(LIBSYSTEM_PATH) + 1,
		},
	)
	put(
		&page,
		Mach0_Dylib {
			name = size_of(Mach0_Command_Header) + size_of(Mach0_Dylib),
			timestamp = 2,
			current_version = 1,
			compatibility_version = 1,
		},
	)
	put_path(&page, LIBSYSTEM_PATH)
	put(
		&page,
		Mach0_Entry_Point_Command {
			cmd = .Main,
			cmdsize = size_of(Mach0_Entry_Point_Command),
			entryoff = PAGE_SIZE,
		},
	)

	buffer := util.rz_buf_new_with_bytes(raw_data(page.bytes[:]), PAGE_SIZE)
	util.rz_buf_append_bytes(buffer, code, u64(i64(code_length)))
	if has_data {
		util.rz_buf_append_bytes(buffer, data, u64(data_length))
	}
	return buffer
}
