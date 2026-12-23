// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_reg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The largest lengths of the fields. The rest of a longer one is parsed as the
// next field.
@(private = "file")
NAME_LENGTH :: 16
@(private = "file")
TYPE_LENGTH :: 16
@(private = "file")
GROUPS_LENGTH :: 128

@(private = "file")
Gdb_Register :: struct {
	name:   [NAME_LENGTH + 1]u8,
	number: c.int,
	rel:    c.int,
	offset: c.int,
	size:   c.int,
	type:   [TYPE_LENGTH + 1]u8,
	groups: [GROUPS_LENGTH + 1]u8,
}

#assert(NAME_LENGTH == 16 && TYPE_LENGTH == 16 && GROUPS_LENGTH == 128)
@(private = "file")
LINE_FORMAT :: " %16s %d %d %d %d %16s %128s"

@(private = "file")
has_prefix :: proc "contextless" (text: string, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

// Returns whether one of the comma separated groups is for floating point
// registers. More general groups like "vector" do not matter.
@(private = "file")
is_float_group :: proc "contextless" (groups: string) -> bool {
	for start := 0; start <= len(groups); {
		end := start
		for end < len(groups) && groups[end] != ',' {
			end += 1
		}
		group := groups[start:end]
		if has_prefix(group, "float") || has_prefix(group, "sse") || has_prefix(group, "mmx") {
			return true
		}
		start = end + 1
	}
	return false
}

// Converts lines "Name Number Rel Offset Size Type [Groups]". The text is
// modified. Returns nil and prints a message if a line is not valid.
convert_gdb_profile :: proc "contextless" (text: [^]u8) -> cstring {
	buffer: util.String_Buffer
	// The functions of the buffer do not keep its address.
	pointer := (^util.String_Buffer)(rawptr(&buffer))
	rest := ([^]u8)(util.rz_str_trim_head_ro(cstring(text)))
	if util.rz_str_startswith(cstring(rest), "Name") {
		heading_end := libc.strchr(cstring(rest), '\n')
		if heading_end == nil {
			return nil
		}
		rest = ([^]u8)(heading_end)[1:]
	}
	for {
		for is_space(rest[0]) {
			rest = rest[1:]
		}
		if rest[0] == 0 {
			break
		}
		line := cstring(rest)
		line_end := ([^]u8)(libc.strchr(line, '\n'))
		if line_end == nil {
			libc.fprintf(libc.stderr, "Could not parse line: %s (missing \\n)\n", line)
			util.rz_strbuf_fini(pointer)
			return nil
		}
		line_end[0] = 0
		rest = line_end[1:]

		register: Gdb_Register
		count := libc.sscanf(
			line,
			LINE_FORMAT,
			raw_data(&register.name),
			&register.number,
			&register.rel,
			&register.offset,
			&register.size,
			raw_data(&register.type),
			raw_data(&register.groups),
		)
		// Only the groups are optional.
		if count < 6 {
			if ([^]u8)(line)[0] == '*' {
				continue
			}
			libc.fprintf(libc.stderr, "Could not parse line: %s\n", line)
			util.rz_strbuf_fini(pointer)
			return nil
		}
		name := cstring(raw_data(&register.name))
		if has_prefix(string(name), "''") || register.size < 1 || register.size > max(c.int) / 8 {
			continue
		}
		groups := string(cstring(raw_data(&register.groups)))
		util.rz_strbuf_appendf(
			pointer,
			"%s\t%s\t.%d\t%d\t0\n",
			cstring("fpu") if is_float_group(groups) else cstring("gpr"),
			name,
			register.size * 8,
			register.offset,
		)
	}
	return cstring(util.rz_strbuf_drain_nofree(pointer))
}
