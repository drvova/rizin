// SPDX-FileCopyrightText: 2022 Peiwei Hu <jlu.hpw@foxmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Shows or writes the memory at an address as described by a format, for example
// `.elf_header`, `.elf_header.type`, `.elf_header.type=2` or `xxd first second third`.
package rz_core

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
STRUCT_DEPTH_MAX :: 32

// The bytes which are shown of a string that was written.
@(private = "file")
STORED_LENGTH_MAX :: 255

// The parts of `.name.field=value`. A missing field or value is nil. All texts are parts
// of name, which is released with free().
@(private = "file")
Named_Format :: struct {
	name:  cstring,
	field: cstring,
	value: cstring,
}

@(private = "file")
cut_at :: proc "contextless" (text: cstring, separator: c.int) -> cstring {
	found := libc.strchr(text, separator)
	if found == nil {
		return nil
	}
	found[0] = 0
	return cstring(found[1:])
}

// Only texts with a dot can be the name of a format with a field or value.
@(private = "file")
parse_named_format :: proc "contextless" (database: ^types.Type_DB, text: cstring) -> (named: Named_Format, ok: bool) {
	has_dot := ([^]u8)(text)[0] == '.'
	name := util.rz_str_dup(text_after(text, 1) if has_dot else text)
	defer if !ok {
		util.free(rawptr(name))
	}
	named.field = cut_at(name, '.')
	has_dot ||= named.field != nil
	if !has_dot || util.str_is_empty(name) || types.rz_type_db_format_get(database, name) == nil {
		return {}, false
	}
	named.name = name
	named.value = cut_at(named.field if named.field != nil else name, '=')
	if named.value != nil && util.str_is_empty(named.field) {
		named.field = nil
	}
	return named, true
}

@(private = "file")
read_formatted :: proc "c" (user: rawptr, addr: u64, buffer: [^]u8, length: c.int) -> c.int {
	core := (^Core)(user)
	if core == nil || core.io == nil {
		return 0
	}
	// Also reads what is only in the cache, without a map at the address
	return length if io.rz_io_read_at_mapped(core.io, addr, buffer, c.size_t(length)) else 0
}

@(private = "file")
format_mode :: proc "contextless" (flags: Format_Flags) -> types.Pf_Mode {
	switch {
	case .Json in flags:
		return .Json
	case .Struct in flags:
		return .C_Struct
	case .Dot in flags:
		return .Dot
	case .Quiet in flags, .Value in flags:
		return .Quiet
	case .Must_Set in flags:
		return .Write
	}
	return .Text
}

// The field of a path like `outer.inner.field`.
@(private = "file")
find_field :: proc "contextless" (values: []types.Pf_Value, path: cstring) -> ^types.Pf_Value {
	values := values
	path := path
	for !util.str_is_empty(path) {
		length := libc.strcspn(path, ".")
		found: ^types.Pf_Value
		for &value in values {
			if value.name != nil && util.strlen(value.name) == length && libc.strncmp(value.name, path, length) == 0 {
				found = &value
				break
			}
		}
		if found == nil || ([^]u8)(path)[length] == 0 {
			return found
		}
		values = found.children[:max(found.nchildren, 0)] if found.children != nil else nil
		path = text_after(path, int(length) + 1)
	}
	return nil
}

@(private = "file")
Field_Writer :: struct {
	core:        ^Core,
	field:       ^types.Pf_Value,
	name:        cstring,
	// The width of the column with the name
	width:       c.int,
	// Offset of the field in the format
	delta:       u64,
	pointer_bits: c.int,
	is_big_endian: bool,
}

// Writes the characters without their quotes, as UTF-16 if the field has this encoding.
// The rest of a longer string stays as it is.
@(private = "file")
write_string_field :: proc "contextless" (writer: ^Field_Writer, value: cstring) -> [^]u8 {
	characters := ([^]u8)(value)[:util.strlen(value)]
	if len(characters) >= 2 && characters[0] == '"' && characters[len(characters) - 1] == '"' {
		characters = characters[1:len(characters) - 1]
	}
	core := writer.core
	addr := writer.field.offset
	is_big_endian := writer.field.encoding == .Utf16_BE
	is_wide := is_big_endian || writer.field.encoding == .Utf16_LE
	if is_wide {
		text := util.rz_str_ndup(raw_data(characters), len(characters))
		defer util.free(rawptr(text))
		wide := util.rz_str_utf8_to_utf16(text, is_big_endian) if text != nil else nil
		defer util.free(wide)
		count := 0
		if wide != nil {
			for wide[count] != 0 {
				count += 1
			}
		}
		if count > 0 {
			io.rz_io_write_at(core.io, addr, ([^]u8)(wide), c.size_t(count * 2))
		}
	} else if len(characters) > 0 {
		io.rz_io_write_at(core.io, addr, raw_data(characters), c.size_t(len(characters)))
	}

	// Shows what is in the memory now
	stored: [STORED_LENGTH_MAX + 1]u8
	io.rz_io_read_at_mapped(core.io, addr, &stored[0], STORED_LENGTH_MAX)
	if !is_wide {
		return ([^]u8)(
			util.rz_str_newf(
				"%*s : 0x%08llx = \"%s\"\n",
				writer.width,
				writer.name,
				writer.delta,
				cstring(&stored[0]),
			),
		)
	}
	length := 0
	for length + 1 < STORED_LENGTH_MAX && (stored[length] != 0 || stored[length + 1] != 0) {
		if is_big_endian {
			// The decoder expects little endian
			stored[length], stored[length + 1] = stored[length + 1], stored[length]
		}
		length += 2
	}
	decoded := util.rz_str_utf16_decode(&stored[0], c.int(length))
	defer util.free(decoded)
	return ([^]u8)(
		util.rz_str_newf(
			"%*s : 0x%08llx = \"%s\"\n",
			writer.width,
			writer.name,
			writer.delta,
			text_or_empty(cstring(decoded)),
		),
	)
}

@(private = "file")
write_number_field :: proc "contextless" (writer: ^Field_Writer, value: cstring) -> [^]u8 {
	core := writer.core
	field := writer.field
	number := evaluate(core, value)
	size: c.int
	switch {
	case bool(field.is_pointer):
		size = writer.pointer_bits / 8
	case field.type == .Enum || field.type == .Bitfield:
		size = field.bit_width / 8
	case:
		size = types.rz_pf_field_size(field.type)
	}
	bytes: [size_of(u64)]u8
	if size < 1 || int(size) > len(bytes) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"pf: write mode: cannot determine size for field '%s' (type=%d)\n",
			writer.name,
			c.int(field.type),
		)
		return nil
	}
	word := bytes[:size]
	if writer.is_big_endian {
		intrinsics.unaligned_store((^u64be)(&bytes), u64be(number << uint(64 - size * 8)))
	} else {
		intrinsics.unaligned_store((^u64le)(&bytes), u64le(number))
	}
	io.rz_io_write_at(core.io, field.offset, raw_data(word), c.size_t(size))
	stored: [size_of(u64)]u8
	io.rz_io_read_at_mapped(core.io, field.offset, &stored[0], c.size_t(size))
	return ([^]u8)(
		util.rz_str_newf(
			"%*s : 0x%08llx = %llu\n",
			writer.width,
			writer.name,
			writer.delta,
			read_word(stored[:size], writer.is_big_endian),
		),
	)
}

// Writes the value of a field and returns a line with the new one.
@(private = "file")
write_field :: proc "contextless" (
	core: ^Core,
	format: cstring,
	field_path, value: cstring,
	bytes: []u8,
	addr: u64,
	ctx: ^types.Pf_Context,
) -> [^]u8 {
	if util.str_is_empty(field_path) || util.str_is_empty(value) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "pf: write mode requires <format>.<field> <value>\n")
		return nil
	}
	parsed := types.rz_pf_parse(format)
	if parsed == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "pf: cannot parse format string\n")
		return nil
	}
	defer types.rz_pf_format_free(parsed)
	count: c.int
	read := types.rz_pf_read(parsed, raw_data(bytes), c.int(len(bytes)), addr, ctx, &count)
	defer types.rz_pf_values_free(read, count)
	values := read[:max(count, 0)] if read != nil else nil
	field := find_field(values, field_path)
	if field == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "pf: write mode: field '%s' not found\n", field_path)
		return nil
	}
	width := util.strlen(field_path)
	for other in values {
		if other.name != nil {
			width = max(width, util.strlen(other.name))
		}
	}
	writer := Field_Writer {
		core          = core,
		field         = field,
		name          = field_path,
		width         = c.int(width),
		delta         = field.offset - addr,
		pointer_bits  = ctx.bits,
		is_big_endian = field.endian == .Big || (field.endian == .Context && ctx.big_endian),
	}
	if field.type == .Z_String && !field.is_pointer {
		return write_string_field(&writer, value)
	}
	return write_number_field(&writer, value)
}

@(private = "file")
palette_or :: proc "contextless" (color, fallback: cstring) -> cstring {
	return color if color != nil else fallback
}

@(private = "file")
format_palette :: proc "contextless" (core: ^Core) -> types.Pf_Palette {
	palette := &core.cons.current.pal
	return {
		offset = palette_or(palette.offset, util.COLOR_GREEN),
		name = palette_or(palette.fname, util.COLOR_YELLOW),
		endian = palette_or(palette.meta, "\x1b[34m"),
		hex_literal = palette_or(palette.num, "\x1b[36m"),
		label = palette_or(palette.flag, util.COLOR_MAGENTA),
		reset = palette_or(palette.reset, util.COLOR_RESET_ALL),
	}
}

@(private = "file")
render_format :: proc "contextless" (
	core: ^Core,
	format: cstring,
	field, label: cstring,
	bytes: []u8,
	mode: types.Pf_Mode,
	ctx: ^types.Pf_Context,
) -> [^]u8 {
	palette: types.Pf_Palette
	options := types.Pf_Render_Options {
		field_filter  = field,
		typedb        = ctx.typedb,
		short_offsets = config.rz_config_get_b(core.config, "scr.pf.short"),
	}
	#partial switch mode {
	case .Dot, .C_Struct:
		// Only a name: the text of a format is no title
		if label != nil && types.rz_pf_resolve_name(ctx.typedb, label) != nil {
			options.graph_label = label
		}
	case .Text:
		if config.rz_config_get_i(core.config, "scr.color") != 0 {
			palette = format_palette(core)
			options.palette = &palette
		}
	}
	return ([^]u8)(
		types.rz_pf_format(format, raw_data(bytes), c.int(len(bytes)), core.offset, ctx, mode, &options),
	)
}

// Shows the block at the seek as described by a format, or writes the field if the mode is
// .Write.
@(private = "file")
format_block :: proc "contextless" (core: ^Core, text, value: cstring, mode: types.Pf_Mode, addr: u64) -> [^]u8 {
	database := type_database(core)
	named, is_named := parse_named_format(database, text)
	defer util.free(rawptr(named.name))
	if is_named && named.value == nil {
		named.value = value
	}
	name := named.name if is_named else text
	format := name
	if !util.str_is_empty(name) {
		format = palette_or(types.rz_pf_resolve_name(database, name), name)
	}
	if util.str_is_empty(format) {
		return nil
	}

	// The size is 0 if it depends on the data
	size := max(core.blocksize, u32(max(types.rz_type_format_struct_size(database, name, 0, 0), 0)))
	if size > core.blocksize {
		rz_core_block_size(core, size)
	}
	bytes := ([^]u8)(util.calloc(1, c.size_t(size)))
	if bytes == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate %u byte(s)\n", size)
		return nil
	}
	defer util.free(bytes)
	copy(bytes[:size], loaded_block(core)[:core.blocksize])
	ctx := types.Pf_Context {
		typedb       = database,
		big_endian   = database.target.big_endian,
		bits         = database.target.bits,
		read_at      = read_formatted,
		read_at_user = core,
		max_depth    = STRUCT_DEPTH_MAX,
	}
	if mode == .Write {
		return write_field(
			core,
			format,
			named.field,
			named.value if is_named else value,
			bytes[:size],
			addr,
			&ctx,
		)
	}
	return render_format(core, format, named.field, name, bytes[:size], mode, &ctx)
}

@(private = "file")
format_at :: proc "contextless" (core: ^Core, text, value: cstring, mode: types.Pf_Mode, addr: u64) -> [^]u8 {
	previous_size := core.blocksize
	previous_seek := core.offset
	print := core.print
	print.reg = rz_core_reg_default(core)
	print.get_register = rawptr(regs.rz_reg_get)
	print.get_register_value = rawptr(regs.rz_reg_get_value)
	rz_core_seek(core, addr, true)
	defer {
		rz_core_seek(core, previous_seek, true)
		rz_core_block_size(core, previous_size)
	}
	return format_block(core, text, value, mode, addr)
}

// Shows the memory at an address as described by a format or its name. mode has the bits
// of Format_Flags. The caller releases the result with free().
rz_core_print_format :: proc "contextless" (core: ^Core, format: cstring, mode: c.int, addr: u64) -> [^]u8 {
	return format_at(core, format, nil, format_mode(transmute(Format_Flags)mode), addr)
}

// Writes the value of a field to the memory at an address. The value can also be a part of
// the format. The caller releases the result with free(), which is nil if nothing was
// written.
rz_core_print_format_write :: proc "c" (core: ^Core, format, value: cstring, addr: u64) -> [^]u8 {
	return format_at(core, format, value, .Write, addr)
}
