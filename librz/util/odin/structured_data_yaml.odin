// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Same as RZ_PRINT_JSON_DEPTH_LIMIT in rz_pj.h.
@(private = "file")
MAX_DEPTH :: 128

// Mirrors RZ_NUM_FLOAT_STR_SIZE in rz_num.h.
@(private = "file")
FLOAT_SIZE :: 32

@(private = "file")
INFINITY :: f64(0h7ff0_0000_0000_0000)

@(private = "file", default_calling_convention = "c")
foreign _ {
	strchr :: proc(s: cstring, char: c.int) -> [^]u8 ---
	rz_str_escape_utf8_for_json :: proc(source: [^]u8, length: c.int) -> cstring ---
	rz_str_trim_head_ro :: proc(source: cstring) -> cstring ---
	rz_num_double_to_str :: proc(output: [^]u8, size: c.size_t, number: f64) -> cstring ---
	rz_num_float_to_str :: proc(output: [^]u8, size: c.size_t, number: f32) -> cstring ---
}

@(private = "file")
Yaml_Printer :: struct {
	output:   String_Buffer,
	depth:    int,
	// Number of open structures which exceed MAX_DEPTH.
	skipped:  int,
	// MAX_DEPTH was exceeded, so the output is incomplete.
	too_deep: bool,
	// Nothing follows the "-" of the innermost array element yet.
	first:    bool,
	// The open structures.
	blocks:   [MAX_DEPTH]Structured_Data_Block,
}

@(private = "file", rodata)
yaml_padding := [2 * MAX_DEPTH]u8{0 ..< 2 * MAX_DEPTH = ' '}

@(private = "file")
add_padding :: #force_inline proc "contextless" (printer: ^Yaml_Printer) {
	padding := yaml_padding[:2 * (printer.depth - 1)]
	rz_strbuf_append_n(&printer.output, raw_data(padding), len(padding))
}

// Start a key or an array element. The first one of a structure in an array is
// on the same line as the "-" of the structure.
@(private = "file")
begin_entry :: proc "contextless" (printer: ^Yaml_Printer) {
	if printer.first && printer.depth > 1 && printer.blocks[printer.depth - 2] == .Array {
		rz_strbuf_append(&printer.output, " ")
	} else {
		add_padding(printer)
	}
	printer.first = false
}

// Start a value, which continues the line of its key or of its "-". Returns the
// buffer for the rest of the line.
@(private = "file")
begin_value :: proc "contextless" (user: rawptr) -> ^String_Buffer {
	printer := (^Yaml_Printer)(user)
	if printer.blocks[printer.depth - 1] == .Array {
		begin_entry(printer)
		rz_strbuf_append(&printer.output, "-")
	}
	return &printer.output
}

@(private = "file")
new_struct :: proc "c" (user: rawptr, block: Structured_Data_Block, count: c.size_t) {
	printer := (^Yaml_Printer)(user)
	if printer.depth >= MAX_DEPTH {
		if !printer.too_deep {
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"yaml: maximum depth of %d exceeded\n",
				c.int(MAX_DEPTH),
			)
		}
		printer.too_deep = true
		printer.skipped += 1
		return
	}
	if printer.depth > 0 {
		output := begin_value(printer)
		switch {
		case count == 0:
			rz_strbuf_append(output, " []\n" if block == .Array else " {}\n")
		case printer.blocks[printer.depth - 1] == .Array:
			printer.first = true
		case:
			rz_strbuf_append(output, "\n")
		}
	}
	printer.blocks[printer.depth] = block
	printer.depth += 1
}

@(private = "file")
end_struct :: proc "c" (user: rawptr) {
	printer := (^Yaml_Printer)(user)
	if printer.skipped > 0 {
		printer.skipped -= 1
	} else {
		printer.depth -= 1
	}
}

@(private = "file")
print_key :: proc "c" (user: rawptr, key: cstring) {
	printer := (^Yaml_Printer)(user)
	begin_entry(printer)
	rz_strbuf_append(&printer.output, key)
	rz_strbuf_append(&printer.output, ":")
}

// Bare "nan" and "inf" are strings in YAML.
@(private = "file")
print_float :: proc "contextless" (user: rawptr, number: f64, text: cstring) {
	text := text
	switch {
	case number != number:
		text = ".nan"
	case number == INFINITY:
		text = ".inf"
	case number == -INFINITY:
		text = "-.inf"
	}
	rz_strbuf_appendf(begin_value(user), " %s\n", text)
}

// A block scalar loses blank lines at its end, so there must be more than that
// after the first line.
@(private = "file")
is_multiline :: proc "contextless" (text: cstring) -> bool {
	rest := strchr(text, '\n')
	return rest != nil && ([^]u8)(rz_str_trim_head_ro(cstring(rest)))[0] != 0
}

@(private = "file")
print_string :: proc "c" (user: rawptr, text: cstring) {
	printer := (^Yaml_Printer)(user)
	output := begin_value(printer)
	if !is_multiline(text) {
		escaped := rz_str_escape_utf8_for_json(([^]u8)(text), -1)
		rz_strbuf_appendf(output, " \"%s\"\n", escaped)
		free(rawptr(escaped))
		return
	}
	rz_strbuf_append(output, " |\n")
	left := ([^]u8)(text)
	for left[0] != 0 {
		add_padding(printer)
		rz_strbuf_append(output, "  ")
		newline := strchr(cstring(left), '\n')
		if newline == nil {
			rz_strbuf_append(output, cstring(left))
			rz_strbuf_append(output, "\n")
			break
		}
		next := newline[1:]
		rz_strbuf_append_n(output, left, c.size_t(uintptr(next) - uintptr(left)))
		left = next
	}
}

// The user is a Yaml_Printer.
@(private = "file", rodata)
yaml_iterator := Structured_Data_Iterator {
	new_struct = new_struct,
	end_struct = end_struct,
	key = print_key,
	val_unsigned = proc "c" (user: rawptr, value: u64, hex: c.bool) {
		rz_strbuf_appendf(begin_value(user), " 0x%llx\n" if hex else " %llu\n", c.ulonglong(value))
	},
	val_signed = proc "c" (user: rawptr, value: i64) {
		rz_strbuf_appendf(begin_value(user), " %lld\n", c.longlong(value))
	},
	val_double = proc "c" (user: rawptr, value: f64) {
		buffer: [FLOAT_SIZE]u8
		print_float(user, value, rz_num_double_to_str(raw_data(&buffer), size_of(buffer), value))
	},
	val_bool = proc "c" (user: rawptr, value: c.bool) {
		rz_strbuf_append(begin_value(user), " true\n" if value else " false\n")
	},
	val_string = print_string,
	val_null = proc "c" (user: rawptr) {
		rz_strbuf_append(begin_value(user), " null\n")
	},
	val_float = proc "c" (user: rawptr, value: f32) {
		buffer: [FLOAT_SIZE]u8
		print_float(user, f64(value), rz_num_float_to_str(raw_data(&buffer), size_of(buffer), value))
	},
}

// Returns a string which the caller releases with free(), or nil if the nesting
// is deeper than MAX_DEPTH.
@(export)
rz_structured_data_to_yaml :: proc "c" (data: ^Structured_Data) -> [^]u8 {
	if !precondition(data != nil) {
		return nil
	}
	printer: Yaml_Printer
	rz_structured_data_iterate(data, &yaml_iterator, &printer)
	if printer.too_deep {
		rz_strbuf_fini(&printer.output)
		return nil
	}
	return rz_strbuf_drain_nofree(&printer.output)
}
