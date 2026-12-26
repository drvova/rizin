// SPDX-FileCopyrightText: 2020 NIRMAL MANOJ C <nimmumanoj@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors RzSyntaxHighlightType, the type of util.Code_Annotation.syntax_highlight.
@(private = "file")
Syntax_Highlight :: enum c.int {
	Keyword,
	Comment,
	Datatype,
	Function_Name,
	Function_Parameter,
	Local_Variable,
	Constant_Variable,
	Global_Variable,
}

@(rodata, private = "file")
highlight_names := [Syntax_Highlight]cstring {
	.Keyword            = "keyword",
	.Comment            = "comment",
	.Datatype           = "datatype",
	.Function_Name      = "function_name",
	.Function_Parameter = "function_parameter",
	.Local_Variable     = "local_variable",
	.Constant_Variable  = "constant_variable",
	.Global_Variable    = "global_variable",
}

@(private = "file")
annotations_of :: proc "contextless" (code: ^util.Annotated_Code) -> []util.Code_Annotation {
	return ([^]util.Code_Annotation)(code.annotations.a)[:code.annotations.len]
}

@(private = "file")
add_annotation_json :: proc "contextless" (pj: ^util.Pj, annotation: ^util.Code_Annotation) {
	util.pj_o(pj)
	util.pj_kn(pj, "start", u64(annotation.start))
	util.pj_kn(pj, "end", u64(annotation.end))
	switch annotation.type {
	case .Offset:
		util.pj_ks(pj, "type", "offset")
		util.pj_kn(pj, "offset", annotation.offset.offset)
	case .Function_Name:
		util.pj_ks(pj, "type", "function_name")
		util.pj_ks(pj, "name", cstring(annotation.reference.name))
		util.pj_kn(pj, "offset", annotation.reference.offset)
	case .Global_Variable:
		util.pj_ks(pj, "type", "global_variable")
		util.pj_kn(pj, "offset", annotation.reference.offset)
	case .Constant_Variable:
		util.pj_ks(pj, "type", "constant_variable")
		util.pj_kn(pj, "offset", annotation.reference.offset)
	case .Local_Variable:
		util.pj_ks(pj, "type", "local_variable")
		util.pj_ks(pj, "name", cstring(annotation.variable.name))
	case .Function_Parameter:
		util.pj_ks(pj, "type", "function_parameter")
		util.pj_ks(pj, "name", cstring(annotation.variable.name))
	case .Syntax_Highlight:
		util.pj_ks(pj, "type", "syntax_highlight")
		type := annotation.syntax_highlight.type
		if 0 <= type && type < len(highlight_names) {
			util.pj_ks(pj, "syntax_highlight", highlight_names[Syntax_Highlight(type)])
		}
	}
	util.pj_end(pj)
}

@(export)
rz_core_annotated_code_print_json :: proc "c" (code: ^util.Annotated_Code, console: ^cons.Cons) {
	if !util.precondition(code != nil && console != nil) {
		return
	}
	pj := util.pj_new()
	if pj == nil {
		return
	}
	defer util.pj_free(pj)
	util.pj_o(pj)
	util.pj_ks(pj, "code", code.code)
	util.pj_k(pj, "annotations")
	util.pj_a(pj)
	for &annotation in annotations_of(code) {
		add_annotation_json(pj, &annotation)
	}
	util.pj_end(pj)
	util.pj_end(pj)
	cons.rz_cons_printf(console, "%s\n", util.pj_string(pj))
}

// The least and the most digits of an address on the left side of the code.
@(private = "file")
MIN_OFFSET_DIGITS :: 8
@(private = "file")
MAX_OFFSET_DIGITS :: 16

// Prints the code character by character, each line after its address if there are any.
@(private = "file")
Code_Printer :: struct {
	console:      ^cons.Cons,
	code:         []u8,
	position:     int,
	has_offsets:  bool,
	offsets:      []u64,
	line:         int,
	offset_width: int,
}

@(private = "file")
print_color :: proc "contextless" (console: ^cons.Cons, color: cstring) {
	if console.current.color_mode != 0 {
		cons.rz_cons_printf(console, "%s", color)
	}
}

@(private = "file")
offset_width :: proc "contextless" (offsets: []u64) -> int {
	largest := u64(0)
	for offset in offsets {
		if offset != max(u64) {
			largest = max(largest, offset)
		}
	}
	digits := 0
	for ; largest != 0; largest >>= 4 {
		digits += 1
	}
	return clamp(digits, MIN_OFFSET_DIGITS, MAX_OFFSET_DIGITS)
}

@(private = "file")
print_offset :: proc "contextless" (printer: ^Code_Printer, offset: u64) {
	console := printer.console
	cons.rz_cons_printf(console, "    ")
	if offset == max(u64) {
		cons.rz_cons_printf(console, "%*s", c.int(printer.offset_width + len("0x")), cstring(""))
	} else {
		color := console.current.pal.offset
		print_color(console, color if color != nil else cons.ANSI_GREEN)
		cons.rz_cons_printf(console, "0x%0*llx", c.int(printer.offset_width), offset)
		print_color(console, cons.ANSI_RESET)
	}
	cons.rz_cons_printf(console, "    |")
}

// Prints up to the given position. The color is nil for text without one.
@(private = "file")
print_until :: proc "contextless" (printer: ^Code_Printer, limit: c.size_t, color: cstring) {
	end := int(min(limit, c.size_t(len(printer.code))))
	for ; printer.position < end; printer.position += 1 {
		position := printer.position
		if printer.has_offsets && (position == 0 || printer.code[position - 1] == '\n') {
			offset := printer.offsets[printer.line] if printer.line < len(printer.offsets) else 0
			printer.line += 1
			if color != nil {
				print_color(printer.console, cons.ANSI_RESET)
			}
			print_offset(printer, offset)
			if color != nil {
				print_color(printer.console, color)
			}
		}
		cons.rz_cons_printf(printer.console, "%c", c.int(printer.code[position]))
	}
}

@(private = "file")
highlight_color :: proc "contextless" (console: ^cons.Cons, type: c.int) -> cstring {
	palette := &console.current.pal
	color, fallback: cstring
	#partial switch Syntax_Highlight(type) {
	case .Comment:
		color, fallback = palette.comment, cons.ANSI_WHITE
	case .Keyword:
		color, fallback = palette.pop, cons.ANSI_MAGENTA
	case .Datatype:
		color, fallback = palette.func_var_type, cons.ANSI_BLUE
	case .Function_Name:
		color, fallback = palette.fname, cons.ANSI_RED
	case .Constant_Variable:
		color, fallback = palette.num, cons.ANSI_YELLOW
	case:
		fallback = cons.ANSI_RESET
	}
	return color if color != nil else fallback
}

@(export)
rz_core_annotated_code_print :: proc "c" (
	code: ^util.Annotated_Code,
	line_offsets: ^util.Vector,
	console: ^cons.Cons,
) {
	if !util.precondition(code != nil && console != nil) {
		return
	}
	if code.annotations.len == 0 {
		cons.rz_cons_printf(console, "%s\n", code.code)
		return
	}
	printer := Code_Printer {
		console = console,
		code    = util.str_slice(code.code),
	}
	if line_offsets != nil {
		printer.has_offsets = true
		printer.offsets = ([^]u64)(line_offsets.a)[:line_offsets.len]
		printer.offset_width = offset_width(printer.offsets)
	}
	for &annotation in annotations_of(code) {
		if annotation.type != .Syntax_Highlight {
			continue
		}
		color := highlight_color(console, annotation.syntax_highlight.type)
		print_until(&printer, annotation.start, nil)
		print_color(console, color)
		print_until(&printer, annotation.end, color)
		print_color(console, cons.ANSI_RESET)
	}
	print_until(&printer, len(printer.code), nil)
}

@(private = "file")
Comment_Printer :: struct {
	console: ^cons.Cons,
	code:    cstring,
}

@(private = "file")
print_comment_command :: proc "c" (user: rawptr, _: u64, value: rawptr) -> c.bool {
	printer := (^Comment_Printer)(user)
	annotation := (^util.Code_Annotation)(value)
	statement := util.rz_base64_encode_dyn(
		([^]u8)(printer.code)[annotation.start:],
		annotation.end - annotation.start,
	)
	defer util.free(statement)
	cons.rz_cons_printf(
		printer.console,
		"CCu base64:%s @ 0x%llx\n",
		statement,
		annotation.offset.offset,
	)
	return true
}

@(export)
rz_core_annotated_code_print_comment_cmds :: proc "c" (
	code: ^util.Annotated_Code,
	console: ^cons.Cons,
) {
	if !util.precondition(code != nil && console != nil) {
		return
	}
	// The longest annotation of each address
	longest := util.ht_up_new(nil, nil)
	defer util.ht_up_free(longest)
	for &annotation in annotations_of(code) {
		if annotation.type != .Offset {
			continue
		}
		previous := (^util.Code_Annotation)(util.ht_up_find(longest, annotation.offset.offset, nil))
		if previous != nil && annotation.end - annotation.start < previous.end - previous.start {
			continue
		}
		util.ht_up_update(longest, annotation.offset.offset, &annotation)
	}
	printer := Comment_Printer {
		console = console,
		code    = code.code,
	}
	util.ht_up_foreach(longest, print_comment_command, &printer)
}
