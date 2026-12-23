// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
ESCAPE :: 0x1b

// The color in HTML, or an empty string for the default one.
@(private = "file")
HTML_Color :: struct {
	bytes:  [7]u8,
	length: u8,
}

@(private = "file")
HTML_Style :: struct {
	text:        HTML_Color,
	background:  HTML_Color,
	is_inverted: bool,
}

@(private = "file", rodata)
html_colors := [10]string{"#000", "#f00", "#0f0", "#ff0", "#00f", "#f0f", "#aaf", "#fff", "#777", ""}

@(private = "file", rodata)
html_bright_colors := [10]string {
	"#777",
	"#ff5555",
	"#55ff55",
	"#ffff55",
	"#5555ff",
	"#ff55ff",
	"#55ffff",
	"#ffffff",
	"",
	"",
}

@(private = "file")
html_color_from_name :: proc "contextless" (name: string) -> (color: HTML_Color) {
	color.length = u8(copy(color.bytes[:], name))
	return
}

// Returns the color of a sequence with 256 colors or with true colors.
@(private = "file")
html_color_from_sequence :: proc "contextless" (sequence: cstring) -> (color: HTML_Color) {
	r, g, b: u8
	if rz_cons_rgb_parse(sequence, &r, &g, &b, nil) == 0 {
		return {}
	}
	hex_digits := "0123456789abcdef"
	channels := [3]u8{r, g, b}
	color.bytes[0] = '#'
	for channel, i in channels {
		color.bytes[1 + 2 * i] = hex_digits[channel >> 4]
		color.bytes[2 + 2 * i] = hex_digits[channel & 0xf]
	}
	color.length = len(color.bytes)
	return color
}

@(private = "file")
append_text :: #force_inline proc "contextless" (output: ^util.String_Buffer, text: string) {
	if len(text) > 0 {
		util.rz_strbuf_append_n(output, raw_data(text), len(text))
	}
}

// Append the tag which sets the style. Returns whether one is necessary.
@(private = "file")
open_style :: proc "contextless" (output: ^util.String_Buffer, style: ^HTML_Style) -> bool {
	if style.text.length == 0 && style.background.length == 0 && !style.is_inverted {
		return false
	}
	append_text(output, "<font")
	if style.text.length > 0 {
		append_text(output, " color='")
		append_text(output, string(style.text.bytes[:style.text.length]))
		append_text(output, "'")
	}
	if style.background.length > 0 || style.is_inverted {
		append_text(output, " style='")
		if style.background.length > 0 {
			append_text(output, "background-color:")
			append_text(output, string(style.background.bytes[:style.background.length]))
			append_text(output, ";" if style.is_inverted else "")
		}
		append_text(output, "text-decoration:underline overline" if style.is_inverted else "")
		append_text(output, "'")
	}
	append_text(output, ">")
	return true
}

@(private = "file")
Sequence_Effect :: enum {
	// There is no known sequence.
	None,
	Ignored,
	Clear_Screen,
	Style_Changed,
	// The text ends in the sequence.
	Truncated,
}

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '9'
}

// Apply the sequence at the start of text, which is followed by a NUL. Returns the
// size of the sequence as well.
@(private = "file")
apply_sequence :: proc "contextless" (text: string, style: ^HTML_Style) -> (effect: Sequence_Effect, size: int) {
	bytes := raw_data(text)
	first := text[0]
	second := bytes[1]
	third := bytes[2] if second != 0 else 0
	switch {
	case (first == '0' && second == 'J') || (first == '2' && second == 'K'):
		return .Ignored, 2
	case first == '2' && second == 'J':
		return .Clear_Screen, 2
	case (first == '3' || first == '4') && len(text) >= 5 && (text[1:5] == "8;5;" || text[1:5] == "8;2;"):
		end := libc.strchr(cstring(bytes), 'm')
		if end == nil {
			return .Truncated, len(text)
		}
		color := html_color_from_sequence(cstring(bytes))
		if first == '3' {
			style.text = color
		} else {
			style.background = color
		}
		return .Style_Changed, int(uintptr(end) - uintptr(bytes)) + 1
	case first == '0' && second == ';' && third == '0' && len(text) > 3:
		return .Ignored, 4
	case first == '0' && second == 'm':
		style^ = {}
		return .Style_Changed, 2
	case first == '7' && second == 'm':
		style.is_inverted = true
		return .Style_Changed, 2
	case first == '2' && second == '7' && third == 'm':
		style.is_inverted = false
		return .Style_Changed, 3
	case first == '3' && is_digit(second) && third == 'm':
		style.text = html_color_from_name(html_colors[second - '0'])
		return .Style_Changed, 3
	case first == '4' && is_digit(second) && third == 'm':
		style.background = html_color_from_name(html_colors[second - '0'])
		return .Style_Changed, 3
	case first == '9' && is_digit(second) && third == 'm':
		style.text = html_color_from_name(html_bright_colors[second - '0'])
		return .Style_Changed, 3
	case first == '1' && second == '0' && third >= '0' && third <= '7' && bytes[3] == 'm':
		style.background = html_color_from_name(html_bright_colors[third - '0'])
		return .Style_Changed, 4
	}
	return .None, 0
}

@(private = "file")
Filter_State :: enum {
	Text,
	// Behind the escape character.
	Escape,
	// In the parameters of a sequence.
	Sequence,
}

// Returns text as HTML, where the escape sequences for colors are replaced by tags.
// The caller must free it. length can be nil and receives the length.
@(export)
rz_cons_html_filter :: proc "c" (cons: ^Cons, text: cstring, length: ^c.int) -> cstring {
	if text == nil {
		return nil
	}
	output := util.rz_strbuf_new("")
	if output == nil {
		return nil
	}
	input := string(text)
	style: HTML_Style
	is_style_changed, is_style_open := false, false
	state := Filter_State.Text
	// The first byte that has not been written.
	start := 0
	scan: for i := 0; i < len(input); i += 1 {
		character := input[i]
		if is_style_changed && state == .Text && character != ESCAPE {
			if is_style_open {
				append_text(output, "</font>")
			}
			is_style_open = open_style(output, &style)
			is_style_changed = false
		}
		entity: string
		switch character {
		case '\n':
			entity = "<br />" if i + 1 < len(input) else "\n"
		case '&':
			entity = "&amp;"
		case '<':
			entity = "&lt;"
		case '>':
			entity = "&gt;"
		case ' ':
			entity = "&nbsp;"
		case ESCAPE:
			append_text(output, input[start:i])
			start = i + 1
			state = .Escape
			continue
		}
		if entity != "" {
			append_text(output, input[start:i])
			append_text(output, entity)
			start = i + 1
			state = .Text
			continue
		}
		switch state {
		case .Text:
		case .Escape:
			state = .Sequence
			if character != '[' {
				libc.fprintf(libc.stderr, "Oops invalid escape char\n")
				state = .Text
				start = i + 1
			}
		case .Sequence:
			effect, size := apply_sequence(input[i:], &style)
			switch effect {
			case .Truncated:
				start = len(input)
				break scan
			case .None:
				if character >= 0x40 && character <= 0x7e {
					// The end of a sequence without a counterpart in HTML.
					size = 1
				} else {
					if character < 0x20 || character > 0x3f {
						// This is not a sequence but text.
						state = .Text
					}
					continue
				}
			case .Clear_Screen:
				append_text(output, "<hr />")
			case .Style_Changed:
				is_style_changed = true
			case .Ignored:
			}
			i += size - 1
			start = i + 1
			state = .Text
		}
	}
	append_text(output, input[start:])
	if is_style_open {
		append_text(output, "</font>")
	}
	if length != nil {
		length^ = c.int(output.length)
	}
	return cstring(util.rz_strbuf_drain(output))
}
