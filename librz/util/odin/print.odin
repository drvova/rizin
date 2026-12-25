// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

when ODIN_OS != .Linux {
	#panic("the layout of RzIOBind and the terminal colors were only ported for Linux")
}

// Adds two members to RzIOBind, which is a part of RzPrint.
@(private = "file")
HAS_PTRACE :: #config(HAVE_PTRACE, true)

@(private = "file")
DEFAULT_ROWS :: 16

@(private = "file")
DEFAULT_DATE_FORMAT :: "%Y-%m-%d %H:%M:%S %z"

COLOR_RESET_ALL :: "\x1b[0m"
COLOR_RESET_KEEP_BACKGROUND :: "\x1b[27;22;24;25;28;39m"
COLOR_INVERT :: "\x1b[7m"
COLOR_INVERT_RESET :: "\x1b[27m"
COLOR_RED :: "\x1b[31m"
COLOR_GREEN :: "\x1b[32m"
COLOR_YELLOW :: "\x1b[33m"
COLOR_MAGENTA :: "\x1b[35m"
COLOR_WHITE :: "\x1b[37m"

// Mirrors RZ_PRINT_FLAGS_* in rz_print.h, by the number of the bit.
Print_Flag :: enum c.int {
	Color            = 0,
	Cursor           = 2,
	Header           = 3,
	Sparse           = 4,
	Segment_Offset   = 5,
	Offset           = 6,
	References       = 7,
	Only_Differences = 8,
	Decimal_Address  = 9,
	Comment          = 10,
	Compact          = 11,
	No_Hexadecimal   = 12,
	Section_Subst    = 13,
	Header_Offset    = 15,
	Style            = 16,
	No_Ascii         = 17,
	Align            = 18,
	Unallocated      = 19,
	Background_Fill  = 20,
	Section          = 21,
	No_Dot           = 22,
}

Print_Flags :: bit_set[Print_Flag;c.int]

Printf_Callback :: #type proc "c" (user: rawptr, format: cstring, #c_vararg args: ..any) -> c.int

// Mirrors RzPrintZoom.
Print_Zoom :: struct {
	buf:      [^]u8,
	from, to: u64,
	size:     c.int,
	mode:     c.int,
}

// Mirrors RzPrintAsmColorOpts.
Print_Asm_Color_Options :: struct {
	reset_bg: c.bool,
	hl_addr:  u64,
}

// Mirrors the whole RzIOBind in rz_io.h.
Print_Io_Bind :: struct {
	using begin:     Io_Bind,
	is_valid_offset: proc "c" (io: ^Io, address: u64, has_permission: c.int) -> c.bool,
	addr_is_mapped:  proc "c" (io: ^Io, address: u64) -> c.bool,
	map_get:         rawptr,
	map_get_paddr:   rawptr,
	map_add:         rawptr,
	v2p:             rawptr,
	p2v:             proc "c" (io: ^Io, address: u64) -> u64,
	ptrace:          [2 when HAS_PTRACE else 0]rawptr,
}

// Mirrors RzCoreBind in rz_bind.h.
Core_Bind :: struct {
	core:               rawptr,
	cmd:                proc "c" (core: rawptr, command: cstring) -> c.int,
	cmdf:               Printf_Callback,
	cmdstr:             proc "c" (core: rawptr, command: cstring) -> cstring,
	cmdstrf:            proc "c" (core: rawptr, format: cstring, #c_vararg args: ..any) -> cstring,
	puts:               proc "c" (text: cstring),
	bphit:              proc "c" (core, item: rawptr) -> c.int,
	syshit:             proc "c" (core: rawptr),
	setab:              proc "c" (core: rawptr, arch: cstring, bits: c.int),
	getName:            proc "c" (core: rawptr, addr: u64) -> cstring,
	getNameDelta:       proc "c" (core: rawptr, addr: u64) -> cstring,
	archbits:           proc "c" (core: rawptr, addr: u64),
	cfggeti:            proc "c" (core: rawptr, key: cstring) -> u64,
	cfgGet:             proc "c" (core: rawptr, key: cstring) -> cstring,
	cfgSet:             proc "c" (core: rawptr, key, value: cstring) -> c.bool,
	cfgSetI:            proc "c" (core: rawptr, key: cstring, value: u64) -> c.bool,
	config_get_integer: proc "c" (core: rawptr, key: cstring) -> u64,
	config_get_bool:    proc "c" (core: rawptr, key: cstring) -> c.bool,
	config_get_string:  proc "c" (core: rawptr, key: cstring) -> cstring,
	config_set_string:  proc "c" (core: rawptr, key, value: cstring) -> c.bool,
	config_set_bool:    proc "c" (core: rawptr, key: cstring, value: c.bool) -> c.bool,
	config_set_integer: proc "c" (core: rawptr, key: cstring, value: u64) -> c.bool,
	numGet:             proc "c" (core: rawptr, expression: cstring) -> u64,
	flagsGet:           proc "c" (core: rawptr, addr: u64) -> ^List,
	applyBinInfo:       proc "c" (core, file: rawptr, mask: u32) -> c.bool,
	consPush:           proc "c" (core: rawptr),
	consPop:            proc "c" (core: rawptr),
}

// Mirrors RzConsBind in rz_cons.h.
Cons_Bind :: struct {
	get_size:   proc "c" (cons: rawptr, rows: ^c.int) -> c.int,
	get_cursor: proc "c" (cons: rawptr, rows: ^c.int) -> c.int,
	cb_printf:  rawptr,
	is_breaked: rawptr,
	cb_flush:   rawptr,
	cb_grep:    rawptr,
}

// Mirrors RzConsGrep in rz_cons.h, which precedes the members used here.
Cons_Grep :: struct {
	strings:                      [10][64]u8,
	nstrings:                     c.int,
	str:                          cstring,
	counter:                      c.int,
	char_counter:                 c.bool,
	less:                         c.int,
	hud, human:                   c.bool,
	json:                         c.int,
	json_path:                    cstring,
	range_line, line:             c.int,
	sort, sort_row:               c.int,
	sort_invert:                  c.bool,
	f_line, l_line:               c.int,
	tokens:                       [64]c.int,
	tokens_used:                  c.int,
	amp, zoom, zoomy, neg:        c.int,
	begin, end:                   c.int,
	icase, sorted_column:         c.int,
	sorted_lines, unsorted_lines: rawptr,
}

// Mirrors RzConsPrintablePalette in rz_cons.h: terminal sequences, which may be
// nil.
Palette :: struct {
	b0x00, b0xlo, b0x7f, b0xhi, b0xff:                       cstring,
	args, bin, btext, call, cjmp, cmp, comment, usercomment: cstring,
	creg, flag, fline, floc, flow, flow2, fname, help:       cstring,
	input, invalid, jmp, label, math, mov, nop, num, offset: cstring,
	other, pop, prompt, push, crypto, reg, reset, ret, swi:  cstring,
	trap, ucall, ujmp:                                       cstring,
	ai_read, ai_write, ai_exec, ai_seq, ai_ascii, ai_unmap:  cstring,
	gui_cflow, gui_dataoffset:                               cstring,
	gui_background, gui_alt_background, gui_border:          cstring,
	wordhl, linehl, func_var, func_var_type, func_var_addr:  cstring,
	widget_bg, widget_sel, meta:                             cstring,
	graph_box, graph_box2, graph_box3, graph_box4:           cstring,
	diff_match, diff_unmatch, diff_unknown, diff_new:        cstring,
	gui_match_perfect, gui_match_partial:                    cstring,
	graph_true, graph_false, graph_ujump:                    cstring,
	graph_traced, graph_current:                             cstring,
	rainbow:                                                 [^]cstring,
	rainbow_sz:                                              c.int,
}

// Mirrors the beginning of RzConsContext in rz_cons.h.
Cons_Context :: struct {
	grep:                    Cons_Grep,
	cons_stack:              rawptr,
	buffer:                  [^]u8,
	buffer_len, buffer_sz:   c.size_t,
	intr:                    ^Interrupt,
	cmd_depth:               c.int,
	log_callback:            rawptr,
	last_output:             [^]u8,
	last_length:             c.int,
	last_enabled:            c.bool,
	is_interactive:          c.bool,
	last_interactive_option: c.bool,
	pageable, noflush:       c.bool,
	color_mode:              c.int,
	// 75 times RzColor.
	cpal:                    [75][9]u8,
	pal:                     Palette,
}

// Mirrors the beginning of RzCons in rz_cons.h.
Cons :: struct {
	ctx: ^Cons_Context,
}

// Mirrors RzPrint in rz_print.h, which C code of other libraries fills.
Print :: struct {
	user:               rawptr,
	iob:                Print_Io_Bind,
	pava:               c.bool,
	coreb:              Core_Bind,
	cfmt:               cstring,
	datefmt:            [32]u8,
	datezone:           c.int,
	write:              proc "c" (user: rawptr, data: [^]u8, length: c.int) -> c.int,
	cb_printf:          Printf_Callback,
	cb_printf_user:     rawptr,
	cb_color:           rawptr,
	scr_prompt:         c.bool,
	disasm:             rawptr,
	oprintf:            Printf_Callback,
	big_endian:         c.int,
	width:              c.int,
	limit:              c.int,
	bits:               c.int,
	histblock:          c.bool,
	cur_enabled:        c.bool,
	// Offset of the selected byte from the first displayed one.
	cur:                c.int,
	// The other end of the selection, or -1 if only cur is selected.
	ocur:               c.int,
	cols:               c.int,
	flags:              Print_Flags,
	seggrn:             c.int,
	use_comments:       c.bool,
	col:                c.int,
	stride:             c.int,
	bytespace:          c.int,
	pairs:              c.int,
	resetbg:            c.bool,
	zoom:               ^Print_Zoom,
	offname:            proc "c" (user: rawptr, address: u64) -> cstring,
	offsize:            proc "c" (user: rawptr, address: u64) -> c.int,
	colorfor:           proc "c" (user: rawptr, address: u64, verbose: c.bool) -> cstring,
	// The result is released with free().
	hasrefs:            proc "c" (user: rawptr, address: u64, mode: c.int) -> cstring,
	// The result is released with free().
	get_comments:       proc "c" (user: rawptr, address: u64) -> cstring,
	get_section_name:   proc "c" (user: rawptr, address: u64) -> cstring,
	sdb_types:          rawptr,
	cons:               ^Cons,
	consbind:           Cons_Bind,
	num:                ^Num,
	reg:                rawptr,
	get_register:       rawptr,
	get_register_value: rawptr,
	exists_var:         rawptr,
	esc_bslash:         c.bool,
	wide_offsets:       c.bool,
	strconv_mode:       [^]u8,
	io_unalloc_ch:      u8,
	show_offset:        c.bool,
	calc_row_offsets:   c.bool,
	// Offset of the first byte of each printed row, max(u32) behind the last one.
	row_offsets:        [^]u32,
	row_offsets_sz:     c.int,
	vflush:             c.bool,
	screen_bounds:      u64,
	rows:               c.int,
	colorize_opts:      Print_Asm_Color_Options,
}

// test_print_layout checks the C side of the same layout.
#assert(offset_of(Print, pava) == size_of(rawptr) + size_of(Print_Io_Bind))
#assert(offset_of(Print, coreb) == 2 * size_of(rawptr) + size_of(Print_Io_Bind))
#assert(offset_of(Print, cfmt) == offset_of(Print, coreb) + size_of(Core_Bind))
when size_of(rawptr) == 8 {
	#assert(offset_of(Print_Io_Bind, is_valid_offset) == 27 * 8)
	#assert(offset_of(Print_Io_Bind, addr_is_mapped) == 28 * 8)
	#assert(offset_of(Print_Io_Bind, p2v) == 33 * 8)
	#assert(size_of(Print_Io_Bind) == (36 when HAS_PTRACE else 34) * 8)
	#assert(offset_of(Core_Bind, puts) == 40)
	#assert(offset_of(Core_Bind, archbits) == 88)
	#assert(offset_of(Core_Bind, config_get_bool) == 136)
	#assert(offset_of(Core_Bind, flagsGet) == 184)
	#assert(offset_of(Core_Bind, consPop) == 208)
	#assert(size_of(Core_Bind) == 216)
	#assert(offset_of(Print, write) - offset_of(Print, cfmt) == 48)
	#assert(offset_of(Print, scr_prompt) - offset_of(Print, cfmt) == 80)
	#assert(offset_of(Print, big_endian) - offset_of(Print, cfmt) == 104)
	#assert(offset_of(Print, cur) - offset_of(Print, cfmt) == 124)
	#assert(offset_of(Print, zoom) - offset_of(Print, cfmt) == 168)
	#assert(offset_of(Print, cons) - offset_of(Print, cfmt) == 232)
	#assert(offset_of(Print, consbind) - offset_of(Print, cfmt) == 240)
	#assert(offset_of(Print, esc_bslash) - offset_of(Print, cfmt) == 328)
	#assert(offset_of(Print, strconv_mode) - offset_of(Print, cfmt) == 336)
	#assert(offset_of(Print, row_offsets) - offset_of(Print, cfmt) == 352)
	#assert(offset_of(Print, screen_bounds) - offset_of(Print, cfmt) == 368)
	#assert(offset_of(Print, colorize_opts) - offset_of(Print, cfmt) == 384)
	#assert(size_of(Print) - offset_of(Print, cfmt) == 400)
	#assert(size_of(Cons_Grep) == 1024)
	#assert(offset_of(Cons_Context, intr) == 1056)
	#assert(offset_of(Cons_Context, pal) == 1784)
	#assert(offset_of(Palette, meta) == 60 * 8)
	#assert(size_of(Palette) == 78 * 8)
}

// Mirrors RzAsmTokenType.
Asm_Token_Type :: enum c.int {
	Unknown,
	Mnemonic,
	Operator,
	Number,
	Register,
	Separator,
	Meta,
}

// Mirrors RzAsmToken. The token is a part of Asm_Token_String.str.
Asm_Token :: struct {
	start, len: c.size_t,
	type:       Asm_Token_Type,
	number:     u64,
}

// Mirrors RzAsmTokenString.
Asm_Token_String :: struct {
	op_type: u32,
	str:     ^String_Buffer,
	tokens:  ^Pointer_Vector,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Asm_Token) == 32)
	#assert(size_of(Asm_Token_String) == 24)
}

// Mirrors the values of RzAnalysisOpType in rz_analysis.h which have a color.
@(private = "file")
OP_CONDITIONAL :: 0x80000000
@(private = "file")
OP_TYPE_MASK :: OP_CONDITIONAL | 0xffff

@(private = "file")
Operation :: enum u32 {
	Null                     = 0,
	Jump                     = 1,
	Unknown_Jump             = 2,
	Call                     = 3,
	Unknown_Call             = 4,
	Return                   = 5,
	Illegal                  = 6,
	Nop                      = 8,
	Move                     = 9,
	Trap                     = 10,
	Interrupt                = 11,
	Unknown_Push             = 12,
	Push                     = 13,
	Pop                      = 14,
	Compare                  = 15,
	Compare_And              = 16,
	Add                      = 17,
	Subtract                 = 18,
	Io                       = 19,
	Multiply                 = 20,
	Divide                   = 21,
	Shift_Right              = 22,
	Shift_Left               = 23,
	Arithmetic_Left          = 24,
	Arithmetic_Right         = 25,
	Or                       = 26,
	And                      = 27,
	Xor                      = 28,
	Not                      = 30,
	Store                    = 31,
	Load                     = 32,
	Load_Address             = 33,
	Rotate_Right             = 35,
	Rotate_Left              = 36,
	Modulo                   = 38,
	Switch                   = 39,
	Length                   = 41,
	Cast                     = 42,
	New                      = 43,
	Complement               = 45,
	Crypto                   = 46,
	Conditional_Jump         = OP_CONDITIONAL | 1,
	Conditional_Unknown_Jump = OP_CONDITIONAL | 2,
	Conditional_Call         = OP_CONDITIONAL | 3,
	Conditional_Unknown_Call = OP_CONDITIONAL | 4,
	Conditional_Return       = OP_CONDITIONAL | 5,
	Conditional_Move         = OP_CONDITIONAL | 9,
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	printf :: proc(format: cstring, #c_vararg args: ..any) -> c.int ---
	vprintf :: proc(format: cstring, arguments: Va_List_Argument) -> c.int ---
}

// A palette without any color.
no_palette: Palette

@(private = "file")
is_interrupted: proc "c" () -> c.bool

@(private = "file")
print_nothing :: proc "c" (user: rawptr, format: cstring, #c_vararg args: ..any) -> c.int {
	return 0
}

@(private = "file")
print_to_stdout :: proc "c" (user: rawptr, format: cstring, #c_vararg args: ..any) -> c.int {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	vprintf(format, va_list_argument(&arguments))
	return 0
}

print_text :: proc "contextless" (output: ^String_Buffer, text: string) {
	if len(text) > 0 {
		rz_strbuf_append_n(output, raw_data(text), len(text))
	}
}

print_optional :: proc "contextless" (output: ^String_Buffer, text: cstring) {
	if text != nil {
		rz_strbuf_append(output, text)
	}
}

// Append value in hexadecimal with at least width digits.
print_hexadecimal :: proc "contextless" (output: ^String_Buffer, value: u64, width: int) {
	digits := "0123456789abcdef"
	text: [16]u8 = ---
	start := len(text)
	for value := value; start > 0 && (value != 0 || len(text) - start < width); value >>= 4 {
		start -= 1
		text[start] = digits[value & 0xf]
	}
	print_text(output, string(text[start:]))
}

// Append value in decimal, aligned to the right of width columns.
print_decimal :: proc "contextless" (output: ^String_Buffer, value: i64, width: int) {
	text: [32]u8 = ---
	start := len(text)
	magnitude := -u64(value) if value < 0 else u64(value)
	for {
		start -= 1
		text[start] = '0' + u8(magnitude % 10)
		magnitude /= 10
		if magnitude == 0 {
			break
		}
	}
	if value < 0 {
		start -= 1
		text[start] = '-'
	}
	for start > 0 && len(text) - start < width {
		start -= 1
		text[start] = ' '
	}
	print_text(output, string(text[start:]))
}

// Returns the palette, or nil if there is none.
print_palette :: #force_inline proc "contextless" (p: ^Print) -> ^Palette {
	return &p.cons.ctx.pal if p.cons != nil && p.cons.ctx != nil else nil
}

// Hand over the content to the callback and release it.
@(private = "file")
flush :: proc "contextless" (p: ^Print, output: ^String_Buffer) {
	p.cb_printf(p.cb_printf_user, "%s", rz_strbuf_get(output))
	rz_strbuf_fini(output)
}

@(export)
rz_print_is_interrupted :: proc "c" () -> c.bool {
	return is_interrupted() if is_interrupted != nil else false
}

@(export)
rz_print_set_is_interrupted_cb :: proc "c" (callback: proc "c" () -> c.bool) {
	is_interrupted = callback
}

@(export)
rz_print_new :: proc "c" () -> ^Print {
	p := (^Print)(calloc(1, size_of(Print)))
	if p == nil {
		return nil
	}
	copy(p.datefmt[:], DEFAULT_DATE_FORMAT)
	p.pairs = 1
	p.resetbg = true
	p.cb_printf = print_to_stdout
	p.oprintf = print_nothing
	p.bits = 32
	p.width = 78
	p.cols = 16
	p.cur = -1
	p.ocur = -1
	p.flags = {.Color, .Offset, .Header}
	p.seggrn = 4
	p.zoom = (^Print_Zoom)(calloc(1, size_of(Print_Zoom)))
	p.calc_row_offsets = true
	p.vflush = true
	p.io_unalloc_ch = '.'
	return p
}

// Always returns nil.
@(export)
rz_print_free :: proc "c" (p: ^Print) -> ^Print {
	if p == nil {
		return nil
	}
	free(p.strconv_mode)
	if p.zoom != nil {
		free(p.zoom.buf)
		free(p.zoom)
	}
	free(p.row_offsets)
	free(p)
	return nil
}

@(export)
rz_print_set_flags :: proc "c" (p: ^Print, flags: Print_Flags) {
	p.flags = flags
}

@(export)
rz_print_set_cursor :: proc "c" (p: ^Print, enable, other, cursor: c.int) {
	if p != nil {
		p.cur_enabled = enable != 0
		p.ocur = other
		p.cur = max(cursor, 0)
	}
}

@(export)
rz_print_get_cursor :: proc "c" (p: ^Print) -> c.int {
	return p.cur if p.cur_enabled else 0
}

// Returns true if one of length offsets starting at offset is in first..=last.
@(private = "file")
overlaps :: #force_inline proc "contextless" (offset, length, first, last: c.int) -> bool {
	return length > 0 && offset <= last && i64(offset) + i64(length) > i64(first)
}

// Check if the cursor or the selection is on one of length offsets.
@(export)
rz_print_have_cursor :: proc "c" (p: ^Print, offset, length: c.int) -> c.bool {
	if p == nil || !p.cur_enabled {
		return false
	}
	other := p.ocur if p.ocur != -1 else p.cur
	return overlaps(offset, length, min(other, p.cur), max(other, p.cur))
}

// Same as rz_print_have_cursor(), but regardless of the selection.
@(export)
rz_print_cursor_pointer :: proc "c" (p: ^Print, offset, length: c.int) -> c.bool {
	if !precondition(p != nil) {
		return false
	}
	return p.cur_enabled && overlaps(offset, length, p.cur, p.cur)
}

// Color pairs of hexadecimal digits and highlight the ones under the cursor.
// offset is the one of the first pair, relative to the origin of the cursor. Each
// '.' counts as a pair if colors are disabled, otherwise the output ends at the
// first invalid pair. The caller releases the result with free().
@(export)
rz_print_hexpair :: proc "c" (p: ^Print, text: cstring, offset: c.int) -> [^]u8 {
	output: String_Buffer
	color: cstring = COLOR_WHITE
	colored := .Color in p.flags
	// The first highlighted pair and the one behind the last.
	first := min(p.cur, p.ocur)
	last := max(p.cur, p.ocur)
	if first == -1 {
		first = last
	}
	first -= offset
	last += 1 - offset

	rest := ([^]u8)(text)
	for i: c.int = 0; rest[0] != 0; i += 1 {
		if p.cur_enabled {
			if i == last {
				print_text(&output, COLOR_RESET_ALL)
			}
			if colored {
				rz_strbuf_append(&output, color)
			}
			if i >= first && i < last {
				print_text(&output, COLOR_INVERT)
			}
		}
		if colored {
			value: c.int
			// Only lowercase digits have the colors of 0x7f and 0xff.
			if rest[0] == '7' && rest[1] == 'f' {
				value = 0x7f
			} else if rest[0] == 'f' && rest[1] == 'f' {
				value = 0xff
			} else {
				value = rz_hex_pair2bin(rest)
				if value == -1 {
					break
				}
				if rest[0] == '0' && rest[1] == '0' {
					value = 0
				} else {
					value = 'A' if str_is_printable(u8(value)) else 0xee
				}
			}
			color = rz_print_byte_color(p, u8(value))
			rz_strbuf_append(&output, color)
		}
		size := 1 if rest[0] == '.' || rest[1] == 0 else 2
		print_text(&output, string(rest[:size]))
		rest = rest[size:]
		if p.bytespace != 0 {
			print_text(&output, " ")
		}
	}
	if colored || p.cur_enabled {
		print_text(&output, COLOR_RESET_ALL if p.resetbg else COLOR_RESET_KEEP_BACKGROUND)
	}
	return rz_strbuf_drain_nofree(&output)
}

// Returns the first color which is set.
@(private = "file")
first_color :: #force_inline proc "contextless" (colors: ..cstring) -> cstring {
	for color in colors {
		if color != nil {
			return color
		}
	}
	return nil
}

// Returns the terminal sequence for a byte, which is empty without colors and a
// default one if the palette is nil or lacks the color.
@(export)
rz_print_byte_color_pal :: proc "c" (palette: ^Palette, byte: u8, use_color: c.bool) -> cstring {
	if !use_color {
		return ""
	}
	pal := palette if palette != nil else &no_palette
	switch byte {
	case 0x00:
		return first_color(pal.b0x00, COLOR_GREEN)
	case 0x7f:
		return first_color(pal.b0x7f, COLOR_YELLOW)
	case 0xff:
		return first_color(pal.b0xff, COLOR_RED)
	case ' ' ..= '~':
		return first_color(pal.btext, pal.b0xlo, pal.other, COLOR_WHITE)
	case 0x80 ..= 0xfe:
		return first_color(pal.b0xhi, pal.other, COLOR_WHITE)
	}
	return first_color(pal.b0xlo, pal.other, COLOR_WHITE)
}

@(export)
rz_print_byte_color :: proc "c" (p: ^Print, byte: u8) -> cstring {
	if p == nil {
		return ""
	}
	return rz_print_byte_color_pal(print_palette(p), byte, .Color in p.flags)
}

// Set the lower bound of the screen to address if the cursor is behind the last
// visible row. Does nothing unless screen_bounds is 1. The number of rows is only
// requested again after the bound was set.
@(export)
rz_print_set_screenbounds :: proc "c" (p: ^Print, address: u64) {
	if !precondition(p != nil) {
		return
	}
	if p.screen_bounds != 1 || p.consbind.get_size == nil || p.consbind.get_cursor == nil {
		return
	}
	if p.rows == 0 {
		p.consbind.get_size(p.cons, &p.rows)
	}
	row: c.int
	// The callback does not keep the pointer.
	p.consbind.get_cursor(p.cons, (^c.int)(rawptr(&row)))
	if row > p.rows - 1 {
		p.screen_bounds = address
		p.rows = 0
	}
}

@(export)
rz_print_addr :: proc "c" (p: ^Print, address: u64) {
	if !precondition(p != nil) {
		return
	}
	output: String_Buffer
	print_address(&output, p, address)
	flush(p, &output)
}

// Returns the column with the name of the section, or an empty string if it is
// disabled. The caller releases it with free().
@(export)
rz_print_section_str :: proc "c" (p: ^Print, address: u64) -> [^]u8 {
	if !precondition(p != nil) {
		return nil
	}
	output: String_Buffer
	print_section(&output, p, address)
	return rz_strbuf_drain_nofree(&output)
}

// Print a byte in the given format. "%c" shows a dot if it is not printable.
@(export)
rz_print_byte :: proc "c" (p: ^Print, format: cstring, offset: c.int, byte: u8) {
	if !precondition(p != nil && format != nil) {
		return
	}
	output: String_Buffer
	text := ([^]u8)(format)
	is_character := text[0] == '%' && text[1] == 'c'
	shown := '.' if is_character && !str_is_printable(byte) else byte
	print_cursor_begin(&output, p, int(offset), 1)
	rz_strbuf_append(&output, rz_print_byte_color(p, byte))
	rz_strbuf_appendf(&output, format, c.int(shown))
	if .Color in p.flags {
		print_text(&output, COLOR_RESET_ALL)
	}
	print_cursor_end(&output, p, int(offset), 1)
	flush(p, &output)
}

// Print each byte in the given format, to stdout if p is nil.
@(export)
rz_print_bytes :: proc "c" (p: ^Print, data: [^]u8, length: c.int, format: cstring) {
	if !precondition(format != nil) {
		return
	}
	bytes := data[:max(length, 0)]
	if p == nil {
		for byte in bytes {
			printf(format, c.int(byte))
		}
		printf("\n")
		return
	}
	for byte in bytes {
		p.cb_printf(p.cb_printf_user, format, c.int(byte))
	}
	p.cb_printf(p.cb_printf_user, "\n")
}

@(export)
rz_print_raw :: proc "c" (p: ^Print, address: u64, data: [^]u8, length: c.int) {
	p.write(p.cons, data, length)
}

// Returns the color of an RzAnalysisOpType.
@(export)
rz_print_color_op_type :: proc "c" (p: ^Print, type: u32) -> cstring {
	if !precondition(p != nil) {
		return nil
	}
	palette := &p.cons.ctx.pal
	#partial switch Operation(type & OP_TYPE_MASK) {
	case .Nop:
		return palette.nop
	case .Add, .Subtract, .Multiply, .Divide, .Modulo, .Length:
		return palette.math
	case .And, .Or, .Xor, .Not, .Complement:
		return palette.bin
	case .Shift_Left, .Shift_Right, .Arithmetic_Left, .Arithmetic_Right, .Rotate_Left, .Rotate_Right:
		return palette.bin
	case .Io, .New, .Interrupt:
		return palette.swi
	case .Jump, .Unknown_Jump:
		return palette.ujmp
	case .Conditional_Jump, .Conditional_Unknown_Jump, .Switch:
		return palette.cjmp
	case .Compare, .Compare_And:
		return palette.cmp
	case .Unknown_Call:
		return palette.ucall
	case .Call, .Conditional_Call, .Conditional_Unknown_Call:
		return palette.call
	case .Illegal, .Trap:
		return palette.trap
	case .Return, .Conditional_Return:
		return palette.ret
	case .Move, .Conditional_Move, .Cast, .Load_Address:
		return palette.mov
	case .Push, .Unknown_Push, .Load:
		return palette.push
	case .Pop, .Store:
		return palette.pop
	case .Crypto:
		return palette.crypto
	case .Null:
		return palette.other
	}
	return palette.invalid
}

@(export)
rz_print_init_rowoffsets :: proc "c" (p: ^Print) {
	if p.calc_row_offsets {
		free(p.row_offsets)
		p.row_offsets = nil
		p.row_offsets_sz = 0
	}
}

// Set the offset of a row from the start of the printing. Rows in front of it
// which were never set have no offset. Does nothing if overwrite is false or
// there is no memory.
@(export)
rz_print_set_rowoff :: proc "c" (p: ^Print, row: c.int, offset: u32, overwrite: c.bool) {
	if !overwrite || row < 0 || row == max(c.int) {
		return
	}
	old_size := int(p.row_offsets_sz) if p.row_offsets != nil else 0
	if int(row) >= old_size {
		doubled := min(i64(old_size) * 2, i64(max(c.int)))
		size := max(doubled, i64(row) + 1, DEFAULT_ROWS)
		row_offsets := ([^]u32)(realloc(p.row_offsets, size_of(u32) * c.size_t(size)))
		if row_offsets == nil {
			return
		}
		memset(row_offsets[old_size:], 0xff, size_of(u32) * c.size_t(size - i64(old_size)))
		p.row_offsets = row_offsets
		p.row_offsets_sz = c.int(size)
	}
	p.row_offsets[row] = offset
}

// Returns the offset of a row, or max(u32) if it was not set.
@(export)
rz_print_rowoff :: proc "c" (p: ^Print, row: c.int) -> u32 {
	return p.row_offsets[row] if row >= 0 && row < p.row_offsets_sz else max(u32)
}

// Returns the row which contains offset, or -1 if there is none.
@(export)
rz_print_row_at_off :: proc "c" (p: ^Print, offset: u32) -> c.int {
	for row: c.int = 0;; row += 1 {
		start := rz_print_rowoff(p, row)
		if start == max(u32) {
			return -1
		}
		if start > offset {
			return row - 1
		}
	}
}

// Color the tokens of an instruction. Returns nil if a token has an unknown type.
@(export)
rz_print_colorize_asm_str :: proc "c" (p: ^Print, tokens: ^Asm_Token_String) -> ^String_Buffer {
	if !precondition(p != nil && tokens != nil) {
		return nil
	}
	text := rz_strbuf_get(tokens.str)
	if !precondition(text != nil) {
		return nil
	}
	palette := &p.cons.ctx.pal
	reset: cstring = COLOR_RESET_KEEP_BACKGROUND if p.colorize_opts.reset_bg else COLOR_RESET_ALL
	output := rz_strbuf_new("")
	if !precondition(output != nil) {
		return nil
	}
	for element in ([^]^Asm_Token)(tokens.tokens.v.a)[:tokens.tokens.v.len] {
		color: cstring
		switch element.type {
		case .Unknown, .Operator, .Separator:
			color = palette.other
		case .Mnemonic:
			color = rz_print_color_op_type(p, tokens.op_type)
		case .Number:
			is_highlighted := element.number != 0 && element.number == p.colorize_opts.hl_addr
			color = palette.func_var_type if is_highlighted else palette.num
		case .Register:
			color = palette.reg
		case .Meta:
			color = palette.meta
		case:
			rz_strbuf_free(output)
			warn_if_reached()
			return nil
		}
		rz_strbuf_append(output, color)
		rz_strbuf_append_n(output, text[element.start:], element.len)
		rz_strbuf_append(output, reset)
	}
	return output
}

@(private = "file")
length_or_zero :: #force_inline proc "contextless" (text: cstring) -> int {
	return int(strlen(text)) if text != nil else 0
}

// Print an option in green, its argument in yellow and the description in a
// column behind them, or at the start of the line if there is neither. A \b at
// the start of the argument removes the space in front of it.
@(private = "file")
print_help_option :: proc "contextless" (
	flag, argument, description: cstring,
	option_width: int,
	example: cstring,
	description_width: int,
) {
	if !precondition(description != nil) {
		return
	}
	columns := option_width + 2
	printf(" ")
	has_option := flag != nil || argument != nil
	if has_option {
		printf(COLOR_GREEN + "%s" + COLOR_RESET_ALL, flag if flag != nil else "")
		spaces := columns - length_or_zero(flag)
		if length := length_or_zero(argument); length > 0 {
			printf(COLOR_YELLOW + " %s " + COLOR_RESET_ALL, argument)
			spaces -= length
			if ([^]u8)(argument)[0] != '\b' {
				spaces -= 2
			}
		}
		printf("%*s", c.int(spaces), cstring(""))
	}
	printf(COLOR_RESET_ALL + "%s", description)
	if example != nil {
		spaces := (0 if has_option else columns) + description_width - int(strlen(description))
		printf("%*s ;  %s", c.int(spaces), cstring(""), example)
	}
	printf("\n")
}

// Print options, which are given as flag, argument, description and, if
// have_examples is set, an example. Everything but the description may be nil.
@(export)
rz_print_colored_help :: proc "c" (options: [^]cstring, count: c.size_t, have_examples: c.bool) {
	items := 4 if have_examples else 3
	if !precondition(int(count) % items == 0) {
		return
	}
	option_width, description_width: int
	for i := 0; i < int(count); i += items {
		option_width = max(option_width, length_or_zero(options[i]) + length_or_zero(options[i + 1]))
		if have_examples {
			description_width = max(description_width, int(strlen(options[i + 2])))
		}
	}
	for i := 0; i < int(count); i += items {
		print_help_option(
			options[i],
			options[i + 1],
			options[i + 2],
			option_width,
			options[i + 3] if have_examples else nil,
			description_width,
		)
	}
}

@(export)
rz_cb_default_printf :: proc "c" (user: rawptr, format: cstring, #c_vararg args: ..any) -> c.int {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	return vprintf(format, va_list_argument(&arguments))
}
