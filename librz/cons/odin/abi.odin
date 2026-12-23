// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 Ehab-24 <ehabs1775@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_cons, exported through the C ABI declared in
// librz/include/rz_cons.h. See doc/odin.md for the porting rules.
package rz_cons

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rz_cons was only ported for Linux")
}

// test_cons_layout in test_cons.c checks the C side of the layouts below.

GREP_WORDS :: 10
GREP_WORD_SIZE :: 64
GREP_TOKENS :: 64

// Mirrors RzConsGrep.
Grep :: struct {
	strings:        [GREP_WORDS][GREP_WORD_SIZE]u8,
	nstrings:       c.int,
	str:            cstring,
	counter:        c.int,
	charCounter:    c.bool,
	less:           c.int,
	hud:            c.bool,
	human:          c.bool,
	json:           c.int,
	json_path:      cstring,
	range_line:     c.int,
	line:           c.int,
	sort:           c.int,
	sort_row:       c.int,
	sort_invert:    c.bool,
	// First and last line.
	f_line:         c.int,
	l_line:         c.int,
	tokens:         [GREP_TOKENS]c.int,
	tokens_used:    c.int,
	amp:            c.int,
	zoom:           c.int,
	// If set, the zoom is not proportional.
	zoomy:          c.int,
	neg:            c.int,
	begin:          c.int,
	end:            c.int,
	icase:          c.int,
	sorted_column:  c.int,
	// The elements are strings.
	sorted_lines:   ^util.List,
	unsorted_lines: ^util.List,
}

ALPHA_RESET :: 0x00
ALPHA_FG :: 0x01
ALPHA_BG :: 0x02
ALPHA_FGBG :: 0x03

ATTR_BOLD :: 1 << 1
ATTR_DIM :: 1 << 2
ATTR_ITALIC :: 1 << 3
ATTR_UNDERLINE :: 1 << 4
ATTR_BLINK :: 1 << 5

// Mirrors RzColor.
Color :: struct {
	// Bits of ATTR_*
	attr:       u8,
	// One of ALPHA_*
	a:          u8,
	r, g, b:    u8,
	// The background, only used if a has both bits of ALPHA_FGBG.
	r2, g2, b2: u8,
	// Index into the table of 16 colors.
	id16:       i8,
}

// Mirrors RzConsPalette.
Palette :: struct {
	b0x00:              Color,
	b0xlo:              Color,
	b0x7f:              Color,
	b0xhi:              Color,
	b0xff:              Color,
	args:               Color,
	bin:                Color,
	btext:              Color,
	call:               Color,
	cjmp:               Color,
	cmp:                Color,
	comment:            Color,
	usercomment:        Color,
	creg:               Color,
	flag:               Color,
	fline:              Color,
	floc:               Color,
	flow:               Color,
	flow2:              Color,
	fname:              Color,
	help:               Color,
	input:              Color,
	invalid:            Color,
	jmp:                Color,
	label:              Color,
	math:               Color,
	mov:                Color,
	nop:                Color,
	num:                Color,
	offset:             Color,
	other:              Color,
	pop:                Color,
	prompt:             Color,
	push:               Color,
	crypto:             Color,
	reg:                Color,
	reset:              Color,
	ret:                Color,
	swi:                Color,
	trap:               Color,
	ucall:              Color,
	ujmp:               Color,
	ai_read:            Color,
	ai_write:           Color,
	ai_exec:            Color,
	ai_seq:             Color,
	ai_ascii:           Color,
	gui_cflow:          Color,
	gui_dataoffset:     Color,
	gui_background:     Color,
	gui_alt_background: Color,
	gui_border:         Color,
	wordhl:             Color,
	linehl:             Color,
	func_var:           Color,
	func_var_type:      Color,
	func_var_addr:      Color,
	widget_bg:          Color,
	widget_sel:         Color,
	meta:               Color,
	// Graph colors
	graph_box:     Color,
	graph_box2:    Color,
	graph_box3:    Color,
	graph_box4:    Color,
	graph_true:    Color,
	graph_false:   Color,
	graph_ujump:   Color,
	graph_traced:  Color,
	graph_current: Color,
	// Diff colors
	diff_match:        Color,
	diff_unmatch:      Color,
	diff_unknown:      Color,
	diff_new:          Color,
	gui_match_partial: Color,
	gui_match_perfect: Color,
}

// Mirrors RzConsPrintablePalette. The strings are escape sequences, owned by
// the palette.
Printable_Palette :: struct {
	b0x00:              cstring,
	b0xlo:              cstring,
	b0x7f:              cstring,
	b0xhi:              cstring,
	b0xff:              cstring,
	args:               cstring,
	bin:                cstring,
	btext:              cstring,
	call:               cstring,
	cjmp:               cstring,
	cmp:                cstring,
	comment:            cstring,
	usercomment:        cstring,
	creg:               cstring,
	flag:               cstring,
	fline:              cstring,
	floc:               cstring,
	flow:               cstring,
	flow2:              cstring,
	fname:              cstring,
	help:               cstring,
	input:              cstring,
	invalid:            cstring,
	jmp:                cstring,
	label:              cstring,
	math:               cstring,
	mov:                cstring,
	nop:                cstring,
	num:                cstring,
	offset:             cstring,
	other:              cstring,
	pop:                cstring,
	prompt:             cstring,
	push:               cstring,
	crypto:             cstring,
	reg:                cstring,
	reset:              cstring,
	ret:                cstring,
	swi:                cstring,
	trap:               cstring,
	ucall:              cstring,
	ujmp:               cstring,
	ai_read:            cstring,
	ai_write:           cstring,
	ai_exec:            cstring,
	ai_seq:             cstring,
	ai_ascii:           cstring,
	ai_unmap:           cstring,
	gui_cflow:          cstring,
	gui_dataoffset:     cstring,
	gui_background:     cstring,
	gui_alt_background: cstring,
	gui_border:         cstring,
	wordhl:             cstring,
	linehl:             cstring,
	func_var:           cstring,
	func_var_type:      cstring,
	func_var_addr:      cstring,
	widget_bg:          cstring,
	widget_sel:         cstring,
	meta:               cstring,
	// graph colors
	graph_box:         cstring,
	graph_box2:        cstring,
	graph_box3:        cstring,
	graph_box4:        cstring,
	diff_match:        cstring,
	diff_unmatch:      cstring,
	diff_unknown:      cstring,
	diff_new:          cstring,
	gui_match_perfect: cstring,
	gui_match_partial: cstring,
	graph_true:        cstring,
	graph_false:       cstring,
	graph_ujump:       cstring,
	graph_traced:      cstring,
	graph_current:     cstring,
	// Escape sequences of rz_cons_rainbow_get().
	rainbow:    [^]cstring,
	rainbow_sz: c.int,
}

// Mirrors RzConsCanvas.
Canvas :: struct {
	w, h:      c.int,
	x, y:      c.int,
	// One buffer for each line, with its used and allocated size.
	b:         [^][^]u8,
	blen:      [^]c.int,
	bsize:     [^]c.int,
	// The current attribute, inserted by each write.
	attr:      cstring,
	// Location to attribute.
	attrs:     ^util.HtUP,
	constpool: util.String_Const_Pool,
	// The scroll position.
	sx, sy:    c.int,
	color:     c.int,
	// 0 is diagonal, 1 is square.
	linemode:  c.int,
	cons:      ^Cons,
}

// Mirrors RzCanvasLineStyle.
Canvas_Line_Style :: struct {
	color:     c.int,
	symbol:    c.int,
	// One of DOT_STYLE_*
	dot_style: c.int,
}

LINE_NONE :: 0
LINE_TRUE :: 1
LINE_FALSE :: 2
LINE_UNCJMP :: 3
LINE_NOSYM_VERT :: 4
LINE_NOSYM_HORIZ :: 5

DOT_STYLE_NORMAL :: 0
DOT_STYLE_CONDITIONAL :: 1
DOT_STYLE_BACKEDGE :: 2

Get_Size :: proc "c" (cons: rawptr, rows: ^c.int) -> c.int
Get_Cursor :: proc "c" (cons: rawptr, rows: ^c.int) -> c.int
Is_Breaked :: proc "c" (cons: rawptr) -> c.bool
Flush_Callback :: proc "c" (cons: rawptr)
Grep_Callback :: proc "c" (cons: rawptr, grep: cstring)

// Mirrors RzConsBind.
Bind :: struct {
	get_size:   Get_Size,
	get_cursor: Get_Cursor,
	cb_printf:  util.Printf_Callback,
	is_breaked: Is_Breaked,
	cb_flush:   Flush_Callback,
	cb_grep:    Grep_Callback,
}

Event_Callback :: proc "c" (user: rawptr)
Editor_Callback :: proc "c" (core: rawptr, file, str: cstring) -> cstring
Click_Callback :: proc "c" (core: rawptr, x, y: c.int) -> c.int
Task_Callback :: proc "c" (core, task, user: rawptr)
Function_Key_Callback :: proc "c" (core: rawptr, key: c.int)
Gets_Callback :: proc "c" (buffer: [^]u8, length: c.int, user: rawptr) -> c.int
Offset_Color_Callback :: proc "c" (cons: ^Cons, output: [^]u8, size: c.size_t, address: u64) -> cstring

// Mirrors RzConsColorMode.
Color_Mode :: enum c.int {
	Disabled  = 0,
	Mode_16   = 1,
	Mode_256  = 2,
	Mode_True = 3,
}

// Mirrors RzVirtTermMode.
Terminal_Mode :: enum c.uint {
	Disable     = 0,
	Output_Only = 1,
	Complete    = 2,
}

// Mirrors MouseEvent.
Mouse_Event :: enum c.uint {
	None          = 0,
	Default       = 1,
	Left_Press    = 2,
	Left_Release  = 3,
	Wheel_Press   = 4,
	Wheel_Release = 5,
	Right_Press   = 6,
	Right_Release = 7,
	Wheel_Up      = 8,
	Wheel_Down    = 9,
}

// Mirrors RzConsInputContext.
Input_Context :: struct {
	readbuffer_length: c.size_t,
	readbuffer:        [^]u8,
	bufactive:         c.bool,
}

// Mirrors RzConsContext.
Context :: struct {
	grep:                    Grep,
	cons_stack:              ^util.Pointer_Stack,
	// The output, which is followed by a NUL if there is any.
	buffer:                  [^]u8,
	buffer_len:              c.size_t,
	buffer_sz:               c.size_t,
	intr:                    ^util.Interrupt,
	cmd_depth:               c.int,
	log_callback:            util.Log_Callback,
	lastOutput:              [^]u8,
	lastLength:              c.int,
	lastEnabled:             c.bool,
	is_interactive:          c.bool,
	last_interactive_option: c.bool,
	pageable:                c.bool,
	noflush:                 c.bool,
	// Holds any int, usually a Color_Mode.
	color_mode:              c.int,
	cpal:                    Palette,
	pal:                     Printable_Palette,
	// The position after the first rowcol_calc_start bytes of the buffer.
	row:                     c.int,
	col:                     c.int,
	rowcol_calc_start:       c.int,
}

// Mirrors RzCons. The first member is called context in C, which is a keyword of
// Odin.
Cons :: struct {
	current:                  ^Context,
	default_context:          Context,
	input:                    ^Input_Context,
	is_html:                  c.bool,
	was_html:                 c.bool,
	lines:                    c.int,
	rows:                     c.int,
	// Write everything to stderr as well.
	echo:                     c.int,
	columns:                  c.int,
	force_rows:               c.int,
	force_columns:            c.int,
	fix_rows:                 c.int,
	fix_columns:              c.int,
	break_lines:              c.bool,
	show_autocomplete_widget: c.bool,
	fdin:                     ^libc.FILE,
	fdout:                    c.int,
	teefile:                  cstring,
	user_fgets:               Gets_Callback,
	user_fgets_user:          rawptr,
	event_resize:             Event_Callback,
	event_data:               rawptr,
	mouse_event:              Mouse_Event,
	cb_editor:                Editor_Callback,
	cb_click:                 Click_Callback,
	cb_task_oneshot:          Task_Callback,
	cb_fkey:                  Function_Key_Callback,
	user:                     rawptr,
	// -1 before the first change, otherwise whether the terminal is raw.
	oldraw:                   c.int,
	term_raw:                 posix.termios,
	term_buf:                 posix.termios,
	num:                      ^util.Num,
	pager:                    cstring,
	blankline:                c.int,
	highlight:                cstring,
	enable_highlight:         c.bool,
	// If set, all output is dropped.
	null:                     c.int,
	mouse:                    c.int,
	is_wine:                  c.int,
	line:                     ^Line,
	vline:                    [^]cstring,
	newline:                  c.bool,
	vtmode:                   Terminal_Mode,
	flush:                    c.bool,
	use_utf8:                 c.bool,
	use_utf8_curvy:           c.bool,
	dotted_lines:             c.bool,
	linesleep:                c.int,
	pagesize:                 c.int,
	break_word:               cstring,
	break_word_len:           c.int,
	grep_color:               c.bool,
	grep_highlight:           c.bool,
	grep_icase:               c.int,
	filter:                   c.bool,
	rgbstr:                   Offset_Color_Callback,
	click_set:                c.bool,
	click_x:                  c.int,
	click_y:                  c.int,
	show_vals:                c.bool,
	echobuf:                  ^util.String_Buffer,
	intr:                     ^util.Interrupt,
}

// Values of Cons.grep_icase.
SEARCH_CASE_SENSITIVE :: 0
SEARCH_CASE_INSENSITIVE :: 1
SEARCH_CASE_SMART :: 2

// Mirrors RzHistogramOptions.
Histogram_Options :: struct {
	unicode:         c.bool,
	// Use thin lines instead of block lines.
	thinline:        c.bool,
	ruler:           c.bool,
	legend:          c.bool,
	offset:          c.bool,
	cursor:          c.bool,
	color:           c.bool,
	// Show the top minimap, unless the data fits. Only for the visual mode.
	minimap:         c.bool,
	// Width in columns of the screen, 0 is the default of 78.
	cols:            u32,
	offpos:          u64,
	curpos:          u64,
	// Bytes per data point, 0 disables the ruler with the offsets.
	blocksize:       u64,
	// Range of the ruler and the thresholds, a maximum of 0 is 0..255.
	value_min:       c.int,
	value_max:       c.int,
	// Decimal digits of the ruler.
	value_precision: c.int,
	// Factor for the labels of the ruler, 0 is 1.
	value_scale:     f64,
	// Suffix of the labels, or nil.
	value_unit:      cstring,
	// If set, these data are shown instead of the bytes.
	data_f:          [^]f64,
	pal:             ^Printable_Palette,
}

// Mirrors RzBarOptions.
Bar_Options :: struct {
	unicode:  c.bool,
	// Use thin lines instead of block lines.
	thinline: c.bool,
	legend:   c.bool,
	offset:   c.bool,
	offpos:   u64,
	cursor:   c.bool,
	curpos:   u64,
	color:    c.bool,
}

// Mirrors RzHistogramInteractive.
Histogram_Interactive :: struct {
	can:              ^Canvas,
	barnumber:        c.int,
	size:             c.int,
	// Bytes per data point.
	blocksize:        u64,
	zoom:             c.int,
	movspeed:         c.int,
	x, y:             c.int,
	w, h:             c.int,
	// Up to 32 bytes at the cursor, or nil for no preview.
	cursor_bytes:     [^]u8,
	cursor_bytes_len: u32,
	opts:             ^Histogram_Options,
}

LINE_BUFFER_SIZE :: 4096
LINE_HISTORY_SIZE :: 256
LINE_UNDO_SIZE :: 512

SELECTION_MAX_HEIGHT :: 15
SELECTION_MAX_WIDTH :: 30
SELECTION_DIRECTION_UP :: false
SELECTION_DIRECTION_DOWN :: true

// Mirrors RzSelWidget.
Selection_Widget :: struct {
	options:         [^]cstring,
	options_len:     c.int,
	selection:       c.int,
	w, h:            c.int,
	scroll:          c.int,
	complete_common: c.bool,
	direction:       c.bool,
}

// Mirrors RzLineHistory.
Line_History :: struct {
	data:           [^]cstring,
	match:          cstring,
	size:           c.int,
	index:          c.int,
	top:            c.int,
	autosave:       c.int,
	do_setup_match: c.bool,
}

// Mirrors RzLineBuffer.
Line_Buffer :: struct {
	data:   [LINE_BUFFER_SIZE]u8,
	index:  c.int,
	length: c.int,
}

// Mirrors RzLineHud.
Line_Hud :: struct {
	current_entry_n: c.int,
	top_entry_n:     c.int,
	activate:        i8,
	vi:              c.int,
}

// Mirrors RzLinePromptType.
Line_Prompt_Type :: enum c.uint {
	Default = 0,
	Offset  = 1,
	File    = 2,
}

Line_Completion_Callback :: proc "c" (
	completion: ^Line_Completion,
	buffer: ^Line_Buffer,
	prompt_type: Line_Prompt_Type,
	user: rawptr,
) -> c.int

// Mirrors RzLineCompletion.
Line_Completion :: struct {
	opt:        c.bool,
	args_limit: c.size_t,
	quit:       c.bool,
	// The elements are strings.
	args:       util.Pointer_Vector,
	run:        Line_Completion_Callback,
	run_user:   rawptr,
}

// Mirrors RzLineNSCompletionResult.
Line_Ns_Completion_Result :: struct {
	// The elements are strings.
	options:    util.Pointer_Vector,
	// Finds options which were added before.
	options_ht: ^util.HtPP,
	// The bytes of the input which an option replaces.
	start, end: c.size_t,
	// Inserted after the only option.
	end_string: cstring,
}

Line_Ns_Completion_Callback :: proc "c" (
	buffer: ^Line_Buffer,
	prompt_type: Line_Prompt_Type,
	user: rawptr,
) -> ^Line_Ns_Completion_Result

// Mirrors RzLineNSCompletion.
Line_Ns_Completion :: struct {
	run:      Line_Ns_Completion_Callback,
	run_user: rawptr,
}

Line_Editor_Callback :: proc "c" (core: rawptr, str: cstring) -> cstring
Line_History_Callback :: proc "c" (line: ^Line) -> c.int
Line_Read_Callback :: proc "c" (user: rawptr, line: cstring) -> c.int

// Values of Line.vi_mode, mirrors RViMode.
INSERT_MODE :: 'i'
CONTROL_MODE :: 'c'

// Mirrors RzLine.
Line :: struct {
	cons:                ^Cons,
	completion:          Line_Completion,
	ns_completion:       Line_Ns_Completion,
	buffer:              Line_Buffer,
	history:             Line_History,
	// The elements are the undo entries of dietline.
	undo_vec:            ^util.Vector,
	sel_widget:          ^Selection_Widget,
	cb_history_up:       Line_History_Callback,
	cb_history_down:     Line_History_Callback,
	cb_editor:           Line_Editor_Callback,
	cb_fkey:             Function_Key_Callback,
	gcomp:               c.int,
	gcomp_idx:           c.int,
	echo:                c.int,
	has_echo:            c.int,
	prompt:              cstring,
	// The elements are strings.
	kill_ring:           ^util.List,
	kill_ring_ptr:       c.int,
	yank_flag:           c.bool,
	undo_cursor:         c.int,
	undo_continue:       c.bool,
	clipboard:           cstring,
	disable:             c.int,
	user:                rawptr,
	hist_up:             proc "c" (user: rawptr) -> c.int,
	hist_down:           proc "c" (user: rawptr) -> c.int,
	contents:            cstring,
	zerosep:             c.bool,
	enable_vi_mode:      c.bool,
	vi_mode:             c.int,
	prompt_mode:         c.bool,
	prompt_type:         Line_Prompt_Type,
	offset_hist_index:   c.int,
	file_hist_index:     c.int,
	hud:                 ^Line_Hud,
	// The elements are strings.
	sdbshell_hist:       ^util.List,
	sdbshell_hist_iter:  ^util.List_Node,
	vtmode:              Terminal_Mode,
}

// Mirrors RzEmacsModeModifyOp in librz/cons/i/private.h.
Emacs_Modify_Operation :: enum c.uint {
	Capitalize,
	To_Lower,
	To_Upper,
}

// Mirrors RzEmacsModeModifyOpts in librz/cons/i/private.h.
Emacs_Modify_Options :: struct {
	op:                  Emacs_Modify_Operation,
	// Move the cursor to the end of the last word.
	move_cursor:         c.bool,
	// Modify word_count words instead of one.
	word_count_provided: c.bool,
	word_count:          c.size_t,
}

// The offsets for 64-bit systems.
when size_of(rawptr) == 8 {
	#assert(offset_of(Grep, str) == 648)
	#assert(offset_of(Grep, json_path) == 680)
	#assert(offset_of(Grep, tokens) == 716)
	#assert(offset_of(Grep, sorted_lines) == 1008)
	#assert(size_of(Grep) == 1024)
	#assert(size_of(Color) == 9)
	#assert(size_of(Palette) == 675)
	#assert(offset_of(Printable_Palette, rainbow) == 608)
	#assert(size_of(Printable_Palette) == 624)
	#assert(offset_of(Canvas, b) == 16)
	#assert(offset_of(Canvas, attrs) == 48)
	#assert(offset_of(Canvas, cons) == 80)
	#assert(size_of(Canvas) == 88)
	#assert(size_of(Canvas_Line_Style) == 12)
	#assert(size_of(Bind) == 48)
	#assert(size_of(Input_Context) == 24)
	#assert(offset_of(Context, cons_stack) == 1024)
	#assert(offset_of(Context, buffer) == 1032)
	#assert(offset_of(Context, intr) == 1056)
	#assert(offset_of(Context, log_callback) == 1072)
	#assert(offset_of(Context, lastEnabled) == 1092)
	#assert(offset_of(Context, color_mode) == 1100)
	#assert(offset_of(Context, cpal) == 1104)
	#assert(offset_of(Context, pal) == 1784)
	#assert(offset_of(Context, rowcol_calc_start) == 2416)
	#assert(size_of(Context) == 2424)
	#assert(offset_of(Cons, default_context) == 8)
	#assert(offset_of(Cons, input) == 2432)
	#assert(offset_of(Cons, lines) == 2444)
	#assert(offset_of(Cons, fdin) == 2480)
	#assert(offset_of(Cons, teefile) == 2496)
	#assert(offset_of(Cons, mouse_event) == 2536)
	#assert(offset_of(Cons, user) == 2576)
	#assert(offset_of(Cons, oldraw) == 2584)
	#assert(offset_of(Cons, term_raw) == 2588)
	#assert(offset_of(Cons, term_buf) == 2648)
	#assert(offset_of(Cons, num) == 2712)
	#assert(offset_of(Cons, null) == 2748)
	#assert(offset_of(Cons, line) == 2760)
	#assert(offset_of(Cons, vtmode) == 2780)
	#assert(offset_of(Cons, break_word) == 2800)
	#assert(offset_of(Cons, rgbstr) == 2824)
	#assert(offset_of(Cons, click_x) == 2836)
	#assert(offset_of(Cons, intr) == 2856)
	#assert(size_of(Cons) == 2864)
	#assert(offset_of(Histogram_Options, cols) == 8)
	#assert(offset_of(Histogram_Options, value_scale) == 56)
	#assert(offset_of(Histogram_Options, pal) == 80)
	#assert(size_of(Histogram_Options) == 88)
	#assert(offset_of(Bar_Options, curpos) == 24)
	#assert(size_of(Bar_Options) == 40)
	#assert(offset_of(Histogram_Interactive, blocksize) == 16)
	#assert(offset_of(Histogram_Interactive, cursor_bytes) == 48)
	#assert(offset_of(Histogram_Interactive, opts) == 64)
	#assert(size_of(Histogram_Interactive) == 72)
	#assert(size_of(Selection_Widget) == 32)
	#assert(offset_of(Line_History, top) == 24)
	#assert(size_of(Line_History) == 40)
	#assert(size_of(Line_Buffer) == 4104)
	#assert(size_of(Line_Hud) == 16)
	#assert(offset_of(Line_Completion, args) == 24)
	#assert(size_of(Line_Completion) == 96)
	#assert(offset_of(Line_Ns_Completion_Result, start) == 64)
	#assert(size_of(Line_Ns_Completion_Result) == 88)
	#assert(size_of(Line_Ns_Completion) == 16)
	#assert(offset_of(Line, ns_completion) == 104)
	#assert(offset_of(Line, buffer) == 120)
	#assert(offset_of(Line, history) == 4224)
	#assert(offset_of(Line, undo_vec) == 4264)
	#assert(offset_of(Line, prompt) == 4328)
	#assert(offset_of(Line, kill_ring_ptr) == 4344)
	#assert(offset_of(Line, clipboard) == 4360)
	#assert(offset_of(Line, contents) == 4400)
	#assert(offset_of(Line, vi_mode) == 4412)
	#assert(offset_of(Line, hud) == 4432)
	#assert(offset_of(Line, vtmode) == 4456)
	#assert(size_of(Line) == 4464)
	#assert(size_of(Emacs_Modify_Options) == 16)
}

KEY_F1 :: 0xf1
KEY_F2 :: 0xf2
KEY_F3 :: 0xf3
KEY_F4 :: 0xf4
KEY_F5 :: 0xf5
KEY_F6 :: 0xf6
KEY_F7 :: 0xf7
KEY_F8 :: 0xf8
KEY_F9 :: 0xf9
KEY_F10 :: 0xfa
KEY_F11 :: 0xfb
KEY_F12 :: 0xfc
KEY_ESC :: 0x1b

CLEAR_LINE :: "\x1b[2K\r"
CLEAR_SCREEN :: "\x1b[2J\r"
CLEAR_FROM_CURSOR_TO_END :: "\x1b[0J\r"
CURSOR_SAVE :: "\x1b[s"
CURSOR_RESTORE :: "\x1b[u"
GET_CURSOR_POSITION :: "\x1b[6n"
CURSOR_UP :: "\x1b[A"
CURSOR_DOWN :: "\x1b[B"
CURSOR_RIGHT :: "\x1b[C"
CURSOR_LEFT :: "\x1b[D"

// The macros Color_* of rz_cons.h are named ANSI_* here, with BG_ for the
// background and BRIGHT_ for the second set. The values RzColor_* are COLOR_*.
ANSI_BLINK :: "\x1b[5m"
ANSI_INVERT :: "\x1b[7m"
ANSI_INVERT_RESET :: "\x1b[27m"
ANSI_RESET_TERMINAL :: "\x1b" + "c\x1b(K\x1b[0m\x1b[J\x1b[?25h"
ANSI_RESET :: "\x1b[0m"
// Reset everything except the background.
ANSI_RESET_NOBG :: "\x1b[27;22;24;25;28;39m"
ANSI_RESET_BG :: "\x1b[49m"
ANSI_RESET_ALL :: "\x1b[0m\x1b[49m"
ANSI_BLACK :: "\x1b[30m"
ANSI_BG_BLACK :: "\x1b[40m"
ANSI_RED :: "\x1b[31m"
ANSI_BG_RED :: "\x1b[41m"
ANSI_WHITE :: "\x1b[37m"
ANSI_BG_WHITE :: "\x1b[47m"
ANSI_GREEN :: "\x1b[32m"
ANSI_BG_GREEN :: "\x1b[42m"
ANSI_MAGENTA :: "\x1b[35m"
ANSI_BG_MAGENTA :: "\x1b[45m"
ANSI_YELLOW :: "\x1b[33m"
ANSI_BG_YELLOW :: "\x1b[43m"
ANSI_CYAN :: "\x1b[36m"
ANSI_BG_CYAN :: "\x1b[46m"
ANSI_BLUE :: "\x1b[34m"
ANSI_BG_BLUE :: "\x1b[44m"
ANSI_GRAY :: "\x1b[90m"
ANSI_BG_GRAY :: "\x1b[100m"
ANSI_BRIGHT_BLACK :: ANSI_GRAY
ANSI_BG_BRIGHT_BLACK :: ANSI_BG_GRAY
ANSI_BRIGHT_RED :: "\x1b[91m"
ANSI_BG_BRIGHT_RED :: "\x1b[101m"
ANSI_BRIGHT_WHITE :: "\x1b[97m"
ANSI_BG_BRIGHT_WHITE :: "\x1b[107m"
ANSI_BRIGHT_GREEN :: "\x1b[92m"
ANSI_BG_BRIGHT_GREEN :: "\x1b[102m"
ANSI_BRIGHT_MAGENTA :: "\x1b[95m"
ANSI_BG_BRIGHT_MAGENTA :: "\x1b[105m"
ANSI_BRIGHT_YELLOW :: "\x1b[93m"
ANSI_BG_BRIGHT_YELLOW :: "\x1b[103m"
ANSI_BRIGHT_CYAN :: "\x1b[96m"
ANSI_BG_BRIGHT_CYAN :: "\x1b[106m"
ANSI_BRIGHT_BLUE :: "\x1b[94m"
ANSI_BG_BRIGHT_BLUE :: "\x1b[104m"

COLOR_NULL :: Color{id16 = -1}
COLOR_BLACK :: Color{a = ALPHA_FG, r = 12, g = 12, b = 12, id16 = 0}
COLOR_BG_BLACK :: Color{a = ALPHA_BG, r = 12, g = 12, b = 12, id16 = 0}
COLOR_RED :: Color{a = ALPHA_FG, r = 197, g = 15, b = 31, id16 = 1}
COLOR_BG_RED :: Color{a = ALPHA_BG, r = 197, g = 15, b = 31, id16 = 1}
COLOR_WHITE :: Color{a = ALPHA_FG, r = 204, g = 204, b = 204, id16 = 7}
COLOR_BG_WHITE :: Color{a = ALPHA_BG, r = 204, g = 204, b = 204, id16 = 7}
COLOR_GREEN :: Color{a = ALPHA_FG, r = 19, g = 161, b = 14, id16 = 2}
COLOR_BG_GREEN :: Color{a = ALPHA_BG, r = 19, g = 161, b = 14, id16 = 2}
COLOR_MAGENTA :: Color{a = ALPHA_FG, r = 136, g = 23, b = 152, id16 = 5}
COLOR_BG_MAGENTA :: Color{a = ALPHA_BG, r = 136, g = 23, b = 152, id16 = 5}
COLOR_YELLOW :: Color{a = ALPHA_FG, r = 193, g = 156, b = 0, id16 = 3}
COLOR_BG_YELLOW :: Color{a = ALPHA_BG, r = 193, g = 156, b = 0, id16 = 3}
COLOR_CYAN :: Color{a = ALPHA_FG, r = 58, g = 150, b = 221, id16 = 6}
COLOR_BG_CYAN :: Color{a = ALPHA_BG, r = 58, g = 150, b = 221, id16 = 6}
COLOR_BLUE :: Color{a = ALPHA_FG, r = 0, g = 55, b = 218, id16 = 4}
COLOR_BG_BLUE :: Color{a = ALPHA_BG, r = 0, g = 55, b = 218, id16 = 4}
COLOR_BRIGHT_BLACK :: Color{a = ALPHA_FG, r = 118, g = 118, b = 118, id16 = 8}
COLOR_BG_BRIGHT_BLACK :: Color{a = ALPHA_BG, r = 118, g = 118, b = 118, id16 = 8}
COLOR_BRIGHT_RED :: Color{a = ALPHA_FG, r = 231, g = 72, b = 86, id16 = 9}
COLOR_BG_BRIGHT_RED :: Color{a = ALPHA_BG, r = 231, g = 72, b = 86, id16 = 9}
COLOR_BRIGHT_WHITE :: Color{a = ALPHA_FG, r = 242, g = 242, b = 242, id16 = 15}
COLOR_BG_BRIGHT_WHITE :: Color{a = ALPHA_BG, r = 242, g = 242, b = 242, id16 = 15}
COLOR_BRIGHT_GREEN :: Color{a = ALPHA_FG, r = 22, g = 198, b = 12, id16 = 10}
COLOR_BG_BRIGHT_GREEN :: Color{a = ALPHA_BG, r = 22, g = 198, b = 12, id16 = 10}
COLOR_BRIGHT_MAGENTA :: Color{a = ALPHA_FG, r = 180, g = 0, b = 158, id16 = 13}
COLOR_BG_BRIGHT_MAGENTA :: Color{a = ALPHA_BG, r = 180, g = 0, b = 158, id16 = 13}
COLOR_BRIGHT_YELLOW :: Color{a = ALPHA_FG, r = 249, g = 241, b = 165, id16 = 11}
COLOR_BG_BRIGHT_YELLOW :: Color{a = ALPHA_BG, r = 249, g = 241, b = 165, id16 = 11}
COLOR_BRIGHT_CYAN :: Color{a = ALPHA_FG, r = 97, g = 214, b = 214, id16 = 14}
COLOR_BG_BRIGHT_CYAN :: Color{a = ALPHA_BG, r = 97, g = 214, b = 214, id16 = 14}
COLOR_BRIGHT_BLUE :: Color{a = ALPHA_FG, r = 59, g = 120, b = 255, id16 = 12}
COLOR_BG_BRIGHT_BLUE :: Color{a = ALPHA_BG, r = 59, g = 120, b = 255, id16 = 12}
COLOR_GRAY :: COLOR_BRIGHT_BLACK
COLOR_BG_GRAY :: COLOR_BG_BRIGHT_BLACK

RUNECODE_MIN :: 0xc8
RUNECODE_LINE_VERT :: 0xc8
RUNECODE_LINE_CROSS :: 0xc9
RUNECODE_CORNER_BR :: 0xca
RUNECODE_CORNER_BL :: 0xcb
RUNECODE_ARROW_RIGHT :: 0xcc
RUNECODE_ARROW_LEFT :: 0xcd
RUNECODE_LINE_HORIZ :: 0xce
RUNECODE_CORNER_TL :: 0xcf
RUNECODE_CORNER_TR :: 0xd0
RUNECODE_LINE_UP :: 0xd1
RUNECODE_CURVE_CORNER_TL :: 0xd2
RUNECODE_CURVE_CORNER_TR :: 0xd3
RUNECODE_CURVE_CORNER_BR :: 0xd4
RUNECODE_CURVE_CORNER_BL :: 0xd5
RUNECODE_MAX :: 0xd6

RUNE_LINE_VERT :: "│"
RUNE_LINE_CROSS :: "┼"
RUNE_LINE_HORIZ :: "─"
RUNE_LINE_UP :: "↑"
RUNE_CORNER_BR :: "┘"
RUNE_CORNER_BL :: "└"
RUNE_CORNER_TL :: "┌"
RUNE_CORNER_TR :: "┐"
RUNE_ARROW_RIGHT :: "ᐳ"
RUNE_ARROW_LEFT :: "ᐸ"
RUNE_ARROW_UP :: "ᐱ"
RUNE_ARROW_DOWN :: "ᐯ"
RUNE_CURVE_CORNER_TL :: "╭"
RUNE_CURVE_CORNER_TR :: "╮"
RUNE_CURVE_CORNER_BR :: "╯"
RUNE_CURVE_CORNER_BL :: "╰"
RUNE_LONG_LINE_HORIZ :: "―"
UTF_CIRCLE :: "\u25EF"
UTF_BLOCK :: "\u2588"
UTF_BLOCK_LOWER_EIGHTH :: "\u2581"
UTF_BLOCK_LOWER_QUARTER :: "\u2582"
UTF_BLOCK_LOWER_THREE_EIGHTHS :: "\u2583"
UTF_BLOCK_LOWER_HALF :: "\u2584"
UTF_BLOCK_LOWER_FIVE_EIGHTHS :: "\u2585"
UTF_BLOCK_LOWER_THREE_QUARTERS :: "\u2586"
UTF_BLOCK_LOWER_SEVEN_EIGHTHS :: "\u2587"
RUNE_LINE_HORIZ_HEAVY :: "\u2501"
RUNE_CORNER_TL_HEAVY :: "\u250F"
RUNE_CORNER_TR_HEAVY :: "\u2513"
UTF_TRIANGLE_DOWN :: "\u25BC"
UTF_TRIANGLE_UP :: "\u25B2"
UTF8_POLICE_CARS_REVOLVING_LIGHT :: "🚨"
UTF8_WHITE_HEAVY_CHECK_MARK :: "✅"
UTF8_SEE_NO_EVIL_MONKEY :: "🙈"
UTF8_SKULL_AND_CROSSBONES :: "☠"
UTF8_KEYBOARD :: "⌨"
UTF8_LEFT_POINTING_MAGNIFYING_GLASS :: "🔍"
UTF8_DOOR :: "🚪"
UTF8_VS16 :: "\xef\xb8\x8f"

// Mirrors RZ_CONS_INVERT.
invert_sequence :: proc "contextless" (set, color: bool) -> cstring {
	if color {
		return ANSI_INVERT if set else ANSI_INVERT_RESET
	}
	return "[" if set else "]"
}
