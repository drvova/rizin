// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// State and size of the terminal.
package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	cfmakeraw :: proc(attributes: ^posix.termios) ---
	ioctl :: proc(file: posix.FD, request: c.ulong, #c_vararg args: ..any) -> c.int ---
}

@(private = "file")
SIGWINCH :: 28

@(private = "file")
TIOCGWINSZ :: 0x5413

// The size if there is no terminal.
@(private = "file")
DEFAULT_COLUMNS :: 80
@(private = "file")
DEFAULT_ROWS :: 23

// Mirrors struct winsize.
@(private = "file")
Window_Size :: struct {
	rows, columns:  u16,
	width, height: u16,
}

// Set by a signal handler.
@(private = "file")
window_resized: c.int

@(private = "file")
handle_resize :: proc "c" (signal: c.int) {
	intrinsics.volatile_store(&window_resized, 1)
}

// Whether there is a change of the size that report_resize() has not reported yet.
is_resized :: proc "contextless" () -> bool {
	return intrinsics.volatile_load(&window_resized) != 0
}

// Call the callback for a new size if the terminal was resized.
report_resize :: proc "contextless" (cons: ^Cons) {
	if !is_resized() {
		return
	}
	intrinsics.volatile_store(&window_resized, 0)
	if cons.event_resize != nil {
		cons.event_resize(cons.event_data)
	}
}

// The flags of a terminal which neither prints nor interprets the input.
@(private = "file")
RAW_LOCAL_FLAGS :: posix.CLocal_Flags{.ECHO, .ECHONL, .ICANON, .ISIG, .IEXTEN}

init_terminal :: proc "contextless" (cons: ^Cons) {
	posix.tcgetattr(posix.STDIN_FILENO, &cons.term_buf)
	raw := &cons.term_raw
	raw^ = cons.term_buf
	raw.c_iflag -= {.BRKINT, .PARMRK, .ISTRIP, .INLCR, .IGNCR, .ICRNL, .IXON}
	raw.c_lflag -= RAW_LOCAL_FLAGS
	raw.c_cflag -= {.PARENB}
	// CS8 has all bits of the mask.
	raw.c_cflag += posix.CSIZE
	raw.c_cc[.VMIN] = 1
	util.rz_sys_signal(SIGWINCH, handle_resize)
}

// Switch between raw and normal input. The normal state is the one which the
// terminal had when the console was created.
@(export)
rz_cons_set_raw :: proc "c" (cons: ^Cons, is_raw: c.bool) {
	if cons.oldraw == c.int(is_raw) {
		return
	}
	if is_raw {
		cons.term_raw.c_lflag -= RAW_LOCAL_FLAGS
		posix.tcsetattr(posix.STDIN_FILENO, .TCSANOW, &cons.term_raw)
	} else {
		posix.tcsetattr(posix.STDIN_FILENO, .TCSANOW, &cons.term_buf)
	}
	libc.fflush(libc.stdout)
	cons.oldraw = c.int(is_raw)
}

// Ask the terminal for the row of the cursor, starting with 1. Returns 0 if it
// is unknown.
@(export)
rz_cons_get_cur_line :: proc "c" () -> c.int {
	libc.fflush(libc.stdout)
	saved: posix.termios
	if !posix.isatty(posix.STDIN_FILENO) || posix.tcgetattr(posix.STDIN_FILENO, &saved) != .OK {
		return 0
	}
	raw := saved
	cfmakeraw(&raw)
	posix.tcsetattr(posix.STDIN_FILENO, .TCSANOW, &raw)

	// The answer is ESC [ row ; column R.
	answer: [32]u8
	length := 0
	query := string(GET_CURSOR_POSITION)
	if posix.write(posix.STDOUT_FILENO, raw_data(query), len(query)) != -1 {
		for length < len(answer) - 1 && posix.read(posix.STDIN_FILENO, raw_data(answer[length:]), 1) == 1 {
			character := answer[length]
			length += 1
			expected: bool
			switch length {
			case 1:
				expected = character == '\x1b'
			case 2:
				expected = character == '['
			case:
				expected = (character >= '0' && character <= '9') || character == ';'
			}
			if !expected {
				break
			}
		}
	}
	answer[length] = 0
	posix.tcsetattr(posix.STDIN_FILENO, .TCSANOW, &saved)
	row: c.int
	return row if libc.sscanf(cstring(raw_data(answer[:])), "\x1b[%d;", &row) == 1 else 0
}

@(private = "file")
query_size :: proc "contextless" (file: posix.FD, size: ^Window_Size) -> bool {
	return ioctl(file, TIOCGWINSZ, size) == 0
}

@(export)
rz_cons_isatty :: proc "c" () -> c.bool {
	size: Window_Size
	if !posix.isatty(posix.STDOUT_FILENO) || !query_size(posix.STDOUT_FILENO, &size) {
		return false
	}
	if size.columns == 0 || size.rows == 0 {
		return false
	}
	name := posix.ttyname(posix.STDOUT_FILENO)
	status: posix.stat_t
	return name != nil && posix.stat(name, &status) == .OK && posix.S_ISCHR(status.st_mode)
}

// Update cons.rows and cons.columns from the terminal and the settings. Returns
// the number of columns, and the rows if the pointer is not nil.
@(export)
rz_cons_get_size :: proc "c" (cons: ^Cons, rows: ^c.int) -> c.int {
	size := Window_Size {
		rows    = DEFAULT_ROWS,
		columns = DEFAULT_COLUMNS,
	}
	if terminal: Window_Size;
	   posix.isatty(posix.STDIN_FILENO) && query_size(posix.STDIN_FILENO, &terminal) {
		if terminal.columns == 0 || terminal.rows == 0 {
			name := posix.ttyname(posix.STDOUT_FILENO) if posix.isatty(posix.STDOUT_FILENO) else nil
			file := posix.open(name if name != nil else "/dev/tty", {})
			if file != -1 {
				if !query_size(file, &terminal) || terminal.columns == 0 || terminal.rows == 0 {
					terminal = size
				}
				posix.close(file)
			}
		}
		size = terminal
	}
	cons.columns = cons.force_columns if cons.force_columns != 0 else c.int(size.columns)
	cons.rows = cons.force_rows if cons.force_rows != 0 else c.int(size.rows)
	cons.columns += cons.fix_columns
	cons.rows += cons.fix_rows
	if rows != nil {
		rows^ = cons.rows
	}
	cons.rows = max(0, cons.rows)
	return max(0, cons.columns)
}

@(export)
rz_cons_show_cursor :: proc "c" (cons: ^Cons, show: c.int) {
	sequence := string("\x1b[?25h" if show != 0 else "\x1b[?25l")
	write_checked(posix.STDOUT_FILENO, transmute([]u8)sequence)
}

@(private = "file")
write_stderr :: proc "contextless" (sequence: string) -> bool {
	return posix.write(posix.STDERR_FILENO, raw_data(sequence), len(sequence)) == len(sequence)
}

// Returns the last state.
@(export)
rz_cons_enable_mouse :: proc "c" (cons: ^Cons, enable: c.bool) -> c.bool {
	enabled := cons.mouse != 0
	if enabled == bool(enable) {
		return enabled
	}
	if !write_stderr("\x1b[?1000;1006;1015h" if enable else "\x1b[?1000;1006;1015l") {
		return false
	}
	cons.mouse = c.int(enable)
	return enabled
}

// Use the alternate screen, which has no scrollback.
@(export)
rz_cons_set_cup :: proc "c" (cons: ^Cons, enable: c.bool) -> c.bool {
	if !write_stderr("\x1b[?1049h\x1b7\x1b[?47h" if enable else "\x1b[?1049l\x1b[?47l\x1b8") {
		return false
	}
	libc.fflush(libc.stdout)
	return true
}

@(export)
rz_cons_zero :: proc "c" (cons: ^Cons) {
	if cons.line != nil {
		cons.line.zerosep = true
	}
	write_checked(posix.STDOUT_FILENO, {0})
}

// Reset the terminal and clear its scrollback.
@(export)
rz_cons_clear_buffer :: proc "c" (cons: ^Cons) {
	if cons.vtmode != .Disable {
		sequence := string("\x1b" + "c\x1b[3J")
		write_checked(posix.STDOUT_FILENO, transmute([]u8)sequence)
	}
}
