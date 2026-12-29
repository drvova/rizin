// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Keys, mouse events and lines from the terminal.
package rz_cons

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

// Returned by rz_cons_readchar() at the end of the input.
@(private = "file")
EOF :: -1

@(private = "file")
CTRL_Z :: 0x1a

// Returned for a press of the right mouse button, and negated for its release.
@(private = "file")
RIGHT_CLICK :: 127

// Stop the process if key is ^Z, and return any other one.
@(export)
rz_cons_controlz :: proc "c" (cons: ^Cons, key: c.int) -> c.int {
	if key != CTRL_Z {
		return key
	}
	rz_cons_show_cursor(cons, 1)
	rz_cons_enable_mouse(cons, false)
	util.rz_sys_stop()
	return 0
}

@(export)
rz_cons_set_click :: proc "c" (cons: ^Cons, x, y: c.int, event: Mouse_Event) {
	cons.click_x = x
	cons.click_y = y
	cons.click_set = true
	cons.mouse_event = event
}

// Get the position of the last click. Returns whether it is a new one.
@(export)
rz_cons_get_click :: proc "c" (cons: ^Cons, x, y: ^c.int) -> c.bool {
	if x != nil {
		x^ = cons.click_x
	}
	if y != nil {
		y^ = cons.click_y
	}
	set := cons.click_set
	cons.click_set = false
	return set
}

// Skip the rest of an escape sequence with its last character. Returns false if
// the input ended before.
@(private = "file")
skip_until :: proc "contextless" (cons: ^Cons, last: c.int) -> bool {
	for {
		switch rz_cons_readchar(cons) {
		case last:
			return true
		case EOF:
			return false
		}
	}
}

// Read a number up to a semicolon or M.
@(private = "file")
read_coordinate :: proc "contextless" (cons: ^Cons) -> c.int {
	digits: [32]u8
	for i in 0 ..< len(digits) - 1 {
		character := u8(rz_cons_readchar(cons))
		if character == ';' || character == 'M' {
			break
		}
		digits[i] = character
	}
	return libc.atoi(cstring(raw_data(digits[:])))
}

// Read the rest of ESC [ 32 ; x ; y M for a press and of the event for the
// release (35) which follows.
@(private = "file")
read_click :: proc "contextless" (cons: ^Cons) {
	rz_cons_readchar(cons)
	if rz_cons_readchar(cons) != ';' {
		return
	}
	x := read_coordinate(cons)
	y := read_coordinate(cons)
	rz_cons_set_click(cons, x, y, .Default)
	rz_cons_readchar(cons)
	character := rz_cons_readchar(cons)
	if character == KEY_ESC {
		character = rz_cons_readchar(cons)
	}
	if character == '[' {
		skip_until(cons, 'M')
	}
}

// Read the rest of ESC [ < button ; x ; y M, which ends with m for a release,
// see https://tintin.mudhalla.net/info/xterm/
@(private = "file")
read_mouse_event :: proc "contextless" (cons: ^Cons) -> c.int {
	// Digits which do not fit are ignored.
	fields: [3][8]u8
	x, field, used: c.int
	character: c.int
	for character != 'M' && character != 'm' {
		character = rz_cons_readchar(cons)
		if character == EOF {
			return EOF
		}
		if character == ';' {
			if field == 1 {
				x = libc.atoi(cstring(raw_data(fields[1][:])))
			}
			// All fields after the second one are read as the third one.
			field = min(field + 1, 2)
			fields[field] = {}
			used = 0
			continue
		}
		is_digit := character >= '0' && character <= '9'
		if (field == 0 || is_digit) && used < len(fields[0]) - 1 {
			fields[field][used] = u8(character)
			used += 1
		}
	}
	is_press := character == 'M'
	event := Mouse_Event.Default
	switch libc.atoi(cstring(raw_data(fields[0][:]))) {
	case 0:
		event = .Left_Press if is_press else .Left_Release
	case 2:
		return RIGHT_CLICK if is_press else -RIGHT_CLICK
	case 64:
		cons.mouse_event = .Default
		return 'k'
	case 65:
		cons.mouse_event = .Default
		return 'j'
	}
	last := raw_data(fields[2][:]) if field == 2 else raw_data(fields[1][:])
	y := libc.atoi(cstring(last)) if field > 0 else 0
	rz_cons_set_click(cons, x, y, event)
	return 0
}

// Convert the last character of the sequence for shift and an arrow key.
@(private = "file")
shifted_arrow :: proc "contextless" (character: c.int) -> c.int {
	switch character {
	case 'A':
		return 'K'
	case 'B':
		return 'J'
	case 'C':
		return 'L'
	case 'D':
		return 'H'
	}
	return character
}

@(private = "file")
arrow :: proc "contextless" (character: c.int) -> (key: c.int, ok: bool) {
	switch character {
	case 'A':
		return 'k', true
	case 'B':
		return 'j', true
	case 'C':
		return 'l', true
	case 'D':
		return 'h', true
	}
	return character, false
}

// Read the rest of a sequence which starts with ESC [ 1.
@(private = "file")
read_key_1 :: proc "contextless" (cons: ^Cons) -> c.int {
	character := rz_cons_readchar(cons)
	switch character {
	case '1' ..= '5':
		return KEY_F1 + character - '1'
	case '7' ..= '9':
		return KEY_F6 + character - '7'
	case ';':
		// The next character is the modifier, 2 is shift.
		character = rz_cons_readchar(cons)
		if character == '2' {
			return shifted_arrow(rz_cons_readchar(cons))
		}
	case ':':
		rz_cons_readchar(cons)
		return shifted_arrow(rz_cons_readchar(cons))
	}
	return character
}

// Read the rest of a sequence which starts with ESC [ 2.
@(private = "file")
read_key_2 :: proc "contextless" (cons: ^Cons) -> c.int {
	character := rz_cons_readchar(cons)
	if character == '~' {
		return KEY_F12
	}
	rz_cons_readchar(cons)
	switch character {
	case '0':
		return KEY_F9
	case '1':
		return KEY_F10
	case '3':
		return KEY_F11
	case '4':
		return KEY_F12
	}
	return character
}

// Read the rest of a sequence which starts with ESC [.
@(private = "file")
read_control_sequence :: proc "contextless" (cons: ^Cons) -> c.int {
	character := rz_cons_readchar(cons)
	if key, ok := arrow(character); ok {
		return key
	}
	switch character {
	case '<':
		return read_mouse_event(cons)
	case '[':
		character = rz_cons_readchar(cons)
		switch character {
		case '2':
			return KEY_F11
		case 'A' ..= 'D':
			return KEY_F1 + character - 'A'
		}
	case '9':
		// 96 is the wheel up, 97 the wheel down.
		character = rz_cons_readchar(cons)
		cons.mouse_event = .Default
		if !skip_until(cons, 'M') {
			return EOF
		}
		switch character {
		case '6':
			return 'k'
		case '7':
			return 'j'
		}
		return 0
	case '3', 'M':
		read_click(cons)
		return 0
	case '2':
		return read_key_2(cons)
	case '1':
		return read_key_1(cons)
	case '5':
		// Page up
		rz_cons_readchar(cons)
		return 'K'
	case '6':
		// Page down
		rz_cons_readchar(cons)
		return 'J'
	case 'a' ..= 'd':
		// Shift and an arrow key in rxvt-unicode
		return shifted_arrow(character - 'a' + 'A')
	}
	return character
}

// Convert key, which was read by rz_cons_readchar(), to the one of vi or to one
// of KEY_*, and read the rest of its escape sequence. Returns 0 after a mouse
// click, see rz_cons_get_click(), and -1 at the end of the input.
@(export)
rz_cons_arrow_to_hjkl :: proc "c" (cons: ^Cons, key: c.int) -> c.int {
	cons.mouse_event = .None
	// The shortcuts of Emacs
	switch u8(key) {
	case 0xc3:
		// Alt + V
		rz_cons_readchar(cons)
		return 'K'
	case 0x16:
		// Ctrl + V
		return 'J'
	case 0x10:
		// Ctrl + P
		return 'k'
	case 0x0e:
		// Ctrl + N
		return 'j'
	case 0x06:
		// Ctrl + F
		return 'l'
	case 0x02:
		// Ctrl + B
		return 'h'
	}
	if key != KEY_ESC {
		return key
	}
	character := rz_cons_readchar(cons)
	switch character {
	case KEY_ESC:
		return 'q'
	case 'O':
		character = rz_cons_readchar(cons)
		if converted, ok := arrow(character); ok {
			return converted
		}
		return KEY_F1 + (character & 0xf)
	case '[':
		return read_control_sequence(cons)
	}
	return character
}

// Read a line into buffer. Returns its length without whitespace at the end, -1
// on failure and -2 if the input ends without a newline.
@(export)
rz_cons_fgets :: proc "c" (cons: ^Cons, buffer: [^]u8, size, argc: c.int, argv: [^]cstring) -> c.int {
	color := cons.current.pal.input
	has_color := color != nil && ([^]u8)(color)[0] != 0
	if cons.echo != 0 {
		rz_cons_set_raw(cons, false)
		rz_cons_show_cursor(cons, 1)
	}
	posix.errno(posix.Errno.NONE)
	if cons.user_fgets != nil {
		return cons.user_fgets(buffer, size, cons.user_fgets_user)
	}
	libc.printf("%s", cons.line.prompt)
	libc.fflush(libc.stdout)
	buffer[0] = 0
	if has_color {
		libc.printf("%s", color)
		libc.fflush(libc.stdout)
	}
	line := libc.fgets(buffer, size, cons.fdin)
	if has_color {
		libc.printf(ANSI_RESET)
	}
	if line == nil {
		if has_color {
			libc.fflush(libc.stdout)
		}
		return -1
	}
	if libc.feof(cons.fdin) != 0 {
		return -2
	}
	util.rz_str_trim_tail(buffer)
	return c.int(util.strlen(cstring(buffer)))
}

@(export)
rz_cons_eof :: proc "c" (cons: ^Cons) -> c.int {
	return libc.feof(cons.fdin)
}

// Print a message and wait for a key, which is returned.
@(export)
rz_cons_any_key :: proc "c" (cons: ^Cons, message: cstring) -> c.int {
	if len(message) > 0 {
		rz_cons_printf(cons, "\n-- %s --\n", message)
	} else {
		rz_cons_strcat(cons, "\n--press any key--\n")
	}
	rz_cons_flush(cons)
	return rz_cons_readchar(cons)
}

// Append bytes to the ones which are read before the input.
@(export)
rz_cons_readpush :: proc "c" (cons: ^Cons, bytes: [^]u8, length: c.int) -> c.bool {
	input := cons.input
	size := c.size_t(length) + input.readbuffer_length
	if size == 0 {
		return false
	}
	buffer := ([^]u8)(util.realloc(input.readbuffer, size))
	if buffer == nil {
		return false
	}
	input.readbuffer = buffer
	libc.memmove(buffer[input.readbuffer_length:], bytes, c.size_t(length))
	input.readbuffer_length = size
	return true
}

@(export)
rz_cons_readflush :: proc "c" (cons: ^Cons) {
	util.free(cons.input.readbuffer)
	cons.input.readbuffer = nil
	cons.input.readbuffer_length = 0
}

// If active is false, the terminal stays raw after a key was read.
@(export)
rz_cons_switchbuf :: proc "c" (cons: ^Cons, active: c.bool) {
	cons.input.bufactive = active
}

// Take a byte of rz_cons_readpush(). Returns false if there is none.
@(export)
rz_cons_readbuffer_readchar :: proc "c" (cons: ^Cons, output: [^]u8) -> c.bool {
	input := cons.input
	if input.readbuffer_length == 0 {
		return false
	}
	output[0] = input.readbuffer[0]
	input.readbuffer_length -= 1
	libc.memmove(input.readbuffer, input.readbuffer[1:], input.readbuffer_length)
	return true
}

// The type of a key is char in C, so bytes above 0x7f are negative.
@(private = "file")
key_of_byte :: #force_inline proc "contextless" (byte: u8) -> c.int {
	return c.int(i8(byte))
}

// Like rz_cons_readchar(), but returns -1 after timeout milliseconds.
@(export)
rz_cons_readchar_timeout :: proc "c" (cons: ^Cons, timeout: u32) -> c.int {
	pushed: [1]u8
	if rz_cons_readbuffer_readchar(cons, raw_data(pushed[:])) {
		return key_of_byte(pushed[0])
	}
	readable, failed: posix.fd_set
	posix.FD_SET(posix.STDIN_FILENO, &readable)
	duration := posix.timeval {
		tv_sec  = posix.time_t(timeout / 1000),
		tv_usec = posix.suseconds_t(timeout % 1000 * 1000),
	}
	rz_cons_set_raw(cons, true)
	if posix.select(posix.STDIN_FILENO + 1, &readable, nil, &failed, &duration) == 1 {
		return rz_cons_readchar(cons)
	}
	rz_cons_set_raw(cons, false)
	return -1
}

@(private = "file")
begin_sleep :: proc "contextless" (interrupt: ^util.Interrupt) -> rawptr {
	if interrupt != nil && interrupt.sleep_begin != nil {
		return interrupt.sleep_begin(interrupt.user)
	}
	return nil
}

@(private = "file")
end_sleep :: proc "contextless" (interrupt: ^util.Interrupt, bed: rawptr) {
	if interrupt != nil && interrupt.sleep_end != nil {
		interrupt.sleep_end(interrupt.user, bed)
	}
}

// Wait until there is input, and handle changes of the size of the terminal meanwhile.
// Returns false if the input is closed.
//
// SIGWINCH is blocked except in pselect(), so that it cannot arrive unnoticed between
// the check of its flag and the call. It is blocked only here, because programs that
// are started inherit the blocked signals.
@(private = "file")
wait_for_input :: proc "contextless" (cons: ^Cons) -> bool {
	resized: posix.sigset_t
	posix.sigemptyset(&resized)
	posix.sigaddset(&resized, posix.Signal(posix.SIGWINCH))
	for {
		previous: posix.sigset_t
		util.rz_signal_sigmask(posix.SIG_BLOCK, &resized, &previous)
		ready: c.int = -1
		closed := false
		if !is_resized() {
			waiting := previous
			posix.sigdelset(&waiting, posix.Signal(posix.SIGWINCH))
			readable: posix.fd_set
			posix.FD_SET(posix.STDIN_FILENO, &readable)
			ready = posix.pselect(posix.STDIN_FILENO + 1, &readable, nil, nil, nil, &waiting)
			closed = ready == -1 && posix.errno() == .EBADF
		}
		util.rz_signal_sigmask(posix.SIG_SETMASK, &previous, nil)
		if ready != -1 || closed {
			return !closed
		}
		report_resize(cons)
	}
}

// Read a byte from the terminal, or from rz_cons_readpush(). Returns -1 on
// failure and at the end of the input.
@(export)
rz_cons_readchar :: proc "c" (cons: ^Cons) -> c.int {
	key: [1]u8
	if rz_cons_readbuffer_readchar(cons, raw_data(key[:])) {
		return key_of_byte(key[0])
	}
	rz_cons_set_raw(cons, true)
	bed := begin_sleep(cons.intr)
	if !wait_for_input(cons) {
		end_sleep(cons.intr, bed)
		libc.fprintf(libc.stderr, "rz_cons_readchar (): EBADF\n")
		return -1
	}
	count := posix.read(posix.STDIN_FILENO, raw_data(key[:]), 1)
	end_sleep(cons.intr, bed)
	if count != 1 {
		return -1
	}
	if cons.input.bufactive {
		rz_cons_set_raw(cons, false)
	}
	return rz_cons_controlz(cons, key_of_byte(key[0]))
}

// Ask a question. Enter stands for the default, which is also the answer if the
// console is not interactive. Returns false without an answer.
@(export)
rz_cons_yesno :: proc "c" (cons: ^Cons, default: c.int, format: cstring, #c_vararg args: ..any) -> c.bool {
	if !rz_cons_is_interactive(cons) {
		return default == 'y'
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	libc.vfprintf(libc.stderr, format, &arguments)
	intrinsics.c_va_end(&arguments)
	libc.fflush(libc.stderr)

	rz_cons_set_raw(cons, true)
	echo := [3]u8{' ', '?', '\n'}
	is_answered :=
		posix.read(posix.STDIN_FILENO, raw_data(echo[1:]), 1) == 1 &&
		posix.write(posix.STDERR_FILENO, raw_data(echo[:]), len(echo)) == len(echo)
	rz_cons_set_raw(cons, false)
	if !is_answered {
		return false
	}
	switch echo[1] {
	case '\n', '\r':
		return default == 'y'
	case 'y', 'Y':
		return true
	}
	return false
}

// Read a line with another prompt. The result has to be freed.
@(export)
rz_cons_input :: proc "c" (cons: ^Cons, message: cstring) -> cstring {
	prompt := rz_line_get_prompt(cons.line)
	if prompt == nil {
		return nil
	}
	line: [1024]u8 = ---
	line[0] = 0
	rz_line_set_prompt(cons.line, message if message != nil else "")
	rz_cons_fgets(cons, raw_data(line[:]), len(line), 0, nil)
	rz_line_set_prompt(cons.line, prompt)
	util.free(rawptr(prompt))
	return util.rz_str_dup(cstring(raw_data(line[:])))
}
