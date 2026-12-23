// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_socket

import "core:c"
import "core:sys/posix"

when ODIN_OS != .Linux {
	#panic("Serial ports were only ported for Linux")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	cfsetspeed :: proc(terminal: ^posix.termios, speed: posix.speed_t) -> c.int ---
}

@(private = "file")
DEFAULT_SPEED :: 9600

// Not in core:sys/posix. The values are the same for all architectures with
// Linux which Odin supports.
@(private = "file")
CRTSCTS :: 0o20000000000

// Speeds in bits per second. The value of termios is the index, and
// EXTENDED_SPEED + index for those of the second table.
@(private = "file", rodata)
SPEEDS := [?]c.int{0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400}
@(private = "file")
EXTENDED_SPEED :: 0o010001
@(private = "file", rodata)
EXTENDED_SPEEDS := [?]c.int {
	57600,
	115200,
	230400,
	460800,
	500000,
	576000,
	921600,
	1000000,
	1152000,
	1500000,
	2000000,
	2500000,
	3000000,
	3500000,
	4000000,
}

#assert(posix.B38400 == len(SPEEDS) - 1)

// Returns the value of termios for a speed. Others are returned as they are.
@(private = "file")
to_speed_value :: proc "contextless" (speed: c.int) -> posix.speed_t {
	for known, index in SPEEDS {
		if known == speed {
			return posix.speed_t(index)
		}
	}
	for known, index in EXTENDED_SPEEDS {
		if known == speed {
			return posix.speed_t(EXTENDED_SPEED + index)
		}
	}
	return posix.speed_t(speed)
}

// The values of termios are not fixed: since version 2.42 of glibc they are the
// speed itself. Its cfsetspeed() accepts the speed with every version, but that of
// musl only the values.
@(private = "file")
set_speed :: proc "contextless" (terminal: ^posix.termios, speed: c.int) {
	if cfsetspeed(terminal, posix.speed_t(speed)) != 0 {
		posix.cfsetospeed(terminal, to_speed_value(speed))
		posix.cfsetispeed(terminal, to_speed_value(speed))
	}
}

// Transfer 8 bits per character, without changes and without flow control.
// Reading waits up to half a second for data.
@(private = "file")
configure :: proc "contextless" (fd: posix.FD, speed: c.int, parity: posix.CControl_Flags) {
	terminal: posix.termios
	if posix.tcgetattr(fd, &terminal) != .OK {
		return
	}
	set_speed(&terminal, speed)
	terminal.c_iflag -= {.IGNBRK, .IXON, .IXOFF, .IXANY}
	terminal.c_oflag = {}
	terminal.c_lflag = {}
	terminal.c_cflag -= posix.CSIZE + {.PARENB, .PARODD, .CSTOPB}
	terminal.c_cflag -= transmute(posix.CControl_Flags)(posix.tcflag_t(CRTSCTS))
	terminal.c_cflag += transmute(posix.CControl_Flags)(posix.tcflag_t(posix.CS8)) + {.CLOCAL, .CREAD} + parity
	terminal.c_cc[.VMIN] = 0
	terminal.c_cc[.VTIME] = 5
	posix.tcsetattr(fd, .TCSANOW, &terminal)
}

// Open a serial port. The speed is in bits per second, the default is used if it
// is less than 1. The parity consists of PARENB and PARODD of termios, other bits
// are ignored. Returns the file descriptor, or -1 on failure.
@(export)
rz_socket_connect_serial :: proc "c" (s: ^Socket, path: cstring, speed, parity: c.int) -> c.int {
	// O_SYNC consists of several bits. A hangup of the port must not end the process.
	flags := c.int(posix.O_RDWR | posix.O_NOCTTY | posix.O_SYNC)
	fd := posix.open(path, transmute(posix.O_Flags)(flags), posix.mode_t{})
	if fd == -1 {
		return -1
	}
	// It is not an error if it is not a terminal.
	parity_flags := transmute(posix.CControl_Flags)(parity) & {.PARENB, .PARODD}
	configure(fd, speed if speed > 0 else DEFAULT_SPEED, parity_flags)
	s.fd = c.int(fd)
	return s.fd
}
