// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_socket.h>
#if __UNIX__

#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <termios.h>

/**
 * Get the value of termios for a speed in bits per second. These differ on some
 * systems like Linux. Values which are not a known speed are returned as they are.
 */
static speed_t get_speed_value(int speed) {
	switch (speed) {
	case 50: return B50;
	case 75: return B75;
	case 110: return B110;
	case 134: return B134;
	case 150: return B150;
	case 200: return B200;
	case 300: return B300;
	case 600: return B600;
	case 1200: return B1200;
	case 1800: return B1800;
	case 2400: return B2400;
	case 4800: return B4800;
	case 9600: return B9600;
	case 19200: return B19200;
	case 38400: return B38400;
#ifdef B57600
	case 57600: return B57600;
#endif
#ifdef B115200
	case 115200: return B115200;
#endif
#ifdef B230400
	case 230400: return B230400;
#endif
#ifdef B460800
	case 460800: return B460800;
#endif
#ifdef B500000
	case 500000: return B500000;
#endif
#ifdef B576000
	case 576000: return B576000;
#endif
#ifdef B921600
	case 921600: return B921600;
#endif
#ifdef B1000000
	case 1000000: return B1000000;
#endif
#ifdef B1152000
	case 1152000: return B1152000;
#endif
#ifdef B1500000
	case 1500000: return B1500000;
#endif
#ifdef B2000000
	case 2000000: return B2000000;
#endif
#ifdef B2500000
	case 2500000: return B2500000;
#endif
#ifdef B3000000
	case 3000000: return B3000000;
#endif
#ifdef B3500000
	case 3500000: return B3500000;
#endif
#ifdef B4000000
	case 4000000: return B4000000;
#endif
	default: return speed;
	}
}

static int set_interface_attribs(int fd, int speed, int parity) {
	struct termios tty;
	memset(&tty, 0, sizeof tty);
	if (tcgetattr(fd, &tty) != 0) {
		return -1;
	}
	cfsetospeed(&tty, get_speed_value(speed));
	cfsetispeed(&tty, get_speed_value(speed));

	tty.c_cflag = (tty.c_cflag & ~CSIZE) | CS8; // 8-bit chars
	// disable IGNBRK for mismatched speed tests; otherwise receive break
	// as \000 chars
	tty.c_iflag &= ~IGNBRK; // disable break processing
	tty.c_lflag = 0; // no signaling chars, no echo,
	// no canonical processing
	tty.c_oflag = 0; // no remapping, no delays
	tty.c_cc[VMIN] = 0; // read doesn't block
	tty.c_cc[VTIME] = 5; // 0.5 seconds read timeout

	tty.c_iflag &= ~(IXON | IXOFF | IXANY); // shut off xon/xoff ctrl

	tty.c_cflag |= (CLOCAL | CREAD); // ignore modem controls,
	// enable reading
	tty.c_cflag &= ~(PARENB | PARODD); // shut off parity
	tty.c_cflag |= parity & (PARENB | PARODD); // other bits would change the speed
	tty.c_cflag &= ~CSTOPB;
#ifdef CRTSCTS
	tty.c_cflag &= ~CRTSCTS;
#endif

	if (tcsetattr(fd, TCSANOW, &tty) != 0) {
		return -1;
	}
	return 0;
}

/**
 * \brief Open a serial port, with 8 bits per character and 1 stop bit
 * \param speed Bits per second, 9600 if it is less than 1
 * \param parity Combination of PARENB and PARODD of termios, other bits are ignored
 * \return the file descriptor, or -1 on failure
 */
RZ_API int rz_socket_connect_serial(RzSocket *sock, const char *path, int speed, int parity) {
	// A hangup of the port must not end the process.
	int fd = open(path, O_RDWR | O_NOCTTY | O_SYNC | O_BINARY, 0);
	if (fd == -1) {
		return -1;
	}
	if (speed < 1) {
		speed = 9600; // 19200
	}
	(void)set_interface_attribs(fd, speed, parity);
	sock->fd = fd;
	return fd;
}

#else // __UNIX__

RZ_API int rz_socket_connect_serial(RzSocket *sock, const char *path, int speed, int parity) {
	return -1;
}
#endif
