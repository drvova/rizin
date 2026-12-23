// SPDX-FileCopyrightText: 2013-2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2017 fenugrec <fenugrec@users.sourceforge.net>
// SPDX-License-Identifier: LGPL-3.0-only

/*
*** .hex format description : every line follows this pattern
:SSAAAARR<xx*SS>KK
SS: num of "xx" bytes
AAAA lower 16bits of address for resulting data (==0 for 01, 02, 04 and 05 records)
RR: rec type:
	00 data
	01 EOF (always SS=0, AAAA=0)
	02 extended segment addr reg: (always SS=02, AAAA=0); data = 0x<xxyy> => bits 4..19 of following addresses
	04 extended linear addr reg: (always SS=02, AAAA=0); data = 0x<xxyy> => bits 16..31 of following addresses
	05 non-standard; could be "start linear address" AKA "entry point".
KK = 0 - (sum of all bytes)

//sauce : http://infocenter.arm.com/help/index.jsp?topic=/com.arm.doc.faqs/ka9903.html

**** example records
:02000002fffffe		#rec 02 : new seg = 0xffff, so next addresses will be (seg<<4)+AAAA
:02000000556643		#rec 00 : load 2 bytes [0x000f fff0]=0x55; [0x000f fff1]=0x66
:020000040800f2		#rec 04 : new linear addr = 0x0800, so next addresses will be (0x0800 <<16) + AAAA
:10000000480F0020F948000811480008134800086C	#rec 00 : load 16 bytes @ 0x0800 0000
:04000005080049099D	#rec 05 : entry point = 0x0800 4909 (ignored)
:00000001FF		#rec 01 : EOF

*/

#include <rz_io.h>
#include <rz_lib.h>
#include <rz_util.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>

#include "rz_io_plugins.h"

/// Offset of the data in a record
#define IHEX_DATA_OFFSET 9
/// The addresses of the format have 32 bits.
#define IHEX_MAX_SIZE (1ULL << 32)

// struct Rihex : holds sparse buffer + its own fd, for internal management
typedef struct {
	int fd;
	RzBuffer *rbuf;
} Rihex;

static bool ihex_write(RzIODesc *desc, Rihex *rih);

static int __write(RzIO *io, RzIODesc *fd, const ut8 *buf, size_t count) {
	if (!fd || !fd->data || (fd->perm & RZ_PERM_W) == 0 || count <= 0) {
		return -1;
	}
	Rihex *rih = fd->data;
	if (io->off > IHEX_MAX_SIZE || count > IHEX_MAX_SIZE - io->off || rz_buf_size(rih->rbuf) > IHEX_MAX_SIZE) {
		eprintf("ihex:write(): the address is too large for the format\n");
		return -1;
	}
	/* mem write */
	if (rz_buf_write_at(rih->rbuf, io->off, buf, count) != count) {
		eprintf("ihex:write(): sparse write failed\n");
		return -1;
	}
	rz_buf_seek(rih->rbuf, count, RZ_BUF_CUR);
	if (!ihex_write(fd, rih)) {
		return -1;
	}
	return count;
}

// fw04b : write 04 record (extended address); ret <0 if error
static int fw04b(FILE *fd, ut16 eaddr) {
	ut8 cks = 0 - (6 + (eaddr >> 8) + (eaddr & 0xff));
	return fprintf(fd, ":02000004%04X%02X\n", eaddr, cks);
}

// write contiguous block of data to file; ret 0 if ok
// max 65535 bytes; assumes a 04 rec was written before
static int fwblock(FILE *fd, ut8 *b, ut32 start_addr, ut32 size) {
	ut8 cks;
	char linebuf[80];
	ut16 last_addr;
	int j;
	ut32 i; // has to be bigger than size !

	if (size < 1 || size > 0x10000 || !fd || !b) {
		return -1;
	}

	for (i = 0; (i + 0x10) < size; i += 0x10) {
		cks = 0x10;
		cks += (i + start_addr) >> 8;
		cks += (i + start_addr);
		for (j = 0; j < 0x10; j++) {
			cks += b[j];
		}
		cks = 0 - cks;
		if (fprintf(fd, ":10%04x00%02x%02x%02x%02x%02x%02x%02x"
				"%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
			    (i + start_addr) & 0xffff, b[0], b[1], b[2], b[3], b[4], b[5], b[6],
			    b[7], b[8], b[9], b[10], b[11], b[12], b[13],
			    b[14], b[15], cks) < 0) {
			return -1;
		}
		b += 0x10;
		if (((i + start_addr) & 0xffff) < 0x10) {
			// addr rollover: write ext address record
			if (fw04b(fd, (i + start_addr) >> 16) < 0) {
				return -1;
			}
		}
	}
	if (i == size) {
		return 0;
	}
	// write crumbs
	last_addr = i + start_addr;
	cks = -last_addr;
	cks -= last_addr >> 8;
	for (j = 0; i < size; i++, j++) {
		cks -= b[j];
		sprintf(linebuf + (2 * j), "%02X", b[j]);
	}
	cks -= j;

	if (fprintf(fd, ":%02X%04X00%.*s%02X\n", j, last_addr, 2 * j, linebuf, cks) < 0) {
		return -1;
	}
	return 0;
}

static int __read(RzIO *io, RzIODesc *fd, ut8 *buf, size_t count) {
	if (!fd || !fd->data || (count <= 0)) {
		return -1;
	}
	Rihex *rih = fd->data;
	memset(buf, io->Oxff, count);
	int r = rz_buf_read_at(rih->rbuf, io->off, buf, count);
	if (r >= 0) {
		rz_buf_seek(rih->rbuf, count, RZ_BUF_CUR);
	}
	// sparse read return >= 0 but < count still means everything was read successfully,
	// just maybe not entirely populated by chunks:
	return r < 0 ? -1 : count;
}

static int __close(RzIODesc *fd) {
	if (!fd || !fd->data) {
		return -1;
	}
	Rihex *rih = fd->data;
	rz_buf_free(rih->rbuf);
	free(rih);
	fd->data = NULL;
	return 0;
}

static ut64 __lseek(struct rz_io_t *io, RzIODesc *fd, ut64 offset, int whence) {
	Rihex *rih;
	if (!fd || !fd->data) {
		return -1;
	}
	rih = fd->data;
	io->off = rz_buf_seek(rih->rbuf, offset, whence);
	return io->off;
}

static bool __plugin_open(RzIO *io, const char *pathname, bool many) {
	return (!strncmp(pathname, "ihex://", 7));
}

/**
 * \brief Parse a number of exactly \p digits hexadecimal digits
 *
 * Does not read after the first character which is not a digit.
 */
static bool parse_hex(const char *str, size_t digits, RZ_OUT ut32 *value) {
	*value = 0;
	for (size_t i = 0; i < digits; i++) {
		ut8 digit = rz_hex_digit_to_byte(str[i]);
		if (digit == UT8_MAX) {
			return false;
		}
		*value = *value << 4 | digit;
	}
	return true;
}

/**
 * \brief Parse the data and the checksum of the record at \p str
 * \param sum Sum of the bytes before the data
 */
static bool ihex_parse_data(const char *str, ut8 sum, RZ_OUT ut8 *data, ut32 size) {
	ut32 byte;
	str += IHEX_DATA_OFFSET;
	for (ut32 i = 0; i < size; i++) {
		if (!parse_hex(str + i * 2, 2, &byte)) {
			eprintf("unparsable data !\n");
			return false;
		}
		data[i] = byte;
		sum += byte;
	}
	if (!parse_hex(str + size * 2, 2, &byte)) {
		eprintf("unparsable data !\n");
		return false;
	}
	ut8 expected = 0 - sum;
	sum += byte;
	if (sum) {
		eprintf("Checksum failed %02x (got %02x expected %02x)\n", sum, byte, expected);
		return false;
	}
	return true;
}

/**
 * \brief Parse the content \p str of an ihex file and fill the sparse buffer \p rbuf
 *
 * Supports the record types 00, 01, 02 and 04, ignores 03 and 05. The record 01
 * at the end of the file can be missing. Each data record becomes a chunk.
 */
static bool ihex_parse(RzBuffer *rbuf, const char *str) {
	ut32 base = 0; // basis for addr fields
	do {
		ut32 size, addr, type;
		if (*str != ':' || !parse_hex(str + 1, 2, &size) || !parse_hex(str + 3, 4, &addr) || !parse_hex(str + 7, 2, &type)) {
			eprintf("Invalid data in ihex file (%.*s)\n", 80, str);
			return false;
		}
		const ut8 sum = size + (addr >> 8) + addr + type;
		ut8 data[UT8_MAX];

		switch (type) {
		case 0: // DATA
			if (!ihex_parse_data(str, sum, data, size)) {
				return false;
			}
			if (size && rz_buf_write_at(rbuf, (ut32)(base + addr), data, size) != size) {
				eprintf("sparse buffer problem, giving up\n");
				return false;
			}
			break;
		case 1: // EOF. we don't validate checksum here
			return true;
		case 2: // extended segment record
		case 4: // extended linear address rec
			if (size != 2 || addr != 0) {
				eprintf("invalid type 02/04 record!\n");
				return false;
			}
			if (!ihex_parse_data(str, sum, data, size)) {
				return false;
			}
			// segment rec(02) gives bits 4..19; linear rec(04) is bits 16..31
			base = (ut32)rz_read_be16(data) << (type == 2 ? 4 : 16);
			break;
		case 3: // undefined rec. Just skip.
		case 5: // non-standard, sometimes "start linear address"
			break;
		default:
			eprintf("invalid record type %02x in ihex file\n", type);
			return false;
		}
		str = strchr(str + 1, ':');
	} while (str);
	return true;
}

static bool ihex_write(RzIODesc *desc, Rihex *rih) {
	const char *pathname = desc->name + 7;
	FILE *out = rz_sys_fopen(pathname, "w");
	if (!out) {
		eprintf("Cannot open '%s' for writing\n", pathname);
		return false;
	}
	// disk write : process each sparse chunk
	size_t chunks_count;
	const RzBufferSparseChunk *chunks = rz_buf_sparse_get_chunks(rih->rbuf, &chunks_count);
	ut64 addh_cur = 0;
	for (size_t i = 0; i < chunks_count; i++) {
		const RzBufferSparseChunk *rbs = &chunks[i];
		ut64 from = rbs->from;
		while (from >> 16 != rbs->to >> 16) {
			// we cross a 64k boundary, so write in multiple steps
			ut16 addl = from & 0xffff;
			ut16 addh = from >> 16;
			if (addh != addh_cur) {
				addh_cur = addh;
				// 04 record (ext address)
				if (fw04b(out, addh) < 0) {
					eprintf("ihex:write: file error\n");
					fclose(out);
					return false;
				}
			}
			// 00 records (data)
			ut32 tsiz = (ut32)0x10000 - (ut32)addl;
			if (fwblock(out, rbs->data + (from - rbs->from), from, tsiz)) {
				eprintf("ihex:fwblock error\n");
				fclose(out);
				return false;
			}
			from = ((from >> 16) + 1) << 16;
		}
		ut16 addh = from >> 16;
		if (addh != addh_cur) {
			addh_cur = addh;
			// 04 record (ext address)
			if (fw04b(out, addh) < 0) {
				eprintf("ihex:write: file error\n");
				fclose(out);
				return false;
			}
		}
		// 00 records (remaining data)
		if (fwblock(out, rbs->data + (from - rbs->from), from, rbs->to - from + 1)) {
			eprintf("ihex:fwblock error 2\n");
			fclose(out);
			return false;
		}
	}

	fprintf(out, ":00000001FF\n");
	fclose(out);
	return true;
}

static RzIODesc *__open(RzIO *io, const char *pathname, int rw, int mode) {
	Rihex *mal = NULL;
	char *str = NULL;
	if (__plugin_open(io, pathname, 0)) {
		str = rz_file_slurp(pathname + 7, NULL);
		if (!str) {
			return NULL;
		}
		mal = RZ_NEW0(Rihex);
		if (!mal) {
			free(str);
			return NULL;
		}
		mal->rbuf = rz_buf_new_sparse(io->Oxff);
		if (!mal->rbuf) {
			free(str);
			free(mal);
			return NULL;
		}
		if (!ihex_parse(mal->rbuf, str)) {
			eprintf("ihex: failed to parse file\n");
			free(str);
			rz_buf_free(mal->rbuf);
			free(mal);
			return NULL;
		}
		free(str);
		return rz_io_desc_new(io, &rz_io_plugin_ihex,
			pathname, rw, mal);
	}
	return NULL;
}

static bool __resize(RzIO *io, RzIODesc *fd, ut64 size) {
	if (!fd) {
		return false;
	}
	Rihex *rih = fd->data;
	if (!rih || !(fd->perm & RZ_PERM_W) || size > IHEX_MAX_SIZE) {
		return false;
	}
	if (!rz_buf_resize(rih->rbuf, size)) {
		return false;
	}
	return ihex_write(fd, rih);
}

RzIOPlugin rz_io_plugin_ihex = {
	.name = "ihex",
	.desc = "Open intel HEX file",
	.uris = "ihex://",
	.license = "LGPL",
	.open = __open,
	.close = __close,
	.read = __read,
	.check = __plugin_open,
	.lseek = __lseek,
	.write = __write,
	.resize = __resize
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_IO,
	.data = &rz_io_plugin_ihex,
	.version = RZ_VERSION
};
#endif
