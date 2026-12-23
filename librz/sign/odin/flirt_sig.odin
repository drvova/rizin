// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2016 jfrankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The .sig format of FLIRT, which is described in librz/sign/flirt.c. This file
// has what the reader and the writer of the format share.
package rz_sign

FLIRT_SIG_MAGIC :: [6]u8{'I', 'D', 'A', 'S', 'G', 'N'}
FLIRT_SIG_VERSION_MIN :: 5
FLIRT_SIG_VERSION_MAX :: 10

// The body is compressed: with zlib since version 7, before that as a deflate
// stream without a header.
FLIRT_SIG_COMPRESSED :: 0x10

// The pattern of one node has a mask of up to 64 bits.
FLIRT_NODE_LENGTH_MAX :: 64

// The header of all versions. More fields follow it:
//   version >= 6:  number of functions (u32le)
//   version >= 8:  size of the pattern (u16le)
//   version >= 10: unknown (u16le)
// and then the name of the library.
Flirt_Sig_Header :: struct #packed {
	magic:               [6]u8,
	version:             u8,
	arch:                u8,
	file_types:          u32le,
	os_types:            u16le,
	app_types:           u16le,
	features:            u16le,
	// Only used by version 5.
	old_n_functions:     u16le,
	crc16:               u16le,
	ctype:               [12]u8,
	library_name_length: u8,
	ctypes_crc16:        u16le,
}

#assert(size_of(Flirt_Sig_Header) == 37)

// What follows after the public functions of a module.
Flirt_Parse_Flag :: enum u8 {
	More_Public_Names,
	Tail_Bytes,
	Referenced_Functions,
	// The next module has the same checksum, which is not repeated.
	More_Modules_With_Same_CRC,
	More_Modules,
}
Flirt_Parse_Flags :: bit_set[Flirt_Parse_Flag;u8]

// A byte in front of the name of a public function, below the first character
// of a name.
FLIRT_FUNCTION_LOCAL :: 0x02
FLIRT_FUNCTION_COLLISION :: 0x08
FLIRT_FIRST_NAME_CHARACTER :: 0x20
