// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_crypto, exported through the C ABI declared in
// librz/include/rz_crypto.h. See doc/odin.md for the porting rules.
package rz_crypto

import "core:c"
import util "rz:util/odin"

// Mirrors the RZ_CRYPTO_MODE_* values, which are integers in the C signatures.
MODE_ECB :: 0
MODE_CBC :: 1
MODE_OFB :: 2
MODE_CFB :: 3

// Mirrors the RZ_CRYPTO_DIR_* values.
DIRECTION_ENCRYPT :: 0
DIRECTION_DECRYPT :: 1

// Mirrors RzCrypto.
Crypto :: struct {
	h:           ^Crypto_Plugin,
	key:         [^]u8,
	iv:          [^]u8,
	key_len:     c.int,
	output:      [^]u8,
	output_len:  c.int,
	output_size: c.int,
	dir:         c.int,
	// State of the plugin
	user:        rawptr,
	// Name to ^Crypto_Plugin
	plugins:     ^util.HtSP,
}

#assert(offset_of(Crypto, output) == 4 * size_of(rawptr))
#assert(offset_of(Crypto, dir) == 5 * size_of(rawptr) + 2 * size_of(c.int))
#assert(offset_of(Crypto, plugins) == offset_of(Crypto, user) + size_of(rawptr))
#assert(size_of(Crypto) == offset_of(Crypto, plugins) + size_of(rawptr))

// Mirrors RzCryptoPlugin.
Crypto_Plugin :: struct {
	name:         cstring,
	license:      cstring,
	author:       cstring,
	description:  cstring,
	get_key_size: proc "c" (crypto: ^Crypto) -> c.int,
	set_iv:       proc "c" (crypto: ^Crypto, iv: [^]u8, length: c.int) -> c.bool,
	set_key:      proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool,
	update:       proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool,
	final:        proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool,
	use:          proc "c" (algorithm: cstring) -> c.bool,
	init:         proc "c" (crypto: ^Crypto) -> c.bool,
	fini:         proc "c" (crypto: ^Crypto) -> c.bool,
}

#assert(size_of(Crypto_Plugin) == 12 * size_of(rawptr))
