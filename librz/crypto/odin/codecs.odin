// SPDX-FileCopyrightText: 2025 Ahmed Ibrahim <a.ibrahim8686@gmail.com>
// SPDX-FileCopyrightText: 2016-2017 rakholiyajenish.07 <rakholiyajenish.07@gmail.com>
// SPDX-FileCopyrightText: 2009-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugins which encode and decode text, with the functions of rz_util. They
// have no key, set_key only stores the direction.
package rz_crypto

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	crypto.dir = direction
	return true
}

@(private = "file")
get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	return 0
}

// The length of the output has to fit in an int.
@(private = "file")
allocate :: proc "contextless" (size: i64) -> [^]u8 {
	if size > i64(max(c.int)) {
		return nil
	}
	return ([^]u8)(util.malloc(c.size_t(size)))
}

@(private = "file")
update_base16 :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if crypto == nil || data == nil || length <= 0 {
		return false
	}
	if crypto.dir == DIRECTION_ENCRYPT {
		encoded := allocate(2 * i64(length) + 1)
		if encoded == nil {
			return false
		}
		defer util.free(encoded)
		rz_crypto_append(crypto, encoded, util.rz_base16_encode(encoded, data, c.size_t(length)))
		return true
	}
	// The decoder needs a NUL-terminated string.
	text := util.rz_str_ndup(data, int(length))
	if text == nil {
		return false
	}
	defer util.free(rawptr(text))
	decoded := allocate((i64(length) + 1) / 2 + 1)
	if decoded == nil {
		return false
	}
	defer util.free(decoded)
	// The length is negative if the last byte had only one digit.
	decoded_length := abs(util.rz_base16_decode(decoded, text))
	if decoded_length == 0 {
		return false
	}
	rz_crypto_append(crypto, decoded, decoded_length)
	return true
}

@(private = "file")
update_base32 :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if crypto == nil || data == nil || length <= 0 {
		return false
	}
	if crypto.dir == DIRECTION_ENCRYPT {
		encoded := allocate((i64(length) + 4) / 5 * 8 + 1)
		if encoded == nil {
			return false
		}
		defer util.free(encoded)
		rz_crypto_append(crypto, encoded, c.int(util.rz_base32_encode(encoded, data, c.size_t(length))))
		return true
	}
	decoded := allocate((i64(length) + 7) / 8 * 5 + 1)
	if decoded == nil {
		return false
	}
	defer util.free(decoded)
	decoded_length := util.rz_base32_decode(decoded, data, i64(length))
	if decoded_length == -1 {
		return false
	}
	rz_crypto_append(crypto, decoded, c.int(decoded_length))
	return true
}

// Base36 represents a big-endian number of up to 64 bits.
@(private = "file")
update_base36 :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if crypto == nil || data == nil || length <= 0 {
		return false
	}
	switch crypto.dir {
	case DIRECTION_ENCRYPT:
		if length > size_of(u64) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"base36: encoder supports up to 64‑bit values (%d > 8 bytes)\n",
				length,
			)
			return false
		}
		value: u64
		for byte in data[:length] {
			value = value << 8 | u64(byte)
		}
		encoded := util.rz_base36_encode_dyn(value)
		if encoded == nil {
			return false
		}
		rz_crypto_append(crypto, encoded, c.int(util.strlen(cstring(encoded))))
		util.free(encoded)
	case DIRECTION_DECRYPT:
		value: u64
		// The pointer does not escape.
		if util.rz_base36_decode((^u64)(rawptr(&value)), data, i64(length)) < 0 {
			return false
		}
		bytes := transmute([size_of(u64)]u8)u64be(value)
		// Without leading zeros, but 0 has one byte.
		start := min(int(intrinsics.count_leading_zeros(value)) / 8, size_of(u64) - 1)
		rz_crypto_append(crypto, raw_data(bytes[start:]), c.int(size_of(u64) - start))
	case:
		return false
	}
	return true
}

@(private = "file")
update_base64 :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if data == nil || length < 1 {
		return false
	}
	output: [^]u8
	output_length: c.int
	if crypto.dir == DIRECTION_ENCRYPT {
		output = allocate((i64(length) + 2) / 3 * 4 + 1)
		if output == nil {
			return false
		}
		output_length = c.int(util.rz_base64_encode(output, data, c.size_t(length)))
	} else {
		// At most two bytes and a NUL byte follow the complete groups.
		output = allocate(i64(length) / 4 * 3 + 3)
		if output == nil {
			return false
		}
		output_length = c.int(util.rz_base64_decode(output, data, i64(length)))
	}
	// Invalid input decodes to nothing, which is not reported as an error.
	if output_length > 0 {
		rz_crypto_append(crypto, output, output_length)
	}
	util.free(output)
	return true
}

@(private = "file")
update_base85 :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if crypto == nil || data == nil || length <= 0 {
		return false
	}
	output: [^]u8
	output_length: c.size_t
	switch crypto.dir {
	case DIRECTION_ENCRYPT:
		output = util.rz_base85_encode_dyn(data, c.size_t(length), 0, 0, 1)
		if output != nil {
			output_length = util.strlen(cstring(output))
		}
	case DIRECTION_DECRYPT:
		// The pointer does not escape.
		output = util.rz_base85_decode_dyn(data, i64(length), 0, 0, (^c.size_t)(rawptr(&output_length)))
	}
	if output == nil {
		return false
	}
	rz_crypto_append(crypto, output, c.int(output_length))
	util.free(output)
	return true
}

@(private = "file")
update_base91 :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if crypto == nil || data == nil || length < 1 {
		return false
	}
	if crypto.dir != DIRECTION_ENCRYPT && crypto.dir != DIRECTION_DECRYPT {
		return false
	}
	// The encoder writes two characters for 13 or 14 bits, the decoder at most
	// one byte per character.
	output := ([^]u8)(util.malloc(c.size_t(length) * 2 + 2))
	if output == nil {
		return false
	}
	output_length :=
		util.rz_base91_encode(output, data, length) if crypto.dir == DIRECTION_ENCRYPT else util.rz_base91_decode(output, data, length)
	rz_crypto_append(crypto, output, output_length)
	util.free(output)
	return true
}

@(private = "file")
update_punycode :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if length < 1 || data == nil {
		return false
	}
	output_length: c.int
	// The pointer does not escape.
	out := (^c.int)(rawptr(&output_length))
	output :=
		util.rz_punycode_decode(data, length, out) if crypto.dir == DIRECTION_DECRYPT else util.rz_punycode_encode(data, length, out)
	if output == nil {
		return false
	}
	rz_crypto_append(crypto, output, output_length)
	util.free(output)
	return true
}

@(export)
rz_crypto_plugin_base16: Crypto_Plugin = {
	name = "base16",
	author = "Ahmed Ibrahim",
	license = "LGPL-3",
	description = "Base16 encoder/decoder",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "base16"},
	update = update_base16,
	final = proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
		return data == nil || update_base16(crypto, data, length)
	},
}

@(export)
rz_crypto_plugin_base32: Crypto_Plugin = {
	name = "base32",
	author = "Ahmed Ibrahim",
	license = "LGPL-3",
	description = "Base32 encoder/decoder",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "base32"},
	update = update_base32,
	final = proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
		return data == nil || update_base32(crypto, data, length)
	},
}

@(export)
rz_crypto_plugin_base36: Crypto_Plugin = {
	name = "base36",
	author = "abcSup",
	license = "LGPL-3",
	description = "Base36 encoder/decoder",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "base36"},
	update = update_base36,
	final = proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
		return data == nil || length == 0 || update_base36(crypto, data, length)
	},
}

@(export)
rz_crypto_plugin_base64: Crypto_Plugin = {
	name = "base64",
	author = "rakholiyajenish.07",
	license = "LGPL-3",
	description = "Base64 encoder/decoder",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "base64"},
	update = update_base64,
	final = proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
		return data == nil || update_base64(crypto, data, length)
	},
}

@(export)
rz_crypto_plugin_base85: Crypto_Plugin = {
	name = "base85",
	author = "Ahmed Ibrahim",
	license = "LGPL-3",
	description = "Base85 encoder/decoder",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "base85"},
	update = update_base85,
	final = proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
		return data == nil || length == 0 || update_base85(crypto, data, length)
	},
}

@(export)
rz_crypto_plugin_base91: Crypto_Plugin = {
	name = "base91",
	author = "rakholiyajenish.07",
	license = "LGPL-3",
	description = "Base91 encoder/decoder",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "base91"},
	update = update_base91,
	final = update_base91,
}

@(export)
rz_crypto_plugin_punycode: Crypto_Plugin = {
	name = "punycode",
	author = "pancake",
	license = "LGPL-3",
	description = "Punycode encoder/decoder",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "punycode"},
	update = update_punycode,
	final = update_punycode,
}
