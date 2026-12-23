// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_diff

import "base:intrinsics"
import util "rz:util/odin"

FASTCDC_MIN_SIZE :: 64
FASTCDC_MAX_SIZE :: 1 << 30
FASTCDC_DEFAULT_AVERAGE_SIZE :: 1024 * 1024

// How strongly the sizes of the chunks are pushed towards the average size.
Fastcdc_Normalization :: enum u64 {
	Disabled = 0,
	Level_1,
	Level_2,
	Level_3,
}

// Options for splitting data into chunks at positions which depend on the
// content, so that a change affects only the chunks around it.
Fastcdc_Options :: struct {
	// Sizes in bytes. 0 selects a default, which depends on average_size.
	average_size:  u64,
	min_size:      u64,
	max_size:      u64,
	normalization: Fastcdc_Normalization,
	// Randomizes the positions if it is not 0.
	seed:          u64,
}

Fastcdc_Chunker :: struct {
	// What is not split yet.
	rest:         []u8,
	min_size:     int,
	average_size: int,
	max_size:     int,
	seed:         u64,
	// A chunk ends where these bits of the fingerprint are 0. The mask is
	// stricter for chunks which are shorter than the average.
	short_mask:   u64,
	long_mask:    u64,
}

// Random numbers for the rolling hash.
@(private = "file", rodata)
random_table := [256]u64 {
	0xa7bdc50f69cf0b07, 0xc8cfc0b8f8ab08ce, 0x4b87bc1d5786a71d, 0xdaa0876d9c63ea1e,
	0xe4eb3800a86857dd, 0x610ee07eb44e3f99, 0x15d03de39cfd2df4, 0x3b7d82bc31977de2,
	0xc21d5d0a8609ddd3, 0x4f30f537408575fd, 0x8606427cd861e46c, 0x5e38dd4c35d4a5f6,
	0x311c06f570b21f8e, 0xaf508a0752dc848c, 0x05117ea02963c770, 0x13b394f77a0be9a2,
	0xf8153d1e21e50676, 0xd1a379f10d965099, 0x9d63e99c7e721fd9, 0x853c45f5f070d198,
	0x9644897f957d628a, 0x7728ab0239e43162, 0xe084c2043be723f4, 0x40d1f4a3e27a2454,
	0x2c0e1cbff5c1ea67, 0x5bad5ff676d1804d, 0x31b97a272cbbb99e, 0x1cf8fa72ba3ea3d1,
	0x246102033f517740, 0xac4e6b31fd3d0cfd, 0xd9c17f6f1b79a073, 0xa3ef35d32a01bac6,
	0x0c8b93dda27cafec, 0xa8095ded6bc1cfb0, 0xa43faa7a70e6ad3e, 0x3a3f71434b7bac9e,
	0xa54c6c9a90b1b2fd, 0x64001f19e386d88e, 0xe041e9569ff6be5f, 0x9f4d87f1269dd452,
	0x908df5dd442689da, 0x46e10f40cbd3cb3d, 0xe1577f6fa682ff21, 0x01837bfaedf4aa6f,
	0x373a491c6c696be2, 0xf280da91f12d9c9d, 0x976acfb67285ef4c, 0xc84404ea9a167cdb,
	0xa48ad6037911bfcc, 0x7a6217dfa15ed0ad, 0x1ae7c7341d9dc6f0, 0x366c3d4eea9de53c,
	0x96f50c069a67387a, 0xc1ea576f6d704b80, 0x654292fd45e3a950, 0xabc6eed45a573fe2,
	0xff1815232b3d96dd, 0xd6296cbd494c9ccd, 0x59c7c7324ee08a52, 0x3d70366519260b12,
	0x8025997db91bffb7, 0xa872fd22e06bdd0b, 0x49b7234294c1b6d2, 0x12d7a036bdcad010,
	0x30bf2e84e3e65159, 0x7f8965124e635f16, 0xee5f5584c24a2ab0, 0xe2de05824a1fd22f,
	0x49e3ab20e7766d82, 0x84404f379c4a2edc, 0x8933d690727dfb60, 0xac465341b1fc1219,
	0x23df731c1db539c3, 0x293d9b574772030a, 0x805da867b9672e0d, 0xb37d808d39f8c3fe,
	0x8c40f87cae187050, 0x00c1bb0e5af5ab8a, 0xdc71048b268d38da, 0x06195743331c607a,
	0x6c47149b8ab7fd76, 0x50c77edc02a7de25, 0x4664f60a01e40a8e, 0xb87e7171e7ae32a0,
	0x1477973d2b316c40, 0x8a04bf956dd6781a, 0x5cde37eeec06b358, 0x1670da9adae373d8,
	0xb74169c437f526ea, 0xf049364843138606, 0xe3f0d970f68e5eb6, 0xb011b65cbb01c463,
	0x32f1be2d0f37c413, 0xd82764d085273e80, 0xc96eb3b5a2aa51ad, 0x60c2762149e2f20b,
	0xef1131ce68ea765b, 0x105733dd5dc6a7a4, 0xd1b7b34461cd8c4f, 0xcd2f678bb2773aa8,
	0x054fec9b26362c2c, 0x6dc9f53696043143, 0x4e55297177d74c64, 0x85ce751edf1703db,
	0x4292228124a3af30, 0x58f69783caeb5341, 0x847ff4bffdd61243, 0xc91aca999e9f099f,
	0x0b8788e4012cde0d, 0xe23c13739c9e3c95, 0xb8ae41e92552bc2a, 0x9b493b00486f459f,
	0xa2a4c82a05707181, 0x16119959d27c65bc, 0xa88a98134d3ea18f, 0xa603be4fbf6f0941,
	0x7835a10764a322a4, 0xf7625cfee6bc9007, 0xce83982ff05ca58d, 0x099c5c034b458baa,
	0xa92f2727605f7d54, 0x2db1e88dcb4acf3a, 0x695d777fd8b679d8, 0x25d16746f080f390,
	0x8063a4d40c3ac4c4, 0x53a4c92ebaf00209, 0x7e189ad4bd66c9cf, 0x7fdd547d4e4177aa,
	0x8259ba24e6900bb6, 0x313967125e76a24a, 0x1209c7d076d8dc8e, 0xa4cce6e130bb00d1,
	0xa4c7d3e425a825fc, 0xbe64c22e1e04e5d9, 0xe8a854813b70fa39, 0x047484e20f1ac73d,
	0x8b5d13ee73957bb1, 0x682841a2e767f130, 0x1ef527464f634b66, 0x8297b6c8e61b6f1c,
	0x745d5aca0cdec668, 0x332776d11116f033, 0x69e9ac11c9024577, 0x87b9cd5984695874,
	0x73eef22636b6f6b9, 0x4e81bd9cd69bbc4d, 0x28f5d68b4293dd4f, 0x036b53c0777dd1ac,
	0x8be44387921795c0, 0xa4fe431a4345c51d, 0xeda9862e1177b050, 0xc14d30ed068c3b08,
	0xc3a3ac941fe6da99, 0x54dc2b93cf0028e8, 0xadbf86a3b1c05829, 0x326a82e63a3d7e6b,
	0x96d487bc8c9f62c4, 0xc61dedfe09cc7d9d, 0x2cab308f349fe2b5, 0x9ffc6f56212f3804,
	0x4895e7a10c2d2435, 0x678db61a044f7ac8, 0x1ce84453201683a5, 0x80827f93ecb08696,
	0xaae21c46a32dd4e5, 0xf34a90ee786ca2df, 0xc3fea7ba7100135c, 0xc733d390b84b8ebe,
	0xdb6de57979a4a9f6, 0xc40e611525194a7a, 0x5ca0ba5daed30882, 0x7de89bf0ec3a5408,
	0xa4984bb41755518d, 0x82c9dda1a9fde9a9, 0xd2539ddc4ce55df2, 0xf89b9478617b5a36,
	0x1fa878b20f20d322, 0xfcdda7d5c3f3e3cc, 0x11bb8cb0e80b621c, 0xf70ca11b5d521fe9,
	0x1cea9b012d53bfdd, 0x4030feed87c68187, 0xbbfca4caecb0efa1, 0x9899988a97382900,
	0xf817557dd0b90a2a, 0x2aeb5123bcc26b98, 0x0af4ce4abd2338ee, 0xf427f1ee9d3e3dc7,
	0x9c369f3aef55e205, 0x6cb1d938274d3ec7, 0x04ef6f3854925851, 0xb8ff781f9eb193ae,
	0xbc816c42588c9ccf, 0x1fb5e4025af6755e, 0xde631b9d570a6399, 0x734d2cfec10f2099,
	0xda0f53c4bca3ece6, 0xc550a57b5a9a00b1, 0xa0ffd4405fbde53d, 0x231a0163de7d1328,
	0xb6bf4b2f6aec3ffe, 0x8e09c149fbc3f5db, 0xa5d25284ab6842be, 0xec77fcc384989927,
	0xb88ab7fdf39780e5, 0x1831dd9f7bd73e72, 0x97ea230f6099505c, 0xb3b7986689a907f7,
	0x273be14ba0c475ba, 0xb511e2b4f03f3b5b, 0xf1ea636663459cf3, 0x16016291c3f47ad6,
	0x4232b457036eba3f, 0xc712345bec1df3e6, 0x5001350f623d5f9e, 0x1332757509bf1bfd,
	0x05266240892f23c1, 0xf40b5c36a53c787a, 0x2e04054e8dc24b72, 0x28629062c0f38866,
	0xa4c6d5125e07a9c3, 0x74a6abf83045b7f8, 0xbc3dc0777c574be5, 0x7c0bdd32c444c8ba,
	0xcc265f6115b439c5, 0x58c4e18bf3a9b732, 0x992e6cfdb44a176e, 0x928be5bd0ec86ed9,
	0x0a255ac4548d14e1, 0x7a6e9ad6a4669f60, 0xbbb2ed6436a07d3a, 0x0d435065481aa98f,
	0x561fb4bab6e65293, 0xe15864b47f960f60, 0x0109a1d5d0dcb3c7, 0x23cc53c6a89bbd1e,
	0xa3756b5fa84fac6b, 0x215ac2717ebfe574, 0x2b44f7b31fd245c8, 0xefe7345c410b0af2,
	0x545964387fb5c958, 0x2c13e6e70242d9fe, 0xdfb3cfaa3525951a, 0xe2147cc2d11229e9,
	0xdf48025b1ec8fe1d, 0xdefbc923ed269044, 0x1bbfce855d32e696, 0x8e1df2acf5b28361,
	0x5e03f19e91ba7510, 0x080403eba2ac0ed9, 0xda661c998509e5c0, 0xb4cf6eecf4a4560e,
	0x0100f393105d9268, 0xc463e510f1c9b186, 0xd12aede58d0f8321, 0x78d0600590ef5b82,
}

@(private = "file")
check_options :: proc "contextless" (options: Fastcdc_Options) -> cstring {
	switch {
	case options.min_size < FASTCDC_MIN_SIZE || options.min_size > FASTCDC_MAX_SIZE:
		return "fastcdc: `min_size` must between [64B, 1GiB] in size\n"
	case options.max_size < FASTCDC_MIN_SIZE || options.max_size > FASTCDC_MAX_SIZE:
		return "fastcdc: `max_size` must between [64B, 1GiB] in size\n"
	case options.max_size <= options.min_size:
		return "fastcdc: `min_size` must be less than max_size\n"
	case options.average_size > options.max_size || options.average_size < options.min_size:
		return "fastcdc: `average_size` must be betweeen (min_size, max_size)\n"
	}
	return nil
}

// Returns log2(value) rounded to the nearest integer.
@(private = "file")
rounded_log2 :: proc "contextless" (value: u64) -> u64 {
	floor := 63 - intrinsics.count_leading_zeros(value)
	return floor + 1 if value * value >> (2 * floor + 1) > 0 else floor
}

// Splits data, which has to stay valid. Returns false if the options are
// invalid.
fastcdc_init :: proc "contextless" (chunker: ^Fastcdc_Chunker, options: Fastcdc_Options, data: []u8) -> bool {
	options := options
	if options.average_size == 0 {
		options.average_size = FASTCDC_DEFAULT_AVERAGE_SIZE
	}
	if options.min_size == 0 {
		options.min_size = max(options.average_size / 4, FASTCDC_MIN_SIZE)
	}
	if options.max_size == 0 {
		options.max_size = min(options.average_size * 4, FASTCDC_MAX_SIZE)
	}
	if message := check_options(options); message != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return false
	}
	bits := rounded_log2(options.average_size)
	chunker^ = {
		rest         = data,
		min_size     = int(options.min_size),
		average_size = int(options.average_size),
		max_size     = int(options.max_size),
		seed         = options.seed,
		short_mask   = 1 << (bits + u64(options.normalization)) - 1,
		long_mask    = 1 << (bits - u64(options.normalization)) - 1,
	}
	return true
}

// Continues the fingerprint with the bytes until it has a 0 for each bit of
// mask. Returns the number of used bytes, and whether it ends there.
@(private = "file")
find_boundary :: #force_inline proc "contextless" (
	bytes: []u8,
	fingerprint, seed, mask: u64,
) -> (
	length: int,
	result: u64,
	is_boundary: bool,
) {
	result = fingerprint
	i := 0
	// Two bytes at once, so that the second one does not wait for the first one.
	#no_bounds_check for ; i < len(bytes) - 1; i += 2 {
		first := random_table[bytes[i]] ~ seed
		second := random_table[bytes[i + 1]] ~ seed
		middle := result << 1 + first
		if middle & mask == 0 {
			return i + 1, middle, true
		}
		result = result << 2 + (first << 1 + second)
		if result & mask == 0 {
			return i + 2, result, true
		}
	}
	if i < len(bytes) {
		result = result << 1 + (random_table[bytes[i]] ~ seed)
		return len(bytes), result, result & mask == 0
	}
	return len(bytes), result, false
}

// Returns the next chunk and its fingerprint, which only depends on the last 64
// bytes and is 0 for a chunk which is not longer than min_size.
fastcdc_next :: proc "contextless" (chunker: ^Fastcdc_Chunker) -> (chunk: []u8, fingerprint: u64, ok: bool) {
	rest := chunker.rest
	if len(rest) == 0 {
		return nil, 0, false
	}
	length := len(rest)
	if length > chunker.min_size {
		length = chunker.min_size
		limit := min(len(rest), chunker.max_size)
		average := min(limit, chunker.average_size)
		size: int
		is_boundary: bool
		size, fingerprint, is_boundary = find_boundary(rest[length:average], 0, chunker.seed, chunker.short_mask)
		length += size
		if !is_boundary {
			size, fingerprint, _ = find_boundary(rest[length:limit], fingerprint, chunker.seed, chunker.long_mask)
			length += size
		}
	}
	chunker.rest = rest[length:]
	return rest[:length], fingerprint, true
}
