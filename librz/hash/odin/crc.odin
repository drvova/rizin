// SPDX-FileCopyrightText: 2009 Victor Mu~noz <vmunoz@ingenieria-inversa.cl>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "base:intrinsics"
import "core:c"
import "core:encoding/endian"
import util "rz:util/odin"

@(private = "file")
Crc_Preset :: enum {
	Crc8smbus,
	Crc8cdma2000,
	Crc8darc,
	Crc8dvbs2,
	Crc8ebu,
	Crc8icode,
	Crc8itu,
	Crc8maxim,
	Crc8rohc,
	Crc8wcdma,
	Crc15can,
	Crc16,
	Crc16citt,
	Crc16usb,
	Crc16hdlc,
	Crc16augccitt,
	Crc16buypass,
	Crc16cdma2000,
	Crc16dds110,
	Crc16dectr,
	Crc16dectx,
	Crc16dnp,
	Crc16en13757,
	Crc16genibus,
	Crc16maxim,
	Crc16mcrf4xx,
	Crc16riello,
	Crc16t10dif,
	Crc16teledisk,
	Crc16tms37157,
	Crca,
	Crc16kermit,
	Crc16modbus,
	Crc16x25,
	Crc16xmodem,
	Crc24,
	Crc32,
	Crc32ecma267,
	Crc32c,
	Crc32bzip2,
	Crc32d,
	Crc32mpeg2,
	Crc32posix,
	Crc32q,
	Crc32jamcrc,
	Crc32xfer,
	Crc64,
	Crc64ecma182,
	Crc64we,
	Crc64xz,
	Crc64iso,
}

@(private = "file")
Crc_Parameters :: struct {
	initial:      u64,
	// Number of bits.
	size:         u32,
	// The bits of the input bytes and of the result are in reverse order.
	is_reflected: bool,
	polynomial:   u64,
	xor_output:   u64,
}

// The comments have the name and the result for "123456789", see also
// http://www.nightmare.com/~ryb/code/CrcMoose.py (Ray Burr).
@(private = "file", rodata)
crc_presets := [Crc_Preset]Crc_Parameters {
	.Crc8smbus = {0x00, 8, false, 0x07, 0x00}, // CRC-8-SMBUS: 0xf4
	.Crc8cdma2000 = {0xFF, 8, false, 0x9B, 0x00}, // CRC-8/CDMA2000: 0xda
	.Crc8darc = {0x00, 8, true, 0x39, 0x00}, // CRC-8/DARC: 0x15
	.Crc8dvbs2 = {0x00, 8, false, 0xD5, 0x00}, // CRC-8/DVB-S2: 0xbc
	.Crc8ebu = {0xFF, 8, true, 0x1D, 0x00}, // CRC-8/EBU: 0x97
	.Crc8icode = {0xFD, 8, false, 0x1D, 0x00}, // CRC-8/I-CODE: 0x7e
	.Crc8itu = {0x00, 8, false, 0x07, 0x55}, // CRC-8/ITU: 0xa1
	.Crc8maxim = {0x00, 8, true, 0x31, 0x00}, // CRC-8/MAXIM: 0xa1
	.Crc8rohc = {0xFF, 8, true, 0x07, 0x00}, // CRC-8/ROHC: 0xd0
	.Crc8wcdma = {0x00, 8, true, 0x9B, 0x00}, // CRC-8/WCDMA: 0x25
	.Crc15can = {0x0000, 15, false, 0x4599, 0x0000}, // CRC-15-CAN: 0x059e
	.Crc16 = {0x0000, 16, true, 0x8005, 0x0000}, // CRC-16-IBM (CRC-16/ARC): 0xbb3d
	.Crc16citt = {0xFFFF, 16, false, 0x1021, 0x0000}, // CRC-16-CITT (CRC-16/CCITT-FALSE): 0x29b1
	.Crc16usb = {0xFFFF, 16, true, 0x8005, 0xFFFF}, // CRC-16-USB: 0xb4c8
	.Crc16hdlc = {0xFFFF, 16, true, 0x1021, 0xFFFF}, // CRC-HDLC: 0x906e
	.Crc16augccitt = {0x1D0F, 16, false, 0x1021, 0x0000}, // CRC-16/AUG-CCITT: 0xe5cc
	.Crc16buypass = {0x0000, 16, false, 0x8005, 0x0000}, // CRC-16/BUYPASS: 0xfee8
	.Crc16cdma2000 = {0xFFFF, 16, false, 0xC867, 0x0000}, // CRC-16/CDMA2000: 0x4c06
	.Crc16dds110 = {0x800D, 16, false, 0x8005, 0x0000}, // CRC-16/DDS110: 0x9ecf
	.Crc16dectr = {0x0000, 16, false, 0x0589, 0x0001}, // CRC-16/DECT-R: 0x007e
	.Crc16dectx = {0x0000, 16, false, 0x0589, 0x0000}, // CRC-16/DECT-X: 0x007f
	.Crc16dnp = {0x0000, 16, true, 0x3D65, 0xFFFF}, // CRC-16/DNP: 0xea82
	.Crc16en13757 = {0x0000, 16, false, 0x3D65, 0xFFFF}, // CRC-16/EN-13757: 0xc2b7
	.Crc16genibus = {0xFFFF, 16, false, 0x1021, 0xFFFF}, // CRC-16/GENIBUS: 0xd64e
	.Crc16maxim = {0x0000, 16, true, 0x8005, 0xFFFF}, // CRC-16/MAXIM: 0x44c2
	.Crc16mcrf4xx = {0xFFFF, 16, true, 0x1021, 0x0000}, // CRC-16/MCRF4XX: 0x6f91
	.Crc16riello = {0xB2AA, 16, true, 0x1021, 0x0000}, // CRC-16/RIELLO: 0x63d0
	.Crc16t10dif = {0x0000, 16, false, 0x8BB7, 0x0000}, // CRC-16/T10-DIF: 0xd0db
	.Crc16teledisk = {0x0000, 16, false, 0xA097, 0x0000}, // CRC-16/TELEDISK: 0x0fb3
	.Crc16tms37157 = {0x89EC, 16, true, 0x1021, 0x0000}, // CRC-16/TMS37157: 0x26b1
	.Crca = {0xC6C6, 16, true, 0x1021, 0x0000}, // CRC-A: 0xbf05
	.Crc16kermit = {0x0000, 16, true, 0x1021, 0x0000}, // CRC-16/KERMIT: 0x2189
	.Crc16modbus = {0xFFFF, 16, true, 0x8005, 0x0000}, // CRC-16/MODBUS: 0x4b37
	.Crc16x25 = {0xFFFF, 16, true, 0x1021, 0xFFFF}, // CRC-16/X-25: 0x906e
	.Crc16xmodem = {0x0000, 16, false, 0x1021, 0x0000}, // CRC-16/XMODEM: 0x31c3
	.Crc24 = {0xB704CE, 24, false, 0x864CFB, 0x000000}, // CRC-24: 0x21cf02
	.Crc32 = {0xFFFFFFFF, 32, true, 0x04C11DB7, 0xFFFFFFFF}, // CRC-32: 0xcbf43926
	.Crc32ecma267 = {0x00000000, 32, false, 0x80000011, 0x00000000}, // CRC-32-ECMA-267 (EDC for DVD sectors): 0xb27ce117
	.Crc32c = {0xFFFFFFFF, 32, true, 0x1EDC6F41, 0xFFFFFFFF}, // CRC-32C: 0xe3069283
	.Crc32bzip2 = {0xFFFFFFFF, 32, false, 0x04C11DB7, 0xFFFFFFFF}, // CRC-32/BZIP2: 0xfc891918
	.Crc32d = {0xFFFFFFFF, 32, true, 0xA833982B, 0xFFFFFFFF}, // CRC-32D: 0x87315576
	.Crc32mpeg2 = {0xFFFFFFFF, 32, false, 0x04C11DB7, 0x00000000}, // CRC-32/MPEG2: 0x0376e6e7
	.Crc32posix = {0x00000000, 32, false, 0x04C11DB7, 0xFFFFFFFF}, // CRC-32/POSIX: 0x765e7680
	.Crc32q = {0x00000000, 32, false, 0x814141AB, 0x00000000}, // CRC-32Q: 0x3010bf7f
	.Crc32jamcrc = {0xFFFFFFFF, 32, true, 0x04C11DB7, 0x00000000}, // CRC-32/JAMCRC: 0x340bc6d9
	.Crc32xfer = {0x00000000, 32, false, 0x000000AF, 0x00000000}, // CRC-32/XFER: 0xbd0be338
	.Crc64 = {0x0000000000000000, 64, false, 0x42F0E1EBA9EA3693, 0x0000000000000000}, // CRC-64: 0x6c40df5f0b497347
	.Crc64ecma182 = {0x0000000000000000, 64, false, 0x42F0E1EBA9EA3693, 0x0000000000000000}, // CRC-64/ECMA-182: 0x6c40df5f0b497347
	.Crc64we = {0xFFFFFFFFFFFFFFFF, 64, false, 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF}, // CRC-64/WE: 0x62ec59e3f1a4f00a
	.Crc64xz = {0xFFFFFFFFFFFFFFFF, 64, true, 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF}, // CRC-64/XZ: 0x995dc9bbdf1939fa
	.Crc64iso = {0xFFFFFFFFFFFFFFFF, 64, true, 0x000000000000001b, 0xFFFFFFFFFFFFFFFF}, // CRC-64/ISO: 0xb90956c775a41001
}

// The context of a plugin. The value is aligned to the highest bit, so that the
// calculation does not depend on the size of the CRC.
@(private = "file")
Crc :: struct($PRESET: Crc_Preset) {
	value: u64,
}

@(private = "file")
initial_value :: proc "contextless" (preset: Crc_Preset) -> u64 {
	return crc_presets[preset].initial << (64 - crc_presets[preset].size)
}

// Adds the 8 bits which were combined with the highest byte of the value.
@(private = "file")
shift_byte :: #force_inline proc "contextless" (value, polynomial: u64) -> u64 {
	value := value
	#unroll for _ in 0 ..< 8 {
		value = (value << 1) ~ (polynomial & u64(i64(value) >> 63))
	}
	return value
}

// Inputs of this size are worth the calculation of a table.
@(private = "file")
CRC_TABLE_THRESHOLD :: 512

@(private = "file")
crc_add :: #force_no_inline proc "contextless" (initial: u64, preset: Crc_Preset, data: []u8) -> u64 {
	value := initial
	parameters := &crc_presets[preset]
	polynomial := parameters.polynomial << (64 - parameters.size)
	is_reflected := parameters.is_reflected
	if len(data) < CRC_TABLE_THRESHOLD {
		for byte in data {
			bits := is_reflected ? intrinsics.reverse_bits(byte) : byte
			value = shift_byte(value ~ u64(bits) << 56, polynomial)
		}
		return value
	}
	table: [256]u64 = ---
	for &entry, i in table {
		entry = shift_byte(u64(i) << 56, polynomial)
	}
	if is_reflected {
		for byte in data {
			value = (value << 8) ~ table[u8(value >> 56) ~ intrinsics.reverse_bits(byte)]
		}
	} else {
		for byte in data {
			value = (value << 8) ~ table[u8(value >> 56) ~ byte]
		}
	}
	return value
}

@(private = "file")
digest_size_of :: proc "contextless" (preset: Crc_Preset) -> u32 {
	switch size := crc_presets[preset].size; {
	case size <= 8:
		return 1
	case size <= 16:
		return 2
	case size <= 32:
		return 4
	case:
		return 8
	}
}

@(private = "file")
crc_write :: #force_no_inline proc "contextless" (value: u64, preset: Crc_Preset, digest: [^]u8) {
	parameters := &crc_presets[preset]
	result := parameters.is_reflected ? intrinsics.reverse_bits(value) : value >> (64 - parameters.size)
	result ~= parameters.xor_output
	switch size := digest_size_of(preset); size {
	case 1:
		digest[0] = u8(result)
	case 2:
		endian.put_u16(digest[:size], .Big, u16(result))
	case 4:
		endian.put_u32(digest[:size], .Big, u32(result))
	case 8:
		endian.put_u64(digest[:size], .Big, result)
	}
}

@(private = "file")
crc_new :: proc "contextless" ($PRESET: Crc_Preset) -> ^Crc(PRESET) {
	state := plugin_new(Crc(PRESET))
	if state != nil {
		state.value = initial_value(PRESET)
	}
	return state
}

@(private = "file")
crc_digest_size :: proc "c" (state: ^Crc($PRESET)) -> u32 {
	if !util.precondition(state != nil) {
		return 0
	}
	return digest_size_of(PRESET)
}

@(private = "file")
crc_block_size :: proc "c" (state: ^Crc($PRESET)) -> u32 {
	return 0
}

@(private = "file")
crc_init :: proc "c" (state: ^Crc($PRESET)) -> c.bool {
	if !util.precondition(state != nil) {
		return false
	}
	state.value = initial_value(PRESET)
	return true
}

@(private = "file")
crc_update :: proc "c" (state: ^Crc($PRESET), data: [^]u8, size: u64) -> c.bool {
	if !util.precondition(state != nil && data != nil) {
		return false
	}
	state.value = crc_add(state.value, PRESET, data[:size])
	return true
}

@(private = "file")
crc_final :: proc "c" (state: ^Crc($PRESET), digest: [^]u8) -> c.bool {
	if !util.precondition(state != nil && digest != nil) {
		return false
	}
	crc_write(state.value, PRESET, digest)
	return true
}

@(private = "file")
crc_small_block :: proc "c" (
	data: [^]u8,
	size: u64,
	digest: ^Digest_Output(Crc($PRESET)),
	digest_size: ^u32,
) -> c.bool {
	if !util.precondition(data != nil && digest != nil) {
		return false
	}
	output := ([^]u8)(util.malloc(c.size_t(digest_size_of(PRESET))))
	if output == nil {
		return false
	}
	crc_write(crc_add(initial_value(PRESET), PRESET, data[:size]), PRESET, output)
	digest.data = output
	if digest_size != nil {
		digest_size^ = digest_size_of(PRESET)
	}
	return true
}

@(export)
rz_hash_plugin_crca_crc8smbus: Plugin(Crc(.Crc8smbus)) = {
	info = {"crc8smbus", "LGPL3", "deroad", "CRC-8 SMBUS checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8smbus) {return crc_new(.Crc8smbus)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8cdma2000: Plugin(Crc(.Crc8cdma2000)) = {
	info = {"crc8cdma2000", "LGPL3", "deroad", "CRC-8 CDMA-2000 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8cdma2000) {return crc_new(.Crc8cdma2000)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8darc: Plugin(Crc(.Crc8darc)) = {
	info = {"crc8darc", "LGPL3", "deroad", "CRC-8 DARC checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8darc) {return crc_new(.Crc8darc)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8dvbs2: Plugin(Crc(.Crc8dvbs2)) = {
	info = {"crc8dvbs2", "LGPL3", "deroad", "CRC-8 DVB-S2 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8dvbs2) {return crc_new(.Crc8dvbs2)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8ebu: Plugin(Crc(.Crc8ebu)) = {
	info = {"crc8ebu", "LGPL3", "deroad", "CRC-8 EBU checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8ebu) {return crc_new(.Crc8ebu)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8icode: Plugin(Crc(.Crc8icode)) = {
	info = {"crc8icode", "LGPL3", "deroad", "CRC-8 I-CODE checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8icode) {return crc_new(.Crc8icode)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8itu: Plugin(Crc(.Crc8itu)) = {
	info = {"crc8itu", "LGPL3", "deroad", "CRC-8 ITU checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8itu) {return crc_new(.Crc8itu)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8maxim: Plugin(Crc(.Crc8maxim)) = {
	info = {"crc8maxim", "LGPL3", "deroad", "CRC-8 MAXIM checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8maxim) {return crc_new(.Crc8maxim)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8rohc: Plugin(Crc(.Crc8rohc)) = {
	info = {"crc8rohc", "LGPL3", "deroad", "CRC-8 ROHC checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8rohc) {return crc_new(.Crc8rohc)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc8wcdma: Plugin(Crc(.Crc8wcdma)) = {
	info = {"crc8wcdma", "LGPL3", "deroad", "CRC-8 WCDMA checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc8wcdma) {return crc_new(.Crc8wcdma)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc15can: Plugin(Crc(.Crc15can)) = {
	info = {"crc15can", "LGPL3", "deroad", "CRC-15 CAN checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc15can) {return crc_new(.Crc15can)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16: Plugin(Crc(.Crc16)) = {
	info = {"crc16", "LGPL3", "deroad", "CRC-16 IBM/ARC checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16) {return crc_new(.Crc16)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16citt: Plugin(Crc(.Crc16citt)) = {
	info = {"crc16citt", "LGPL3", "deroad", "CRC-16 CITT checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16citt) {return crc_new(.Crc16citt)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16usb: Plugin(Crc(.Crc16usb)) = {
	info = {"crc16usb", "LGPL3", "deroad", "CRC-16 USB checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16usb) {return crc_new(.Crc16usb)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16hdlc: Plugin(Crc(.Crc16hdlc)) = {
	info = {"crc16hdlc", "LGPL3", "deroad", "CRC-16 HDLC checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16hdlc) {return crc_new(.Crc16hdlc)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16augccitt: Plugin(Crc(.Crc16augccitt)) = {
	info = {"crc16augccitt", "LGPL3", "deroad", "CRC-16 AUG-CCITT checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16augccitt) {return crc_new(.Crc16augccitt)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16buypass: Plugin(Crc(.Crc16buypass)) = {
	info = {"crc16buypass", "LGPL3", "deroad", "CRC-16 BUYPASS checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16buypass) {return crc_new(.Crc16buypass)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16cdma2000: Plugin(Crc(.Crc16cdma2000)) = {
	info = {"crc16cdma2000", "LGPL3", "deroad", "CRC-16 CDMA-2000 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16cdma2000) {return crc_new(.Crc16cdma2000)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16dds110: Plugin(Crc(.Crc16dds110)) = {
	info = {"crc16dds110", "LGPL3", "deroad", "CRC-16 DDS110 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16dds110) {return crc_new(.Crc16dds110)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16dectr: Plugin(Crc(.Crc16dectr)) = {
	info = {"crc16dectr", "LGPL3", "deroad", "CRC-16 DECT-R checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16dectr) {return crc_new(.Crc16dectr)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16dectx: Plugin(Crc(.Crc16dectx)) = {
	info = {"crc16dectx", "LGPL3", "deroad", "CRC-16 DECT-X checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16dectx) {return crc_new(.Crc16dectx)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16dnp: Plugin(Crc(.Crc16dnp)) = {
	info = {"crc16dnp", "LGPL3", "deroad", "CRC-16 DNP checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16dnp) {return crc_new(.Crc16dnp)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16en13757: Plugin(Crc(.Crc16en13757)) = {
	info = {"crc16en13757", "LGPL3", "deroad", "CRC-16 EN-13757 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16en13757) {return crc_new(.Crc16en13757)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16genibus: Plugin(Crc(.Crc16genibus)) = {
	info = {"crc16genibus", "LGPL3", "deroad", "CRC-16 GENIBUS checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16genibus) {return crc_new(.Crc16genibus)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16maxim: Plugin(Crc(.Crc16maxim)) = {
	info = {"crc16maxim", "LGPL3", "deroad", "CRC-16 MAXIM checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16maxim) {return crc_new(.Crc16maxim)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16mcrf4xx: Plugin(Crc(.Crc16mcrf4xx)) = {
	info = {"crc16mcrf4xx", "LGPL3", "deroad", "CRC-16 MCRF4XX checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16mcrf4xx) {return crc_new(.Crc16mcrf4xx)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16riello: Plugin(Crc(.Crc16riello)) = {
	info = {"crc16riello", "LGPL3", "deroad", "CRC-16 RIELLO checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16riello) {return crc_new(.Crc16riello)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16t10dif: Plugin(Crc(.Crc16t10dif)) = {
	info = {"crc16t10dif", "LGPL3", "deroad", "CRC-16 T10-DIF checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16t10dif) {return crc_new(.Crc16t10dif)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16teledisk: Plugin(Crc(.Crc16teledisk)) = {
	info = {"crc16teledisk", "LGPL3", "deroad", "CRC-16 TELEDISK checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16teledisk) {return crc_new(.Crc16teledisk)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16tms37157: Plugin(Crc(.Crc16tms37157)) = {
	info = {"crc16tms37157", "LGPL3", "deroad", "CRC-16 TMS37157 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16tms37157) {return crc_new(.Crc16tms37157)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crca: Plugin(Crc(.Crca)) = {
	info = {"crca", "LGPL3", "deroad", "CRC-16/CRCA checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crca) {return crc_new(.Crca)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16kermit: Plugin(Crc(.Crc16kermit)) = {
	info = {"crc16kermit", "LGPL3", "deroad", "CRC-16 KERMIT checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16kermit) {return crc_new(.Crc16kermit)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16modbus: Plugin(Crc(.Crc16modbus)) = {
	info = {"crc16modbus", "LGPL3", "deroad", "CRC-16 MODBUS checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16modbus) {return crc_new(.Crc16modbus)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16x25: Plugin(Crc(.Crc16x25)) = {
	info = {"crc16x25", "LGPL3", "deroad", "CRC-16 X25 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16x25) {return crc_new(.Crc16x25)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc16xmodem: Plugin(Crc(.Crc16xmodem)) = {
	info = {"crc16xmodem", "LGPL3", "deroad", "CRC-16 XMODEM checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc16xmodem) {return crc_new(.Crc16xmodem)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc24: Plugin(Crc(.Crc24)) = {
	info = {"crc24", "LGPL3", "deroad", "CRC-24 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc24) {return crc_new(.Crc24)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32: Plugin(Crc(.Crc32)) = {
	info = {"crc32", "LGPL3", "deroad", "CRC-32 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32) {return crc_new(.Crc32)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32ecma267: Plugin(Crc(.Crc32ecma267)) = {
	info = {"crc32ecma267", "LGPL3", "deroad", "CRC-32 ECMA-267 checksum (EDC for DVD sectors)", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32ecma267) {return crc_new(.Crc32ecma267)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32c: Plugin(Crc(.Crc32c)) = {
	info = {"crc32c", "LGPL3", "deroad", "CRC-32C checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32c) {return crc_new(.Crc32c)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32bzip2: Plugin(Crc(.Crc32bzip2)) = {
	info = {"crc32bzip2", "LGPL3", "deroad", "CRC-32 BZIP2 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32bzip2) {return crc_new(.Crc32bzip2)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32d: Plugin(Crc(.Crc32d)) = {
	info = {"crc32d", "LGPL3", "deroad", "CRC-32D checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32d) {return crc_new(.Crc32d)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32mpeg2: Plugin(Crc(.Crc32mpeg2)) = {
	info = {"crc32mpeg2", "LGPL3", "deroad", "CRC-32 MPEG2 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32mpeg2) {return crc_new(.Crc32mpeg2)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32posix: Plugin(Crc(.Crc32posix)) = {
	info = {"crc32posix", "LGPL3", "deroad", "CRC-32 POSIX checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32posix) {return crc_new(.Crc32posix)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32q: Plugin(Crc(.Crc32q)) = {
	info = {"crc32q", "LGPL3", "deroad", "CRC-32Q checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32q) {return crc_new(.Crc32q)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32jamcrc: Plugin(Crc(.Crc32jamcrc)) = {
	info = {"crc32jamcrc", "LGPL3", "deroad", "CRC-32 JAMCRC checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32jamcrc) {return crc_new(.Crc32jamcrc)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc32xfer: Plugin(Crc(.Crc32xfer)) = {
	info = {"crc32xfer", "LGPL3", "deroad", "CRC-32 XFER checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc32xfer) {return crc_new(.Crc32xfer)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc64: Plugin(Crc(.Crc64)) = {
	info = {"crc64", "LGPL3", "deroad", "CRC-64 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc64) {return crc_new(.Crc64)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc64ecma182: Plugin(Crc(.Crc64ecma182)) = {
	info = {"crc64ecma182", "LGPL3", "deroad", "CRC-64 ECMA-182 checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc64ecma182) {return crc_new(.Crc64ecma182)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc64we: Plugin(Crc(.Crc64we)) = {
	info = {"crc64we", "LGPL3", "deroad", "CRC-64 WE checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc64we) {return crc_new(.Crc64we)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc64xz: Plugin(Crc(.Crc64xz)) = {
	info = {"crc64xz", "LGPL3", "deroad", "CRC-64 XZ checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc64xz) {return crc_new(.Crc64xz)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}

@(export)
rz_hash_plugin_crca_crc64iso: Plugin(Crc(.Crc64iso)) = {
	info = {"crc64iso", "LGPL3", "deroad", "CRC-64 ISO checksum", false},
	procs = {
		proc "c" () -> ^Crc(.Crc64iso) {return crc_new(.Crc64iso)},
		plugin_free, crc_digest_size, crc_block_size,
		crc_init, crc_update, crc_final, crc_small_block,
	},
}
