// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:encoding/endian"
import util "rz:util/odin"

@(private = "file")
Serial_State :: struct {
	size:        u64,
	sum:         f64,
	sum_squares: f64,
	// Sum of the products of consecutive bytes.
	sum_cross:   f64,
	first, last: u8,
}

// Serial correlation of consecutive bytes, where the first byte follows the last
// one, as in the tool ent. It is near 0 for encrypted or compressed data, but not
// for code, counters and gradients, because it depends on the order of the bytes.
@(private = "file")
Serial_Correlation :: Algorithm(Serial_State, size_of(f64), 0, serial_init, serial_update, serial_final)

@(private = "file")
serial_init :: proc "contextless" (state: rawptr) -> bool {
	(^Serial_State)(state)^ = {}
	return true
}

@(private = "file")
serial_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	if len(data) == 0 {
		return true
	}
	result := (^Serial_State)(state)^
	if result.size == 0 {
		result.first = data[0]
		// The first product is 0, because the first byte has no predecessor.
		result.last = 0
	}
	for byte in data {
		value := f64(byte)
		result.sum_cross += f64(result.last) * value
		result.sum += value
		result.sum_squares += value * value
		result.last = byte
	}
	result.size += u64(len(data))
	(^Serial_State)(state)^ = result
	return true
}

@(private = "file")
serial_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	state := (^Serial_State)(state)
	coefficient: f64
	if state.size > 1 {
		size := f64(state.size)
		cross := state.sum_cross + f64(state.last) * f64(state.first)
		square := state.sum * state.sum
		denominator := size * state.sum_squares - square
		// It is 0 for constant data, whose coefficient is not defined.
		if denominator != 0 {
			coefficient = (size * cross - square) / denominator
		}
	}
	return endian.put_f64(digest, .Big, coefficient)
}

@(export)
rz_hash_serial_correlation :: proc "c" (data: [^]u8, length: u64) -> f64 {
	if !util.precondition(data != nil) {
		return 0
	}
	return hash_statistic(Serial_Correlation, data, length)
}

@(export)
rz_hash_plugin_serialcorr: Plugin(Serial_Correlation) = {
	info = {"serialcorr", "LGPL3", "xvilka", "Serial correlation coefficient [-1.0-1.0]", false},
	procs = {
		proc "c" () -> ^Serial_Correlation {return plugin_new(Serial_Correlation)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
