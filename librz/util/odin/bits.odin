// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

// Copy the low bits of value, in order, to the positions of the bits set in mask.
// For example, 0xfe spread over 0x0301003f is 0x0201003e.
@(export)
rz_bits_spread :: proc "c" (mask, value: u64) -> (result: u64) {
	positions, rest := mask, value
	for positions != 0 {
		if rest & 1 != 0 {
			result |= positions & -positions
		}
		positions &= positions - 1
		rest >>= 1
	}
	return
}
