// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds divisions by a constant which the compiler replaced by a multiplication.
package rz_core

import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"

// Returns the divisor for a factor, except for a power of 2, or 0 if the factor is not from a
// division.
@(private = "file")
divisor_of :: proc "contextless" (factor: i64) -> i64 {
	SMALLEST :: 0xffffff
	LARGEST_SHIFT :: 16
	magnitude := u64(abs(factor))
	if magnitude < SMALLEST || magnitude > u64(max(u32)) {
		return 0
	}
	factor := factor + 1 << 32 if factor < 0 else factor
	for shift in 32 ..< u64(32 + LARGEST_SHIFT) {
		divisor := (i64(1) << shift + factor - 1) / factor
		// The product wraps
		if divisor > 0 && (max(i64) * factor) >> shift == max(i64) / divisor {
			return divisor
		}
	}
	return 0
}

// Prints the divisor for the option asm.hint.cdiv.
@(private)
print_division :: proc "contextless" (ds: ^Disassembly) {
	op := &ds.analysis_op
	if !ds.settings.hints || !ds.settings.hint_divisions {
		return
	}
	if op.type != arch.OP_TYPE_MOV && op.type != arch.OP_TYPE_MUL {
		return
	}
	esil := esil_of(op)
	for {
		comma := libc.strchr(esil, ',')
		if comma == nil {
			return
		}
		end: [^]u8
		number := i64(libc.strtol(esil, &end, 10))
		if end == comma {
			divisor := divisor_of(number)
			if divisor != 0 {
				cons.rz_cons_printf(ds.core.cons, " ; CDIV: %lld * 2^n", divisor)
				return
			}
		}
		esil = cstring(comma[1:])
	}
}
