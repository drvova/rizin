// SPDX-FileCopyrightText: 2026 vk3089790-arch <vk3089790@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// The C implementation keeps results identical to those of the C backend.
foreign import libm "system:m"

@(default_calling_convention = "c")
foreign libm {
	log2 :: proc(x: f64) -> f64 ---
}

// Mirrors RzMutualInfo in rz_mutual_info.h, which C callers allocate.
Mutual_Info :: struct {
	joint_count: [256][256]u64,
	size:        u64,
}

#assert(size_of(Mutual_Info) == (256 * 256 + 1) * size_of(u64))
#assert(offset_of(Mutual_Info, size) == 256 * 256 * size_of(u64))

@(export)
rz_mutual_info_init :: proc "c" (ctx: ^Mutual_Info) -> c.bool {
	if !precondition(ctx != nil) {
		return false
	}
	ctx^ = {}
	return true
}

// Count the pairs formed by the bytes of a and b, which both have length bytes.
@(export)
rz_mutual_info_update :: proc "c" (ctx: ^Mutual_Info, a, b: [^]u8, length: c.size_t) -> c.bool {
	if !precondition(ctx != nil && a != nil && b != nil) {
		return false
	}
	for index in 0 ..< length {
		ctx.joint_count[a[index]][b[index]] += 1
	}
	ctx.size += u64(length)
	return true
}

// Return the sum of p(x,y) * log2(p(x,y) / (p(x) * p(y))) in bits over all pairs
// that were counted, or 0 if there are none.
@(export)
rz_mutual_info_final :: proc "c" (ctx: ^Mutual_Info) -> f64 {
	if !precondition(ctx != nil) || ctx.size == 0 {
		return 0
	}
	count_a, count_b: [256]u64
	for &row, x in ctx.joint_count {
		for count, y in row {
			count_a[x] += count
			count_b[y] += count
		}
	}

	size := f64(ctx.size)
	information: f64
	for &row, x in ctx.joint_count {
		for count, y in row {
			if count == 0 {
				continue
			}
			joint := f64(count) / size
			marginal_a := f64(count_a[x]) / size
			marginal_b := f64(count_b[y]) / size
			information += joint * log2(joint / (marginal_a * marginal_b))
		}
	}
	return information
}
