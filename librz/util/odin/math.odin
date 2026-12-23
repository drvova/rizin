// SPDX-FileCopyrightText: 2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

// The C library functions keep the results identical to the C version.
@(private = "file", default_calling_convention = "c")
foreign _ {
	exp :: proc(x: f64) -> f64 ---
	log :: proc(x: f64) -> f64 ---
	sqrt :: proc(x: f64) -> f64 ---
}

// Mirrors RzMathWelfordSums in rz_math.h: running sums for the mean and the
// variance of a stream of values, see Knuth TAOCP vol 2, 3rd edition, page 232.
Welford_Sums :: struct {
	count:                 u64,
	arithmetic_mean:       f64,
	arithmetic_sums:       f64,
	geometric_mean:        f64,
	log_sum:               f64,
	geometric_sums:        f64,
	// Unless it is 0, used in place of values <= 0, which have no geometric mean.
	geometric_replacement: f64,
}

// test_welford_layout checks the C side of the same layout.
#assert(offset_of(Welford_Sums, count) == 0)
#assert(offset_of(Welford_Sums, arithmetic_mean) == 8)
#assert(offset_of(Welford_Sums, arithmetic_sums) == 16)
#assert(offset_of(Welford_Sums, geometric_mean) == 24)
#assert(offset_of(Welford_Sums, log_sum) == 32)
#assert(offset_of(Welford_Sums, geometric_sums) == 40)
#assert(offset_of(Welford_Sums, geometric_replacement) == 48)
#assert(size_of(Welford_Sums) == 56)

@(export)
rz_math_welford_init :: proc "c" (sums: ^Welford_Sums, geometric_replacement: f64) {
	if precondition(sums != nil) {
		sums^ = {geometric_replacement = geometric_replacement}
	}
}

@(export)
rz_math_welford_clear :: proc "c" (sums: ^Welford_Sums) {
	if precondition(sums != nil) {
		sums^ = {}
	}
}

@(export)
rz_math_welford_push :: proc "c" (sums: ^Welford_Sums, value: f64) {
	if !precondition(sums != nil) {
		return
	}
	value := value
	if value <= 0 && sums.geometric_replacement != 0 {
		value = sums.geometric_replacement
	}
	sums.count += 1
	if sums.count == 1 {
		sums.arithmetic_mean = value
		sums.arithmetic_sums = 0
		sums.geometric_mean = value
		sums.log_sum = log(value)
		sums.geometric_sums = 0
		return
	}
	count := f64(sums.count)

	old_mean := sums.arithmetic_mean
	sums.arithmetic_mean = old_mean + (value - old_mean) / count
	sums.arithmetic_sums += (value - old_mean) * (value - sums.arithmetic_mean)

	old_geometric_mean := sums.geometric_mean
	sums.log_sum += log(value)
	sums.geometric_mean = exp(sums.log_sum / count)
	sums.geometric_sums += log(value / old_geometric_mean) * log(value / sums.geometric_mean)
}

// Returns the number of values.
@(export)
rz_math_welford_n :: proc "c" (sums: ^Welford_Sums) -> u64 {
	return sums.count if precondition(sums != nil) else 0
}

@(export)
rz_math_welford_amean :: proc "c" (sums: ^Welford_Sums) -> f64 {
	if !precondition(sums != nil) {
		return 0
	}
	return sums.arithmetic_mean if sums.count > 0 else 0
}

@(export)
rz_math_welford_gmean :: proc "c" (sums: ^Welford_Sums) -> f64 {
	if !precondition(sums != nil) {
		return 0
	}
	return sums.geometric_mean if sums.count > 0 else 0
}

// Returns the variance of the values, not the one of a sample.
@(export)
rz_math_welford_avar :: proc "c" (sums: ^Welford_Sums) -> f64 {
	if !precondition(sums != nil) {
		return 0
	}
	return sums.arithmetic_sums / f64(sums.count) if sums.count > 1 else 0
}

@(export)
rz_math_welford_astddev :: proc "c" (sums: ^Welford_Sums) -> f64 {
	if !precondition(sums != nil) {
		return 0
	}
	return sqrt(rz_math_welford_avar(sums))
}

// Returns the geometric standard deviation of a sample.
@(export)
rz_math_welford_gstddev :: proc "c" (sums: ^Welford_Sums) -> f64 {
	if !precondition(sums != nil) {
		return 0
	}
	return exp(sqrt(sums.geometric_sums / f64(sums.count - 1))) if sums.count > 1 else 0
}
