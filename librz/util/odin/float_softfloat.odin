// SPDX-FileCopyrightText: 2022 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

// Mirrors the types in softfloat_types.h.
Softfloat16 :: struct {
	v: u16,
}

Softfloat32 :: struct {
	v: u32,
}

Softfloat64 :: struct {
	v: u64,
}

when ODIN_ENDIAN == .Little {
	Softfloat80 :: struct {
		significand:   u64,
		sign_exponent: u16,
	}
} else {
	Softfloat80 :: struct {
		sign_exponent: u16,
		significand:   u64,
	}
}

// The least significant word comes first on every platform.
Softfloat128 :: struct {
	v: [2]u64,
}

#assert(size_of(Softfloat80) == 16)
#assert(size_of(Softfloat128) == 16)

// Mirrors the softfloat_round_* constants.
Softfloat_Rounding_Mode :: enum u8 {
	Nearest_Even = 0,
	To_Zero      = 1,
	Down         = 2,
	Up           = 3,
	Nearest_Away = 4,
}

// Mirrors exceptionFlag_t.
Softfloat_Flag :: enum u8 {
	Inexact   = 0,
	Underflow = 1,
	Overflow  = 2,
	Infinite  = 3,
	Invalid   = 4,
}

Softfloat_Flags :: bit_set[Softfloat_Flag;u8]

@(default_calling_convention = "c")
foreign {
	@(thread_local)
	softfloat_roundingMode: Softfloat_Rounding_Mode
	@(thread_local)
	softfloat_exceptionFlags: Softfloat_Flags
	@(thread_local)
	extF80_roundingPrecision: u8

	f16_add :: proc(a, b: Softfloat16) -> Softfloat16 ---
	f16_sub :: proc(a, b: Softfloat16) -> Softfloat16 ---
	f16_mul :: proc(a, b: Softfloat16) -> Softfloat16 ---
	f16_div :: proc(a, b: Softfloat16) -> Softfloat16 ---
	f16_rem :: proc(a, b: Softfloat16) -> Softfloat16 ---
	f16_mulAdd :: proc(a, b, c: Softfloat16) -> Softfloat16 ---
	f16_sqrt :: proc(a: Softfloat16) -> Softfloat16 ---
	f16_roundToInt :: proc(a: Softfloat16, mode: Softfloat_Rounding_Mode, exact: bool) -> Softfloat16 ---
	f16_to_f32 :: proc(a: Softfloat16) -> Softfloat32 ---
	f16_to_f64 :: proc(a: Softfloat16) -> Softfloat64 ---
	f16_to_extF80 :: proc(a: Softfloat16) -> Softfloat80 ---
	f16_to_f128 :: proc(a: Softfloat16) -> Softfloat128 ---

	f32_add :: proc(a, b: Softfloat32) -> Softfloat32 ---
	f32_sub :: proc(a, b: Softfloat32) -> Softfloat32 ---
	f32_mul :: proc(a, b: Softfloat32) -> Softfloat32 ---
	f32_div :: proc(a, b: Softfloat32) -> Softfloat32 ---
	f32_rem :: proc(a, b: Softfloat32) -> Softfloat32 ---
	f32_mulAdd :: proc(a, b, c: Softfloat32) -> Softfloat32 ---
	f32_sqrt :: proc(a: Softfloat32) -> Softfloat32 ---
	f32_roundToInt :: proc(a: Softfloat32, mode: Softfloat_Rounding_Mode, exact: bool) -> Softfloat32 ---
	f32_to_f16 :: proc(a: Softfloat32) -> Softfloat16 ---
	f32_to_f64 :: proc(a: Softfloat32) -> Softfloat64 ---
	f32_to_extF80 :: proc(a: Softfloat32) -> Softfloat80 ---
	f32_to_f128 :: proc(a: Softfloat32) -> Softfloat128 ---

	f64_add :: proc(a, b: Softfloat64) -> Softfloat64 ---
	f64_sub :: proc(a, b: Softfloat64) -> Softfloat64 ---
	f64_mul :: proc(a, b: Softfloat64) -> Softfloat64 ---
	f64_div :: proc(a, b: Softfloat64) -> Softfloat64 ---
	f64_rem :: proc(a, b: Softfloat64) -> Softfloat64 ---
	f64_mulAdd :: proc(a, b, c: Softfloat64) -> Softfloat64 ---
	f64_sqrt :: proc(a: Softfloat64) -> Softfloat64 ---
	f64_roundToInt :: proc(a: Softfloat64, mode: Softfloat_Rounding_Mode, exact: bool) -> Softfloat64 ---
	f64_to_f16 :: proc(a: Softfloat64) -> Softfloat16 ---
	f64_to_f32 :: proc(a: Softfloat64) -> Softfloat32 ---
	f64_to_extF80 :: proc(a: Softfloat64) -> Softfloat80 ---
	f64_to_f128 :: proc(a: Softfloat64) -> Softfloat128 ---

	extF80_add :: proc(a, b: Softfloat80) -> Softfloat80 ---
	extF80_sub :: proc(a, b: Softfloat80) -> Softfloat80 ---
	extF80_mul :: proc(a, b: Softfloat80) -> Softfloat80 ---
	extF80_div :: proc(a, b: Softfloat80) -> Softfloat80 ---
	extF80_rem :: proc(a, b: Softfloat80) -> Softfloat80 ---
	extF80_sqrt :: proc(a: Softfloat80) -> Softfloat80 ---
	extF80_roundToInt :: proc(a: Softfloat80, mode: Softfloat_Rounding_Mode, exact: bool) -> Softfloat80 ---
	extF80_to_f16 :: proc(a: Softfloat80) -> Softfloat16 ---
	extF80_to_f32 :: proc(a: Softfloat80) -> Softfloat32 ---
	extF80_to_f64 :: proc(a: Softfloat80) -> Softfloat64 ---
	extF80_to_f128 :: proc(a: Softfloat80) -> Softfloat128 ---

	f128_add :: proc(a, b: Softfloat128) -> Softfloat128 ---
	f128_sub :: proc(a, b: Softfloat128) -> Softfloat128 ---
	f128_mul :: proc(a, b: Softfloat128) -> Softfloat128 ---
	f128_div :: proc(a, b: Softfloat128) -> Softfloat128 ---
	f128_rem :: proc(a, b: Softfloat128) -> Softfloat128 ---
	f128_mulAdd :: proc(a, b, c: Softfloat128) -> Softfloat128 ---
	f128_sqrt :: proc(a: Softfloat128) -> Softfloat128 ---
	f128_roundToInt :: proc(a: Softfloat128, mode: Softfloat_Rounding_Mode, exact: bool) -> Softfloat128 ---
	f128_to_f16 :: proc(a: Softfloat128) -> Softfloat16 ---
	f128_to_f32 :: proc(a: Softfloat128) -> Softfloat32 ---
	f128_to_f64 :: proc(a: Softfloat128) -> Softfloat64 ---
	f128_to_extF80 :: proc(a: Softfloat128) -> Softfloat80 ---
}

softfloat80 :: #force_inline proc "contextless" (bits: u128) -> Softfloat80 {
	return {significand = u64(bits), sign_exponent = u16(bits >> 64)}
}

softfloat128 :: #force_inline proc "contextless" (bits: u128) -> Softfloat128 {
	return {{u64(bits), u64(bits >> 64)}}
}

softfloat80_bits :: #force_inline proc "contextless" (value: Softfloat80) -> u128 {
	return u128(value.sign_exponent) << 64 | u128(value.significand)
}

softfloat128_bits :: #force_inline proc "contextless" (value: Softfloat128) -> u128 {
	return u128(value.v[1]) << 64 | u128(value.v[0])
}
