// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Digits which rz_bv_div() and rz_bv_mod() keep on the stack, enough for vectors
// with up to 1024 bits.
@(private = "file")
SCRATCH_DIGITS :: 65

// The 64 bits at index * 64. Bits past the end of the vector are zero.
@(private = "file")
limb :: #force_inline proc "contextless" (bv: ^Bit_Vector, index: int) -> u64 {
	if bv.len <= BV_SMALL_BITS {
		return bv.small & bv_mask(bv.len) if index == 0 else 0
	}
	whole := int(bv.len / 64)
	if index < whole {
		return bv_load(bv_bytes(bv), index * 8, false)
	}
	if index > whole || bv.len % 64 == 0 {
		return 0
	}
	return bv_extract(bv_bytes(bv), u64(index) * 64, bv.len % 64, false)
}

// Set the 64 bits at index * 64 of a large vector. Bits past its end are cut off.
@(private = "file")
set_limb :: #force_inline proc "contextless" (bv: ^Bit_Vector, index: int, value: u64) {
	if index < int(bv.len / 64) {
		bv_store(bv_bytes(bv), index * 8, value)
	} else {
		rest := bv.len % 64
		bv_deposit(bv_bytes(bv), u64(index) * 64, rest, value & bv_mask(rest))
	}
}

// Add y, or its complement if INVERTED, and a carry to x, which has the same
// length. Returns the carry.
@(private = "file")
add_limbs :: #force_inline proc "contextless" (x, y: ^Bit_Vector, carry_in: u64, $INVERTED: bool) -> u64 {
	carry := carry_in
	target, operand := bv_bytes(x), bv_bytes(y)
	whole := int(x.len / 64) * 8
	for i := 0; i < whole; i += 8 {
		addend := bv_load(operand, i, false)
		when INVERTED {
			addend = ~addend
		}
		sum, overflow := intrinsics.overflow_add(bv_load(target, i, false), addend)
		result, overflow_carry := intrinsics.overflow_add(sum, carry)
		carry = u64(overflow) | u64(overflow_carry)
		bv_store(target, i, result)
	}
	rest := x.len % 64
	if rest != 0 {
		position := u64(whole) * 8
		addend := bv_extract(operand, position, rest, false)
		when INVERTED {
			addend = ~addend & bv_mask(rest)
		}
		sum := bv_extract(target, position, rest, false) + addend + carry
		carry = sum >> rest & 1
		bv_deposit(target, position, rest, sum & bv_mask(rest))
	}
	return carry
}

// Add 1 to a large vector if INCREMENT, otherwise subtract 1.
@(private = "file")
step_limbs :: proc "contextless" (bv: ^Bit_Vector, $INCREMENT: bool) {
	for i in 0 ..< bv_limb_count(bv.len) {
		value := limb(bv, i)
		when INCREMENT {
			set_limb(bv, i, value + 1)
			if value + 1 != 0 {
				return
			}
		} else {
			set_limb(bv, i, value - 1)
			if value != 0 {
				return
			}
		}
	}
}

// Two's complement of a vector.
@(export)
rz_bv_complement_2_inplace :: proc "c" (bv: ^Bit_Vector) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	if bv.len <= BV_SMALL_BITS {
		bv.small = -bv.small & bv_mask(bv.len)
		return true
	}
	carry := true
	for i in 0 ..< bv_limb_count(bv.len) {
		value := ~limb(bv, i) + u64(carry)
		carry &&= value == 0
		set_limb(bv, i, value)
	}
	return true
}

@(export)
rz_bv_complement_2 :: proc "c" (bv: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(bv != nil) {
		return nil
	}
	result := rz_bv_dup(bv)
	if result != nil {
		rz_bv_complement_2_inplace(result)
	}
	return result
}

// Set x to x + y. carry may be nil.
@(export)
rz_bv_add_inplace :: proc "c" (x, y: ^Bit_Vector, carry: ^c.bool) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	if x.len != y.len || x.len == 0 {
		bv_warn_reached()
		return false
	}
	carry_out: bool
	if x.len <= BV_SMALL_BITS {
		sum, overflow := intrinsics.overflow_add(x.small, y.small)
		x.small = sum & bv_mask(x.len)
		carry_out = overflow || sum > bv_mask(x.len)
	} else {
		carry_out = add_limbs(x, y, 0, false) != 0
	}
	if carry != nil {
		carry^ = c.bool(carry_out)
	}
	return true
}

@(export)
rz_bv_add :: proc "c" (x, y: ^Bit_Vector, carry: ^c.bool) -> ^Bit_Vector {
	if !bv_precondition(x != nil && y != nil) {
		return nil
	}
	if x.len != y.len {
		bv_warn_reached()
		return nil
	}
	result := rz_bv_dup(x)
	if result != nil {
		rz_bv_add_inplace(result, y, carry)
	}
	return result
}

// Set y to -y and x to x + y. borrow, which may be nil, receives the carry of the
// addition. It is set if x >= y and y is not 0.
@(export)
rz_bv_sub_inplace :: proc "c" (x, y: ^Bit_Vector, borrow: ^c.bool) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	return rz_bv_complement_2_inplace(y) && rz_bv_add_inplace(x, y, borrow)
}

// Returns x - y. See rz_bv_sub_inplace() for borrow.
@(export)
rz_bv_sub :: proc "c" (x, y: ^Bit_Vector, borrow: ^c.bool) -> ^Bit_Vector {
	if !bv_precondition(x != nil && y != nil) {
		return nil
	}
	if x.len != y.len {
		return nil
	}
	result := rz_bv_dup(x)
	if result == nil {
		return nil
	}
	is_above: bool
	if x.len <= BV_SMALL_BITS {
		is_above = x.small >= y.small
		result.small = (x.small - y.small) & bv_mask(x.len)
	} else {
		is_above = add_limbs(result, y, 1, true) != 0
	}
	if borrow != nil {
		borrow^ = c.bool(is_above) && !rz_bv_is_zero_vector(y)
	}
	return result
}

// Set x to x * y. The length of y can be different.
@(export)
rz_bv_mul_inplace :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	if !bv_precondition(x.len != 0) {
		return false
	}
	if x.len <= BV_SMALL_BITS {
		x.small = x.small * limb(y, 0) & bv_mask(x.len)
		return true
	}
	y := y
	factor: ^Bit_Vector
	if x == y {
		factor = rz_bv_dup(y)
		if factor == nil {
			return false
		}
		y = factor
	}
	defer rz_bv_free(factor)
	count := bv_limb_count(x.len)
	y_count := bv_limb_count(y.len)
	// The product of limb i only affects the limbs from i on, so x can be replaced
	// from the most significant limb down.
	for i := count - 1; i >= 0; i -= 1 {
		multiplier := limb(x, i)
		set_limb(x, i, 0)
		if multiplier == 0 {
			continue
		}
		carry: u64
		for j := 0; i + j < count && (j < y_count || carry != 0); j += 1 {
			product := u128(multiplier) * u128(limb(y, j)) + u128(limb(x, i + j)) + u128(carry)
			set_limb(x, i + j, u64(product))
			carry = u64(product >> 64)
		}
	}
	return true
}

@(export)
rz_bv_mul :: proc "c" (x, y: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(x != nil && y != nil) {
		return nil
	}
	if x.len != y.len {
		bv_warn_reached()
		return nil
	}
	result := rz_bv_dup(x)
	if result != nil && !rz_bv_mul_inplace(result, y) {
		rz_bv_free(result)
		return nil
	}
	return result
}

@(private = "file")
load_digits :: proc "contextless" (digits: []u32, bv: ^Bit_Vector) -> (significant: int) {
	for &digit, i in digits {
		digit = u32(limb(bv, i / 2) >> (u32(i % 2) * 32))
		if digit != 0 {
			significant = i + 1
		}
	}
	return
}

// Divide a large x by y, which has the same length and is not 0, and set x to the
// remainder if REMAINDER, otherwise to the quotient. This is algorithm D of
// Knuth, TAOCP volume 2, 4.3.1, with digits of 32 bits.
@(private = "file")
divide_large :: proc "contextless" (x, y: ^Bit_Vector, $REMAINDER: bool) -> bool {
	digit_count := bv_limb_count(x.len) * 2
	stack: [2 * SCRATCH_DIGITS]u32 = ---
	scratch: [^]u32 = raw_data(&stack)
	heap: rawptr
	if digit_count >= SCRATCH_DIGITS {
		heap = malloc(c.size_t(2 * digit_count + 1) * size_of(u32))
		if heap == nil {
			return false
		}
		scratch = ([^]u32)(heap)
	}
	defer free(heap)

	// dividend has one more digit for the normalization.
	dividend := scratch[:digit_count + 1]
	divisor := scratch[digit_count + 1:][:digit_count]
	dividend[digit_count] = 0
	m := load_digits(dividend[:digit_count], x)
	n := load_digits(divisor, y)
	if m < n {
		when !REMAINDER {
			rz_bv_set_all(x, false)
		}
		return true
	}

	// Afterwards, the remainder is in the lowest n digits of dividend, shifted by
	// the normalization, and the quotient in the digits above.
	shift: u32
	if n == 1 {
		rest: u64
		for i := m - 1; i >= 0; i -= 1 {
			current := rest << 32 | u64(dividend[i])
			dividend[i + 1] = u32(current / u64(divisor[0]))
			rest = current % u64(divisor[0])
		}
		dividend[0] = u32(rest)
	} else {
		shift = intrinsics.count_leading_zeros(divisor[n - 1])
		for i := n - 1; i > 0; i -= 1 {
			divisor[i] = divisor[i] << shift | u32(u64(divisor[i - 1]) << shift >> 32)
		}
		divisor[0] <<= shift
		for i := m; i > 0; i -= 1 {
			dividend[i] = dividend[i] << shift | u32(u64(dividend[i - 1]) << shift >> 32)
		}
		dividend[0] <<= shift

		high, next := u64(divisor[n - 1]), u64(divisor[n - 2])
		for j := m - n; j >= 0; j -= 1 {
			current := dividend[j:][:n + 1]
			numerator := u64(current[n]) << 32 | u64(current[n - 1])
			quotient := numerator / high
			rest := numerator % high
			for quotient >> 32 != 0 || quotient * next > (rest << 32 | u64(current[n - 2])) {
				quotient -= 1
				rest += high
				if rest >> 32 != 0 {
					break
				}
			}
			borrow: u64
			for i in 0 ..< n {
				product := quotient * u64(divisor[i]) + borrow
				borrow = product >> 32 + u64(current[i] < u32(product))
				current[i] -= u32(product)
			}
			if u64(current[n]) < borrow {
				quotient -= 1
				carry: u64
				for i in 0 ..< n {
					carry += u64(current[i]) + u64(divisor[i])
					current[i] = u32(carry)
					carry >>= 32
				}
			}
			current[n] = u32(quotient)
		}
	}

	when REMAINDER {
		result := dividend[:n]
		if shift != 0 {
			for &digit, i in result {
				above := result[i + 1] if i + 1 < n else 0
				digit = u32((u64(above) << 32 | u64(digit)) >> shift)
			}
		}
	} else {
		result := dividend[n:m + 1]
	}
	for i in 0 ..< digit_count / 2 {
		low := result[2 * i] if 2 * i < len(result) else 0
		high := result[2 * i + 1] if 2 * i + 1 < len(result) else 0
		set_limb(x, i, u64(high) << 32 | u64(low))
	}
	return true
}

// Set x to x / y, or to all ones if y is 0.
@(export)
rz_bv_div_inplace :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil && x.len == y.len) {
		return false
	}
	if rz_bv_is_zero_vector(y) {
		rz_bv_set_all(x, true)
		return true
	}
	if x.len <= BV_SMALL_BITS {
		x.small = x.small / y.small & bv_mask(x.len)
		return true
	}
	return c.bool(divide_large(x, y, false))
}

@(export)
rz_bv_div :: proc "c" (x, y: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(x != nil && y != nil && x.len == y.len) {
		return nil
	}
	result := rz_bv_dup(x)
	if result != nil && !rz_bv_div_inplace(result, y) {
		rz_bv_free(result)
		return nil
	}
	return result
}

// Set x to the remainder of x / y, or keep it if y is 0.
@(export)
rz_bv_mod_inplace :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil && x.len == y.len) {
		return false
	}
	if rz_bv_is_zero_vector(y) {
		return true
	}
	if x.len <= BV_SMALL_BITS {
		x.small = x.small % y.small & bv_mask(x.len)
		return true
	}
	return c.bool(divide_large(x, y, true))
}

@(export)
rz_bv_mod :: proc "c" (x, y: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(x != nil && y != nil && x.len == y.len) {
		return nil
	}
	result := rz_bv_dup(x)
	if result != nil && !rz_bv_mod_inplace(result, y) {
		rz_bv_free(result)
		return nil
	}
	return result
}

// Divide the absolute values of x and y. Negate the quotient if the signs are
// different, and the remainder if any of both is negative.
@(private = "file")
divide_signed :: proc "contextless" (x, y: ^Bit_Vector, $REMAINDER: bool) -> ^Bit_Vector {
	x_negative, y_negative := rz_bv_msb(x), rz_bv_msb(y)
	divisor := y
	if y_negative {
		divisor = rz_bv_complement_2(y)
		if divisor == nil {
			return nil
		}
	}
	defer if y_negative {
		rz_bv_free(divisor)
	}
	result := rz_bv_dup(x)
	if result == nil {
		return nil
	}
	if x_negative {
		rz_bv_complement_2_inplace(result)
	}
	when REMAINDER {
		ok := rz_bv_mod_inplace(result, divisor)
		negate := x_negative || y_negative
	} else {
		ok := rz_bv_div_inplace(result, divisor)
		negate := x_negative != y_negative
	}
	if !ok {
		rz_bv_free(result)
		return nil
	}
	if negate {
		rz_bv_complement_2_inplace(result)
	}
	return result
}

@(export)
rz_bv_sdiv :: proc "c" (x, y: ^Bit_Vector) -> ^Bit_Vector {
	return divide_signed(x, y, false) if bv_precondition(x != nil && y != nil) else nil
}

@(export)
rz_bv_smod :: proc "c" (x, y: ^Bit_Vector) -> ^Bit_Vector {
	return divide_signed(x, y, true) if bv_precondition(x != nil && y != nil) else nil
}

// Predecessor modulo 2^length.
@(export)
rz_bv_pred :: proc "c" (bv: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(bv != nil) {
		return nil
	}
	if bv.len <= BV_SMALL_BITS {
		return rz_bv_new_from_ut64(bv.len, bv.small - 1)
	}
	result := rz_bv_dup(bv)
	if result != nil {
		step_limbs(result, false)
	}
	return result
}

// Successor modulo 2^length.
@(export)
rz_bv_succ :: proc "c" (bv: ^Bit_Vector) -> ^Bit_Vector {
	if !bv_precondition(bv != nil) {
		return nil
	}
	if bv.len <= BV_SMALL_BITS {
		return rz_bv_new_from_ut64(bv.len, bv.small + 1)
	}
	result := rz_bv_dup(bv)
	if result != nil {
		step_limbs(result, true)
	}
	return result
}

// Returns -1, 0 or 1 for x < y, x == y or x > y as unsigned values. The lengths
// must be the same.
@(export)
bv_unsigned_cmp :: proc "c" (x, y: ^Bit_Vector) -> c.int {
	if !bv_precondition(x != nil && y != nil) {
		return 0
	}
	if x.len != y.len {
		bv_warn_reached()
		return 0
	}
	if x.len <= BV_SMALL_BITS {
		a, b := x.small & bv_mask(x.len), y.small & bv_mask(x.len)
		return c.int(a > b) - c.int(a < b)
	}
	for i := bv_limb_count(x.len) - 1; i >= 0; i -= 1 {
		a, b := limb(x, i), limb(y, i)
		if a != b {
			return 1 if a > b else -1
		}
	}
	return 0
}

@(export)
rz_bv_eq :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	return x.len == y.len && bv_unsigned_cmp(x, y) == 0
}

// Returns true if the vectors are different. The lengths should be the same.
@(export)
rz_bv_cmp :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	if x.len != y.len {
		bv_warn_reached()
		return true
	}
	return bv_unsigned_cmp(x, y) != 0
}

@(export)
rz_bv_ule :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	return bv_unsigned_cmp(x, y) <= 0
}

@(export)
rz_bv_sle :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	if !bv_precondition(x != nil && y != nil) {
		return false
	}
	x_negative := rz_bv_msb(x)
	return bv_unsigned_cmp(x, y) <= 0 if x_negative == rz_bv_msb(y) else x_negative
}

@(export)
rz_bv_slt :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	return !rz_bv_sle(y, x) if bv_precondition(x != nil && y != nil) else false
}

@(export)
rz_bv_ult :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	return !rz_bv_ule(y, x) if bv_precondition(x != nil && y != nil) else false
}

@(export)
rz_bv_sgt :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	return !rz_bv_sle(x, y) if bv_precondition(x != nil && y != nil) else false
}

@(export)
rz_bv_ugt :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	return !rz_bv_ule(x, y) if bv_precondition(x != nil && y != nil) else false
}

@(export)
rz_bv_sge :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	return rz_bv_sle(y, x) if bv_precondition(x != nil && y != nil) else false
}

@(export)
rz_bv_uge :: proc "c" (x, y: ^Bit_Vector) -> c.bool {
	return rz_bv_ule(y, x) if bv_precondition(x != nil && y != nil) else false
}

@(export)
rz_bv_is_zero_vector :: proc "c" (bv: ^Bit_Vector) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	if bv.len <= BV_SMALL_BITS {
		return bv.small == 0
	}
	if !bv_precondition(bv.large != nil) {
		return false
	}
	bytes := bv_bytes(bv)
	for i := 0; i + 8 < len(bytes); i += 8 {
		if bv_load(bytes, i, false) != 0 {
			return false
		}
	}
	return bv_load(bytes, len(bytes) - 8, false) == 0
}

@(export)
rz_bv_is_all_one :: proc "c" (bv: ^Bit_Vector) -> c.bool {
	if !bv_precondition(bv != nil) {
		return false
	}
	if bv.len <= BV_SMALL_BITS {
		return bv.small & bv_mask(bv.len) == bv_mask(bv.len)
	}
	for i in 0 ..< bv_limb_count(bv.len) {
		if limb(bv, i) != bv_mask(min(bv.len - u32(i) * 64, 64)) {
			return false
		}
	}
	return true
}

// Count the leading zeros, which are all bits of a zero vector.
@(export)
rz_bv_clz :: proc "c" (bv: ^Bit_Vector) -> u32 {
	if !bv_precondition(bv != nil) {
		return 0
	}
	if bv.len <= BV_SMALL_BITS {
		return bv.len + u32(intrinsics.count_leading_zeros(bv.small & bv_mask(bv.len))) - 64
	}
	for i := bv_limb_count(bv.len) - 1; i >= 0; i -= 1 {
		if value := limb(bv, i); value != 0 {
			width := u32(i) * 64 + 64 - u32(intrinsics.count_leading_zeros(value))
			return bv.len - width
		}
	}
	return bv.len
}

// Count the trailing zeros, which are all bits of a zero vector.
@(export)
rz_bv_ctz :: proc "c" (bv: ^Bit_Vector) -> u32 {
	if !bv_precondition(bv != nil) {
		return 0
	}
	for i in 0 ..< bv_limb_count(bv.len) {
		if value := limb(bv, i); value != 0 {
			return u32(i) * 64 + u32(intrinsics.count_trailing_zeros(value))
		}
	}
	return bv.len
}
