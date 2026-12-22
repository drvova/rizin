// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Compute the Luhn sum modulo 10 of a string of decimal digits.
// Returns false and leaves result untouched if data is empty or has non-digits.
@(export)
rz_calculate_luhn_value :: proc "c" (data: cstring, result: ^u64) -> c.bool {
	if !precondition(data != nil && result != nil) {
		return false
	}
	digits := string(data)
	if len(digits) == 0 {
		return false
	}

	sum: u64
	doubled := false
	#reverse for symbol in transmute([]u8)digits {
		if symbol < '0' || symbol > '9' {
			return false
		}
		digit := u64(symbol - '0')
		if doubled {
			digit *= 2
		}
		sum += digit / 10 + digit % 10
		doubled = !doubled
	}

	result^ = sum % 10
	return true
}
