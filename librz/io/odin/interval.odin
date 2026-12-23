// SPDX-FileCopyrightText: 2017-2020 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2017-2020 MaskRay <i@maskray.me>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import util "rz:util/odin"

// The functions of rz_itv.h, which only exist as inline functions in C. The end
// of an interval is 0 if it contains the last address.

interval_end :: #force_inline proc "contextless" (interval: util.Address_Interval) -> u64 {
	return interval.addr + interval.size
}

interval_contains :: #force_inline proc "contextless" (interval: util.Address_Interval, addr: u64) -> bool {
	end := interval_end(interval)
	return interval.addr <= addr && (end == 0 || addr < end)
}

intervals_overlap :: #force_inline proc "contextless" (a, b: util.Address_Interval) -> bool {
	a_end, b_end := interval_end(a), interval_end(b)
	return (b_end == 0 || a.addr < b_end) && (a_end == 0 || b.addr < a_end)
}

// The intervals have to overlap.
intersection :: #force_inline proc "contextless" (a, b: util.Address_Interval) -> util.Address_Interval {
	addr := max(a.addr, b.addr)
	// An end of 0 is the highest one.
	last := min(interval_end(a) - 1, interval_end(b) - 1)
	return {addr, last + 1 - addr}
}

// Whether a range continues at 0 behind the last address.
reaches_over_end :: #force_inline proc "contextless" (addr, size: u64) -> bool {
	return size != 0 && addr + (size - 1) < addr
}
