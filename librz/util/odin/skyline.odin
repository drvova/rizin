// SPDX-FileCopyrightText: 2020 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzInterval in rz_itv.h. The end of the interval is 0 if it contains
// the last address, so comparisons have to use the last address instead.
Address_Interval :: struct {
	addr: u64,
	size: u64,
}

#assert(offset_of(Address_Interval, addr) == 0)
#assert(offset_of(Address_Interval, size) == 8)
#assert(size_of(Address_Interval) == 16)

// Mirrors RzSkylineItem in rz_skyline.h. test_rz_skyline_layout checks the C
// side of all layouts in this file.
Skyline_Item :: struct {
	interval: Address_Interval,
	user:     rawptr,
}

#assert(offset_of(Skyline_Item, interval) == 0)
#assert(offset_of(Skyline_Item, user) == 16)
#assert(size_of(Skyline_Item) == 24 when size_of(rawptr) == 8 else true)

// Mirrors RzSkyline. The elements of the vector are Skyline_Items in ascending
// order, which are not empty and do not overlap, or only {0, 0}.
Skyline :: struct {
	v: Vector,
}

#assert(size_of(Skyline) == size_of(Vector))

@(private = "file")
last_address :: #force_inline proc "contextless" (interval: Address_Interval) -> u64 {
	return interval.addr + interval.size - 1
}

@(private = "file")
skyline_items :: #force_inline proc "contextless" (skyline: ^Skyline) -> []Skyline_Item {
	return ([^]Skyline_Item)(skyline.v.a)[:skyline.v.len]
}

// Add an interval on top of the others, which hides the parts of them it covers.
// An empty interval is valid, but has no effect. The exception is {0, 0}, which
// hides all others: RzIO maps an empty file that way, and writes to it must not
// reach the maps below. It is found at every address until another one is added.
@(export)
rz_skyline_add :: proc "c" (skyline: ^Skyline, interval: Address_Interval, user: rawptr) -> c.bool {
	if !precondition(skyline != nil) {
		return false
	}
	if interval.size == 0 && interval.addr != 0 {
		return true
	}
	last := last_address(interval)
	if !precondition(last >= interval.addr) {
		return false
	}
	if skyline.v.len != 0 && skyline_items(skyline)[0].interval.size == 0 {
		rz_vector_clear(&skyline.v)
	}
	items := skyline_items(skyline)
	// The first item which does not start before the interval.
	low, high := 0, len(items)
	for low < high {
		middle := low + (high - low) / 2
		if items[middle].interval.addr < interval.addr {
			low = middle + 1
		} else {
			high = middle
		}
	}
	slot := low

	if slot > 0 {
		previous := &items[slot - 1]
		previous_last := last_address(previous.interval)
		if previous_last >= interval.addr {
			previous.interval.size = interval.addr - previous.interval.addr
		}
		if previous_last > last {
			// The interval is inside of the previous item, whose rest follows it.
			added := [2]Skyline_Item {
				{interval, user},
				{{last + 1, previous_last - last}, previous.user},
			}
			rz_vector_insert_range(&skyline.v, c.size_t(slot), &added, len(added))
			return true
		}
	}

	covered_end := slot
	for covered_end < len(items) && last_address(items[covered_end].interval) <= last {
		covered_end += 1
	}
	if covered_end < len(items) && items[covered_end].interval.addr <= last {
		next := &items[covered_end].interval
		next^ = {last + 1, last_address(next^) - last}
	}
	added := Skyline_Item{interval, user}
	if covered_end == slot {
		rz_vector_insert(&skyline.v, c.size_t(slot), &added)
		return true
	}
	items[slot] = added
	rz_vector_remove_range(&skyline.v, c.size_t(slot + 1), c.size_t(covered_end - slot - 1), nil)
	return true
}

// Returns the first item which contains one of the length addresses starting at
// addr, or nil.
@(export)
rz_skyline_get_item_intersect :: proc "c" (skyline: ^Skyline, addr, length: u64) -> ^Skyline_Item {
	if length == 0 || !precondition(skyline != nil) {
		return nil
	}
	last := addr + (length - 1)
	if !precondition(last >= addr) {
		return nil
	}
	items := skyline_items(skyline)
	low, high := 0, len(items)
	for low < high {
		middle := low + (high - low) / 2
		if last_address(items[middle].interval) < addr {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low == len(items) || items[low].interval.addr > last {
		return nil
	}
	return &items[low]
}
