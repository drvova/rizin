// SPDX-FileCopyrightText: 2024 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "core:c"
import util "rz:util/odin"

// Each function returns a new list of owned ^Map, or nil on failure. The maps
// only have an fd, perm and interval, which is a part of the requested one. The
// interval {max(u64), 0} requests everything.

@(private = "file")
new_list :: proc "contextless" (kind: cstring, location := #caller_location) -> ^util.List {
	list := util.rz_list_newf(util.free)
	if list == nil {
		util.rz_log(
			#procedure,
			#file,
			u32(location.line),
			.Error,
			nil,
			"io: failed to allocate RzList for %s boundaries.\n",
			kind,
		)
	}
	return list
}

// Appends the requested part of boundaries, if there is one. Frees the list and
// returns false on failure.
@(private = "file")
add_interval :: proc "contextless" (
	io: ^Io,
	list: ^util.List,
	boundaries, requested: util.Address_Interval,
	perm: c.int,
) -> bool {
	part: util.Address_Interval
	if requested == {max(u64), 0} {
		part = boundaries
	} else if boundaries.size != 0 && intervals_overlap(boundaries, requested) {
		part = intersection(boundaries, requested)
	}
	if part.size == 0 {
		return true
	}
	mapped := (^Map)(util.calloc(1, size_of(Map)))
	if mapped == nil || util.rz_list_append(list, mapped) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"io: failed to allocate and append RzIOMap boundaries.\n",
		)
		util.free(mapped)
		util.rz_list_free(list)
		return false
	}
	mapped.interval = part
	mapped.perm = perm
	if io.descriptor != nil {
		mapped.fd = io.descriptor.fd
	}
	return true
}

// The range of the current descriptor
@(export)
rz_io_get_boundaries_raw :: proc "c" (io: ^Io, requested: util.Address_Interval) -> ^util.List {
	if !util.precondition(io != nil) {
		return nil
	}
	size := rz_io_size(io)
	if size == max(u64) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: invalid boundaries (size is UT64_MAX).\n")
		return nil
	}
	list := new_list("RzIOMap")
	if list == nil || !add_interval(io, list, {0, size}, requested, PERM_RWX) {
		return nil
	}
	return list
}

// The ranges of the readable maps whose permissions in perm_mask are perm. They
// can overlap.
@(export)
rz_io_get_boundaries_io_maps :: proc "c" (
	io: ^Io,
	requested: util.Address_Interval,
	perm, perm_mask: c.int,
) -> ^util.List {
	if !util.precondition(io != nil) {
		return nil
	}
	list := new_list("io.maps")
	if list == nil {
		return nil
	}
	for mapped in io_maps(io) {
		if mapped.perm & perm_mask != perm {
			continue
		}
		if mapped.perm & PERM_R == 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Skip adding map '%s' to boundaries, because it is not readable.\n",
				mapped.name,
			)
			continue
		}
		if !add_interval(io, list, mapped.interval, requested, mapped.perm) {
			return nil
		}
	}
	return list
}

// The visible parts of the maps whose permissions in perm_mask are perm
@(export)
rz_io_get_boundaries_io_skyline :: proc "c" (
	io: ^Io,
	requested: util.Address_Interval,
	perm, perm_mask: c.int,
) -> ^util.List {
	if !util.precondition(io != nil) {
		return nil
	}
	list := new_list("io.sky")
	if list == nil {
		return nil
	}
	for item in ([^]util.Skyline_Item)(io.map_skyline.v.a)[:io.map_skyline.v.len] {
		mapped := (^Map)(item.user)
		if mapped.perm & perm_mask != perm {
			continue
		}
		if !add_interval(io, list, item.interval, requested, mapped.perm) {
			return nil
		}
	}
	return list
}
