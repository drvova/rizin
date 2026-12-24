// SPDX-FileCopyrightText: 2014-2016 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2014-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// Conversion of the addresses in symbols: the section headers of the image and
// the mapping for images whose code was moved after they were linked.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
NO_ADDRESS :: max(u64)

// Parse the elements of a stream up to its end. Returns nil on failure.
@(private = "file")
parse_list :: proc "contextless" (
	stream: ^Pdb_Stream,
	$T: typeid,
	parse: proc "contextless" (r: ^Pdb_Reader, element: ^T) -> bool,
) -> ^util.List {
	list := util.rz_list_newf(util.free)
	if list == nil {
		return nil
	}
	r := pdb_open_stream(stream)
	// The cursor can be behind elements that were parsed for another purpose.
	for length := 0; length < len(r.data); length += size_of(T) {
		element := (^T)(util.calloc(1, size_of(T)))
		if element == nil {
			util.rz_list_free(list)
			return nil
		}
		if !parse(&r, element) {
			util.free(element)
			util.rz_list_free(list)
			return nil
		}
		util.rz_list_append(list, element)
	}
	pdb_close_stream(stream, r)
	return list
}

@(private = "file")
parse_section_header :: proc "contextless" (r: ^Pdb_Reader, header: ^Pdb_Section_Header) -> bool {
	for &character in header.name {
		pdb_read(r, &character) or_return
	}
	return(
		pdb_read(r, &header.physical_address) &&
		pdb_read(r, &header.virtual_address) &&
		pdb_read(r, &header.size_of_raw_data) &&
		pdb_read(r, &header.pointer_to_raw_data) &&
		pdb_read(r, &header.pointer_to_relocations) &&
		pdb_read(r, &header.pointer_to_line_numbers) &&
		pdb_read(r, &header.number_of_relocations) &&
		pdb_read(r, &header.number_of_line_numbers) &&
		pdb_read(r, &header.characteristics) \
	)
}

// Parse the section headers and replace those of a stream that was parsed before.
pdb_parse_pe_stream :: proc "contextless" (pdb: ^Pdb, stream: ^Pdb_Stream) -> bool {
	if pdb.pe == nil {
		pdb.pe = (^Pdb_Pe_Stream)(util.calloc(1, size_of(Pdb_Pe_Stream)))
		if pdb.pe == nil {
			log_error("Error allocating memory.\n", #procedure)
			return false
		}
	}
	util.rz_list_free(pdb.pe.section_headers)
	pdb.pe.section_headers = parse_list(stream, Pdb_Section_Header, parse_section_header)
	return pdb.pe.section_headers != nil
}

pdb_free_pe_stream :: proc "contextless" (stream: ^Pdb_Pe_Stream) {
	if stream != nil {
		util.rz_list_free(stream.section_headers)
		util.free(stream)
	}
}

@(private = "file")
parse_omap_entry :: proc "contextless" (r: ^Pdb_Reader, entry: ^Pdb_Omap_Entry) -> bool {
	return pdb_read(r, &entry.from) && pdb_read(r, &entry.to)
}

// Parse the entries and replace those of a stream that was parsed before.
pdb_parse_omap_stream :: proc "contextless" (pdb: ^Pdb, stream: ^Pdb_Stream) -> bool {
	if pdb.omap == nil {
		pdb.omap = (^Pdb_Omap_Stream)(util.calloc(1, size_of(Pdb_Omap_Stream)))
		if pdb.omap == nil {
			log_error("Error allocating memory.\n", #procedure)
			return false
		}
	}
	util.rz_list_free(pdb.omap.entries)
	util.free(pdb.omap.froms)
	pdb.omap.froms = nil
	pdb.omap.entries = parse_list(stream, Pdb_Omap_Entry, parse_omap_entry)
	return pdb.omap.entries != nil
}

pdb_free_omap_stream :: proc "contextless" (stream: ^Pdb_Omap_Stream) {
	if stream != nil {
		util.rz_list_free(stream.entries)
		util.free(stream.froms)
		util.free(stream)
	}
}

// Copy the addresses of all entries: first the source, then the target of each one.
@(private = "file")
copy_addresses :: proc "contextless" (entries: ^util.List) -> [^]u64 {
	addresses := ([^]u64)(util.malloc(2 * c.size_t(entries.length) * size_of(u64)))
	if addresses == nil {
		return nil
	}
	node := entries.head
	for i := 0; node != nil; i += 1 {
		entry := (^Pdb_Omap_Entry)(node.val)
		addresses[i] = u64(entry.from)
		addresses[int(entries.length) + i] = u64(entry.to)
		node = node.next
	}
	return addresses
}

// Convert an address of the original image to one of the final image. Returns 0
// if the code at the address was removed.
@(private = "file")
remap :: proc "contextless" (stream: ^Pdb_Omap_Stream, address: u64) -> u64 {
	count := int(stream.entries.length)
	if count == 0 {
		return NO_ADDRESS
	}
	if stream.froms == nil {
		stream.froms = copy_addresses(stream.entries)
		if stream.froms == nil {
			return NO_ADDRESS
		}
	}
	// An entry is valid up to the next one, so find the last one that is not
	// above the address.
	sources, targets := stream.froms[:count], stream.froms[count:][:count]
	low, high := 0, count
	for low < high {
		middle := low + (high - low) / 2
		if address < sources[middle] {
			high = middle
		} else {
			low = middle + 1
		}
	}
	if low == 0 {
		return NO_ADDRESS
	}
	target := targets[low - 1]
	return target + (address - sources[low - 1]) if target != 0 else 0
}

// Convert an offset in a section to an address relative to the start of the
// image. Returns max(u64) if there is none, and 0 if the code was removed.
@(export)
rz_bin_pdb_to_rva :: proc "c" (pdb: ^Pdb, section_offset: ^Pdb_Section_Offset) -> u64 {
	if !util.precondition(pdb != nil && pdb.pe != nil && section_offset != nil) {
		return NO_ADDRESS
	}
	index := u32(section_offset.section_index) - 1
	header := (^Pdb_Section_Header)(util.rz_list_get_n(pdb.pe.section_headers, index))
	if header == nil {
		return NO_ADDRESS
	}
	address := u64(section_offset.offset + header.virtual_address)
	return remap(pdb.omap, address) if pdb.omap != nil else address
}
