// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import magic "rz:magic/odin"
import util "rz:util/odin"

// There are no signatures of a single byte, so every second address is enough.
@(private = "file")
SIGNATURE_STEP :: 2

@(private = "file")
load_signatures :: proc "contextless" (path: cstring) -> ^magic.Magic {
	signatures := magic.rz_magic_new()
	if signatures == nil {
		log_error("search: cannot initialize RzMagic.\n")
		return nil
	}
	if !magic.rz_magic_load(signatures, path) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "search: failed to load from '%s'.\n", path)
		magic.rz_magic_free(signatures)
		return nil
	}
	return signatures
}

@(private = "file")
magic_is_empty :: proc "c" (user: rawptr) -> c.bool {
	return false
}

@(private = "file")
magic_free :: proc "c" (user: rawptr) {
	util.free(user)
}

// The user is the path of the signatures, because each thread needs its own ones.
@(private = "file")
magic_find :: proc "c" (
	options: ^Find_Options,
	user: rawptr,
	address: u64,
	buffer: ^util.Buffer,
	hits: ^util.Thread_Queue,
	hit_count: ^c.size_t,
) -> c.bool {
	if options == nil {
		log_error("magic_find requires valid find options.\n")
		return false
	}
	hit_count^ = 0
	signatures := load_signatures(cstring(user))
	if signatures == nil {
		return false
	}
	defer magic.rz_magic_free(signatures)

	data := buffer_bytes(buffer)
	for offset := 0; offset < len(data); offset += SIGNATURE_STEP {
		offset += alignment_padding(address + u64(offset), options.alignment)
		if offset >= len(data) {
			break
		}
		rest := data[offset:]
		description := magic.rz_magic_buffer(signatures, raw_data(rest), c.size_t(len(rest)))
		if description == nil {
			continue
		}
		detail := rz_search_hit_detail_string_new(description)
		util.free(rawptr(description))
		if detail == nil {
			log_error("search: failed to allocate magic hit detail.\n")
			return false
		}
		push_hit(hits, hit_count, rz_search_hit_new("magic", address + u64(offset), 0, detail)) or_return
	}
	return true
}

// Returns a collection to search for the signatures in a file or directory, or
// nil on failure.
@(export)
rz_search_collection_magic :: proc "c" (path: cstring) -> ^Collection {
	if !util.precondition(path != nil) {
		return nil
	}
	if !util.rz_file_is_directory(path) && !util.rz_file_exists(path) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "The magic file/directory '%s' does not exist.\n", path)
		return nil
	}
	// Report invalid signatures now instead of in each thread.
	signatures := load_signatures(path)
	if signatures == nil {
		return nil
	}
	magic.rz_magic_free(signatures)
	return rz_search_collection_new_bytes_space(magic_find, magic_is_empty, magic_free, rawptr(util.rz_str_dup(path)))
}
