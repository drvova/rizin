// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import hash "rz:hash/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_file_hash_free :: proc(hash: ^Bin_File_Hash) ---
}

@(private = "file")
has_prefix :: proc "contextless" (text, prefix: cstring) -> bool {
	return libc.strncmp(text, prefix, len(prefix)) == 0
}

// Adds the result of the algorithm in the form of its command line output.
@(private = "file")
add_hash :: proc "contextless" (cfg: ^hash.Hash_Cfg, name: cstring, hashes: ^util.Pointer_Vector) -> bool {
	size: u32
	digest := hash.rz_hash_cfg_get_result(cfg, name, &size)
	if digest == nil {
		return false
	}
	text: [256]u8
	switch {
	case has_prefix(name, "entropy"), has_prefix(name, "temperature"):
		value := transmute(f64)u64(intrinsics.unaligned_load((^u64be)(digest)))
		util.snprintf(raw_data(&text), size_of(text), "%f", value)
	case util.strcmp(name, "ssdeep") == 0:
		util.snprintf(raw_data(&text), size_of(text), "%s", cstring(digest))
	case:
		util.rz_hex_bin2str(digest, c.int(size), raw_data(&text))
	}

	file_hash := (^Bin_File_Hash)(util.calloc(1, size_of(Bin_File_Hash)))
	if file_hash == nil {
		log_error("Cannot allocate RzBinFileHash\n", #procedure)
		return false
	}
	file_hash.type = util.rz_str_dup(name)
	file_hash.hex = util.rz_str_dup(cstring(raw_data(&text)))
	util.rz_vector_push(&hashes.v, &file_hash)
	return true
}

@(private = "file")
update_hashes :: proc "c" (data: [^]u8, size: u64, user: rawptr) -> u64 {
	return size if hash.rz_hash_cfg_update((^hash.Hash_Cfg)(user), data, size) else 0
}

// Adds the hashes of the whole buffer with all algorithms, which are names.
@(private = "file")
hash_buffer :: proc "contextless" (
	registry: ^hash.Hash,
	algorithms: ^util.List,
	buffer: ^util.Buffer,
	hashes: ^util.Pointer_Vector,
) -> bool {
	cfg := hash.rz_hash_cfg_new(registry)
	if cfg == nil {
		return false
	}
	defer hash.rz_hash_cfg_free(cfg)
	if algorithms == nil {
		log_error("bin: default hashes: no default hashes configured\n", #procedure)
		return false
	}
	node := algorithms.head
	for name in next_value(&node) {
		if !hash.rz_hash_cfg_configure(cfg, cstring(name)) {
			return false
		}
	}
	size := util.rz_buf_size(buffer)
	if !hash.rz_hash_cfg_init(cfg) ||
	   util.rz_buf_fwd_scan(buffer, 0, size, update_hashes, cfg) != size ||
	   !hash.rz_hash_cfg_final(cfg) {
		return false
	}
	node = algorithms.head
	for name in next_value(&node) {
		if !add_hash(cfg, cstring(name), hashes) {
			return false
		}
	}
	return true
}

// Returns new ^Bin_File_Hash of the whole file on disk with the algorithms in
// bin.default_hashes, and those of the plugin. Returns nil if the file is empty
// or has more than limit bytes.
@(export)
rz_bin_file_compute_hashes :: proc "c" (bin: ^Bin, file: ^Bin_File, limit: u64) -> ^util.Pointer_Vector {
	if !util.precondition(bin != nil && file != nil && file.o != nil) {
		return nil
	}
	buffer := util.rz_buf_new_with_io_fd(&bin.iob, file.fd)
	defer util.rz_buf_free(buffer)
	size := util.rz_buf_size(buffer)
	if size == 0 {
		return nil
	}
	if size > limit {
		if bin.verbose {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "rz_bin_file_hash: file exceeds bin.hashlimit\n")
		}
		return nil
	}
	hashes := util.rz_pvector_new(util.Pointer_Free(rz_bin_file_hash_free))
	if hashes == nil {
		log_error("Cannot allocate file hash list\n", #procedure)
		return nil
	}
	if !hash_buffer(bin.hash, bin.default_hashes, buffer, hashes) {
		util.rz_pvector_free(hashes)
		return nil
	}
	if plugin := file.o.plugin; plugin != nil && plugin.hashes != nil {
		plugin_hashes := plugin.hashes(file)
		util.rz_pvector_join(hashes, plugin_hashes)
		util.rz_pvector_free(plugin_hashes)
	}
	return hashes
}

// Sets the hashes of the current file and returns the previous ones. Both are
// owned vectors of ^Bin_File_Hash.
@(export)
rz_bin_file_set_hashes :: proc "c" (bin: ^Bin, hashes: ^util.Pointer_Vector) -> ^util.Pointer_Vector {
	if !util.precondition(bin != nil && bin.cur != nil && bin.cur.o != nil && bin.cur.o.info != nil) {
		return nil
	}
	info := bin.cur.o.info
	previous := info.file_hashes
	info.file_hashes = hashes
	return previous
}
