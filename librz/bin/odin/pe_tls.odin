// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Fails for addresses outside of the image, if its size is known.
@(private = "file")
image_va_to_rva :: proc "contextless" (bin: ^Pe_Object($A), va: A) -> (rva: A, ok: bool) {
	rva = pe_va_to_rva(bin, va)
	size := bin.optional_header.size_of_image
	return rva, size == 0 || (va >= A(pe_image_base(bin)) && rva < A(size))
}

@(private = "file")
store_callback_address :: proc "contextless" (sdb: ^util.Sdb, format: cstring, index: c.int, address: u64) {
	key: [64]u8 = ---
	util.snprintf(raw_data(&key), len(key), format, index)
	util.sdb_num_set(sdb, cstring(raw_data(&key)), address)
}

// Stores the callbacks of thread local storage in the database, where pe_entries()
// finds them.
pe_init_tls :: proc "contextless" (bin: ^Pe_Object($A)) {
	data_directory := &bin.data_directory[.Tls]
	if data_directory.virtual_address == 0 {
		return
	}
	directory := (^Pe_Tls_Directory(A))(util.calloc(1, size_of(Pe_Tls_Directory(A))))
	if directory == nil {
		return
	}
	if !buffer_read_record(bin.b, u64(pe_rva_to_paddr(bin, A(data_directory.virtual_address))), directory) {
		pe_log(.Info, "read (image_tls_directory)\n")
		util.free(directory)
		return
	}
	bin.tls_directory = directory
	if directory.address_of_callbacks == 0 ||
	   directory.end_address_of_raw_data < directory.start_address_of_raw_data {
		return
	}
	callbacks_rva, ok := image_va_to_rva(bin, directory.address_of_callbacks)
	if !ok {
		return
	}
	entry := pe_rva_to_paddr(bin, callbacks_rva)
	for index: c.int = 0; ; index += 1 {
		callback: A
		if !buffer_read(bin.b, u64(entry), &callback) {
			pe_log(.Info, "read (tls_callback)\n")
			return
		}
		if callback == 0 {
			return
		}
		rva := image_va_to_rva(bin, callback) or_break
		store_callback_address(bin.kv, "pe.tls_callback%d_vaddr", index, u64(callback))
		store_callback_address(bin.kv, "pe.tls_callback%d_paddr", index, u64(pe_rva_to_paddr(bin, rva)))
		store_callback_address(bin.kv, "pe.tls_callback%d_haddr", index, u64(entry))
		entry += size_of(A)
	}
}

@(private = "file")
load_callback_address :: proc "contextless" (bin: ^Pe_Object($A), format: cstring, index: c.int) -> u64 {
	key: [64]u8 = ---
	util.snprintf(raw_data(&key), len(key), format, index)
	return u64(A(util.sdb_num_get(bin.kv, cstring(raw_data(&key)))))
}

// The addresses of a function which runs before the entry point.
pe_tls_callback :: proc "contextless" (bin: ^Pe_Object($A), index: c.int) -> (address: Pe_Address, ok: bool) {
	address = {
		paddr = load_callback_address(bin, "pe.tls_callback%d_paddr", index),
		vaddr = load_callback_address(bin, "pe.tls_callback%d_vaddr", index),
		haddr = load_callback_address(bin, "pe.tls_callback%d_haddr", index),
	}
	return address, address.paddr != 0 && address.vaddr != 0 && address.haddr != 0
}
