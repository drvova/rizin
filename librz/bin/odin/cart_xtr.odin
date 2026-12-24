// SPDX-FileCopyrightText: 2025 Ayush Dwivedi <ayushd785@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
free_xtr :: proc "c" (object: rawptr) {
	rz_bin_cart_free((^Cart_Object)(object))
}

@(private = "file")
load :: proc "c" (bin: ^Bin) -> c.bool {
	if !util.precondition(bin != nil && bin.cur != nil) {
		return false
	}
	bin.cur.xtr_obj = rz_bin_cart_new_from_buffer(bin.cur.buf)
	return bin.cur.xtr_obj != nil
}

@(private = "file")
destroy :: proc "c" (bin: ^Bin) {
	if bin == nil || bin.cur == nil {
		return
	}
	free_xtr(bin.cur.xtr_obj)
	bin.cur.xtr_obj = nil
}

@(private = "file")
size :: proc "c" (bin: ^Bin) -> c.int {
	if !util.precondition(bin != nil && bin.cur != nil && bin.cur.xtr_obj != nil) {
		return 0
	}
	return c.int((^Cart_Object)(bin.cur.xtr_obj).file_size)
}

@(private = "file")
extract_from_buffer :: proc "c" (bin: ^Bin, buffer: ^util.Buffer, index: c.int) -> ^Bin_Xtr_Data {
	if !util.precondition(bin != nil && buffer != nil) || index != 0 {
		return nil
	}
	// The current file can be another one than the one which is opened or nil, so its object
	// is not used.
	object := rz_bin_cart_new_from_buffer(buffer)
	if object == nil {
		return nil
	}
	defer rz_bin_cart_free(object)
	payload := rz_bin_cart_extract_buf(buffer, object)
	if payload == nil {
		return nil
	}
	defer util.rz_buf_free(payload)
	metadata := new_zeroed(Bin_Xtr_Metadata)
	if metadata == nil {
		return nil
	}
	metadata.xtr_type = "cart"
	metadata.libname = util.rz_str_dup("cart_payload")
	return rz_bin_xtrdata_new(payload, 0, util.rz_buf_size(payload), 1, metadata)
}

@(private = "file")
extract_all_from_buffer :: proc "c" (bin: ^Bin, buffer: ^util.Buffer) -> ^util.List {
	data := extract_from_buffer(bin, buffer, 0)
	if data == nil {
		return nil
	}
	list := util.rz_list_newf(rz_bin_xtrdata_free)
	if list == nil {
		rz_bin_xtrdata_free(data)
		return nil
	}
	util.rz_list_append(list, data)
	return list
}

@(export)
rz_bin_xtr_plugin_cart: Bin_Xtr_Plugin = {
	name                   = "xtr.cart",
	desc                   = "CaRT (Compressed and RC4 Transport) extractor",
	license                = "LGPL3",
	check_buffer           = rz_bin_cart_check_buffer,
	load                   = load,
	destroy                = destroy,
	size                   = size,
	extract_from_buffer    = extract_from_buffer,
	extractall_from_buffer = extract_all_from_buffer,
	free_xtr               = free_xtr,
}
