// SPDX-FileCopyrightText: 2025 Ayush Dwivedi <ayushd785@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import crypto "rz:crypto/odin"
import util "rz:util/odin"

// CaRT, a container with one compressed and encrypted file, see
// https://github.com/CybercentreCanada/cart

@(private = "file")
CART_VERSION :: 1

// The sizes in the file, where the members have no padding.
@(private = "file")
CART_HEADER_SIZE :: 38
@(private = "file")
CART_FOOTER_SIZE :: 28

@(private = "file")
CART_KEY_SIZE :: 16

@(private = "file")
CART_MAX_DATA_SIZE :: 256 * 1024 * 1024

// Mirrors CartHeader.
Cart_Header :: struct {
	magic:          [4]u8,
	version:        u16,
	reserved:       u64,
	// Only zeros if the default key is used.
	key:            [CART_KEY_SIZE]u8,
	// The size of the optional header between this one and the data.
	opt_header_len: u64,
}

// Mirrors CartFooter.
Cart_Footer :: struct {
	magic:          [4]u8,
	reserved:       u64,
	// The optional footer is between the data and this one.
	opt_footer_pos: u64,
	opt_footer_len: u64,
}

// Mirrors CartObj in cart.h.
Cart_Object :: struct {
	header:     Cart_Header,
	footer:     Cart_Footer,
	data_start: u64,
	data_len:   u64,
	file_size:  u64,
}
#assert(offset_of(Cart_Object, footer) == 40)
#assert(offset_of(Cart_Object, data_start) == 72)
#assert(size_of(Cart_Object) == 96)

@(private = "file")
warn :: #force_inline proc "contextless" (message, procedure: cstring) {
	log_text(.Warn, "CaRT: %s\n", message, procedure)
}

// Whether the buffer has the magics of a container.
@(export)
rz_bin_cart_check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	size := util.rz_buf_size(buffer)
	if size < CART_HEADER_SIZE + CART_FOOTER_SIZE {
		return false
	}
	magic: [4]u8
	if !buffer_read(buffer, 0, &magic) || magic != "CART" {
		return false
	}
	return c.bool(buffer_read(buffer, size - CART_FOOTER_SIZE, &magic) && magic == "TRAC")
}

@(private = "file")
read_header :: proc "contextless" (buffer: ^util.Buffer, header: ^Cart_Header) -> bool {
	cursor := Loader_Cursor {
		buffer = buffer,
	}
	loader_read(&cursor, &header.magic) or_return
	loader_read(&cursor, &header.version) or_return
	loader_read(&cursor, &header.reserved) or_return
	loader_read(&cursor, &header.key) or_return
	loader_read(&cursor, &header.opt_header_len) or_return
	if header.version != CART_VERSION {
		util.rz_log(
			"rz_bin_cart_new_from_buffer",
			#file,
			#line,
			.Warn,
			nil,
			"CaRT: Unsupported version %d (expected %d)\n",
			c.int(header.version),
			c.int(CART_VERSION),
		)
		return false
	}
	if header.reserved != 0 {
		warn("Invalid header reserved value (expected 0)", "rz_bin_cart_new_from_buffer")
		return false
	}
	return true
}

// The optional footer has to end where this one starts.
@(private = "file")
read_footer :: proc "contextless" (buffer: ^util.Buffer, start: u64, footer: ^Cart_Footer) -> bool {
	cursor := Loader_Cursor {
		buffer = buffer,
		offset = start,
	}
	loader_read(&cursor, &footer.magic) or_return
	loader_read(&cursor, &footer.reserved) or_return
	loader_read(&cursor, &footer.opt_footer_pos) or_return
	loader_read(&cursor, &footer.opt_footer_len) or_return
	if footer.reserved != 0 {
		warn("Invalid footer reserved value (expected 0)", "rz_bin_cart_new_from_buffer")
		return false
	}
	if footer.opt_footer_pos > start || footer.opt_footer_len != start - footer.opt_footer_pos {
		warn("Invalid footer position/length", "rz_bin_cart_new_from_buffer")
		return false
	}
	return true
}

@(private = "file")
read_container :: proc "contextless" (buffer: ^util.Buffer, object: ^Cart_Object) -> bool {
	object.file_size = util.rz_buf_size(buffer)
	read_header(buffer, &object.header) or_return
	read_footer(buffer, object.file_size - CART_FOOTER_SIZE, &object.footer) or_return
	data_end := object.footer.opt_footer_pos
	if data_end < CART_HEADER_SIZE || object.header.opt_header_len > data_end - CART_HEADER_SIZE {
		warn("Invalid data block boundaries", "rz_bin_cart_new_from_buffer")
		return false
	}
	object.data_start = CART_HEADER_SIZE + object.header.opt_header_len
	object.data_len = data_end - object.data_start
	return true
}

// Parse the headers of a container. Returns nil if they are not valid, otherwise an
// object to be released with rz_bin_cart_free().
@(export)
rz_bin_cart_new_from_buffer :: proc "c" (buffer: ^util.Buffer) -> ^Cart_Object {
	if !util.precondition(buffer != nil) || !rz_bin_cart_check_buffer(buffer) {
		return nil
	}
	object := new_zeroed(Cart_Object)
	if object == nil {
		return nil
	}
	if !read_container(buffer, object) {
		util.free(object)
		return nil
	}
	return object
}

@(export)
rz_bin_cart_free :: proc "c" (object: ^Cart_Object) {
	util.free(object)
}

// Returns the decrypted data to be released with free(), or nil.
@(private = "file")
decrypt_data :: proc "contextless" (buffer: ^util.Buffer, object: ^Cart_Object) -> [^]u8 {
	encrypted := ([^]u8)(util.malloc(c.size_t(object.data_len)))
	if encrypted == nil {
		return nil
	}
	defer util.free(encrypted)
	if !buffer_read_slice(buffer, object.data_start, encrypted[:object.data_len]) {
		return nil
	}
	decrypted := ([^]u8)(util.malloc(c.size_t(object.data_len)))
	if decrypted == nil {
		return nil
	}
	key := object.header.key
	if key == {} {
		// The first digits of pi, twice.
		key = {3, 1, 4, 1, 5, 9, 2, 6, 3, 1, 4, 1, 5, 9, 2, 6}
	}
	crypto.rz_rc4_crypt(&key[0], CART_KEY_SIZE, encrypted, decrypted, c.int(object.data_len))
	return decrypted
}

// Returns the file in the container to be released with free(), or nil. size is set
// to 0 on failure.
@(export)
rz_bin_cart_extract :: proc "c" (buffer: ^util.Buffer, object: ^Cart_Object, size: ^c.int) -> [^]u8 {
	if !util.precondition(buffer != nil && object != nil && size != nil) {
		return nil
	}
	size^ = 0
	if object.data_len == 0 {
		warn("Empty data block", "rz_bin_cart_extract")
		return nil
	}
	if object.data_len > CART_MAX_DATA_SIZE {
		warn("Data block too large", "rz_bin_cart_extract")
		return nil
	}
	decrypted := decrypt_data(buffer, object)
	if decrypted == nil {
		return nil
	}
	defer util.free(decrypted)
	extracted_size: c.int
	extracted := util.rz_inflate(decrypted, c.int(object.data_len), nil, &extracted_size)
	if extracted == nil {
		warn("Failed to decompress payload", "rz_bin_cart_extract")
		return nil
	}
	size^ = extracted_size
	return extracted
}

// Like rz_bin_cart_extract(), but returns a buffer.
@(export)
rz_bin_cart_extract_buf :: proc "c" (buffer: ^util.Buffer, object: ^Cart_Object) -> ^util.Buffer {
	if !util.precondition(buffer != nil && object != nil) {
		return nil
	}
	size: c.int
	extracted := rz_bin_cart_extract(buffer, object, &size)
	if extracted == nil {
		return nil
	}
	result := util.rz_buf_new_with_pointers(extracted, u64(size), true)
	if result == nil {
		util.free(extracted)
	}
	return result
}
