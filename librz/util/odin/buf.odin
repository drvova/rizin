// SPDX-FileCopyrightText: 2009-2020 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

@(default_calling_convention = "c", private = "file")
foreign _ {
	memchr :: proc(data: rawptr, value: c.int, size: c.size_t) -> rawptr ---
}

BUFFER_SEEK_SET :: 0
BUFFER_SEEK_CURRENT :: 1
BUFFER_SEEK_END :: 2

@(private = "file")
SCAN_BLOCK :: 0x1000

@(private = "file")
STRING_BLOCK :: 32

// Limit of the padding of a signed LEB128, because some buffers can be read
// endlessly after their end.
@(private = "file")
SLEB128_MAX_LENGTH :: 128

// Mirrors RzBufferType in rz_buf.h.
Buffer_Type :: enum c.int {
	Invalid,
	File,
	Io_Fd,
	Io,
	Bytes,
	Mmap,
	Sparse,
	Ref,
	Custom,
}

// Mirrors RzBufferMethods, which C code implements for its own buffers. Every
// method can be nil.
Buffer_Methods :: struct {
	init:           proc "c" (buffer: ^Buffer, user: rawptr) -> c.bool,
	fini:           proc "c" (buffer: ^Buffer) -> c.bool,
	read:           proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64,
	write:          proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64,
	get_size:       proc "c" (buffer: ^Buffer) -> u64,
	resize:         proc "c" (buffer: ^Buffer, size: u64) -> c.bool,
	seek:           proc "c" (buffer: ^Buffer, address: i64, whence: c.int) -> i64,
	get_whole_buf:  proc "c" (buffer: ^Buffer, size: ^u64) -> [^]u8,
	free_whole_buf: proc "c" (buffer: ^Buffer),
}

// Mirrors RzBuffer.
Buffer :: struct {
	type:          Buffer_Type,
	methods:       ^Buffer_Methods,
	priv:          rawptr,
	// A copy of the content for backends without get_whole_buf. It does not
	// follow later changes.
	whole_buf:     [^]u8,
	readonly:      c.bool,
	overflow_byte: u8,
	// Number of references in addition to the first one.
	refctr:        c.int,
	fd:            c.int,
}

// test_rz_buf_layout checks the C side of the same layouts.
#assert(offset_of(Buffer, methods) == size_of(rawptr))
#assert(offset_of(Buffer, priv) == 2 * size_of(rawptr))
#assert(offset_of(Buffer, whole_buf) == 3 * size_of(rawptr))
#assert(offset_of(Buffer, readonly) == 4 * size_of(rawptr))
#assert(offset_of(Buffer, overflow_byte) == 4 * size_of(rawptr) + 1)
#assert(offset_of(Buffer, refctr) == 4 * size_of(rawptr) + 4)
#assert(offset_of(Buffer, fd) == 4 * size_of(rawptr) + 8)
#assert(size_of(Buffer) == (48 when size_of(rawptr) == 8 else 28))
#assert(offset_of(Buffer_Methods, read) == 2 * size_of(rawptr))
#assert(offset_of(Buffer_Methods, get_size) == 4 * size_of(rawptr))
#assert(offset_of(Buffer_Methods, seek) == 6 * size_of(rawptr))
#assert(offset_of(Buffer_Methods, free_whole_buf) == 8 * size_of(rawptr))
#assert(size_of(Buffer_Methods) == 9 * size_of(rawptr))

Buffer_Scan :: proc "c" (data: [^]u8, length: u64, user: rawptr) -> u64

// Counterpart of rz_seek_offset(): returns the offset address is relative to by
// whence, or -1 if the result would be negative or exceed max(i64).
buffer_seek_offset :: #force_inline proc "contextless" (current, length: u64, address: i64, whence: c.int) -> i64 {
	start: i64
	switch whence {
	case BUFFER_SEEK_SET:
		return max(address, -1)
	case BUFFER_SEEK_CURRENT:
		start = i64(current)
	case BUFFER_SEEK_END:
		start = i64(length)
	case:
		warn_if_reached()
		return -1
	}
	offset, overflow := intrinsics.overflow_add(start, address)
	return -1 if overflow else max(offset, -1)
}

// Counterpart of seek_io_offset(): seeks in the whole address space of an IO, while
// buffer_seek_offset() ends at max(i64). address is relative to the start if whence is not
// BUFFER_SEEK_CURRENT, because an IO has no end. All values are valid for BUFFER_SEEK_SET, the
// negative ones are the upper half of the addresses. Returns max(i64) for all offsets which
// are not expressible, or -1 if the seek leaves the address space.
buffer_seek_io_offset :: proc "contextless" (offset: ^u64, address: i64, whence: c.int) -> i64 {
	start := offset^ if whence == BUFFER_SEEK_CURRENT else 0
	target := start + u64(address)
	if whence != BUFFER_SEEK_SET && (target > start if address < 0 else target < start) {
		return -1
	}
	offset^ = target
	return i64(min(target, u64(max(i64))))
}

// Bytes and mapped files share their implementation of everything except
// resizing, and are called directly instead of through the method table.
@(private = "file")
is_in_memory :: #force_inline proc "contextless" (buffer: ^Buffer) -> bool {
	return buffer.type == .Bytes || buffer.type == .Mmap
}

// Same as rz_buf_read() of one byte, without a call if the content is in memory.
@(private = "file")
read_byte :: #force_inline proc "contextless" (buffer: ^Buffer, result: ^u8) -> bool {
	if is_in_memory(buffer) {
		bytes := (^Bytes_Buffer)(buffer.priv)
		if bytes.offset < bytes.length {
			result^ = bytes.data[bytes.offset]
			bytes.offset += 1
			return true
		}
	}
	return rz_buf_read(buffer, result, 1) == 1
}

@(private = "file")
release_whole_buf :: proc "contextless" (buffer: ^Buffer) {
	if buffer.methods.get_whole_buf == nil {
		free(buffer.whole_buf)
		buffer.whole_buf = nil
	} else if buffer.methods.free_whole_buf != nil {
		buffer.methods.free_whole_buf(buffer)
	}
}

// Returns the content, which belongs to the buffer and is valid until the next
// change. It is nil on failure or if a mapped file is empty.
@(private = "file")
get_whole_buf :: proc "contextless" (buffer: ^Buffer, size: ^u64) -> [^]u8 {
	if !precondition(buffer != nil && size != nil) {
		return nil
	}
	release_whole_buf(buffer)
	if is_in_memory(buffer) {
		return bytes_get_whole_buf(buffer, size)
	}
	if buffer.methods.get_whole_buf != nil {
		return buffer.methods.get_whole_buf(buffer, size)
	}
	length := rz_buf_size(buffer)
	if length == max(u64) {
		return nil
	}
	buffer.whole_buf = ([^]u8)(malloc(c.size_t(length)))
	if buffer.whole_buf == nil {
		return nil
	}
	if rz_buf_read_at(buffer, 0, buffer.whole_buf, length) < 0 {
		free(buffer.whole_buf)
		buffer.whole_buf = nil
		return nil
	}
	size^ = length
	return buffer.whole_buf
}

@(private = "file")
new_bytes :: proc "contextless" (configuration: Bytes_Configuration) -> ^Buffer {
	configuration := configuration
	return rz_buf_new_with_methods(&buffer_bytes_methods, &configuration, .Bytes)
}

// Returns a buffer of length zeros.
@(export)
rz_buf_new_empty :: proc "c" (length: u64) -> ^Buffer {
	data := ([^]u8)(calloc(c.size_t(length), 1))
	if data == nil {
		return nil
	}
	buffer := new_bytes({backing = data, length = length, take_ownership = true})
	if buffer == nil {
		free(data)
	}
	return buffer
}

// Access the file at path with regular reads and writes. perm and mode are the
// arguments of rz_sys_open().
@(export)
rz_buf_new_file :: proc "c" (path: cstring, perm, mode: c.int) -> ^Buffer {
	configuration := File_Configuration{path, perm, mode}
	return rz_buf_new_with_methods(&buffer_file_methods, &configuration, .File)
}

// Map the file at path. io can be nil, otherwise its settings decide how reads
// after the end are handled.
@(export)
rz_buf_new_mmap :: proc "c" (path: cstring, perm, mode: c.int, io: rawptr) -> ^Buffer {
	if !precondition(path != nil) {
		return nil
	}
	configuration := Mmap_Configuration{path, perm, mode, (^Io)(io)}
	return rz_buf_new_with_methods(&buffer_mmap_methods, &configuration, .Mmap)
}

// Returns a read-only view of a part of parent, which it keeps a reference to.
@(export)
rz_buf_new_slice :: proc "c" (parent: ^Buffer, offset, size: u64) -> ^Buffer {
	configuration := Slice_Configuration{parent, offset, size}
	return rz_buf_new_with_methods(&buffer_ref_methods, &configuration, .Ref)
}

// Returns a buffer with a copy of the content of the file at path.
@(export)
rz_buf_new_slurp :: proc "c" (path: cstring) -> ^Buffer {
	length: c.size_t
	data := rz_file_slurp(path, &length)
	if data == nil {
		return nil
	}
	return new_bytes({backing = data, length = u64(length), take_ownership = true})
}

// Returns an empty buffer which only stores the areas that are written. Other
// bytes are read as overflow_byte.
@(export)
rz_buf_new_sparse :: proc "c" (overflow_byte: u8) -> ^Buffer {
	configuration := Sparse_Configuration{nil, .Sparse}
	buffer := rz_buf_new_with_methods(&buffer_sparse_methods, &configuration, .Sparse)
	if buffer != nil {
		buffer.overflow_byte = overflow_byte
	}
	return buffer
}

// Same as rz_buf_new_sparse(), but other bytes are read from base.
@(export)
rz_buf_new_sparse_overlay :: proc "c" (base: ^Buffer, write_mode: Sparse_Write_Mode) -> ^Buffer {
	if !precondition(base != nil) {
		return nil
	}
	configuration := Sparse_Configuration{base, write_mode}
	return rz_buf_new_with_methods(&buffer_sparse_methods, &configuration, .Sparse)
}

// Returns a buffer with a copy of the content of source.
@(export)
rz_buf_new_with_buf :: proc "c" (source: ^Buffer) -> ^Buffer {
	size: u64
	data := get_whole_buf(source, &size)
	return rz_buf_new_with_bytes(data, size)
}

// Returns a buffer with a copy of bytes, which can only be nil if length is 0.
@(export)
rz_buf_new_with_bytes :: proc "c" (bytes: [^]u8, length: u64) -> ^Buffer {
	if !precondition(bytes != nil || length == 0) {
		return nil
	}
	return new_bytes({source = bytes, length = length})
}

// Returns a buffer which takes ownership of bytes, allocated with malloc().
@(export)
rz_buf_new_from_bytes :: proc "c" (bytes: [^]u8, length: u64) -> ^Buffer {
	if !precondition((bytes != nil) == (length != 0)) {
		return nil
	}
	return new_bytes({backing = bytes, length = length, take_ownership = true})
}

// Access the descriptor fd of the RzIOBind, which must outlive the buffer.
@(export)
rz_buf_new_with_io_fd :: proc "c" (io_bind: rawptr, fd: c.int) -> ^Buffer {
	if !precondition(io_bind != nil && fd >= 0) {
		return nil
	}
	configuration := Io_Fd_Buffer{(^Io_Bind)(io_bind), fd}
	return rz_buf_new_with_methods(&buffer_io_fd_methods, &configuration, .Io_Fd)
}

// Access the address space of the RzIOBind, which must outlive the buffer.
@(export)
rz_buf_new_with_io :: proc "c" (io_bind: rawptr) -> ^Buffer {
	if !precondition(io_bind != nil) {
		return nil
	}
	return rz_buf_new_with_methods(&buffer_io_methods, io_bind, .Io)
}

// Returns a buffer with a custom backend. methods must outlive it, and user is
// only passed to the init method.
@(export)
rz_buf_new_with_methods :: proc "c" (methods: ^Buffer_Methods, user: rawptr, type: Buffer_Type) -> ^Buffer {
	buffer := (^Buffer)(calloc(1, size_of(Buffer)))
	if buffer == nil {
		return nil
	}
	buffer.type = type
	buffer.methods = methods
	is_initialized: bool
	#partial switch type {
	case .Bytes:
		is_initialized = bytes_init(buffer, user)
	case .Mmap:
		is_initialized = mmap_init(buffer, user)
	case:
		is_initialized = precondition(methods != nil) && (methods.init == nil || methods.init(buffer, user))
	}
	if !is_initialized {
		free(buffer)
		return nil
	}
	return buffer
}

// Returns a buffer which uses bytes directly. If steal is false, bytes belongs
// to the caller and is only used until the buffer has to grow.
@(export)
rz_buf_new_with_pointers :: proc "c" (bytes: [^]u8, length: u64, steal: c.bool) -> ^Buffer {
	if !precondition(bytes != nil || length == 0) {
		return nil
	}
	return new_bytes({backing = bytes, length = length, take_ownership = bool(steal)})
}

// Returns a buffer with a copy of text without its NUL.
@(export)
rz_buf_new_with_string :: proc "c" (text: cstring) -> ^Buffer {
	return rz_buf_new_with_bytes(([^]u8)(text), u64(strlen(text)))
}

// Returns the string at address, to be released with free(). It is cut after
// size characters if must_find_null is false. Otherwise the result is nil if
// there is no terminator after at most size characters.
@(export)
rz_buf_get_nstring :: proc "c" (buffer: ^Buffer, address: u64, size: c.size_t, must_find_null: c.bool) -> [^]u8 {
	if !precondition(buffer != nil) {
		return nil
	}
	text := rz_strbuf_new(nil)
	address, remaining := address, size
	is_terminated := false
	for remaining > 0 {
		block: [STRING_BLOCK]u8 = ---
		count := rz_buf_read_at(buffer, address, raw_data(&block), size_of(block))
		if count < 1 {
			break
		}
		length := c.size_t(count)
		terminator := memchr(raw_data(&block), 0, length)
		if terminator != nil {
			length = c.size_t(uintptr(terminator) - uintptr(raw_data(&block)))
		}
		used := min(length, remaining)
		is_terminated = terminator != nil && used == length
		if !rz_strbuf_append_n(text, raw_data(&block), used) {
			rz_strbuf_free(text)
			return nil
		}
		if used != c.size_t(count) {
			break
		}
		address += u64(count)
		remaining -= used
	}
	if must_find_null && !is_terminated {
		// All allowed characters were found, so only the terminator may follow.
		next: u8
		if remaining != 0 || !rz_buf_read8_at(buffer, address, &next) || next != 0 {
			rz_strbuf_free(text)
			return nil
		}
	}
	return rz_strbuf_drain(text)
}

// Read the string at the cursor and move behind its terminator. If text is not
// nil, it receives the string, to be released with free(). Returns the size
// including the terminator, or 0 if the string is not terminated.
@(export)
rz_buf_read_string :: proc "c" (buffer: ^Buffer, text: ^[^]u8) -> u64 {
	if !precondition(buffer != nil) {
		return 0
	}
	limit := c.size_t(rz_buf_size(buffer))
	found := rz_buf_get_nstring(buffer, rz_buf_tell(buffer), limit, true)
	if found == nil {
		return 0
	}
	size := u64(strlen(cstring(found))) + 1
	rz_buf_seek(buffer, i64(size), BUFFER_SEEK_CURRENT)
	if text != nil {
		text^ = found
	} else {
		free(found)
	}
	return size
}

// Returns a copy of the content with a NUL behind it, to be released with free().
@(export)
rz_buf_to_string :: proc "c" (buffer: ^Buffer) -> [^]u8 {
	if !precondition(buffer != nil) {
		return nil
	}
	size := rz_buf_size(buffer)
	if size == max(u64) {
		return nil
	}
	text := ([^]u8)(malloc(c.size_t(size + 1)))
	if text == nil {
		return nil
	}
	if rz_buf_read_at(buffer, 0, text, size) < 0 {
		free(text)
		return nil
	}
	text[size] = 0
	return text
}

@(export)
rz_buf_ref :: proc "c" (buffer: ^Buffer) -> ^Buffer {
	if buffer != nil {
		buffer.refctr += 1
	}
	return buffer
}

@(export)
rz_buf_append_buf :: proc "c" (buffer, source: ^Buffer) -> c.bool {
	if !precondition(buffer != nil && source != nil && !buffer.readonly) {
		return false
	}
	size: u64
	data := get_whole_buf(source, &size)
	if data == nil && rz_buf_size(source) == 0 {
		// An empty file is not mapped.
		return rz_buf_seek(buffer, 0, BUFFER_SEEK_END) >= 0
	}
	return rz_buf_append_bytes(buffer, data, size)
}

// Append the bytes of source at offset, or fewer than size if source is shorter.
@(export)
rz_buf_append_buf_slice :: proc "c" (buffer, source: ^Buffer, offset, size: u64) -> c.bool {
	if !precondition(buffer != nil && source != nil && !buffer.readonly) {
		return false
	}
	data := ([^]u8)(malloc(c.size_t(size)))
	if data == nil {
		return false
	}
	defer free(data)
	count := rz_buf_read_at(source, offset, data, size)
	return count >= 0 && rz_buf_append_bytes(buffer, data, u64(count))
}

@(export)
rz_buf_append_bytes :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> c.bool {
	if !precondition(buffer != nil && data != nil && !buffer.readonly) {
		return false
	}
	if rz_buf_seek(buffer, 0, BUFFER_SEEK_END) < 0 {
		return false
	}
	return u64(rz_buf_write(buffer, data, length)) == length
}

@(export)
rz_buf_append_nbytes :: proc "c" (buffer: ^Buffer, length: u64) -> c.bool {
	if !precondition(buffer != nil && !buffer.readonly) {
		return false
	}
	return rz_buf_resize(buffer, rz_buf_size(buffer) + length)
}

@(private = "file")
append_number :: #force_inline proc "contextless" (buffer: ^Buffer, number: $T, location := #caller_location) -> bool {
	if !precondition(buffer != nil && !buffer.readonly, location = location) {
		return false
	}
	number := number
	return bool(rz_buf_append_bytes(buffer, ([^]u8)(&number), size_of(T)))
}

// The numbers are appended in the byte order of the host.
@(export)
rz_buf_append_ut16 :: proc "c" (buffer: ^Buffer, number: u16) -> c.bool {
	return append_number(buffer, number)
}

@(export)
rz_buf_append_ut32 :: proc "c" (buffer: ^Buffer, number: u32) -> c.bool {
	return append_number(buffer, number)
}

@(export)
rz_buf_append_ut64 :: proc "c" (buffer: ^Buffer, number: u64) -> c.bool {
	return append_number(buffer, number)
}

// Write the content to the file at path.
@(export)
rz_buf_dump :: proc "c" (buffer: ^Buffer, path: cstring) -> c.bool {
	if !precondition(buffer != nil && path != nil) {
		return false
	}
	size: u64
	data := get_whole_buf(buffer, &size)
	return rz_file_dump(path, data, c.int(size), false)
}

// Drop a reference. Returns true if it was the last one, in which case the
// content is released, but not the buffer itself.
@(export)
rz_buf_fini :: proc "c" (buffer: ^Buffer) -> c.bool {
	if buffer == nil {
		return false
	}
	if buffer.refctr > 0 {
		buffer.refctr -= 1
		return false
	}
	release_whole_buf(buffer)
	#partial switch buffer.type {
	case .Bytes:
		return bytes_fini(buffer)
	case .Mmap:
		return mmap_fini(buffer)
	}
	return buffer.methods.fini == nil || buffer.methods.fini(buffer)
}

@(export)
rz_buf_prepend_bytes :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> c.bool {
	if !precondition(buffer != nil && data != nil && !buffer.readonly) {
		return false
	}
	return rz_buf_insert_bytes(buffer, 0, data, length) >= 0
}

@(export)
rz_buf_read8 :: proc "c" (buffer: ^Buffer, result: ^u8) -> c.bool {
	if !precondition(buffer != nil && result != nil) {
		return false
	}
	return read_byte(buffer, result)
}

@(export)
rz_buf_read8_at :: proc "c" (buffer: ^Buffer, address: u64, result: ^u8) -> c.bool {
	if !precondition(buffer != nil && result != nil) {
		return false
	}
	return rz_buf_read_at(buffer, address, result, 1) == 1
}

@(export)
rz_buf_resize :: proc "c" (buffer: ^Buffer, size: u64) -> c.bool {
	if !precondition(buffer != nil) {
		return false
	}
	#partial switch buffer.type {
	case .Bytes:
		return bytes_resize(buffer, size)
	case .Mmap:
		return mmap_resize(buffer, size)
	}
	// The C version returns -1 as a bool here.
	if !precondition(buffer.methods != nil) {
		return true
	}
	return buffer.methods.resize != nil && buffer.methods.resize(buffer, size)
}

// Replace the content and move the cursor to the start.
@(export)
rz_buf_set_bytes :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> c.bool {
	if !precondition(buffer != nil && data != nil && !buffer.readonly) {
		return false
	}
	return(
		rz_buf_resize(buffer, 0) &&
		rz_buf_seek(buffer, 0, BUFFER_SEEK_SET) >= 0 &&
		rz_buf_append_bytes(buffer, data, length) &&
		rz_buf_seek(buffer, 0, BUFFER_SEEK_SET) >= 0 \
	)
}

@(export)
rz_buf_write8 :: proc "c" (buffer: ^Buffer, value: u8) -> c.bool {
	if !precondition(buffer != nil) {
		return false
	}
	value := value
	return rz_buf_write(buffer, &value, 1) == 1
}

@(export)
rz_buf_write8_at :: proc "c" (buffer: ^Buffer, address: u64, value: u8) -> c.bool {
	if !precondition(buffer != nil) {
		return false
	}
	value := value
	return rz_buf_write_at(buffer, address, &value, 1) == 1
}

// Returns 1 on success and 0 on failure.
@(export)
rz_buf_append_string :: proc "c" (buffer: ^Buffer, text: cstring) -> i64 {
	if !precondition(buffer != nil && text != nil && !buffer.readonly) {
		return 0
	}
	return i64(rz_buf_append_bytes(buffer, ([^]u8)(text), u64(strlen(text))))
}

@(private = "file")
Format_Token :: struct {
	repeat:     int,
	size:       int,
	big_endian: bool,
}

@(private = "file")
Format_Status :: enum {
	Token,
	End,
	Invalid,
}

// Take the next token of a format like "2S13cl": a number from 1 to 65535, which
// can be omitted, and the type. A number at the end without a type is ignored.
@(private = "file")
next_format_token :: proc "contextless" (format: ^string) -> (token: Format_Token, status: Format_Status) {
	position, repeat := 0, 1
	if len(format) > 0 && format[0] >= '1' && format[0] <= '9' {
		repeat = 0
		for position < len(format) && format[position] >= '0' && format[position] <= '9' {
			repeat = min(repeat * 10 + int(format[position] - '0'), int(max(u16)) + 1)
			position += 1
		}
	}
	if position == len(format) {
		return {}, .End
	}
	token.repeat = repeat
	switch format[position] {
	case 'c':
		token.size = 1
	case 's', 'S':
		token.size = 2
	case 'i', 'I':
		token.size = 4
	case 'l', 'L':
		token.size = 8
	}
	if token.size == 0 || repeat > int(max(u16)) {
		return {}, .Invalid
	}
	token.big_endian = format[position] < 'a'
	format^ = format[position + 1:]
	return token, .Token
}

@(private = "file")
is_valid_format :: proc "contextless" (format: string) -> bool {
	rest := format
	for {
		_, status := next_format_token(&rest)
		if status != .Token {
			return status == .End && len(rest) != len(format)
		}
	}
}

// Copy count times the elements described by format, converting them between
// their byte order and the one of the host. Returns the number of bytes, or -1.
@(private = "file")
copy_formatted :: proc "contextless" (destination, source: ^Buffer, format: cstring, count: c.int) -> i64 {
	text := string(([^]u8)(format)[:strlen(format)])
	if !is_valid_format(text) {
		return -1
	}
	total: i64
	for _ in 0 ..< count {
		rest := text
		for {
			token := next_format_token(&rest) or_break
			remaining := token.repeat * token.size
			step := token.size if token.size > 1 else 8
			for remaining > 0 {
				element: [8]u8 = ---
				size := min(step, remaining)
				if rz_buf_read(source, raw_data(&element), u64(size)) != i64(size) {
					return -1
				}
				if token.size > 1 && token.big_endian != (ODIN_ENDIAN == .Big) {
					for i in 0 ..< size / 2 {
						element[i], element[size - 1 - i] = element[size - 1 - i], element[i]
					}
				}
				if rz_buf_write(destination, raw_data(&element), u64(size)) != i64(size) {
					return -1
				}
				total += i64(size)
				remaining -= size
			}
		}
	}
	return total
}

// Read count times the elements described by format into data, which must have
// enough space. Types are c, s, i and l for 1, 2, 4 and 8 bytes, or S, I and L
// for big endian, with an optional number of repetitions in front of each.
@(export)
rz_buf_fread :: proc "c" (buffer: ^Buffer, data: [^]u8, format: cstring, count: c.int) -> i64 {
	if !precondition(buffer != nil && data != nil && format != nil) {
		return -1
	}
	destination := rz_buf_new_with_pointers(data, max(u64), false)
	defer rz_buf_free(destination)
	return copy_formatted(destination, buffer, format, count)
}

@(export)
rz_buf_fread_at :: proc "c" (buffer: ^Buffer, address: u64, data: [^]u8, format: cstring, count: c.int) -> i64 {
	if !precondition(buffer != nil && data != nil && format != nil) {
		return -1
	}
	cursor := i64(rz_buf_tell(buffer))
	if cursor < 0 || rz_buf_seek(buffer, i64(address), BUFFER_SEEK_SET) < 0 {
		return -1
	}
	result := rz_buf_fread(buffer, data, format, count)
	return -1 if rz_buf_seek(buffer, cursor, BUFFER_SEEK_SET) < 0 else result
}

// Counterpart of rz_buf_fread().
@(export)
rz_buf_fwrite :: proc "c" (buffer: ^Buffer, data: [^]u8, format: cstring, count: c.int) -> i64 {
	if !precondition(buffer != nil && data != nil && format != nil && !buffer.readonly) {
		return -1
	}
	source := rz_buf_new_with_pointers(data, max(u64), false)
	defer rz_buf_free(source)
	return copy_formatted(buffer, source, format, count)
}

@(export)
rz_buf_fwrite_at :: proc "c" (buffer: ^Buffer, address: u64, data: [^]u8, format: cstring, count: c.int) -> i64 {
	if !precondition(buffer != nil && data != nil && format != nil && !buffer.readonly) {
		return -1
	}
	cursor := i64(rz_buf_tell(buffer))
	if cursor < 0 || rz_buf_seek(buffer, i64(address), BUFFER_SEEK_SET) < 0 {
		return -1
	}
	result := rz_buf_fwrite(buffer, data, format, count)
	return -1 if rz_buf_seek(buffer, cursor, BUFFER_SEEK_SET) < 0 else result
}

// Make room for length bytes at address by moving the content behind it.
@(private = "file")
move_back :: proc "contextless" (buffer: ^Buffer, address, length: u64) -> bool {
	size := rz_buf_size(buffer)
	if size < address {
		return false
	}
	tail := ([^]u8)(malloc(c.size_t(size - address)))
	if tail == nil {
		return false
	}
	defer free(tail)
	count := rz_buf_read_at(buffer, address, tail, size - address)
	return(
		count >= 0 &&
		rz_buf_resize(buffer, size + length) &&
		rz_buf_write_at(buffer, address + length, tail, u64(count)) >= 0 \
	)
}

// Returns the number of inserted bytes, or -1 on failure.
@(export)
rz_buf_insert_bytes :: proc "c" (buffer: ^Buffer, address: u64, data: [^]u8, length: u64) -> i64 {
	if !precondition(buffer != nil && !buffer.readonly) {
		return -1
	}
	if !move_back(buffer, address, length) {
		return -1
	}
	return max(rz_buf_write_at(buffer, address, data, length), -1)
}

@(private = "file")
buffer_io :: proc "contextless" (buffer: ^Buffer) -> ^Io {
	#partial switch buffer.type {
	case .Io:
		return (^Io_Buffer)(buffer.priv).io_bind.io
	case .Io_Fd:
		return (^Io_Fd_Buffer)(buffer.priv).io_bind.io
	case .Mmap:
		return (^Mmap_Buffer)(buffer.priv).io
	}
	return nil
}

// Set the bytes of data which could not be read. Returns false if the settings
// of the RzIO do not allow it.
@(private = "file")
fill_missing :: proc "contextless" (buffer: ^Buffer, data: [^]u8, length: u64, count: i64) -> bool {
	overflow_byte := buffer.overflow_byte
	if io := buffer_io(buffer); io != nil {
		if io.ff == 0 {
			rz_log(
				"rz_buf_read",
				#file,
				#line,
				.Error,
				nil,
				"Incomplete buffer read: expected 0x%llx bytes, got %lld bytes.\n",
				c.ulonglong(length),
				c.longlong(count),
			)
			return false
		}
		overflow_byte = u8(io.overflow_byte)
	}
	memset(data[count:], c.int(overflow_byte), c.size_t(length - u64(count)))
	return true
}

// Read length bytes at the cursor and move it behind them, except for buffers of
// the type Io, which keep it. The rest of data is filled with the overflow byte if
// there are fewer bytes. Returns the number of bytes that were available, or -1 on
// failure.
@(export)
rz_buf_read :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	if !precondition(buffer != nil && data != nil) {
		return -1
	}
	count: i64 = -1
	if is_in_memory(buffer) {
		count = bytes_read(buffer, data, length)
	} else if precondition(buffer.methods != nil) && buffer.methods.read != nil {
		count = buffer.methods.read(buffer, data, u64(c.size_t(length)))
	}
	if count < 0 {
		return -1
	}
	if length > u64(count) && !fill_missing(buffer, data, length, count) {
		return -1
	}
	return count
}

// Same as rz_buf_read(), but keeps the cursor.
@(export)
rz_buf_read_at :: proc "c" (buffer: ^Buffer, address: u64, data: [^]u8, length: u64) -> i64 {
	if !precondition(buffer != nil && data != nil) {
		return -1
	}
	cursor := i64(rz_buf_tell(buffer))
	if cursor < 0 {
		return -1
	}
	result: i64 = -1
	if rz_buf_seek(buffer, i64(address), BUFFER_SEEK_SET) >= 0 {
		result = rz_buf_read(buffer, data, length)
	}
	return -1 if rz_buf_seek(buffer, cursor, BUFFER_SEEK_SET) < 0 else result
}

// Returns the new cursor, or a negative value on failure.
@(export)
rz_buf_seek :: proc "c" (buffer: ^Buffer, address: i64, whence: c.int) -> i64 {
	if !precondition(buffer != nil) {
		return -1
	}
	if is_in_memory(buffer) {
		return bytes_seek(buffer, address, whence)
	}
	if !precondition(buffer.methods != nil) || buffer.methods.seek == nil {
		return -1
	}
	return buffer.methods.seek(buffer, address, whence)
}

// Write at the cursor and move it behind the written bytes, with the same
// exception as rz_buf_read(). data can be a part of the whole content of the
// buffer. Returns the number of written bytes, or a negative value on failure.
@(export)
rz_buf_write :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	if !precondition(buffer != nil && data != nil && !buffer.readonly) {
		return -1
	}
	if !precondition(buffer.methods != nil) {
		return -1
	}
	count := buffer.methods.write(buffer, data, u64(c.size_t(length))) if buffer.methods.write != nil else -1
	// data can be the whole content, so it must stay valid until here.
	release_whole_buf(buffer)
	return count
}

// Same as rz_buf_write(), but keeps the cursor.
@(export)
rz_buf_write_at :: proc "c" (buffer: ^Buffer, address: u64, data: [^]u8, length: u64) -> i64 {
	if !precondition(buffer != nil && data != nil && !buffer.readonly) {
		return -1
	}
	cursor := i64(rz_buf_tell(buffer))
	if cursor < 0 || rz_buf_seek(buffer, i64(address), BUFFER_SEEK_SET) < 0 {
		return -1
	}
	result := rz_buf_write(buffer, data, length)
	return -1 if rz_buf_seek(buffer, cursor, BUFFER_SEEK_SET) < 0 else result
}

// Returns max(u64) if the size can't be determined.
@(export)
rz_buf_size :: proc "c" (buffer: ^Buffer) -> u64 {
	if !precondition(buffer != nil) {
		return 0
	}
	if is_in_memory(buffer) {
		return (^Bytes_Buffer)(buffer.priv).length
	}
	if !precondition(buffer.methods != nil) {
		return max(u64)
	}
	return buffer.methods.get_size(buffer) if buffer.methods.get_size != nil else 0
}

@(export)
rz_buf_tell :: proc "c" (buffer: ^Buffer) -> u64 {
	if !precondition(buffer != nil) {
		return 0
	}
	return u64(rz_buf_seek(buffer, 0, BUFFER_SEEK_CURRENT))
}

// Drop a reference and free the buffer if it was the last one.
@(export)
rz_buf_free :: proc "c" (buffer: ^Buffer) {
	if buffer != nil && rz_buf_fini(buffer) {
		free(buffer)
	}
}

// Set the byte which is read outside of the bounds.
@(export)
rz_buf_set_overflow_byte :: proc "c" (buffer: ^Buffer, overflow_byte: u8) {
	if precondition(buffer != nil) {
		buffer.overflow_byte = overflow_byte
	}
}

@(export)
rz_buf_is_bytes_buf :: proc "c" (buffer: ^Buffer) -> c.bool {
	return buffer.type == .Bytes
}

// Returns the content, which belongs to the buffer and is valid until the next
// change. This can load all of it into memory.
@(export)
rz_buf_data :: proc "c" (buffer: ^Buffer, size: ^u64) -> [^]u8 {
	if !precondition(buffer != nil && size != nil) {
		return nil
	}
	return get_whole_buf(buffer, size)
}

// Call scan for consecutive blocks of the given area. It returns how many bytes
// it consumed, where 0 stops the scan. Returns the sum of these numbers.
@(export)
rz_buf_fwd_scan :: proc "c" (buffer: ^Buffer, start, amount: u64, scan: Buffer_Scan, user: rawptr) -> u64 {
	if !precondition(buffer != nil && scan != nil) {
		return 0
	}
	if amount == 0 {
		return 0
	}
	size := rz_buf_size(buffer)
	if size <= start {
		return 0
	}
	length := min(size - start, amount)
	if is_in_memory(buffer) && buffer.methods.get_whole_buf != nil {
		return scan((^Bytes_Buffer)(buffer.priv).data[start:], length, user)
	}
	// Buffer.whole_buf is not used here, because it does not follow changes of
	// the size and the content.
	block: [SCAN_BLOCK]u8 = ---
	address := start
	end := start + length
	for address < end {
		count := min(end - address, SCAN_BLOCK)
		if rz_buf_read_at(buffer, address, raw_data(&block), count) < 0 {
			break
		}
		consumed := scan(raw_data(&block), count, user)
		if consumed == 0 {
			break
		}
		address += consumed
	}
	return address - start
}

// Returns the content without copying it, or nil if the backend does not support
// this.
@(export)
rz_buf_get_whole_hot_paths :: proc "c" (buffer: ^Buffer, size: ^u64) -> [^]u8 {
	if !precondition(buffer != nil && buffer.methods != nil && buffer.methods.get_whole_buf != nil) {
		return nil
	}
	return buffer.methods.get_whole_buf(buffer, size)
}

// Decode an unsigned value at the cursor. Returns its encoded length, or -1 if
// it is not terminated or does not fit, in which case value is not changed.
@(export)
rz_buf_uleb128 :: proc "c" (buffer: ^Buffer, value: ^u64) -> i64 {
	if !precondition(buffer != nil && value != nil) {
		return -1
	}
	sum: u64
	shift: uint
	used: i64
	for {
		encoded: u8
		if !read_byte(buffer, &encoded) {
			return -1
		}
		used += 1
		payload := u64(encoded & LEB128_PAYLOAD)
		if shift > LEB128_MAX_SHIFT || (payload << shift) >> shift != payload {
			return -1
		}
		sum += payload << shift
		shift += LEB128_BITS
		if encoded & LEB128_CONTINUE == 0 {
			break
		}
	}
	value^ = sum
	return used
}

// Same as rz_buf_uleb128() for a signed value, which can be padded up to
// SLEB128_MAX_LENGTH bytes.
@(export)
rz_buf_sleb128 :: proc "c" (buffer: ^Buffer, value: ^i64) -> i64 {
	if !precondition(buffer != nil && value != nil) {
		return -1
	}
	sum: i64
	shift: uint
	used: i64
	encoded: u8
	for {
		if !read_byte(buffer, &encoded) {
			return -1
		}
		used += 1
		if used > SLEB128_MAX_LENGTH {
			return -1
		}
		payload := encoded & LEB128_PAYLOAD
		if shift > LEB128_MAX_SHIFT {
			if payload != (LEB128_PAYLOAD if sum < 0 else 0) {
				return -1
			}
		} else if shift == LEB128_MAX_SHIFT && payload != 0 && payload != LEB128_PAYLOAD {
			return -1
		}
		// Yields 0 for shifts after the last bit.
		sum |= i64(u64(payload) << shift)
		shift += LEB128_BITS
		if encoded & LEB128_CONTINUE == 0 {
			break
		}
	}
	if shift <= LEB128_MAX_SHIFT && encoded & LEB128_SIGN != 0 {
		sum |= -1 << shift
	}
	value^ = sum
	return used
}

@(export)
rz_buf_type :: proc "c" (buffer: ^Buffer) -> Buffer_Type {
	if !precondition(buffer != nil) {
		return .Invalid
	}
	return buffer.type
}
