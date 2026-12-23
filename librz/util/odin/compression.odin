// SPDX-FileCopyrightText: 2014-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirror the macros in rz_userconf.h. Meson passes the configured values.
HAVE_ZLIB :: #config(HAVE_ZLIB, true)
HAVE_LZMA :: #config(HAVE_LZMA, true)

// Greatest size of the output in memory.
@(private = "file")
MAX_OUTPUT :: 256 * 1024 * 1024

// Limit of the block size for zlib, whose lengths are only 32 bits wide.
@(private = "file")
MAX_BLOCK :: 16 * 1024 * 1024

// The logarithm of the greatest window size, to which the kind of header is
// added. A negative value stands for a stream without header.
@(private = "file")
MAX_WBITS :: 15
@(private = "file")
WBITS_GZIP :: MAX_WBITS + 16
@(private = "file")
WBITS_ANY_HEADER :: MAX_WBITS + 32

// Mirrors z_stream in zlib.h.
@(private = "file")
Zlib_Stream :: struct {
	next_in:         [^]u8,
	available_in:    c.uint,
	total_in:        c.ulong,
	next_out:        [^]u8,
	available_out:   c.uint,
	total_out:       c.ulong,
	message:         cstring,
	state:           rawptr,
	allocate, free_: rawptr,
	opaque:          rawptr,
	data_type:       c.int,
	adler:           c.ulong,
	reserved:        c.ulong,
}

when size_of(rawptr) == 8 && size_of(c.ulong) == 8 {
	#assert(offset_of(Zlib_Stream, next_out) == 24)
	#assert(offset_of(Zlib_Stream, total_out) == 40)
	#assert(size_of(Zlib_Stream) == 112)
}

@(private = "file")
Zlib_Flush :: enum c.int {
	None   = 0,
	Finish = 4,
}

@(private = "file")
Zlib_Result :: enum c.int {
	Version_Error   = -6,
	Buffer_Error    = -5,
	Memory_Error    = -4,
	Data_Error      = -3,
	Stream_Error    = -2,
	File_Error      = -1,
	Ok              = 0,
	Stream_End      = 1,
	Need_Dictionary = 2,
}

@(private = "file")
Z_DEFAULT_COMPRESSION :: -1
@(private = "file")
Z_DEFLATED :: 8
@(private = "file")
Z_DEFAULT_MEMORY_LEVEL :: 8
@(private = "file")
Z_DEFAULT_STRATEGY :: 0
// zlib only compares the major version, and the size of the structure.
@(private = "file")
ZLIB_VERSION: cstring : "1"

// Mirrors lzma_stream in lzma/base.h.
@(private = "file")
Lzma_Stream :: struct {
	next_in:           [^]u8,
	available_in:      c.size_t,
	total_in:          u64,
	next_out:          [^]u8,
	available_out:     c.size_t,
	total_out:         u64,
	allocator:         rawptr,
	internal:          rawptr,
	reserved_pointers: [4]rawptr,
	seek_position:     u64,
	reserved_int2:     u64,
	reserved_int3:     c.size_t,
	reserved_int4:     c.size_t,
	reserved_enums:    [2]c.int,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Lzma_Stream, next_out) == 24)
	#assert(offset_of(Lzma_Stream, total_out) == 40)
	#assert(offset_of(Lzma_Stream, internal) == 56)
	#assert(size_of(Lzma_Stream) == 136)
}

@(private = "file")
Lzma_Action :: enum c.int {
	Run    = 0,
	Finish = 3,
}

@(private = "file")
LZMA_OK :: 0
@(private = "file")
LZMA_STREAM_END :: 1
@(private = "file")
LZMA_PRESET_DEFAULT :: 6
@(private = "file")
LZMA_CHECK_CRC64 :: 4
@(private = "file")
LZMA_MEMORY_LIMIT :: 0x1000000
@(private = "file")
LZMA_ALONE_MEMORY_LIMIT :: 0x8000000

@(private = "file", default_calling_convention = "c")
foreign {
	inflateInit2_ :: proc(stream: ^Zlib_Stream, wbits: c.int, version: cstring, size: c.int) -> Zlib_Result ---
	inflate :: proc(stream: ^Zlib_Stream, flush: Zlib_Flush) -> Zlib_Result ---
	inflateEnd :: proc(stream: ^Zlib_Stream) -> Zlib_Result ---
	deflateInit2_ :: proc(stream: ^Zlib_Stream, level, method, wbits, memory_level, strategy: c.int, version: cstring, size: c.int) -> Zlib_Result ---
	deflate :: proc(stream: ^Zlib_Stream, flush: Zlib_Flush) -> Zlib_Result ---
	deflateEnd :: proc(stream: ^Zlib_Stream) -> Zlib_Result ---

	lzma_easy_encoder :: proc(stream: ^Lzma_Stream, preset: u32, check: c.int) -> c.int ---
	lzma_stream_decoder :: proc(stream: ^Lzma_Stream, memory_limit: u64, flags: u32) -> c.int ---
	lzma_alone_decoder :: proc(stream: ^Lzma_Stream, memory_limit: u64) -> c.int ---
	lzma_code :: proc(stream: ^Lzma_Stream, action: Lzma_Action) -> c.int ---
	lzma_end :: proc(stream: ^Lzma_Stream) ---
}

@(private = "file")
Direction :: enum {
	Compress,
	Decompress,
}

@(private = "file")
report_error :: #force_no_inline proc "contextless" (operation: cstring, error: Zlib_Result) {
	message: cstring
	switch error {
	case .File_Error:
		message = "file error"
	case .Stream_Error:
		message = "stream error"
	case .Data_Error:
		message = "data error"
	case .Memory_Error:
		message = "insufficient memory"
	case .Buffer_Error:
		message = "buffer error"
	case .Version_Error:
		message = "incompatible version"
	case .Ok, .Stream_End, .Need_Dictionary:
		rz_log(#procedure, #file, #line, .Error, nil, "%s error: %d\n", operation, c.int(error))
		return
	}
	rz_log(#procedure, #file, #line, .Error, nil, "%s error: %d %s\n", operation, c.int(error), message)
}

@(private = "file")
open_stream :: proc "contextless" (stream: ^Zlib_Stream, $DIRECTION: Direction, wbits: c.int) -> bool {
	stream^ = {}
	when DIRECTION == .Compress {
		return(
			deflateInit2_(
				stream,
				Z_DEFAULT_COMPRESSION,
				Z_DEFLATED,
				wbits,
				Z_DEFAULT_MEMORY_LEVEL,
				Z_DEFAULT_STRATEGY,
				ZLIB_VERSION,
				size_of(Zlib_Stream),
			) ==
			.Ok \
		)
	} else {
		return inflateInit2_(stream, wbits, ZLIB_VERSION, size_of(Zlib_Stream)) == .Ok
	}
}

@(private = "file")
close_stream :: proc "contextless" (stream: ^Zlib_Stream, $DIRECTION: Direction) {
	when DIRECTION == .Compress {
		deflateEnd(stream)
	} else {
		inflateEnd(stream)
	}
}

// Process all of source, which must be a complete stream to decompress it. The
// result is allocated with malloc().
@(private = "file")
transform_bytes :: proc "contextless" (
	source: []u8,
	consumed, result_length: ^c.int,
	$DIRECTION: Direction,
	wbits: c.int,
) -> (
	result: [^]u8,
) {
	state: Zlib_Stream
	// zlib keeps the address until close_stream().
	stream := (^Zlib_Stream)(rawptr(&state))
	if !open_stream(stream, DIRECTION, wbits) {
		return nil
	}
	defer close_stream(stream, DIRECTION)
	stream.next_in = raw_data(source)
	stream.available_in = c.uint(len(source))

	size: u64
	status := Zlib_Result.Ok
	for status != .Stream_End {
		if stream.available_out == 0 {
			if size >= MAX_OUTPUT {
				when DIRECTION == .Decompress {
					rz_log(
						#procedure,
						#file,
						#line,
						.Error,
						nil,
						"inflate: output size is bigger than maximum allowed\n",
					)
				}
				free(result)
				return nil
			}
			if size == 0 {
				size = u64(len(source)) * (1 when DIRECTION == .Compress else 2)
			} else {
				size *= 2
			}
			size = min(size, MAX_OUTPUT)
			larger := ([^]u8)(realloc(result, c.size_t(size)))
			if larger == nil {
				when DIRECTION == .Decompress {
					rz_log(#procedure, #file, #line, .Error, nil, "inflate: not enough memory\n")
				}
				free(result)
				return nil
			}
			result = larger
			stream.next_out = result[stream.total_out:]
			stream.available_out = c.uint(size - u64(stream.total_out))
		}
		when DIRECTION == .Compress {
			status = deflate(stream, .Finish)
		} else {
			status = inflate(stream, .None)
		}
		if status != .Ok && status != .Stream_End {
			report_error("deflate" when DIRECTION == .Compress else "inflate", status)
			free(result)
			return nil
		}
	}
	if result_length != nil {
		result_length^ = c.int(stream.total_out)
	}
	if consumed != nil {
		consumed^ = c.int(len(source)) - c.int(stream.available_in)
	}
	return
}

@(export)
rz_inflatew :: proc "c" (
	source: [^]u8,
	length: c.int,
	consumed, result_length: ^c.int,
	wbits: c.int,
) -> [^]u8 {
	when HAVE_ZLIB {
		if !precondition(source != nil) || !precondition(length > 0) {
			return nil
		}
		return transform_bytes(source[:length], consumed, result_length, .Decompress, wbits)
	} else {
		return nil
	}
}

@(export)
rz_deflatew :: proc "c" (
	source: [^]u8,
	length: c.int,
	consumed, result_length: ^c.int,
	wbits: c.int,
) -> [^]u8 {
	when HAVE_ZLIB {
		if !precondition(source != nil) || !precondition(length > 0) {
			return nil
		}
		return transform_bytes(source[:length], consumed, result_length, .Compress, wbits)
	} else {
		return nil
	}
}

// Decompress a zlib or gzip stream.
@(export)
rz_inflate :: proc "c" (source: [^]u8, length: c.int, consumed, result_length: ^c.int) -> [^]u8 {
	if !precondition(source != nil) || !precondition(length > 0) {
		return nil
	}
	return rz_inflatew(source, length, consumed, result_length, WBITS_ANY_HEADER)
}

// Decompress a raw stream without header and trailer.
@(export)
rz_inflate_ignore_header :: proc "c" (
	source: [^]u8,
	length: c.int,
	consumed, result_length: ^c.int,
) -> [^]u8 {
	if !precondition(source != nil) || !precondition(length > 0) {
		return nil
	}
	return rz_inflatew(source, length, consumed, result_length, -MAX_WBITS)
}

// Compress to a gzip stream.
@(export)
rz_deflate :: proc "c" (source: [^]u8, length: c.int, consumed, result_length: ^c.int) -> [^]u8 {
	if !precondition(source != nil) || !precondition(length > 0) {
		return nil
	}
	return rz_deflatew(source, length, consumed, result_length, WBITS_GZIP)
}

// Process the available input and write the output at the cursor of destination.
@(private = "file")
transform_block :: proc "contextless" (
	stream: ^Zlib_Stream,
	destination: ^Buffer,
	output: []u8,
	$DIRECTION: Direction,
	flush: Zlib_Flush,
) -> (
	status: Zlib_Result,
	ok: bool,
) {
	for {
		stream.next_out = raw_data(output)
		stream.available_out = c.uint(len(output))
		when DIRECTION == .Compress {
			status = deflate(stream, flush)
		} else {
			status = inflate(stream, flush)
		}
		// A buffer error only means that there is nothing left to do.
		#partial switch status {
		case .Ok, .Stream_End, .Buffer_Error:
		case:
			report_error("deflate" when DIRECTION == .Compress else "inflate", status)
			return status, false
		}
		written := i64(len(output)) - i64(stream.available_out)
		if written > 0 && rz_buf_write(destination, raw_data(output), u64(written)) != written {
			return status, false
		}
		if stream.available_out != 0 || (DIRECTION == .Decompress && status == .Stream_End) {
			return status, true
		}
	}
}

// Compress all of source from its start on. The result ends at the end of
// destination, whose content before the cursor is kept. src_consumed receives
// the lowest 8 bits of the length.
@(export)
rz_deflatew_buf :: proc "c" (
	source, destination: ^Buffer,
	block_size: u64,
	src_consumed: ^u8,
	wbits: c.int,
) -> c.bool {
	when HAVE_ZLIB {
		if !precondition(source != nil && destination != nil) || !precondition(block_size > 0) {
			return false
		}
		state: Zlib_Stream
		// zlib keeps the address until close_stream().
		stream := (^Zlib_Stream)(rawptr(&state))
		if !open_stream(stream, .Compress, wbits) {
			return false
		}
		defer close_stream(stream, .Compress)
		size := min(block_size, MAX_BLOCK)
		input, output := ([^]u8)(malloc(c.size_t(size))), ([^]u8)(malloc(c.size_t(size)))
		defer {
			free(input)
			free(output)
		}
		if input == nil || output == nil {
			return false
		}

		end := rz_buf_tell(destination)
		position: u64
		for {
			count := rz_buf_read_at(source, position, input, size)
			if count < 0 {
				return false
			}
			position += u64(count)
			stream.next_in = input
			stream.available_in = c.uint(count)
			// A shorter read is not always the last one.
			last := count == 0
			start := stream.total_out
			_ = transform_block(
				stream,
				destination,
				output[:size],
				.Compress,
				.Finish if last else .None,
			) or_return
			end += u64(stream.total_out - start)
			if last {
				break
			}
		}
		if src_consumed != nil {
			src_consumed^ = u8(position)
		}
		return rz_buf_resize(destination, end)
	} else {
		return false
	}
}

// Decompress the stream at the start of source and ignore the data after it. The
// result is written at the cursor of destination. src_consumed receives the
// lowest 8 bits of the length of source.
@(export)
rz_inflatew_buf :: proc "c" (
	source, destination: ^Buffer,
	block_size: u64,
	src_consumed: ^u8,
	wbits: c.int,
) -> c.bool {
	when HAVE_ZLIB {
		if !precondition(source != nil && destination != nil) || !precondition(block_size > 0) {
			return false
		}
		state: Zlib_Stream
		// zlib keeps the address until close_stream().
		stream := (^Zlib_Stream)(rawptr(&state))
		if !open_stream(stream, .Decompress, wbits) {
			return false
		}
		defer close_stream(stream, .Decompress)
		size := min(block_size, MAX_BLOCK)
		input, output := ([^]u8)(malloc(c.size_t(size))), ([^]u8)(malloc(c.size_t(size)))
		defer {
			free(input)
			free(output)
		}
		if input == nil || output == nil {
			return false
		}

		position: u64
		status := Zlib_Result.Ok
		for {
			count := rz_buf_read_at(source, position, input, size)
			if count < 0 {
				return false
			}
			if count == 0 {
				break
			}
			position += u64(count)
			if status == .Stream_End {
				continue
			}
			stream.next_in = input
			stream.available_in = c.uint(count)
			status = transform_block(stream, destination, output[:size], .Decompress, .None) or_return
		}
		if position != 0 && status != .Stream_End {
			report_error("inflate", .Buffer_Error)
			return false
		}
		if src_consumed != nil {
			src_consumed^ = u8(position)
		}
		return true
	} else {
		return false
	}
}

// Compress to a gzip stream, see rz_deflatew_buf().
@(export)
rz_deflate_buf :: proc "c" (
	source, destination: ^Buffer,
	block_size: u64,
	src_consumed: ^u8,
) -> c.bool {
	if !precondition(source != nil && destination != nil) || !precondition(block_size > 0) {
		return false
	}
	return rz_deflatew_buf(source, destination, block_size, src_consumed, WBITS_GZIP)
}

// Decompress a zlib or gzip stream, see rz_inflatew_buf().
@(export)
rz_inflate_buf :: proc "c" (
	source, destination: ^Buffer,
	block_size: u64,
	src_consumed: ^u8,
) -> c.bool {
	if !precondition(source != nil && destination != nil) || !precondition(block_size > 0) {
		return false
	}
	return rz_inflatew_buf(source, destination, block_size, src_consumed, WBITS_ANY_HEADER)
}

// Run an initialized coder over all of source and write the output at the cursor
// of destination. Returns the length of the processed input.
@(private = "file")
run_coder :: proc "contextless" (
	stream: ^Lzma_Stream,
	source, destination: ^Buffer,
	block_size: u64,
	limit: u64,
) -> (
	position: u64,
	ok: bool,
) {
	size := c.size_t(block_size)
	input, output := ([^]u8)(malloc(size)), ([^]u8)(malloc(size))
	defer {
		free(input)
		free(output)
	}
	if input == nil || output == nil {
		return
	}
	stream.next_out = output
	stream.available_out = size

	action := Lzma_Action.Run
	total: u64
	for {
		if stream.available_in == 0 {
			stream.next_in = input
			count := rz_buf_read_at(source, position, input, block_size)
			if count < 0 {
				return
			}
			if count == 0 {
				action = .Finish
			}
			stream.available_in = c.size_t(count)
			position += u64(count)
		}
		status := lzma_code(stream, action)
		if stream.available_out == 0 || status == LZMA_STREAM_END {
			written := u64(size - stream.available_out)
			if written > limit - total {
				rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"lzma: output size is bigger than maximum allowed\n",
				)
				return
			}
			total += written
			if rz_buf_write(destination, output, written) != i64(written) {
				return
			}
			stream.next_out = output
			stream.available_out = size
		}
		if status == LZMA_STREAM_END {
			return position, true
		}
		if status != LZMA_OK {
			return
		}
	}
}

// Decompress an xz stream. src_consumed receives the lowest 8 bits of the length.
@(export)
rz_lzma_dec_buf :: proc "c" (
	source, destination: ^Buffer,
	block_size: u64,
	src_consumed: ^u8,
) -> c.bool {
	when HAVE_LZMA {
		state: Lzma_Stream
		// The address is not kept.
		stream := (^Lzma_Stream)(rawptr(&state))
		defer lzma_end(stream)
		if lzma_stream_decoder(stream, LZMA_MEMORY_LIMIT, 0) != LZMA_OK {
			return false
		}
		position := run_coder(stream, source, destination, block_size, MAX_OUTPUT) or_return
		if src_consumed != nil {
			src_consumed^ = u8(position)
		}
		return true
	} else {
		return false
	}
}

// Compress to an xz stream. src_consumed receives the lowest 8 bits of the length.
@(export)
rz_lzma_enc_buf :: proc "c" (
	source, destination: ^Buffer,
	block_size: u64,
	src_consumed: ^u8,
) -> c.bool {
	when HAVE_LZMA {
		state: Lzma_Stream
		// The address is not kept.
		stream := (^Lzma_Stream)(rawptr(&state))
		defer lzma_end(stream)
		if lzma_easy_encoder(stream, LZMA_PRESET_DEFAULT, LZMA_CHECK_CRC64) != LZMA_OK {
			return false
		}
		position := run_coder(stream, source, destination, block_size, max(u64)) or_return
		if src_consumed != nil {
			src_consumed^ = u8(position)
		}
		return true
	} else {
		return false
	}
}

// Decompress the legacy LZMA alone format, which starts with the byte 0x5d and
// has a header of 13 bytes.
@(export)
rz_lzma_alone_dec_buf :: proc "c" (source, destination: ^Buffer, block_size: u64) -> c.bool {
	when HAVE_LZMA {
		state: Lzma_Stream
		// The address is not kept.
		stream := (^Lzma_Stream)(rawptr(&state))
		defer lzma_end(stream)
		if lzma_alone_decoder(stream, LZMA_ALONE_MEMORY_LIMIT) != LZMA_OK {
			return false
		}
		_ = run_coder(stream, source, destination, block_size, MAX_OUTPUT) or_return
		return true
	} else {
		return false
	}
}
