// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"

@(private = "file")
HAS_COPY_FILE_RANGE :: #config(HAVE_COPY_FILE_RANGE, true)

// Number of bytes to read at once from a file whose size is not known.
@(private = "file")
BLOCK_SIZE :: 1024

@(private = "file")
COPY_BLOCK_SIZE :: 0x10000

// Maximum number of bytes for one call of copy_file_range(). The kernel may copy
// less.
@(private = "file")
COPY_RANGE_SIZE :: 1 << 30

@(private = "file")
DEFLATE_BLOCK_SIZE :: 256 * 1024
@(private = "file")
INFLATE_BLOCK_SIZE :: 8 * 1024

@(private = "file")
HEXDUMP_WIDTH :: 16

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_sys_fopen :: proc(path, mode: cstring) -> ^libc.FILE ---
	rz_sys_open :: proc(path: cstring, perm, mode: c.int) -> c.int ---
	rz_sys_truncate :: proc(path: cstring, size: u64) -> c.int ---
	rz_sys_perror_str :: proc(message: cstring) ---
	rz_inflate :: proc(data: [^]u8, length: c.int, consumed, result_length: ^c.int) -> [^]u8 ---
	rz_deflate_buf :: proc(source, destination: ^Buffer, block_size: u64, consumed: ^u8) -> c.bool ---
	rz_inflate_buf :: proc(source, destination: ^Buffer, block_size: u64, consumed: ^u8) -> c.bool ---
}

when HAS_COPY_FILE_RANGE {
	@(private = "file", default_calling_convention = "c")
	foreign _ {
		copy_file_range :: proc(input: posix.FD, input_offset: ^i64, output: posix.FD, output_offset: ^i64, length: c.size_t, flags: c.uint) -> int ---
	}
}

@(private = "file")
flags :: #force_inline proc "contextless" (flags: posix.O_Flags) -> c.int {
	return transmute(c.int)flags
}

// Change the size of an existing file.
@(export)
rz_file_truncate :: proc "c" (path: cstring, size: u64) -> c.bool {
	if !precondition(path != nil) {
		return false
	}
	if !rz_file_exists(path) || !rz_file_is_regular(path) {
		return false
	}
	fd := posix.FD(rz_sys_open(path, flags({.RDWR, .SYNC, .DSYNC}), 0o644))
	if fd == -1 {
		return false
	}
	defer posix.close(fd)
	if posix.ftruncate(fd, posix.off_t(size)) != .OK {
		libc.fprintf(libc.stderr, "Could not resize %s file\n", path)
		return false
	}
	return true
}

// Make room for size bytes in buffer. It is freed on failure.
@(private = "file")
grow :: proc "contextless" (buffer: [^]u8, size: c.size_t) -> [^]u8 {
	grown := ([^]u8)(realloc(buffer, size))
	if grown == nil {
		free(buffer)
	}
	return grown
}

// Read the standard input until its end. Returns the content and a NUL, or nil if
// it is empty or its length, which is stored in length, does not fit into an int.
@(export)
rz_stdin_slurp :: proc "c" (length: ^c.int) -> [^]u8 {
	if length != nil {
		length^ = 0
	}
	buffer: [^]u8
	total: c.int
	for {
		if total > max(c.int) - BLOCK_SIZE {
			free(buffer)
			buffer = nil
		} else {
			buffer = grow(buffer, c.size_t(total) + BLOCK_SIZE)
		}
		if buffer == nil {
			libc.fprintf(
				libc.stderr,
				"Cannot allocate more than %d bytes for the standard input\n",
				total,
			)
			return nil
		}
		count := posix.read(posix.STDIN_FILENO, buffer[total:], BLOCK_SIZE)
		if count < 1 {
			break
		}
		total += c.int(count)
	}
	if total == 0 {
		free(buffer)
		return nil
	}
	buffer[total] = 0
	if length != nil {
		length^ = total
	}
	return buffer
}

// Read until the end, for files in /proc which have the size 0.
@(private = "file")
read_unknown_size :: proc "contextless" (file: ^libc.FILE) -> (content: [^]u8, length: c.size_t) {
	for {
		content = grow(content, length + BLOCK_SIZE + 1)
		if content == nil {
			return nil, 0
		}
		length += c.size_t(libc.fread(content[length:], 1, BLOCK_SIZE, file))
		if libc.ferror(file) != 0 {
			free(content)
			return nil, 0
		}
		if libc.feof(file) != 0 {
			return
		}
	}
}

// Returns the content of a regular file and a NUL. The length is stored in size
// unless that is nil.
@(export)
rz_file_slurp :: proc "c" (path: cstring, size: ^c.size_t) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	if size != nil {
		size^ = 0
	}
	if !rz_file_exists(path) {
		return nil
	}
	file := rz_sys_fopen(path, "rb")
	if file == nil {
		return nil
	}
	defer libc.fclose(file)
	// ftell() reports 0 if this fails, so that the file is read to its end.
	libc.fseek(file, 0, .END)
	expected := libc.ftell(file)
	if expected < 0 {
		return nil
	}
	libc.rewind(file)

	content: [^]u8
	length: c.size_t
	if expected == 0 {
		content, length = read_unknown_size(file)
	} else {
		content = ([^]u8)(malloc(c.size_t(expected) + 1))
		if content != nil {
			length = c.size_t(libc.fread(content, 1, c.size_t(expected), file))
			if length != c.size_t(expected) {
				libc.fprintf(libc.stderr, "Warning: rz_file_slurp: fread: truncated read\n")
			}
		}
	}
	if content == nil {
		return nil
	}
	content[length] = 0
	if size != nil {
		size^ = length
	}
	return content
}

// Returns the uncompressed content of a gzip file. If that is not possible, the
// content of the file is returned if keep_original is not 0, otherwise nil.
@(export)
rz_file_gzslurp :: proc "c" (path: cstring, length: ^c.int, keep_original: c.int) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	if length != nil {
		length^ = 0
	}
	size: c.size_t
	content := rz_file_slurp(path, &size)
	if content == nil {
		return nil
	}
	if size > 0 && size <= c.size_t(max(c.int)) {
		if inflated := rz_inflate(content, c.int(size), nil, length); inflated != nil {
			free(content)
			return inflated
		}
	}
	if keep_original == 0 {
		free(content)
		return nil
	}
	if length != nil {
		length^ = c.int(size)
	}
	return content
}

// Skip white space and comments, which reach from a '#' to the end of the line.
// Returns false at the end of the file or on failure.
@(private = "file")
skip_comments :: proc "contextless" (file: ^libc.FILE) -> bool {
	for {
		character := libc.fgetc(file)
		switch character {
		case libc.EOF:
			return false
		case '#':
			for character != libc.EOF && character != '\n' {
				character = libc.fgetc(file)
			}
		case ' ', '\t' ..= '\r':
		case:
			return libc.ungetc(character, file) != libc.EOF
		}
	}
}

// Read hexadecimal bytes with one or two digits, between which there can be white
// space and comments. Returns the bytes and a NUL, or nil if there is something
// else.
@(export)
rz_file_slurp_hexpairs :: proc "c" (path: cstring, size: ^c.int) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	if size != nil {
		size^ = 0
	}
	file := rz_sys_fopen(path, "rb")
	if file == nil {
		return nil
	}
	defer libc.fclose(file)
	length, capacity: c.int = 0, BLOCK_SIZE
	bytes := ([^]u8)(malloc(BLOCK_SIZE))
	for bytes != nil {
		if !skip_comments(file) {
			if libc.ferror(file) == 0 {
				break
			}
			free(bytes)
			return nil
		}
		value: c.uint
		// Same digits, signs and prefixes as in C.
		if libc.fscanf(file, "%02x", &value) != 1 {
			free(bytes)
			return nil
		}
		bytes[length] = u8(value)
		length += 1
		if length == capacity {
			if capacity > max(c.int) / 2 {
				free(bytes)
				return nil
			}
			capacity *= 2
			bytes = grow(bytes, c.size_t(capacity))
		}
	}
	if bytes == nil {
		return nil
	}
	bytes[length] = 0
	if size != nil {
		size^ = length
	}
	return bytes
}

// Read size bytes at offset. Returns them and a NUL. Bytes after the end of the
// file are 0. The number of bytes which were read is stored in length unless that
// is nil.
@(export)
rz_file_slurp_range :: proc "c" (path: cstring, offset: u64, size: c.int, length: ^c.int) -> [^]u8 {
	if !precondition(path != nil) || size < 0 {
		return nil
	}
	file := rz_sys_fopen(path, "rb")
	if file == nil {
		return nil
	}
	defer libc.fclose(file)
	if libc.fseek(file, c.long(offset), .SET) < 0 {
		return nil
	}
	content := ([^]u8)(malloc(c.size_t(size) + 1))
	if content == nil {
		return nil
	}
	count := c.int(libc.fread(content, 1, c.size_t(size), file))
	memset(content[count:], 0, c.size_t(size - count) + 1)
	if length != nil {
		length^ = count
	}
	return content
}

@(private = "file")
find_newline :: #force_inline proc "contextless" (text: [^]u8) -> [^]u8 {
	return libc.strchr(cstring(text), '\n')
}

// Find a line, counted from 1. Returns nil if there is none, and the end of text
// for a number less than 1.
@(private = "file")
find_line :: proc "contextless" (text: [^]u8, line: c.int) -> [^]u8 {
	if line < 1 {
		return text[strlen(cstring(text)):]
	}
	start := text
	for _ in 1 ..< line {
		newline := find_newline(start)
		if newline == nil {
			return nil
		}
		start = newline[1:]
	}
	return start if start[0] != 0 else nil
}

// Returns a copy of a line and of the newlines lines after it, or all of them if
// that is negative. text is consumed and can be nil.
@(private = "file")
take_lines :: proc "contextless" (text: [^]u8, line, newlines: c.int) -> [^]u8 {
	if text == nil {
		return nil
	}
	defer free(text)
	start := find_line(text, line)
	if start == nil {
		return nil
	}
	end := find_newline(start)
	for skipped: c.int = 0; end != nil && skipped != newlines; skipped += 1 {
		end = find_newline(end[1:])
	}
	if end != nil {
		return str_new(start, c.size_t(uintptr(end) - uintptr(start)))
	}
	return ([^]u8)(rz_str_dup(cstring(start)))
}

@(export)
rz_file_slurp_random_line :: proc "c" (path: cstring) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	count: c.int
	return rz_file_slurp_random_line_count(path, &count)
}

// Select a random line, also from several files with one call for each of them.
// Only lines which end with a newline are considered. count is the number of lines
// in the previous files, to which the lines of this file are added. Returns nil if
// no line of this file is selected, so that the one of a previous file has to be
// used.
@(export)
rz_file_slurp_random_line_count :: proc "c" (path: cstring, count: ^c.int) -> [^]u8 {
	if !precondition(path != nil && count != nil) {
		return nil
	}
	first := count^
	text := rz_file_slurp(path, nil)
	if text == nil {
		return nil
	}
	selected: c.int
	rz_num_irand()
	for newline := find_newline(text); newline != nil; newline = find_newline(newline[1:]) {
		count^ += 1
		// Reservoir sampling
		if rz_num_rand32(u32(count^)) == 0 {
			selected = count^ - first
		}
	}
	if selected == 0 {
		free(text)
		return nil
	}
	return take_lines(text, selected, 0)
}

// Returns a line, counted from 1, without its newline, or nil if there is none.
// The last parameter is ignored.
@(export)
rz_file_slurp_line :: proc "c" (path: cstring, line: c.int, _: c.int) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	return take_lines(rz_file_slurp(path, nil), line, 0)
}

// Returns a line and the count lines after it, without the last newline.
@(export)
rz_file_slurp_lines :: proc "c" (path: cstring, line, count: c.int) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	return take_lines(rz_file_slurp(path, nil), line, count)
}

// Returns the last count lines, or all if there are not more.
@(export)
rz_file_slurp_lines_from_bottom :: proc "c" (path: cstring, count: c.int) -> [^]u8 {
	if !precondition(path != nil) {
		return nil
	}
	text := rz_file_slurp(path, nil)
	if text == nil {
		return nil
	}
	defer free(text)
	length := strlen(cstring(text))
	start := length
	for line: c.int = 0; line < count && start > 0; line += 1 {
		// The newline at the end of the line, if it has one.
		start -= 1
		for start > 0 && text[start - 1] != '\n' {
			start -= 1
		}
	}
	return str_new(text[start:], length - start)
}

// Open a file for writing, after its content if append is set.
@(private = "file")
open_output :: proc "contextless" (path: cstring, append: bool) -> ^libc.FILE {
	if !append {
		rz_sys_truncate(path, 0)
	}
	file := rz_sys_fopen(path, "ab" if append else "wb")
	if file == nil {
		libc.fprintf(libc.stderr, "Cannot open '%s' for writing\n", path)
	}
	return file
}

@(private = "file")
hex_digit :: #force_inline proc "contextless" (value: u8) -> u8 {
	return value + ('0' if value < 10 else 'a' - 10)
}

// Write a hexdump with 16 bytes in each line. append is a boolean.
@(export)
rz_file_hexdump :: proc "c" (path: cstring, data: [^]u8, length: c.int, append: c.int) -> c.bool {
	if str_is_empty(path) || data == nil || length < 0 {
		libc.fprintf(libc.stderr, "rz_file_hexdump file: %s buf: %p\n", path, data)
		return false
	}
	file := open_output(path, append != 0)
	if file == nil {
		return false
	}
	bytes := data[:length]
	for offset := 0; offset < len(bytes); offset += HEXDUMP_WIDTH {
		row := bytes[offset:min(offset + HEXDUMP_WIDTH, len(bytes))]
		libc.fprintf(file, "0x%08x  ", c.uint(offset))
		// Two digits for each byte, a space after each pair and one more if the row
		// is not full, followed by the characters.
		HEX_WIDTH :: HEXDUMP_WIDTH / 2 * 5
		line: [HEX_WIDTH + 1 + HEXDUMP_WIDTH + 1]u8
		for &character in line {
			character = ' '
		}
		text := HEX_WIDTH if len(row) >= HEXDUMP_WIDTH - 1 else HEX_WIDTH + 1
		for i in 0 ..< HEXDUMP_WIDTH {
			line[text + i] = '.'
		}
		for value, i in row {
			position := i / 2 * 5 + i % 2 * 2
			line[position] = hex_digit(value >> 4)
			line[position + 1] = hex_digit(value & 0xf)
			if str_is_printable(value) {
				line[text + i] = value
			}
		}
		end := text + HEXDUMP_WIDTH
		line[end] = '\n'
		libc.fwrite(raw_data(&line), 1, c.size_t(end + 1), file)
	}
	ok := libc.ferror(file) == 0
	return libc.fclose(file) == 0 && ok
}

// Create the file if it does not exist.
@(export)
rz_file_touch :: proc "c" (path: cstring) -> c.bool {
	if !precondition(path != nil) {
		return false
	}
	return rz_file_dump(path, nil, 0, true)
}

// Write data to a file, which is only created or emptied if data is nil. A negative
// length means that data ends with a NUL.
@(export)
rz_file_dump :: proc "c" (path: cstring, data: [^]u8, length: c.int, append: c.bool) -> c.bool {
	if !precondition(!str_is_empty(path)) {
		return false
	}
	file := open_output(path, append)
	if file == nil {
		return false
	}
	if data != nil {
		bytes := input_bytes(data, int(length))
		if len(bytes) > 0 && libc.fwrite(raw_data(bytes), c.size_t(len(bytes)), 1, file) != 1 {
			rz_sys_perror_str("rz_file_dump: fwrite: error\n")
			libc.fclose(file)
			return false
		}
	}
	// The data may only be written now.
	if libc.fclose(file) != 0 {
		rz_sys_perror_str("rz_file_dump: fclose: error\n")
		return false
	}
	return true
}

// Map the whole file which mapping.fd refers to. The address is nil if it is
// empty. mapping is not changed on failure.
@(private = "file")
map_file :: proc "contextless" (mapping: ^File_Mapping) -> bool {
	fd := posix.FD(mapping.fd)
	length := u64(posix.lseek(fd, 0, .END))
	data: rawptr
	if length > 0 {
		protection := posix.Prot_Flags{.READ}
		if mapping.perm & flags({.WRONLY, .RDWR}) != 0 {
			protection += {.WRITE}
		}
		data = posix.mmap(rawptr(uintptr(mapping.base)), c.size_t(length), protection, {.SHARED}, fd, 0)
		if data == posix.MAP_FAILED {
			rz_sys_perror_str("mmap")
			return false
		}
	}
	mapping.data = ([^]u8)(data)
	mapping.length = length
	return true
}

@(private = "file")
unmap_file :: proc "contextless" (data: [^]u8, length: u64) {
	if data != nil {
		posix.munmap(data, c.size_t(length))
	}
}

// Open and map a file. perm and mode are the arguments of rz_sys_open(), and base
// is the preferred address.
@(export)
rz_file_mmap :: proc "c" (path: cstring, perm, mode: c.int, base: u64) -> ^File_Mapping {
	mapping := (^File_Mapping)(calloc(1, size_of(File_Mapping)))
	if mapping == nil {
		return nil
	}
	mapping.fd = -1
	mapping.base = base
	mapping.perm = perm
	mapping.mode = mode
	mapping.path = rz_str_dup(path)
	if mapping.path != nil {
		mapping.fd = rz_sys_open(mapping.path, perm, mode)
	}
	if mapping.fd == -1 || !map_file(mapping) {
		rz_file_mmap_free(mapping)
		return nil
	}
	return mapping
}

@(export)
rz_file_mmap_free :: proc "c" (mapping: ^File_Mapping) {
	if mapping == nil {
		return
	}
	unmap_file(mapping.data, mapping.length)
	if mapping.fd != -1 {
		posix.close(posix.FD(mapping.fd))
	}
	free(rawptr(mapping.path))
	free(mapping)
}

// Change the size of the file and map it again. Returns the new address, or nil if
// size is 0 or on failure, in which case mapping stays valid.
@(export)
rz_file_mmap_resize :: proc "c" (mapping: ^File_Mapping, size: u64) -> [^]u8 {
	data, length := mapping.data, mapping.length
	if rz_sys_truncate(mapping.path, size) == 0 {
		return nil
	}
	if !map_file(mapping) {
		rz_sys_truncate(mapping.path, length)
		return nil
	}
	unmap_file(data, length)
	return mapping.data
}

@(private = "file")
copy_content :: proc "contextless" (input, output: posix.FD) -> bool {
	when HAS_COPY_FILE_RANGE {
		// This does not work between all file systems and copies nothing from files
		// in /proc. The rest is copied below.
		for copy_file_range(input, nil, output, nil, COPY_RANGE_SIZE, 0) > 0 {}
	}
	buffer: [COPY_BLOCK_SIZE]u8 = ---
	for {
		length := posix.read(input, raw_data(&buffer), COPY_BLOCK_SIZE)
		if length < 1 {
			return length == 0
		}
		rest := buffer[:length]
		for len(rest) > 0 {
			written := posix.write(output, raw_data(rest), c.size_t(len(rest)))
			if written < 1 {
				return false
			}
			rest = rest[written:]
		}
	}
}

// Copy the content of a file, but not its permissions. An existing destination is
// overwritten.
@(export)
rz_file_copy :: proc "c" (source, destination: cstring) -> c.bool {
	if !precondition(source != nil && destination != nil) {
		return false
	}
	if is_same_file(source, destination) {
		report_same_file("rz_file_copy: ", source, destination)
		return false
	}
	input := posix.open(source, {})
	if input == -1 {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_file_copy: Failed to open %s\n", source)
		return false
	}
	defer posix.close(input)
	output := posix.open(destination, {.WRONLY, .CREAT, .TRUNC}, posix.mode_t{.IRUSR, .IWUSR, .IRGRP, .IROTH})
	if output == -1 {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_file_copy: Failed to open %s\n", destination)
		return false
	}
	ok := copy_content(input, output)
	return posix.close(output) == .OK && ok
}

@(private = "file")
report_same_file :: proc "contextless" (prefix, a, b: cstring) {
	rz_log(#procedure, #file, #line, .Error, nil, "%s'%s' and '%s' are the same file\n", prefix, a, b)
}

// Copy a regular file and remove the source.
// destination can be a link to source, but this fails if both are the same path,
// or source is a symbolic link to destination, or both are symbolic links to one
// file.
@(export)
rz_file_move :: proc "c" (source, destination: cstring) -> c.bool {
	if !precondition(source != nil && destination != nil) {
		return false
	}
	if !rz_file_is_regular(source) {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_file_move: '%s' is not a file\n", source)
		return false
	}
	if is_lost_without(source, destination) {
		report_same_file("rz_file_move: ", source, destination)
		return false
	}
	if rz_file_exists(destination) && !rz_file_rm(destination) {
		rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rz_file_move: cannot remove '%s' before moving\n",
			destination,
		)
		return false
	}
	if !rz_file_copy(source, destination) {
		rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rz_file_move: cannot copy '%s' to '%s'\n",
			source,
			destination,
		)
		return false
	}
	if !rz_file_rm(source) {
		rz_log(#procedure, #file, #line, .Warn, nil, "rz_file_move: cannot remove '%s'\n", source)
	}
	return true
}

@(private = "file")
Convert :: proc "c" (source, destination: ^Buffer, block_size: u64, consumed: ^u8) -> c.bool

@(private = "file")
convert_file :: proc "contextless" (source, destination: cstring, convert: Convert, block_size: u64) -> bool {
	if is_same_file(source, destination) {
		report_same_file("", source, destination)
		return false
	}
	input := rz_buf_new_file(source, flags({}), 0)
	defer rz_buf_free(input)
	output := rz_buf_new_file(destination, flags({.WRONLY, .CREAT, .TRUNC}), 0o644)
	defer rz_buf_free(output)
	return input != nil && output != nil && convert(input, output, block_size, nil)
}

// Compress a file with gzip.
@(export)
rz_file_deflate :: proc "c" (source, destination: cstring) -> c.bool {
	if !precondition(source != nil && destination != nil) {
		return false
	}
	return convert_file(source, destination, rz_deflate_buf, DEFLATE_BLOCK_SIZE)
}

@(export)
rz_file_inflate :: proc "c" (source, destination: cstring) -> c.bool {
	if !precondition(source != nil && destination != nil) {
		return false
	}
	return convert_file(source, destination, rz_inflate_buf, INFLATE_BLOCK_SIZE)
}

// Check the magic of a gzip file which is compressed with deflate.
@(export)
rz_file_is_deflated :: proc "c" (path: cstring) -> c.bool {
	if !precondition(path != nil) {
		return false
	}
	MAGIC :: "\x1f\x8b\x08"
	header := rz_file_slurp_range(path, 0, len(MAGIC), nil)
	defer free(header)
	return header != nil && string(header[:len(MAGIC)]) == MAGIC
}
