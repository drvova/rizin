// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// What the plugins for processes and remote memory have in common.
package rz_io

import "core:c"

// Where memory without a known size ends, for SEEK_END. rz_io compares it with
// file sizes, which are signed.
MEMORY_END :: u64(max(i64))

// The lseek of plugins whose read and write use the offset of io. SEEK_END sets
// it to end.
seek_memory :: proc "contextless" (io: ^Io, offset: u64, whence: c.int, end: u64) -> u64 {
	switch whence {
	case SEEK_SET:
		io.offset = offset
	case SEEK_CUR:
		io.offset += offset
	case SEEK_END:
		io.offset = end
	}
	return io.offset
}

// The lseek of plugins for the memory of a process.
seek_process_memory :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	return seek_memory(io, offset, whence, MEMORY_END)
}

// Ends text at the first separator and returns what follows it, nil if there is
// none.
split_text :: proc "contextless" (text: [^]u8, separator: u8) -> [^]u8 {
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == separator {
			text[i] = 0
			return text[i + 1:]
		}
	}
	return nil
}

// Copies text to buffer. A longer one is cut.
copy_text :: proc "contextless" (buffer: []u8, text: cstring) {
	bytes := ([^]u8)(text)
	size := 0
	for size < len(buffer) - 1 && bytes[size] != 0 {
		buffer[size] = bytes[size]
		size += 1
	}
	buffer[size] = 0
}
