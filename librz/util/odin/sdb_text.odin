// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: MIT

// The plaintext format of an Sdb, which text.c describes.
package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"

when ODIN_OS != .Linux {
	#panic("sdb_text.odin has not been ported to this system, see text.c")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_set :: proc(db: ^Sdb, key, value: cstring) -> c.bool ---
	sdb_ns :: proc(db: ^Sdb, name: cstring, create: c.int) -> ^Sdb ---
	sdb_foreach :: proc(db: ^Sdb, callback: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool, user: rawptr) -> c.bool ---
	sdb_get_items :: proc(db: ^Sdb, sorted: c.bool) -> ^Pointer_Vector ---
}

@(private = "file")
WRITER_SIZE :: 65536

// Buffered output to a file. After an error, ok is false and the rest of the
// output is dropped.
@(private = "file")
Writer :: struct {
	fd:     posix.FD,
	ok:     bool,
	length: int,
	bytes:  [WRITER_SIZE]u8,
}

@(private = "file")
write_directly :: proc "contextless" (writer: ^Writer, data: []u8) {
	data := data
	for writer.ok && len(data) > 0 {
		written := posix.write(writer.fd, raw_data(data), len(data))
		if written < 0 {
			if libc.errno()^ == libc.int(posix.Errno.EINTR) {
				continue
			}
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"sdb: write failed: %s\n",
				libc.strerror(libc.errno()^),
			)
			writer.ok = false
		} else if written == 0 || written > len(data) {
			rz_log(#procedure, #file, #line, .Error, nil, "sdb: short or invalid write\n")
			writer.ok = false
		} else {
			data = data[written:]
		}
	}
}

@(private = "file")
flush :: proc "contextless" (writer: ^Writer) {
	write_directly(writer, writer.bytes[:writer.length])
	writer.length = 0
}

@(private = "file")
write_bytes :: proc "contextless" (writer: ^Writer, data: []u8) {
	if len(data) > WRITER_SIZE - writer.length {
		flush(writer)
	}
	if len(data) >= WRITER_SIZE {
		write_directly(writer, data)
		return
	}
	intrinsics.mem_copy_non_overlapping(raw_data(writer.bytes[writer.length:]), raw_data(data), len(data))
	writer.length += len(data)
}

@(private = "file")
write_byte :: #force_inline proc "contextless" (writer: ^Writer, byte: u8) {
	if writer.length == WRITER_SIZE {
		flush(writer)
	}
	writer.bytes[writer.length] = byte
	writer.length += 1
}

// Write text with a backslash in front of line ends, backslashes and separator,
// which is 0 if there is none.
@(private = "file")
write_escaped :: proc "contextless" (writer: ^Writer, text: cstring, $separator: u8) {
	bytes := ([^]u8)(text)
	start, position := 0, 0
	for {
		symbol := bytes[position]
		escaped: u8
		switch symbol {
		case 0:
			write_bytes(writer, bytes[start:position])
			return
		case '\n':
			escaped = 'n'
		case '\r':
			escaped = 'r'
		case '\\':
			escaped = '\\'
		case:
			if symbol == separator {
				escaped = separator
			}
		}
		if escaped != 0 {
			write_bytes(writer, bytes[start:position])
			write_byte(writer, '\\')
			write_byte(writer, escaped)
			start = position + 1
		}
		position += 1
	}
}

@(private = "file")
write_pair :: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool {
	writer := (^Writer)(user)
	// Otherwise the line would be a path.
	if ([^]u8)(pair.key)[0] == '/' {
		write_byte(writer, '\\')
	}
	write_escaped(writer, pair.key, '=')
	write_byte(writer, '=')
	// A pair without a value, e.g. an empty one from the disk, has no string.
	if pair.value != nil {
		write_escaped(writer, pair.value, 0)
	}
	write_byte(writer, '\n')
	return true
}

@(private = "file")
write_path :: proc "contextless" (writer: ^Writer, path: ^List) {
	write_byte(writer, '/')
	for node := path.head; node != nil; node = node.next {
		if node != path.head {
			write_byte(writer, '/')
		}
		write_escaped(writer, cstring(node.val), '/')
	}
	write_byte(writer, '\n')
}

@(private = "file")
compare_namespaces :: proc "c" (a, b, user: rawptr) -> c.int {
	return strcmp((^SdbNs)(a).name, (^SdbNs)(b).name)
}

// Write db, whose namespace is path, and everything below it. Returns false if
// there is not enough memory, write errors are only stored in the writer. A
// namespace which contains itself is only written once.
@(private = "file")
save :: proc "contextless" (writer: ^Writer, db: ^Sdb, sorted: bool, path: ^List, parent: ^Sdb_Ancestor) -> bool {
	write_path(writer, path)

	if sorted {
		items := sdb_get_items(db, true)
		if items == nil {
			return false
		}
		for item in ([^]^HtSSKv)(items.v.a)[:items.v.len] {
			write_pair(writer, item)
		}
		rz_pvector_free(items)
	} else {
		sdb_foreach(db, write_pair, writer)
	}

	namespaces := db.ns
	if namespaces == nil {
		return true
	}
	if sorted {
		namespaces = rz_list_clone(namespaces)
		if namespaces == nil {
			return false
		}
		rz_list_sort(namespaces, compare_namespaces, nil)
	}
	defer if sorted {
		rz_list_free(namespaces)
	}
	self := Sdb_Ancestor{db, parent}
	// The pointer to self is only used during the calls.
	ancestors := (^Sdb_Ancestor)(rawptr(&self))
	for node := namespaces.head; node != nil; node = node.next {
		namespace := (^SdbNs)(node.val)
		if sdb_is_ancestor(ancestors, namespace.sdb) {
			continue
		}
		write_byte(writer, '\n')
		if rz_list_append(path, rawptr(namespace.name)) == nil {
			return false
		}
		saved := save(writer, namespace.sdb, sorted, path, ancestors)
		rz_list_pop(path)
		if !saved {
			return false
		}
	}
	return true
}

// Write db to a file descriptor. The keys and namespaces are in lexicographic
// order if sorted is set. Returns false if there is not enough memory or
// writing failed, in which case a part may have been written.
@(export)
sdb_text_save_fd :: proc "c" (db: ^Sdb, fd: c.int, sorted: c.bool) -> c.bool {
	if db == nil || fd < 0 {
		return false
	}
	path := rz_list_new()
	if path == nil {
		return false
	}
	defer rz_list_free(path)
	writer := (^Writer)(malloc(size_of(Writer)))
	if writer == nil {
		return false
	}
	defer free(writer)
	writer.fd = posix.FD(fd)
	writer.ok = true
	writer.length = 0

	saved := save(writer, db, bool(sorted), path, nil)
	flush(writer)
	return c.bool(saved && writer.ok)
}

// Same as sdb_text_save_fd(), but creates or replaces a file.
@(export)
sdb_text_save :: proc "c" (db: ^Sdb, file: cstring, sorted: c.bool) -> c.bool {
	fd := posix.open(file, {.WRONLY, .CREAT, .TRUNC}, posix.mode_t{.IRUSR, .IWUSR, .IRGRP, .IROTH})
	if fd < 0 {
		return false
	}
	defer posix.close(fd)
	return sdb_text_save_fd(db, c.int(fd), sorted)
}

@(private = "file")
unescape :: #force_inline proc "contextless" (symbol: u8) -> u8 {
	switch symbol {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	}
	return symbol
}

// Unescapes a text in place.
@(private = "file")
Loader :: struct {
	text:     []u8,
	position: int,
	// The copy of the last token if there is no space for its NUL.
	copied:   cstring,
}

// Read a token up to a line end or separator, which is a line end if there is
// none, or the end of the text. Returns the terminated token, which is nil if
// there is not enough memory, and what follows it, or 0 at the end of the text.
// position is on the byte behind that afterwards.
@(private = "file")
next_token :: proc "contextless" (loader: ^Loader, $separator: u8) -> (token: cstring, end: u8) {
	text := loader.text
	start := loader.position
	position, length := start, start
	scan: for position < len(text) {
		symbol := text[position]
		switch symbol {
		case '\n', '\r':
			break scan
		case '\\':
			position += 1
			if position == len(text) || text[position] == '\n' || text[position] == '\r' {
				break scan
			}
			text[length] = unescape(text[position])
		case:
			when separator != '\n' {
				if symbol == separator {
					break scan
				}
			}
			if length != position {
				text[length] = symbol
			}
		}
		position += 1
		length += 1
	}

	if position < len(text) {
		end = text[position]
		text[length] = 0
		loader.position = position + 1
		return cstring(&text[start]), end
	}
	loader.position = position
	size := length - start
	copied := ([^]u8)(malloc(c.size_t(size) + 1))
	if copied == nil {
		return nil, 0
	}
	intrinsics.mem_copy_non_overlapping(copied, raw_data(text[start:]), size)
	copied[size] = 0
	loader.copied = cstring(copied)
	return loader.copied, 0
}

@(private = "file")
is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return ([^]u8)(text)[0] == 0
}

// Create the namespaces of a path line and return the last one, or root if one
// of them can't be created.
@(private = "file")
load_path :: proc "contextless" (loader: ^Loader, root: ^Sdb) -> (current: ^Sdb, ok: bool) {
	current = root
	failed := false
	for {
		name, end := next_token(loader, '/')
		if name == nil {
			return nil, false
		}
		if !failed && !is_empty(name) {
			current = sdb_ns(current, name, 1)
			failed = current == nil
		}
		if end != '/' {
			return root if failed else current, true
		}
	}
}

// Lines without a separator, key or value are ignored.
@(private = "file")
load_pair :: proc "contextless" (loader: ^Loader, db: ^Sdb) -> bool {
	key, end := next_token(loader, '=')
	if end != '=' {
		return key != nil
	}
	value, _ := next_token(loader, '\n')
	if value == nil {
		return false
	}
	if !is_empty(key) && !is_empty(value) {
		sdb_set(db, key, value)
	}
	return true
}

// Add the contents of text, which is changed and does not need a NUL at the
// end. Returns false if there is not enough memory, malformed lines are ignored.
@(export)
sdb_text_load_buf :: proc "c" (db: ^Sdb, text: [^]u8, size: c.size_t) -> c.bool {
	if size == 0 {
		return true
	}
	if text == nil {
		return false
	}
	loader := Loader {
		text = text[:size],
	}
	defer free(rawptr(loader.copied))
	current := db
	for loader.position < len(loader.text) {
		ok := true
		switch loader.text[loader.position] {
		case '\n', '\r':
			loader.text[loader.position] = 0
			loader.position += 1
		case '/':
			loader.position += 1
			current, ok = load_path(&loader, db)
		case:
			ok = load_pair(&loader, current)
		}
		if !ok {
			return false
		}
	}
	return true
}

// Same as sdb_text_load_buf() for a file, which must not be empty.
@(export)
sdb_text_load :: proc "c" (db: ^Sdb, file: cstring) -> c.bool {
	fd := posix.open(file, {})
	if fd < 0 {
		return false
	}
	defer posix.close(fd)
	status: posix.stat_t
	if posix.fstat(fd, &status) != .OK || status.st_size == 0 {
		return false
	}
	size := c.size_t(status.st_size)
	text := posix.mmap(nil, size, {.READ, .WRITE}, {.PRIVATE}, fd, 0)
	if text == posix.MAP_FAILED {
		return false
	}
	defer posix.munmap(text, size)
	return sdb_text_load_buf(db, ([^]u8)(text), size)
}
