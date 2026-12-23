// SPDX-FileCopyrightText: 2012-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2016 Adam Pridgen <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Files in zip archives, like "zip://archive.zip//name", or
// "zip://archive.zip::2" for the file with the index 2. A file is unpacked when
// it is opened, and each write replaces the archive.
package rz_io

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
	rz_io_desc_add :: proc(io: ^Io, descriptor: ^Descriptor) -> c.bool ---
}

@(rodata, private = "file")
schemes := [?]string{"zip://", "apk://", "ipa://", "jar://"}

@(rodata, private = "file")
schemes_many := [?]string{"zipall://", "apkall://", "ipaall://", "jarall://"}

// The index of a file which is not in the archive yet.
@(private = "file")
NO_ENTRY :: -1

@(private = "file")
File :: struct {
	name:         cstring,
	archive_path: cstring,
	entry:        i64,
	// The content
	buffer:       ^util.Buffer,
	// Whether to write the archive on close.
	is_modified:  bool,
}

@(private = "file")
open_archive :: proc "contextless" (path: cstring, flags: c.int) -> ^Zip {
	if path == nil {
		return nil
	}
	error: c.int
	archive := zip_open(path, flags, &error)
	if archive != nil {
		return archive
	}
	message: cstring
	switch error {
	case ZIP_ERROR_INVALID:
		message = "Invalid file name (NULL)."
	case ZIP_ERROR_OPEN:
		message = "File could not be opened file name."
	case ZIP_ERROR_NO_ENTRY:
		message = "File does not exist."
	case ZIP_ERROR_READ:
		message = "Read error occurred."
	case ZIP_ERROR_NO_ZIP:
		message = "File is not a valid ZIP archive."
	case ZIP_ERROR_INCONSISTENT:
		message = "ZIP file had some inconsistencies archive."
	case:
		message = "Something bad happened, get your debug on."
	}
	libc.fprintf(libc.stderr, "ZIP File Error: %s\n", message)
	return nil
}

@(private = "file")
stat_entry :: proc "contextless" (archive: ^Zip, index: u64) -> (stat: Zip_Stat, ok: bool) {
	zip_stat_init(&stat)
	ok = zip_stat_index(archive, index, 0, &stat) == 0
	return stat, ok
}

// Reads the content of the entry, which stays empty on failure.
@(private = "file")
load_file :: proc "contextless" (file: ^File) {
	archive := open_archive(file.archive_path, ZIP_CREATE)
	if archive == nil {
		return
	}
	defer zip_close(archive)
	reader := zip_fopen_index(archive, u64(file.entry), 0)
	if reader == nil {
		return
	}
	defer zip_fclose(reader)
	stat, ok := stat_entry(archive, u64(file.entry))
	if !ok || file.buffer == nil {
		return
	}
	data := util.calloc(1, c.size_t(stat.size))
	if data == nil {
		return
	}
	zip_fread(reader, data, stat.size)
	util.rz_buf_set_bytes(file.buffer, ([^]u8)(data), stat.size)
	util.free(data)
}

// Writes the file to its archive.
@(private = "file")
flush_file :: proc "contextless" (file: ^File) -> bool {
	archive := open_archive(file.archive_path, ZIP_CREATE)
	if archive == nil {
		return false
	}
	size: u64
	data := util.rz_buf_data(file.buffer, &size)
	source := zip_source_buffer(archive, data, size, 0)
	entry := file.entry
	is_stored := false
	if source != nil && file.entry != NO_ENTRY {
		is_stored = zip_file_replace(archive, u64(file.entry), source, 0) == 0
	} else if source != nil && file.name != nil {
		index := zip_file_add(archive, file.name, source, 0)
		if index >= 0 {
			entry = index
			is_stored = true
		}
	}
	if !is_stored {
		zip_source_free(source)
	}
	if zip_close(archive) < 0 {
		libc.fprintf(libc.stderr, "ZIP File Error: Cannot write the archive: %s\n", zip_strerror(archive))
		zip_discard(archive)
		return false
	}
	// Only now a new file is in the archive.
	file.entry = entry
	return is_stored
}

@(private = "file")
file_free :: proc "contextless" (file: ^File) {
	if file.is_modified {
		flush_file(file)
	}
	util.free(rawptr(file.name))
	util.free(rawptr(file.archive_path))
	util.rz_buf_free(file.buffer)
	util.free(file)
}

@(private = "file")
file_new :: proc "contextless" (archive_path, name: cstring, entry: i64) -> ^File {
	file := (^File)(util.calloc(1, size_of(File)))
	if file != nil {
		file.buffer = util.rz_buf_new_with_bytes(nil, 0)
		file.archive_path = util.rz_str_dup(archive_path)
		file.name = util.rz_str_dup(name)
		file.entry = entry
	}
	return file
}

// Loads the file, or creates a new one if the archive has none with this name.
@(private = "file")
file_open :: proc "contextless" (archive_path, name: cstring) -> ^File {
	archive := open_archive(archive_path, ZIP_CREATE)
	if archive == nil {
		return nil
	}
	defer zip_close(archive)
	for i in 0 ..< u64(zip_get_num_entries(archive, 0)) {
		stat, _ := stat_entry(archive, i)
		if stat.name == nil || util.strcmp(stat.name, name) != 0 {
			continue
		}
		file := file_new(archive_path, name, i64(stat.index))
		if file == nil {
			break
		}
		load_file(file)
		return file
	}
	return file_new(archive_path, name, NO_ENTRY)
}

// Returns a list of cstring.
@(private = "file")
list_names :: proc "contextless" (archive_path: cstring) -> ^util.List {
	archive := open_archive(archive_path, 0)
	if archive == nil {
		return nil
	}
	defer zip_close(archive)
	names := util.rz_list_newf(util.free)
	if names == nil {
		return nil
	}
	for i in 0 ..< u64(zip_get_num_entries(archive, 0)) {
		stat, _ := stat_entry(archive, i)
		if name := util.rz_str_dup(stat.name); name != nil {
			util.rz_list_append(names, rawptr(name))
		}
	}
	return names
}

@(private = "file")
name_of_entry :: proc "contextless" (archive_path, number: cstring) -> cstring {
	archive := open_archive(archive_path, ZIP_CREATE)
	if archive == nil {
		return nil
	}
	defer zip_close(archive)
	index := u32(libc.atoi(number))
	if index == 0 && ([^]u8)(number)[0] != '0' || u64(index) >= u64(zip_get_num_entries(archive, 0)) {
		return nil
	}
	stat, _ := stat_entry(archive, u64(index))
	return util.rz_str_dup(stat.name)
}

// Takes the ownership of file.
@(private = "file")
descriptor_new :: proc "contextless" (io: ^Io, file: ^File, perm: c.int) -> ^Descriptor {
	descriptor := rz_io_desc_new(io, &rz_io_plugin_zip, file.name, perm, file)
	if descriptor == nil {
		file_free(file)
	}
	return descriptor
}

// The executable of an iOS app is "Payload/<name>.app/<name>". Returns a string
// with the prefix "//", or nil.
@(private = "file")
find_ipa_binary :: proc "contextless" (archive_path: cstring) -> cstring {
	names := list_names(archive_path)
	if names == nil {
		return nil
	}
	defer util.rz_list_free(names)
	for node := names.head; node != nil; node = node.next {
		name := cstring(node.val)
		app_end := util.strstr(name, ".app/")
		if app_end == nil {
			continue
		}
		slash := util.rz_str_rchr(name, app_end, '/')
		if slash == nil {
			continue
		}
		app := after_scheme(slash, "/")
		length := c.int(uintptr(rawptr(app_end)) - uintptr(rawptr(app)))
		path := util.rz_str_newf("//Payload/%.*s.app/%.*s", length, app, length, app)
		if path != nil && util.strcmp(name, after_scheme(path, "//")) == 0 {
			return path
		}
		util.free(rawptr(path))
	}
	return nil
}

// Returns the path of classes.dex and opens all other .dex files in descriptors
// of their own.
@(private = "file")
find_apk_binary :: proc "contextless" (io: ^Io, archive_path: cstring, perm: c.int) -> cstring {
	path := util.rz_str_newf("//%s//classes.dex", archive_path)
	names := list_names(archive_path)
	if names == nil {
		return path
	}
	defer util.rz_list_free(names)
	for node := names.head; node != nil; node = node.next {
		name := cstring(node.val)
		if util.strcmp(name, "classes.dex") == 0 || !util.rz_str_endswith(name, ".dex") {
			continue
		}
		util.rz_log(#procedure, #file, #line, .Info, nil, "Adding extra IO descriptor to file %s\n", name)
		file := file_open(archive_path, name)
		if file == nil {
			libc.fprintf(libc.stderr, "Error: cannot allocate zip file object.\n")
			continue
		}
		if file.entry == NO_ENTRY {
			if perm == 0 {
				libc.fprintf(libc.stderr, "Warning: File %s does not exist.\n", name)
				file_free(file)
				continue
			}
			libc.fprintf(libc.stderr, "Warning: File %s does not exist, creating a new one.\n", name)
		}
		descriptor := descriptor_new(io, file, perm)
		if descriptor != nil {
			descriptor.name = util.rz_str_dup(name)
			rz_io_desc_add(io, descriptor)
		}
	}
	return path
}

// The parts of an URI. Both are owned.
@(private = "file")
Location :: struct {
	archive_path: cstring,
	// nil if the URI names no file.
	filename:     cstring,
}

// Finds the file of an URI which has a valid scheme.
@(private = "file")
locate :: proc "contextless" (io: ^Io, uri: cstring, perm: c.int) -> (location: Location) {
	scheme_end := util.strstr(uri, "://")
	rest := after_scheme(scheme_end, "://")
	path: cstring
	if util.strstr(rest, "//") != nil {
		path = util.rz_str_dup(after_scheme(scheme_end, ":"))
	} else if has_scheme(uri, "apk://") {
		path = find_apk_binary(io, rest, perm)
	} else if has_scheme(uri, "ipa://") {
		path = find_ipa_binary(rest)
	} else {
		path = util.rz_str_dup(after_scheme(scheme_end, ":"))
	}
	if path == nil {
		return {}
	}
	// path begins with "//" like the part of the URI.
	defer util.free(rawptr(path))
	target := after_scheme(path, "//")
	if separator := util.strstr(target, "//"); separator != nil && ([^]u8)(separator)[2] != 0 {
		([^]u8)(separator)[0] = 0
		return {util.rz_str_dup(target), util.rz_str_dup(after_scheme(separator, "//"))}
	}
	if separator := util.strstr(target, "::"); separator != nil && ([^]u8)(separator)[2] != 0 {
		([^]u8)(separator)[0] = 0
		return {util.rz_str_dup(target), name_of_entry(target, after_scheme(separator, "::"))}
	}
	location.archive_path = util.rz_str_dup(rest)
	// They only differ for the executable of an iOS app.
	if location.archive_path == nil || util.strcmp(location.archive_path, target) != 0 {
		location.filename = util.rz_str_dup(target)
	}
	return location
}

@(private = "file")
has_any_scheme :: proc "contextless" (uri: cstring, names: []string) -> bool {
	for name in names {
		if has_scheme(uri, name) && ([^]u8)(uri)[len(name)] != 0 {
			return true
		}
	}
	return false
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	if io == nil || uri == nil {
		return false
	}
	return c.bool(has_any_scheme(uri, schemes_many[:] if many else schemes[:]))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !check(io, uri, false) {
		return nil
	}
	location := locate(io, uri, perm)
	defer {
		util.free(rawptr(location.archive_path))
		util.free(rawptr(location.filename))
	}
	if location.archive_path == nil {
		libc.fprintf(
			libc.stderr,
			"usage: zip:///path/to/archive//filepath\n" +
			"usage: zip:///path/to/archive::[number]\n" +
			"Archive was not found.\n",
		)
	}
	if location.filename == nil {
		names := list_names(location.archive_path)
		if names == nil {
			return nil
		}
		index: c.uint
		for node := names.head; node != nil; node = node.next {
			io.cb_printf(io.cb_printf_user, "%d %s\n", index, cstring(node.val))
			index += 1
		}
		util.rz_list_free(names)
		return nil
	}
	descriptor: ^Descriptor
	if file := file_open(location.archive_path, location.filename); file != nil {
		if file.entry == NO_ENTRY {
			libc.fprintf(
				libc.stderr,
				"Warning: File %s does not exist, creating a new one.\n",
				location.filename,
			)
		}
		descriptor = descriptor_new(io, file, perm)
	}
	if descriptor == nil {
		libc.fprintf(
			libc.stderr,
			"Failed to open the archive %s and file %s\n",
			location.archive_path,
			location.filename,
		)
	}
	return descriptor
}

@(private = "file")
open_many :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^util.List {
	if !check(io, uri, true) {
		return nil
	}
	archive_path := after_scheme(util.strstr(uri, "//"), "//")
	names := list_names(archive_path)
	if names == nil {
		return nil
	}
	defer util.rz_list_free(names)
	descriptors := util.rz_list_new()
	for node := names.head; node != nil; node = node.next {
		name := cstring(node.val)
		if length := util.strlen(name); length > 0 && ([^]u8)(name)[length - 1] == '/' {
			continue
		}
		file := file_open(archive_path, name)
		if file == nil {
			continue
		}
		if file.entry == NO_ENTRY {
			libc.fprintf(libc.stderr, "Warning: File did not exist, creating a new one.\n")
		}
		if descriptor := descriptor_new(io, file, perm); descriptor != nil {
			util.rz_list_append(descriptors, descriptor)
		}
	}
	return descriptors
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	file_free((^File)(descriptor.data))
	descriptor.data = nil
	return 0
}

@(private = "file")
lseek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if descriptor == nil || descriptor.data == nil {
		return max(u64)
	}
	buffer := (^File)(descriptor.data).buffer
	size := util.rz_buf_size(buffer)
	position := util.rz_buf_tell(buffer)
	switch whence {
	case SEEK_SET:
		position = min(size, offset)
	case SEEK_CUR:
		position = min(size, position + offset)
	case SEEK_END:
		position = size
	case:
		return position
	}
	io.offset = position
	util.rz_buf_seek(buffer, i64(position), util.BUFFER_SEEK_SET)
	return position
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || data == nil {
		return -1
	}
	buffer := (^File)(descriptor.data).buffer
	io.offset = min(io.offset, util.rz_buf_size(buffer))
	count := c.int(util.rz_buf_read_at(buffer, io.offset, data, u64(length)))
	if count >= 0 {
		util.rz_buf_seek(buffer, i64(count), util.BUFFER_SEEK_CURRENT)
	}
	return count
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || data == nil || descriptor.perm & PERM_W == 0 {
		return -1
	}
	file := (^File)(descriptor.data)
	buffer := file.buffer
	if end := util.rz_buf_tell(buffer) + u64(length); end >= util.rz_buf_size(buffer) {
		util.rz_buf_resize(buffer, end)
	}
	io.offset = min(io.offset, util.rz_buf_size(buffer))
	file.is_modified = true
	count := c.int(util.rz_buf_write_at(buffer, io.offset, data, u64(length)))
	if count >= 0 {
		util.rz_buf_seek(buffer, i64(count), util.BUFFER_SEEK_CURRENT)
	}
	flush_file(file)
	return count
}

@(private = "file")
resize :: proc "c" (io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool {
	if descriptor == nil || descriptor.data == nil || descriptor.perm & PERM_W == 0 {
		return false
	}
	file := (^File)(descriptor.data)
	if size > u64(max(c.int)) || !util.rz_buf_resize(file.buffer, size) {
		return false
	}
	file.is_modified = true
	flush_file(file)
	return true
}

@(export)
rz_io_plugin_zip: Plugin = {
	name      = "zip",
	desc      = "Open zip files",
	uris      = "zip://,apk://,ipa://,jar://,zipall://,apkall://,ipaall://,jarall://",
	license   = "BSD",
	open      = open,
	open_many = open_many,
	write     = write,
	read      = read,
	close     = close,
	lseek     = lseek,
	check     = check,
	resize    = resize,
}
