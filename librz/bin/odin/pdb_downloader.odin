// SPDX-FileCopyrightText: 2014-2020 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import socket "rz:socket/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("copying a PDB file from a network path of Windows was not ported")
}

// Length of a GUID with the age in hexadecimal digits.
@(private = "file")
MIN_GUID_LENGTH :: 33

@(private = "file")
HTTP_OK :: 200

@(private = "file", default_calling_convention = "c")
foreign _ {
	// From librz/bin/bin.c and librz/bin/bobj.c
	rz_bin_cur_object :: proc(bin: ^Bin) -> ^Bin_Object ---
	rz_bin_object_get_info :: proc(object: ^Bin_Object) -> ^Bin_Info ---
}

// Whether name, which can come from an untrusted file, is the name of one file
// or directory.
@(private = "file")
is_path_component :: proc "contextless" (name: cstring) -> bool {
	if util.str_is_empty(name) {
		return false
	}
	text := string(util.str_slice(name))
	for character in transmute([]u8)text {
		if character == '/' || character == '\\' {
			return false
		}
	}
	return text != "." && text != ".."
}

@(private = "file")
is_unreserved :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'A' ..= 'Z', 'a' ..= 'z', '-', '.', '_', '~':
		return true
	}
	return false
}

// Append a slash and name, with all bytes encoded that are special somewhere in
// a URL or in the HTTP request.
@(private = "file")
append_url_component :: proc "contextless" (url: ^util.String_Buffer, name: cstring) {
	util.rz_strbuf_append(url, "/")
	for character in util.str_slice(name) {
		if is_unreserved(character) {
			value := character
			util.rz_strbuf_append_n(url, &value, 1)
		} else {
			util.rz_strbuf_appendf(url, "%%%02X", c.uint(character))
		}
	}
}

// Returns the not empty body, to be released with free(), or nil.
@(private = "file")
request :: proc "contextless" (options: ^Pdb_Downloader_Options, server, file: cstring) -> []u8 {
	url: util.String_Buffer
	util.rz_strbuf_init(&url)
	util.rz_strbuf_append(&url, server)
	append_url_component(&url, options.dbg_file)
	append_url_component(&url, options.guid)
	append_url_component(&url, file)
	address := util.rz_strbuf_drain_nofree(&url)
	defer util.free(address)
	code, length: c.int
	body := socket.rz_socket_http_get(cstring(address), &code, &length)
	if code != HTTP_OK || length <= 0 || body == nil || body[0] == 0 {
		util.free(body)
		return nil
	}
	return body[:length]
}

@(private = "file")
write_file :: proc "contextless" (path: cstring, data: []u8) -> bool {
	file := libc.fopen(path, "wb")
	if file == nil {
		return false
	}
	written := libc.fwrite(raw_data(data), 1, len(data), file) == len(data)
	if libc.fclose(file) != 0 || !written {
		// Otherwise the next download takes it for a complete one.
		util.rz_file_rm(path)
		return false
	}
	return true
}

// Download the file from the server to the symbol store, whose path of the PDB
// file is path. file differs from its name if the server has it compressed.
@(private = "file")
download_file :: proc "contextless" (options: ^Pdb_Downloader_Options, server, file, path: cstring) -> bool {
	directory := util.rz_str_newf("%s/%s/%s", options.symbol_store_path, options.dbg_file, options.guid)
	defer util.free(rawptr(directory))
	if !util.rz_sys_mkdirp(directory) {
		return false
	}
	if util.rz_file_exists(path) {
		return true
	}
	body := request(options, server, file)
	defer util.free(raw_data(body))
	return body != nil && write_file(path, body)
}

// Returns the path of the file in the symbol store, or nil if server has none.
@(private = "file")
download :: proc "contextless" (options: ^Pdb_Downloader_Options, server: cstring) -> cstring {
	path := util.rz_str_newf(
		"%s/%s/%s/%s",
		options.symbol_store_path,
		options.dbg_file,
		options.guid,
		options.dbg_file,
	)
	if path == nil {
		return nil
	}
	if util.rz_file_exists(path) {
		libc.fprintf(libc.stderr, "File already downloaded.\n")
		return path
	}
	if !options.extract {
		archive := util.rz_str_dup(options.dbg_file)
		if archive != nil {
			defer util.free(rawptr(archive))
			([^]u8)(archive)[len(archive) - 1] = '_'
			libc.fprintf(
				libc.stderr,
				"Attempting to download compressed pdb in %s/%s/%s/%s\n",
				options.symbol_store_path,
				options.dbg_file,
				options.guid,
				archive,
			)
			if download_file(options, server, archive, path) {
				return path
			}
		}
	}
	libc.fprintf(libc.stderr, "Falling back to uncompressed pdb\n")
	libc.fprintf(libc.stderr, "Attempting to download uncompressed pdb in %s\n", path)
	if !download_file(options, server, options.dbg_file, path) {
		util.free(rawptr(path))
		return nil
	}
	return path
}

@(private = "file")
is_valid_guid :: proc "contextless" (guid: cstring) -> bool {
	if guid == nil {
		return false
	}
	text := util.str_slice(guid)
	for character in text {
		switch character {
		case '0' ..= '9', 'A' ..= 'F', 'a' ..= 'f':
		case:
			return false
		}
	}
	return len(text) >= MIN_GUID_LENGTH
}

// Download the PDB file of the current file of bin. The result is printed as a
// JSON object to pj if is_json is set, otherwise as text to cons_context, which
// can be nil. Returns 0 on success and 1 on failure.
@(export)
rz_bin_pdb_download :: proc "c" (
	bin: ^Bin,
	pj: ^util.Pj,
	is_json: c.int,
	options: ^Pdb_Options,
	cons_context: ^cons.Cons,
) -> c.int {
	if !util.precondition(bin != nil && options != nil) {
		return 1
	}
	object := rz_bin_cur_object(bin)
	info := rz_bin_object_get_info(object) if object != nil else nil
	if info == nil || info.debug_file_name == nil {
		log_error("Can't find debug filename\n", #procedure)
		return 1
	}
	if !is_valid_guid(info.guid) {
		log_error("Invalid GUID for file\n", #procedure)
		return 1
	}
	if options.symbol_server == nil || options.symbol_store_path == nil {
		log_error("Can't retrieve pdb configurations\n", #procedure)
		return 1
	}
	request := Pdb_Downloader_Options {
		symbol_server     = options.symbol_server,
		dbg_file          = util.rz_file_dos_basename(info.debug_file_name),
		guid              = info.guid,
		symbol_store_path = options.symbol_store_path,
		extract           = options.extract,
	}
	path := rz_bin_symserver_download(&request)
	defer util.free(rawptr(path))
	if is_json != 0 {
		util.pj_ko(pj, "pdb")
		util.pj_ks(pj, "file", request.dbg_file)
		util.pj_ks(pj, "guid", request.guid)
		util.pj_ks(pj, "path", path)
		util.pj_kb(pj, "download", path != nil)
		util.pj_end(pj)
	} else if cons_context != nil {
		result: cstring = "success" if path != nil else "failed"
		cons.rz_cons_printf(cons_context, "PDB \"%s\" download %s\n", request.dbg_file, result)
	}
	return 0 if path != nil else 1
}

// Download a file from the first symbol server which has it. Returns its path,
// to be released with free(), or nil on failure.
@(export)
rz_bin_symserver_download :: proc "c" (options: ^Pdb_Downloader_Options) -> cstring {
	if !util.precondition(options != nil) {
		return nil
	}
	if util.str_is_empty(options.dbg_file) || options.symbol_server == nil {
		return nil
	}
	if !is_path_component(options.dbg_file) || !is_path_component(options.guid) {
		log_error("Refusing to download a file with an invalid name\n", #procedure)
		return nil
	}
	servers := util.rz_str_dup(options.symbol_server)
	if servers == nil {
		return nil
	}
	defer util.free(rawptr(servers))
	rest := util.str_slice(servers)
	for len(rest) > 0 {
		length := 0
		for length < len(rest) && rest[length] != ';' {
			length += 1
		}
		server := cstring(raw_data(rest))
		is_last := length == len(rest)
		if !is_last {
			// End the name of this server in the copy.
			rest[length] = 0
		}
		rest = nil if is_last else rest[length + 1:]
		if length > 0 {
			path := download(options, server)
			if path != nil {
				return path
			}
		}
	}
	return nil
}
