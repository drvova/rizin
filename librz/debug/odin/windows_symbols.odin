// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The debug information of the kernel of Windows and of its modules.
package rz_debug

import "core:c"
import io "rz:io/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Mirrors SPDBOptions.
@(private = "file")
Pdb_Options :: struct {
	symbol_server:     cstring,
	symbol_store_path: cstring,
	extract:           c.bool,
}

// Mirrors SPDBDownloaderOpt.
@(private = "file")
Symbol_Server_Options :: struct {
	symbol_server:     cstring,
	file:              cstring,
	guid:              cstring,
	symbol_store_path: cstring,
	extract:           c.bool,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Pdb_Options) == 24)
	#assert(offset_of(Symbol_Server_Options, extract) == 32)
	#assert(size_of(Symbol_Server_Options) == 40)
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	// From librz/bin/pdb/pdb_downloader.c
	rz_bin_pdb_download :: proc(bin: ^Bin, pj: ^util.Pj, json: c.int, options: ^Pdb_Options, cons: ^cons.Cons) -> c.int ---
	// The caller frees the returned path, nil if the file was not found.
	rz_bin_symserver_download :: proc(options: ^Symbol_Server_Options) -> cstring ---
}

@(private = "file")
Member :: struct {
	offset: Windows_Offset,
	type:   cstring,
	member: cstring,
}

@(rodata, private = "file")
members := [?]Member {
	{.Process_Active_Links, "_EPROCESS", "ActiveProcessLinks"},
	{.Process_Id, "_EPROCESS", "UniqueProcessId"},
	{.Process_Peb, "_EPROCESS", "Peb"},
	{.Process_Image_File_Name, "_EPROCESS", "ImageFileName"},
	{.Process_Vad_Root, "_EPROCESS", "VadRoot"},
	{.Process_Thread_List_Head, "_EPROCESS", "ThreadListHead"},
	{.Process_Directory_Table_Base, "_KPROCESS", "DirectoryTableBase"},
	{.Peb_Image_Base_Address, "_PEB", "ImageBaseAddress"},
	{.Peb_Process_Parameters, "_PEB", "ProcessParameters"},
	{.Parameters_Image_Path_Name, "_RTL_USER_PROCESS_PARAMETERS", "ImagePathName"},
	{.Thread_List_Entry, "_ETHREAD", "ThreadListEntry"},
	{.Thread_Win32_Start_Address, "_ETHREAD", "Win32StartAddress"},
	{.Thread_Cid, "_ETHREAD", "Cid"},
	{.Client_Thread_Id, "_CLIENT_ID", "UniqueThread"},
}

// Sets the profile from the types of the debug information. It stays nil if
// there is not enough memory.
winkd_build_profile :: proc "contextless" (windows: ^Windows_Context, typedb: ^types.Type_DB) {
	profile := (^Windows_Profile)(util.calloc(1, size_of(Windows_Profile)))
	windows.profile = profile
	if profile == nil {
		return
	}
	for &member in members {
		profile.offsets[member.offset] = c.int(types.rz_type_db_struct_member_offset(typedb, member.type, member.member))
	}
	for &member in members {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"%s.%s: 0x%x\n",
			member.type,
			member.member,
			profile.offsets[member.offset],
		)
	}
}

// Returns the result of the download as an owned JSON document, nil on failure.
@(private = "file")
download_pdb :: proc "contextless" (path, server, store: cstring) -> [^]u8 {
	pj := util.pj_new()
	if pj == nil {
		return nil
	}
	if files := io.rz_io_new(); files != nil {
		if bin := rz_bin_new(); bin != nil {
			io.rz_io_bind(files, &bin.iob)
			bin.filter_rules = BIN_REQ_INFO
			options: Bin_Options
			if rz_bin_open(bin, path, &options) != nil {
				util.pj_o(pj)
				pdb_options := Pdb_Options {
					symbol_server     = server,
					symbol_store_path = store,
					extract           = true,
				}
				rz_bin_pdb_download(bin, pj, 1, &pdb_options, nil)
				util.pj_end(pj)
			}
			rz_bin_free(bin)
		}
		io.rz_io_free(files)
	}
	return util.pj_drain(pj)
}

// Downloads the executable of a module and its debug information. The caller
// frees both paths. pdb is nil if only the debug information was not found.
winkd_download_module_and_pdb :: proc "contextless" (
	module: ^Windows_Module,
	server, store: cstring,
) -> (
	executable, pdb: cstring,
	ok: bool,
) {
	if module.name == nil {
		return
	}
	id := util.rz_str_newf("%08x%x", module.timestamp, module.size)
	file := module.name
	if separator := util.rz_str_rchr(module.name, nil, '\\'); separator != nil {
		file = cstring(([^]u8)(separator)[1:])
	}
	util.rz_log(#procedure, #file, #line, .Info, nil, "Downloading module and pdb for '%s'\n", file)
	options := Symbol_Server_Options {
		symbol_server     = server,
		file              = file,
		guid              = id,
		symbol_store_path = store,
		extract           = true,
	}
	executable = rz_bin_symserver_download(&options)
	util.free(rawptr(id))
	if executable == nil {
		return
	}

	text := download_pdb(executable, server, store)
	// The document points into the text.
	json := util.rz_json_parse(text) if text != nil else nil
	if json != nil {
		information := util.rz_json_get(json, "pdb")
		path := util.rz_json_get(information, "path") if information != nil else nil
		if path != nil {
			ok = true
			if path.type == .String && path.text != nil && ([^]u8)(path.text)[0] != 0 {
				pdb = util.rz_str_dup(path.text)
			}
		}
	}
	util.rz_json_free(json)
	util.free(text)
	if !ok {
		util.free(rawptr(executable))
		executable = nil
	}
	return
}
