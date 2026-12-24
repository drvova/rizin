// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

@(private = "file")
Command_Names :: struct {
	command: Mach0_Command,
	name:    cstring,
	// The name of the format of the structure, see mach0_set_formats().
	format:  cstring,
}

@(rodata, private = "file")
command_names := [?]Command_Names {
	{.Segment, "LC_SEGMENT", "mach0_segment"},
	{.Symtab, "LC_SYMTAB", "mach0_symtab_command"},
	{.Symseg, "LC_SYMSEG", nil},
	{.Thread, "LC_THREAD", nil},
	{.Unix_Thread, "LC_UNIXTHREAD", "mach0_unixthread_command"},
	{.Load_Fvmlib, "LC_LOADFVMLIB", nil},
	{.Id_Fvmlib, "LC_IDFVMLIB", nil},
	{.Ident, "LC_IDENT", nil},
	{.Fvmfile, "LC_FVMFILE", nil},
	{.Prepage, "LC_PREPAGE", nil},
	{.Dysymtab, "LC_DYSYMTAB", "mach0_dysymtab_command"},
	{.Load_Dylib, "LC_LOAD_DYLIB", "mach0_dylib_command"},
	{.Id_Dylib, "LC_ID_DYLIB", "mach0_id_dylib_command"},
	{.Load_Dylinker, "LC_LOAD_DYLINKER", "mach0_load_dylinker_command"},
	{.Id_Dylinker, "LC_ID_DYLINKER", "mach0_id_dylinker_command"},
	{.Prebound_Dylib, "LC_PREBOUND_DYLIB", nil},
	{.Routines, "LC_ROUTINES", nil},
	{.Sub_Framework, "LC_SUB_FRAMEWORK", nil},
	{.Sub_Umbrella, "LC_SUB_UMBRELLA", nil},
	{.Sub_Client, "LC_SUB_CLIENT", nil},
	{.Sub_Library, "LC_SUB_LIBRARY", nil},
	{.Two_Level_Hints, "LC_TWOLEVEL_HINTS", nil},
	{.Prebind_Cksum, "LC_PREBIND_CKSUM", nil},
	{.Load_Weak_Dylib, "LC_LOAD_WEAK_DYLIB", "mach0_dylib_command"},
	{.Segment_64, "LC_SEGMENT_64", "mach0_segment64"},
	{.Routines_64, "LC_ROUTINES_64", nil},
	{.Uuid, "LC_UUID", "mach0_uuid_command"},
	{.Rpath, "LC_RPATH", "mach0_rpath_command"},
	{.Code_Signature, "LC_CODE_SIGNATURE", "mach0_code_signature_command"},
	{.Segment_Split_Info, "LC_SEGMENT_SPLIT_INFO", "mach0_segment_split_info_command"},
	{.Reexport_Dylib, "LC_REEXPORT_DYLIB", nil},
	{.Lazy_Load_Dylib, "LC_LAZY_LOAD_DYLIB", "mach0_dylib_command"},
	{.Encryption_Info, "LC_ENCRYPTION_INFO", "mach0_encryption_info_command"},
	{.Dyld_Info, "LC_DYLD_INFO", "mach0_dyld_info_only_command"},
	{.Dyld_Info_Only, "LC_DYLD_INFO_ONLY", "mach0_dyld_info_only_command"},
	{.Load_Upward_Dylib, "LC_LOAD_UPWARD_DYLIB", nil},
	{.Version_Min_Macosx, "LC_VERSION_MIN_MACOSX", "mach0_version_min_command"},
	{.Version_Min_Iphoneos, "LC_VERSION_MIN_IPHONEOS", "mach0_version_min_command"},
	{.Function_Starts, "LC_FUNCTION_STARTS", "mach0_function_starts_command"},
	{.Dyld_Environment, "LC_DYLD_ENVIRONMENT", nil},
	{.Main, "LC_MAIN", "mach0_entry_point_command"},
	{.Data_In_Code, "LC_DATA_IN_CODE", "mach0_data_in_code_command"},
	{.Source_Version, "LC_SOURCE_VERSION", "mach0_source_version_command"},
	{.Dylib_Code_Sign_Drs, "LC_DYLIB_CODE_SIGN_DRS", nil},
	{.Encryption_Info_64, "LC_ENCRYPTION_INFO_64", "mach0_encryption_info64_command"},
	{.Linker_Option, "LC_LINKER_OPTION", nil},
	{.Linker_Optimization_Hint, "LC_LINKER_OPTIMIZATION_HINT", nil},
	{.Version_Min_Tvos, "LC_VERSION_MIN_TVOS", "mach0_version_min_command"},
	{.Version_Min_Watchos, "LC_VERSION_MIN_WATCHOS", "mach0_version_min_command"},
	{.Note, "LC_NOTE", nil},
	{.Build_Version, "LC_BUILD_VERSION", "mach0_build_version_command"},
	{.Dyld_Exports_Trie, "LC_DYLD_EXPORTS_TRIE", nil},
	{.Dyld_Chained_Fixups, "LC_DYLD_CHAINED_FIXUPS", nil},
	{.Fileset_Entry, "LC_FILESET_ENTRY", nil},
	{.Atom_Info, "LC_ATOM_INFO", nil},
	{.Function_Variants, "LC_FUNCTION_VARIANTS", nil},
	{.Function_Variant_Fixups, "LC_FUNCTION_VARIANT_FIXUPS", nil},
	{.Target_Triple, "LC_TARGET_TRIPLE", nil},
	{.Lazy_Load_Dylib_Info, "LC_LAZY_LOAD_DYLIB_INFO", nil},
}

// The name of the command, empty if it is unknown.
mach0_command_name :: proc "contextless" (command: Mach0_Command) -> cstring {
	for entry in command_names {
		if entry.command == command {
			return entry.name
		}
	}
	return ""
}

// The name of the format of the command, nil if it has none.
mach0_command_format :: proc "contextless" (command: Mach0_Command) -> cstring {
	for entry in command_names {
		if entry.command == command {
			return entry.format
		}
	}
	return nil
}

mach0_load_command_fini :: proc "contextless" (command: ^Mach0_Load_Command($W)) {
	if !command.has_data {
		return
	}
	#partial switch command.cmd {
	case .Build_Version:
		util.rz_vector_free(command.build_version.tools)
	case .Id_Dylib, .Load_Dylib, .Load_Weak_Dylib, .Reexport_Dylib, .Lazy_Load_Dylib, .Load_Upward_Dylib:
		util.free(rawptr(command.dylib.name))
	case .Load_Dylinker, .Id_Dylinker, .Dyld_Environment:
		util.free(rawptr(command.dylinker.name))
	case .Segment, .Segment_64:
		util.rz_vector_free(command.segment.sections)
	case .Rpath:
		util.free(rawptr(command.rpath.name))
	case .Load_Fvmlib, .Id_Fvmlib:
		util.free(rawptr(command.fvmlib.name))
	case .Fvmfile:
		util.free(rawptr(command.fvmfile.name))
	case .Ident, .Linker_Option:
		util.rz_pvector_free(command.strings.strings)
	case .Prebound_Dylib:
		util.free(rawptr(command.prebound_dylib.name))
	case .Sub_Framework, .Sub_Umbrella, .Sub_Client, .Sub_Library:
		util.free(rawptr(command.sub.name))
	case .Fileset_Entry:
		util.free(rawptr(command.fileset_entry.entry_id))
	case .Target_Triple:
		util.free(rawptr(command.target_triple.name))
	}
}

// The string at an offset in the command, nil if it is not in the command.
@(private = "file")
read_string :: proc "contextless" (
	source: Mach0_Source,
	command: ^Mach0_Load_Command($W),
	offset: u32,
) -> cstring {
	if offset >= command.cmdsize {
		return nil
	}
	return cstring(
		util.rz_buf_get_nstring(
			source.buffer,
			command.offset + u64(offset),
			uint(command.cmdsize - offset),
			false,
		),
	)
}

// The strings after the first bytes of the command. An empty string, which is
// the padding, ends them.
@(private = "file")
read_strings :: proc "contextless" (
	source: Mach0_Source,
	command: ^Mach0_Load_Command($W),
	first, max_count: u32,
) -> ^util.Pointer_Vector {
	strings := util.rz_pvector_new(util.free)
	if strings == nil {
		return nil
	}
	size := util.rz_buf_size(source.buffer)
	offset := first
	for _ in 0 ..< max_count {
		if offset >= command.cmdsize || command.offset + u64(offset) >= size {
			break
		}
		text := read_string(source, command, offset)
		if util.str_is_empty(text) || !append_pointer(strings, rawptr(text)) {
			util.free(rawptr(text))
			break
		}
		offset += u32(util.strlen(text)) + 1
	}
	return strings
}

@(private = "file")
read_tools :: proc "contextless" (
	source: Mach0_Source,
	command: ^Mach0_Load_Command($W),
	first: u64,
	count: u32,
) -> ^util.Vector {
	tools := util.rz_vector_new(size_of(Mach0_Build_Tool), nil, nil)
	if tools == nil {
		return nil
	}
	offset := first
	end := command.offset + u64(command.cmdsize)
	for _ in 0 ..< count {
		tool: Mach0_Build_Tool
		if offset >= end || !mach0_read_words(source, &offset, &tool.tool) {
			break
		}
		tool.has_version = offset < end && mach0_read_words(source, &offset, &tool.version)
		util.rz_vector_push(tools, &tool)
		if !tool.has_version {
			break
		}
	}
	return tools
}

@(private = "file")
read_sections :: proc "contextless" (
	source: Mach0_Source,
	command: ^Mach0_Load_Command($W),
) -> ^util.Vector {
	Section :: Mach0_Section_Header(W)
	count := command.segment.command.nsects
	if size_of(Mach0_Segment_Command(W)) + u64(count) * size_of(Section) > u64(command.cmdsize) {
		return nil
	}
	sections := util.rz_vector_new(size_of(Section), nil, nil)
	if sections == nil || util.rz_vector_reserve(sections, uint(count)) == nil {
		util.rz_vector_free(sections)
		return nil
	}
	offset := command.offset + size_of(Mach0_Segment_Command(W))
	for _ in 0 ..< count {
		section: Section
		if !mach0_read_section(source, &offset, &section) {
			break
		}
		util.rz_vector_push(sections, &section)
	}
	return sections
}

// The members of the command for 32 bits have half the size.
@(private = "file")
read_routines :: proc "contextless" (
	source: Mach0_Source,
	offset: ^u64,
	routines: ^Mach0_Routines_Command,
	is_64: bool,
) -> bool {
	if is_64 {
		return mach0_read(source, offset, routines, Mach0_Run{4, 2}, Mach0_Run{8, 8})
	}
	members: struct {
		header: Mach0_Command_Header,
		values: [8]u32,
	}
	if !mach0_read_words(source, offset, &members) {
		return false
	}
	routines.header = members.header
	routines.init_address = u64(members.values[0])
	routines.init_module = u64(members.values[1])
	for value, i in members.values[2:] {
		routines.reserved[i] = u64(value)
	}
	return true
}

// Reads the data of the command, whose offset, cmd and cmdsize are set. Returns
// whether the member of the command in the union is valid.
@(private = "file")
read_data :: proc "contextless" (source: Mach0_Source, command: ^Mach0_Load_Command($W)) -> bool {
	offset := command.offset
	// The commands whose members are not in the object start with it.
	header: Mach0_Command_Header

	#partial switch command.cmd {
	case .Build_Version:
		data := &command.build_version
		mach0_read_words(source, &offset, &header) or_return
		mach0_read(source, &offset, data, Mach0_Run{4, 4}) or_return
		data.tools = read_tools(source, command, offset, data.ntools)
		return data.tools != nil

	case .Main:
		return mach0_read(source, &offset, &command.entry_point, Mach0_Run{4, 2}, Mach0_Run{8, 2})

	case .Id_Dylib, .Load_Dylib, .Load_Weak_Dylib, .Reexport_Dylib, .Lazy_Load_Dylib, .Load_Upward_Dylib:
		data := &command.dylib
		mach0_read_words(source, &offset, &header) or_return
		mach0_read_words(source, &offset, &data.dylib) or_return
		data.name = read_string(source, command, data.dylib.name)
		if data.dylib.name == MACH0_DYLIB_USE_NAME_OFFSET && data.dylib.timestamp == MACH0_DYLIB_USE_MARKER {
			data.is_use_command = mach0_read_words(source, &offset, &data.use_flags)
		}
		return true

	case .Load_Dylinker, .Id_Dylinker, .Dyld_Environment:
		return read_string_command(source, command, &command.dylinker)
	case .Rpath:
		return read_string_command(source, command, &command.rpath)
	case .Target_Triple:
		return read_string_command(source, command, &command.target_triple)

	case .Uuid:
		return mach0_read(source, &offset, &command.uuid, Mach0_Run{4, 2}, Mach0_Run{1, 16})

	case .Segment, .Segment_64:
		mach0_read_segment(source, &offset, &command.segment.command) or_return
		command.segment.sections = read_sections(source, command)
		return true

	case .Encryption_Info, .Encryption_Info_64:
		return mach0_read_words(source, &offset, &command.encryption_info)

	case .Code_Signature,
	     .Segment_Split_Info,
	     .Function_Starts,
	     .Data_In_Code,
	     .Dylib_Code_Sign_Drs,
	     .Linker_Optimization_Hint,
	     .Dyld_Exports_Trie,
	     .Dyld_Chained_Fixups,
	     .Atom_Info,
	     .Function_Variants,
	     .Function_Variant_Fixups,
	     .Lazy_Load_Dylib_Info:
		return mach0_read_words(source, &offset, &command.linkedit)

	case .Symtab:
		return mach0_read_words(source, &offset, &command.symtab)
	case .Dysymtab:
		return mach0_read_words(source, &offset, &command.dysymtab)
	case .Dyld_Info, .Dyld_Info_Only:
		return mach0_read_words(source, &offset, &command.dyld_info)
	case .Version_Min_Macosx, .Version_Min_Iphoneos, .Version_Min_Tvos, .Version_Min_Watchos:
		return mach0_read_words(source, &offset, &command.version_min)
	case .Source_Version:
		return mach0_read(source, &offset, &command.source_version, Mach0_Run{4, 2}, Mach0_Run{8, 1})
	case .Thread, .Unix_Thread:
		return mach0_read_words(source, &offset, &command.thread)
	case .Symseg:
		return mach0_read_words(source, &offset, &command.symseg)

	case .Load_Fvmlib, .Id_Fvmlib:
		data := &command.fvmlib
		mach0_read_words(source, &offset, &header) or_return
		mach0_read_words(source, &offset, &data.fvmlib) or_return
		data.name = read_string(source, command, data.fvmlib.name)
		return true

	case .Fvmfile:
		data := &command.fvmfile
		mach0_read_words(source, &offset, &data.command) or_return
		data.name = read_string(source, command, data.command.name)
		return true

	case .Prebound_Dylib:
		data := &command.prebound_dylib
		mach0_read_words(source, &offset, &data.command) or_return
		data.name = read_string(source, command, data.command.name)
		return true

	case .Routines, .Routines_64:
		return read_routines(source, &offset, &command.routines, command.cmd == .Routines_64)

	case .Sub_Framework, .Sub_Umbrella, .Sub_Client, .Sub_Library:
		data := &command.sub
		mach0_read_words(source, &offset, &header) or_return
		mach0_read_words(source, &offset, &data.offset) or_return
		data.name = read_string(source, command, data.offset)
		return true

	case .Two_Level_Hints:
		return mach0_read_words(source, &offset, &command.twolevel_hints)
	case .Prebind_Cksum:
		return mach0_read_words(source, &offset, &command.prebind_cksum)

	case .Ident:
		data := &command.strings
		mach0_read_words(source, &offset, &header) or_return
		data.strings = read_strings(source, command, size_of(header), max(u32))
		return data.strings != nil

	case .Linker_Option:
		data := &command.strings
		mach0_read_words(source, &offset, &header) or_return
		mach0_read_words(source, &offset, &data.count) or_return
		data.strings = read_strings(source, command, size_of(header) + size_of(data.count), data.count)
		return data.strings != nil

	case .Note:
		return mach0_read(
			source,
			&offset,
			&command.note,
			Mach0_Run{4, 2},
			Mach0_Run{1, 16},
			Mach0_Run{8, 2},
		)

	case .Fileset_Entry:
		data := &command.fileset_entry
		mach0_read(
			source,
			&offset,
			&data.command,
			Mach0_Run{4, 2},
			Mach0_Run{8, 2},
			Mach0_Run{4, 2},
		) or_return
		data.entry_id = read_string(source, command, data.command.entry_id)
		return true
	}
	return false
}

@(private = "file")
read_string_command :: proc "contextless" (
	source: Mach0_Source,
	command: ^Mach0_Load_Command($W),
	data: ^Mach0_Command_String,
) -> bool {
	offset := command.offset
	mach0_read_words(source, &offset, &data.command) or_return
	data.name = read_string(source, command, data.command.name)
	return true
}

// Fills the vector with the commands of the object. The last one is not valid if
// its size is wrong. Returns false if a command cannot be read.
mach0_parse_load_commands :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
) -> bool {
	source := mach0_source(object, buffer)
	offset := size_of(Mach0_Header(W)) + object.options.header_at
	for i in 0 ..< u64(object.hdr.ncmds) {
		if offset > object.size || offset + size_of(Mach0_Command_Header) > object.size {
			log_error("mach0: out of bounds command\n", #procedure)
			return false
		}
		header: Mach0_Command_Header
		cursor := offset
		if !mach0_read_words(source, &cursor, &header) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "mach0: read (lc) at 0x%08llx\n", offset)
			return false
		}
		end := offset + u64(header.cmdsize)
		command := Mach0_Load_Command(W) {
			offset   = offset,
			cmd      = header.cmd,
			cmdsize  = header.cmdsize,
			is_valid = header.cmdsize >= 1 && end <= object.size,
		}
		if header.cmdsize >= 1 {
			command.has_data = read_data(source, &command)
		}
		if util.rz_vector_push(&object.load_commands, &command) == nil {
			mach0_load_command_fini(&command)
			return false
		}
		if !command.is_valid {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"mach0: load command %llu has cmdsize < 1 (0x%llx vs 0x%llx)\n",
				i,
				end,
				object.size,
			)
			break
		}
		offset = end
	}
	return true
}
