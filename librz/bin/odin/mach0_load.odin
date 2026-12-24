// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// Appends the library. Fails if the name is nil.
@(private = "file")
add_library :: proc "contextless" (object: ^Mach0_Object($W), name: cstring) -> bool {
	if name == nil {
		return false
	}
	index := object.nlibs
	libraries := ([^][MACH0_STRING_LENGTH]u8)(util.realloc(object.libs, uint(index + 1) * MACH0_STRING_LENGTH))
	if libraries == nil {
		return false
	}
	object.libs = libraries
	object.nlibs += 1
	library := raw_data(libraries[index][:])
	util.rz_str_ncpy(library, name, MACH0_STRING_LENGTH)
	key: [32]u8
	util.snprintf(raw_data(key[:]), len(key), "libs.%d.name", index)
	util.sdb_set(object.kv, cstring(raw_data(key[:])), cstring(library))
	return true
}

@(private = "file")
add_uuid :: proc "contextless" (object: ^Mach0_Object($W), uuid: ^[16]u8) {
	key: [32]u8
	value: [2 * len(uuid) + 1]u8
	util.snprintf(raw_data(key[:]), len(key), "uuid.%d", object.uuidn)
	object.uuidn += 1
	util.rz_hex_bin2str(raw_data(uuid[:]), len(uuid), raw_data(value[:]))
	util.sdb_set(object.kv, cstring(raw_data(key[:])), cstring(raw_data(value[:])))
}

// The value of mach0_cmd_<index>.cmd in the database, nil if the command has none.
@(private = "file")
command_key :: proc "contextless" (command: Mach0_Command) -> cstring {
	#partial switch command {
	case .Data_In_Code:
		return "data_in_code"
	case .Rpath:
		return "rpath"
	case .Segment, .Segment_64:
		return "segment"
	case .Symtab:
		return "symtab"
	case .Dysymtab:
		return "dysymtab"
	case .Dylib_Code_Sign_Drs:
		return "dylib_code_sign_drs"
	case .Version_Min_Macosx:
		return "version_min_macosx"
	case .Version_Min_Iphoneos:
		return "version_min_iphoneos"
	case .Version_Min_Tvos:
		return "version_min_tvos"
	case .Version_Min_Watchos:
		return "version_min_watchos"
	case .Uuid:
		return "uuid"
	case .Encryption_Info, .Encryption_Info_64:
		return "encryption_info"
	case .Load_Dylinker:
		return "dylinker"
	case .Main:
		return "main"
	case .Thread, .Unix_Thread:
		return "thread"
	case .Reexport_Dylib:
		return "dylib"
	case .Load_Dylib, .Load_Weak_Dylib, .Lazy_Load_Dylib, .Load_Upward_Dylib:
		return "load_dylib"
	case .Load_Fvmlib:
		return "load_fvmlib"
	case .Dyld_Info, .Dyld_Info_Only:
		return "dyld_info"
	case .Code_Signature:
		return "signature"
	case .Source_Version:
		return "version"
	case .Segment_Split_Info:
		return "split_info"
	case .Function_Starts:
		return "function_starts"
	}
	return nil
}

@(private = "file")
describe_command :: proc "contextless" (
	object: ^Mach0_Object($W),
	command: ^Mach0_Load_Command(W),
	index: int,
	has_entry: bool,
) {
	key: [64]u8
	key_text := cstring(raw_data(key[:]))
	util.snprintf(raw_data(key[:]), len(key), "mach0_cmd_%zu.offset", index)
	util.sdb_num_set(object.kv, key_text, command.offset)

	format := mach0_command_format(command.cmd)
	if format == nil {
		format = "[4]Ed (mach_load_command_type)cmd size"
	}
	util.snprintf(raw_data(key[:]), len(key), "mach0_cmd_%zu.format", index)
	util.sdb_set(object.kv, key_text, format)

	name := command_key(command.cmd)
	if command.cmd == .Unix_Thread && has_entry {
		// An invalid command, whose name is not replaced by that of its content.
		name = "unixthread"
	}
	if name != nil && command.cmd != .Code_Signature {
		set_command_name(object, index, name)
	}
}

@(private = "file")
set_command_name :: proc "contextless" (object: ^Mach0_Object($W), index: int, name: cstring) {
	key: [64]u8
	util.snprintf(raw_data(key[:]), len(key), "mach0_cmd_%zu.cmd", index)
	util.sdb_set(object.kv, cstring(raw_data(key[:])), name)
}

@(private = "file")
set_default_platform :: #force_inline proc "contextless" (object: ^Mach0_Object($W), platform: Mach0_Platform) {
	if object.platform == .Unknown {
		object.platform = platform
	}
}

// Adds the contents of the command to the object. has_entry is whether a command
// for the entrypoint was found. Returns false if the rest cannot be parsed.
@(private = "file")
apply_command :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	command: ^Mach0_Load_Command(W),
	has_entry: ^bool,
) -> bool {
	offset := command.offset
	#partial switch command.cmd {
	case .Segment, .Segment_64:
		object.nsegs += 1
		if !mach0_parse_segment(object, buffer, offset) {
			log_error("mach0: error parsing segment\n", #procedure)
			object.nsegs -= 1
			return false
		}

	case .Symtab:
		if !mach0_parse_symtab(object, buffer, offset) {
			log_error("mach0: error parsing symtab\n", #procedure)
			return false
		}

	case .Dysymtab:
		if !mach0_parse_dysymtab(object, buffer, offset) {
			log_error("mach0: error parsing dysymtab\n", #procedure)
			return false
		}

	case .Version_Min_Macosx:
		set_default_platform(object, .Macos)
	case .Version_Min_Iphoneos:
		set_default_platform(object, .Ios)
	case .Version_Min_Tvos:
		set_default_platform(object, .Tvos)
	case .Version_Min_Watchos:
		set_default_platform(object, .Watchos)
	case .Build_Version:
		if command.has_data {
			object.platform = command.build_version.platform
		}

	case .Uuid:
		if offset + size_of(Mach0_Uuid_Command) > object.size {
			log_error("mach0: UUID out of bounds\n", #procedure)
			return false
		}
		if command.has_data {
			add_uuid(object, &command.uuid.uuid)
		}

	case .Encryption_Info, .Encryption_Info_64:
		// The structure for 64 bits has padding at the end.
		if offset + size_of(Mach0_Encryption_Info_Command) + size_of(W) / 8 * 4 > object.size {
			log_error("mach0: encryption info out of bounds\n", #procedure)
			return false
		}
		if command.has_data {
			info := &command.encryption_info
			object.is_encrypted = info.cryptid != 0
			util.sdb_set(object.kv, "crypto", "true")
			util.sdb_num_set(object.kv, "cryptid", u64(info.cryptid))
			util.sdb_num_set(object.kv, "cryptoff", u64(info.cryptoff))
			util.sdb_num_set(object.kv, "cryptsize", u64(info.cryptsize))
			util.sdb_num_set(object.kv, "cryptheader", offset)
		}

	case .Load_Dylinker:
		util.free(rawptr(object.intrp))
		object.intrp = nil
		if offset + size_of(Mach0_String_Command) > object.size {
			log_error("mach0: Cannot parse dylinker command\n", #procedure)
			return false
		}
		if command.has_data {
			object.intrp = util.rz_str_dup(command.dylinker.name)
		} else {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"mach0: read (LC_LOAD_DYLINKER) at 0x%08llx\n",
				offset,
			)
		}

	case .Main:
		if has_entry^ {
			log_error("mach0: LC_MAIN with other threads\n", #procedure)
			return false
		}
		if offset + size_of(Mach0_Entry_Point_Command) > object.size || !command.has_data {
			log_error("mach0: invalid command size for main\n", #procedure)
			return false
		}
		object.entry = command.entry_point.entryoff
		object.main_cmd = {command.cmd, command.cmdsize}
		util.sdb_num_set(object.kv, "mach0.entry.offset", offset + size_of(Mach0_Command_Header))
		util.sdb_num_set(object.kv, "stacksize", command.entry_point.stacksize)
		has_entry^ = true

	case .Thread, .Unix_Thread:
		if command.cmd == .Unix_Thread && has_entry^ {
			log_error("mach0: LC_UNIXTHREAD with other threads\n", #procedure)
			return false
		}
		header := Mach0_Command_Header{command.cmd, command.cmdsize}
		if !mach0_parse_thread(object, buffer, header, offset, !has_entry^) {
			log_error("mach0: Cannot parse thread\n", #procedure)
			return false
		}
		has_entry^ = true

	// The ordinals of the libraries count all of these commands.
	case .Load_Dylib, .Load_Weak_Dylib, .Lazy_Load_Dylib, .Load_Upward_Dylib, .Reexport_Dylib:
		if !add_library(object, command.dylib.name if command.has_data else nil) {
			log_error("mach0: Cannot parse dylib\n", #procedure)
			return false
		}
	case .Load_Fvmlib:
		if !add_library(object, command.fvmlib.name if command.has_data else nil) {
			log_error("mach0: Cannot parse fvmlib\n", #procedure)
			return false
		}

	case .Dyld_Info, .Dyld_Info_Only:
		util.free(object.dyld_info)
		object.dyld_info = nil
		if offset + size_of(Mach0_Dyld_Info_Command) > object.size {
			log_error("mach0: Cannot parse dyldinfo\n", #procedure)
			return false
		}
		if !command.has_data {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"mach0: read (LC_DYLD_INFO) at 0x%08llx\n",
				offset,
			)
			break
		}
		object.dyld_info = (^Mach0_Dyld_Info_Command)(util.malloc(size_of(Mach0_Dyld_Info_Command)))
		if object.dyld_info != nil {
			object.dyld_info^ = command.dyld_info
		}

	case .Code_Signature:
		mach0_parse_signature(object, buffer, offset)

	case .Function_Starts:
		if !mach0_parse_function_starts(object, buffer, offset) {
			log_error("mach0: Cannot parse LC_FUNCTION_STARTS\n", #procedure)
		}
	}
	return true
}

// Parses the load commands and all structures which they describe.
mach0_load_commands :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) -> bool {
	object.uuidn = 0
	object.platform = .Unknown
	object.is_encrypted = false
	if u64(object.hdr.sizeofcmds) > object.size {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "mach0: hdr.sizeofcmds is bigger than the file\n")
	}

	complete := mach0_parse_load_commands(object, buffer)
	commands := vector_elements(&object.load_commands, Mach0_Load_Command(W))
	has_entry := false
	for &command, i in commands {
		if !command.is_valid {
			break
		}
		describe_command(object, &command, i, has_entry)
		if !apply_command(object, buffer, &command, &has_entry) {
			return false
		}
		if command.cmd == .Code_Signature {
			// The order of the database shows that the contents are added first.
			set_command_name(object, i, command_key(command.cmd))
		}
	}
	if !complete {
		return false
	}

	// The chained pointers need all segments.
	has_chained_fixups := false
	for &command in commands {
		if !command.is_valid {
			break
		}
		if command.cmd == .Dyld_Chained_Fixups && command.has_data {
			has_chained_fixups = mach0_parse_chained_fixups(
				object,
				buffer,
				command.linkedit.dataoff,
				command.linkedit.datasize,
			)
		}
	}
	if !has_chained_fixups &&
	   object.hdr.cputype == .Arm64 &&
	   object.hdr.cpusubtype &~ MACH0_CPU_SUBTYPE_CAPABILITIES == MACH0_CPU_SUBTYPE_ARM64E {
		mach0_reconstruct_threaded_fixups(object, buffer)
	}
	return true
}
