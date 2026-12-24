// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

// This file describes the header, the load commands and the code signature as
// structured data and as fields.

// A number of a structure of the file.
@(private = "file")
Member :: struct {
	key:     cstring,
	offset:  u16,
	is_long: bool,
	is_hex:  bool,
}

@(rodata, private = "file")
symtab_members := [?]Member {
	{"SymOff", u16(offset_of(Mach0_Symtab_Command, symoff)), false, true},
	{"nSyms", u16(offset_of(Mach0_Symtab_Command, nsyms)), false, false},
	{"StrOff", u16(offset_of(Mach0_Symtab_Command, stroff)), false, true},
	{"StrSize", u16(offset_of(Mach0_Symtab_Command, strsize)), false, false},
}

@(rodata, private = "file")
dysymtab_members := [?]Member {
	{"iLocalSym", u16(offset_of(Mach0_Dysymtab_Command, ilocalsym)), false, false},
	{"nLocalSym", u16(offset_of(Mach0_Dysymtab_Command, nlocalsym)), false, false},
	{"iExtDefSym", u16(offset_of(Mach0_Dysymtab_Command, iextdefsym)), false, false},
	{"nExtDefSym", u16(offset_of(Mach0_Dysymtab_Command, nextdefsym)), false, false},
	{"iUndefSym", u16(offset_of(Mach0_Dysymtab_Command, iundefsym)), false, false},
	{"nUndefSym", u16(offset_of(Mach0_Dysymtab_Command, nundefsym)), false, false},
	{"TocOff", u16(offset_of(Mach0_Dysymtab_Command, tocoff)), false, true},
	{"nToc", u16(offset_of(Mach0_Dysymtab_Command, ntoc)), false, false},
	{"ModTabOff", u16(offset_of(Mach0_Dysymtab_Command, modtaboff)), false, true},
	{"nModTab", u16(offset_of(Mach0_Dysymtab_Command, nmodtab)), false, false},
	{"ExtRefSymOff", u16(offset_of(Mach0_Dysymtab_Command, extrefsymoff)), false, true},
	{"nExtRefSyms", u16(offset_of(Mach0_Dysymtab_Command, nextrefsyms)), false, false},
	{"IndirectSymOff", u16(offset_of(Mach0_Dysymtab_Command, indirectsymoff)), false, true},
	{"nIndirectSyms", u16(offset_of(Mach0_Dysymtab_Command, nindirectsyms)), false, false},
	{"ExtRelOff", u16(offset_of(Mach0_Dysymtab_Command, extreloff)), false, true},
	{"nExtRel", u16(offset_of(Mach0_Dysymtab_Command, nextrel)), false, false},
	{"LocRelOff", u16(offset_of(Mach0_Dysymtab_Command, locreloff)), false, true},
	{"nLocRel", u16(offset_of(Mach0_Dysymtab_Command, nlocrel)), false, false},
}

@(rodata, private = "file")
encryption_members := [?]Member {
	{"CryptOffset", u16(offset_of(Mach0_Encryption_Info_Command, cryptoff)), false, true},
	{"CryptSize", u16(offset_of(Mach0_Encryption_Info_Command, cryptsize)), false, false},
	{"CryptId", u16(offset_of(Mach0_Encryption_Info_Command, cryptid)), false, false},
}

@(rodata, private = "file")
linkedit_members := [?]Member {
	{"DataOffset", u16(offset_of(Mach0_Linkedit_Data_Command, dataoff)), false, true},
	{"DataSize", u16(offset_of(Mach0_Linkedit_Data_Command, datasize)), false, false},
}

@(rodata, private = "file")
dyld_info_members := [?]Member {
	{"RebaseOff", u16(offset_of(Mach0_Dyld_Info_Command, rebase_off)), false, true},
	{"RebaseSize", u16(offset_of(Mach0_Dyld_Info_Command, rebase_size)), false, false},
	{"BindOff", u16(offset_of(Mach0_Dyld_Info_Command, bind_off)), false, true},
	{"BindSize", u16(offset_of(Mach0_Dyld_Info_Command, bind_size)), false, false},
	{"WeakBindOff", u16(offset_of(Mach0_Dyld_Info_Command, weak_bind_off)), false, true},
	{"WeakBindSize", u16(offset_of(Mach0_Dyld_Info_Command, weak_bind_size)), false, false},
	{"LazyBindOff", u16(offset_of(Mach0_Dyld_Info_Command, lazy_bind_off)), false, true},
	{"LazyBindSize", u16(offset_of(Mach0_Dyld_Info_Command, lazy_bind_size)), false, false},
	{"ExportOff", u16(offset_of(Mach0_Dyld_Info_Command, export_off)), false, true},
	{"ExportSize", u16(offset_of(Mach0_Dyld_Info_Command, export_size)), false, false},
}

@(rodata, private = "file")
entry_point_members := [?]Member {
	{"Entry", u16(offset_of(Mach0_Entry_Point_Command, entryoff)), true, true},
	{"StackSize", u16(offset_of(Mach0_Entry_Point_Command, stacksize)), true, false},
}

@(rodata, private = "file")
thread_members := [?]Member {
	{"Flavor", u16(offset_of(Mach0_Command_Thread, flavor)), false, false},
	{"Count", u16(offset_of(Mach0_Command_Thread, count)), false, false},
}

@(rodata, private = "file")
symseg_members := [?]Member {
	{"SymSegOff", u16(offset_of(Mach0_Symseg_Command, offset)), false, true},
	{"SymSegSize", u16(offset_of(Mach0_Symseg_Command, size)), false, false},
}

@(rodata, private = "file")
routines_members := [?]Member {
	{"InitAddress", u16(offset_of(Mach0_Routines_Command, init_address)), true, true},
	{"InitModule", u16(offset_of(Mach0_Routines_Command, init_module)), true, false},
}

@(rodata, private = "file")
two_level_hints_members := [?]Member {
	{"HintsOff", u16(offset_of(Mach0_Two_Level_Hints_Command, offset)), false, true},
	{"nHints", u16(offset_of(Mach0_Two_Level_Hints_Command, nhints)), false, false},
}

@(rodata, private = "file")
code_directory_members := [?]Member {
	{"Magic", u16(offset_of(Mach0_Code_Directory_Header, magic)), false, true},
	{"Length", u16(offset_of(Mach0_Code_Directory_Header, length)), false, false},
	{"Version", u16(offset_of(Mach0_Code_Directory_Header, version)), false, true},
	{"Flags", u16(offset_of(Mach0_Code_Directory_Header, flags)), false, true},
	{"HashOffset", u16(offset_of(Mach0_Code_Directory_Header, hash_offset)), false, true},
	{"IdentOffset", u16(offset_of(Mach0_Code_Directory_Header, ident_offset)), false, true},
	{"nSpecialSlots", u16(offset_of(Mach0_Code_Directory_Header, n_special_slots)), false, false},
	{"nCodeSlots", u16(offset_of(Mach0_Code_Directory_Header, n_code_slots)), false, false},
	{"CodeLimit", u16(offset_of(Mach0_Code_Directory_Header, code_limit)), false, true},
}

@(private = "file")
Data :: ^util.Structured_Data

@(private = "file")
add_number :: #force_inline proc "contextless" (parent: Data, key: cstring, number: $T, hex := false) {
	util.rz_structured_data_map_add_unsigned(parent, key, u64(number), hex)
}

// A string of the file can be missing.
@(private = "file")
add_text :: #force_inline proc "contextless" (parent: Data, key, text: cstring) {
	util.rz_structured_data_map_add_string(parent, key, text if text != nil else "")
}

@(private = "file")
add_members :: proc "contextless" (parent: Data, structure: rawptr, members: []Member) {
	for member in members {
		address := rawptr(uintptr(structure) + uintptr(member.offset))
		number := (^u64)(address)^ if member.is_long else u64((^u32)(address)^)
		add_number(parent, member.key, number, member.is_hex)
	}
}

@(private = "file")
add_fixed_text :: #force_inline proc "contextless" (parent: Data, key: cstring, text: ^[$N]u8) {
	util.rz_structured_data_map_add_string_n(parent, key, raw_data(text[:]), N)
}

// A version encoded as xxxx.yy.zz.
@(private = "file")
add_version :: proc "contextless" (parent: Data, key: cstring, version: u32) {
	text: [32]u8
	util.snprintf(raw_data(text[:]), len(text), "%u.%u.%u", version >> 16, version >> 8 & 0xff, version & 0xff)
	util.rz_structured_data_map_add_string(parent, key, cstring(raw_data(text[:])))
}

// A version encoded as a24.b10.c10.d10.e10.
@(private = "file")
add_source_version :: proc "contextless" (parent: Data, key: cstring, version: u64) {
	MASK :: 0x3ff
	text: [64]u8
	util.snprintf(
		raw_data(text[:]),
		len(text),
		"%llu.%llu.%llu.%llu.%llu",
		version >> 40,
		version >> 30 & MASK,
		version >> 20 & MASK,
		version >> 10 & MASK,
		version & MASK,
	)
	util.rz_structured_data_map_add_string(parent, key, cstring(raw_data(text[:])))
}

@(private = "file")
cpu_name :: proc "contextless" (type: Mach0_Cpu_Type) -> cstring {
	switch type {
	case .Vax:
		return "vax"
	case .Mc680x0:
		return "m68k"
	case .X86:
		return "x86"
	case .X86_64:
		return "x86_64"
	case .Mips:
		return "mips"
	case .Mc98000:
		return "mc98000"
	case .Hppa:
		return "HPPA"
	case .Arm:
		return "arm"
	case .Arm64:
		return "arm64"
	case .Arm64_32:
		return "arm64_32"
	case .Mc88000:
		return "mc88000"
	case .Sparc:
		return "sparc"
	case .I860:
		return "i860"
	case .Powerpc:
		return "ppc"
	case .Powerpc64:
		return "ppc64"
	case .Any:
	}
	return nil
}

@(private = "file")
add_section :: proc "contextless" (sections: Data, section: ^Mach0_Section_Header($W)) -> bool {
	info := util.rz_structured_data_array_add_map(sections)
	if info == nil {
		return false
	}
	add_fixed_text(info, "SectName", &section.sectname)
	add_fixed_text(info, "SegName", &section.segname)
	add_number(info, "Addr", section.addr, true)
	add_number(info, "Size", section.size, true)
	add_number(info, "Offset", section.offset, true)
	add_number(info, "Align", section.align)
	add_number(info, "RelOff", section.reloff, true)
	add_number(info, "nReloc", section.nreloc)
	add_number(info, "Flags", section.flags, true)
	add_number(info, "Reserved1", section.reserved1)
	add_number(info, "Reserved2", section.reserved2)
	for number in section.reserved3 {
		add_number(info, "Reserved3", number)
	}
	return true
}

@(private = "file")
add_segment :: proc "contextless" (info: Data, segment: ^Mach0_Command_Segment($W)) -> bool {
	command := &segment.command
	add_fixed_text(info, "Name", &command.segname)
	add_number(info, "VmAddr", command.vmaddr, true)
	add_number(info, "VmSize", command.vmsize, true)
	add_number(info, "FileOff", command.fileoff, true)
	add_number(info, "FileSize", command.filesize, true)
	add_number(info, "MaxProt", command.maxprot, true)
	add_number(info, "InitProt", command.initprot, true)
	add_number(info, "nSects", command.nsects)
	add_number(info, "Flags", command.flags, true)
	if segment.sections == nil {
		return true
	}
	sections := util.rz_structured_data_map_add_array(info, "Sections")
	if sections == nil {
		return false
	}
	for &section in vector_elements(segment.sections, Mach0_Section_Header(W)) {
		add_section(sections, &section) or_return
	}
	return true
}

@(private = "file")
add_build_version :: proc "contextless" (info: Data, version: ^Mach0_Command_Build_Version) -> bool {
	util.rz_structured_data_map_add_string(info, "Platform", rz_mach0_platform_to_string(version.platform))
	add_version(info, "MinOS", version.minos)
	add_version(info, "SDK", version.sdk)
	add_number(info, "nTools", version.ntools)
	tools := util.rz_structured_data_map_add_array(info, "BuildVersionTool")
	if tools == nil {
		return false
	}
	if version.tools == nil {
		return true
	}
	for &tool in vector_elements(version.tools, Mach0_Build_Tool) {
		entry := util.rz_structured_data_array_add_map(tools)
		if entry == nil {
			return false
		}
		util.rz_structured_data_map_add_string(entry, "Tool", rz_mach0_build_version_tool_to_string(tool.tool))
		if tool.has_version {
			add_version(entry, "Version", tool.version)
		}
	}
	return true
}

@(private = "file")
add_strings :: proc "contextless" (info: Data, key: cstring, strings: ^util.Pointer_Vector) -> bool {
	array := util.rz_structured_data_map_add_array(info, key)
	if array == nil {
		return false
	}
	for text in elements(strings, u8) {
		util.rz_structured_data_array_add_string(array, cstring(text))
	}
	return true
}

@(private = "file")
add_library :: proc "contextless" (info: Data, key: cstring, library: ^Mach0_Command_Dylib) {
	add_text(info, key, library.name)
	if library.is_use_command {
		add_number(info, "UseFlags", library.use_flags, true)
	} else {
		add_number(info, "Timestamp", library.dylib.timestamp)
	}
	add_version(info, "Current", library.dylib.current_version)
	add_version(info, "Compat", library.dylib.compatibility_version)
}

// Adds what is specific to the command.
@(private = "file")
add_command_data :: proc "contextless" (info: Data, command: ^Mach0_Load_Command($W)) -> bool {
	#partial switch command.cmd {
	case .Segment, .Segment_64:
		return add_segment(info, &command.segment)
	case .Symtab:
		add_members(info, &command.symtab, symtab_members[:])
	case .Dysymtab:
		add_members(info, &command.dysymtab, dysymtab_members[:])
	case .Id_Dylib:
		add_library(info, "Id", &command.dylib)
	case .Load_Dylib, .Load_Weak_Dylib, .Reexport_Dylib, .Lazy_Load_Dylib, .Load_Upward_Dylib:
		add_library(info, "LoadDyLib", &command.dylib)
	case .Load_Dylinker, .Id_Dylinker, .Dyld_Environment:
		add_text(info, "Name", command.dylinker.name)
	case .Uuid:
		text: [33]u8
		util.rz_hex_bin2str(raw_data(command.uuid.uuid[:]), len(command.uuid.uuid), raw_data(text[:]))
		util.rz_structured_data_map_add_string(info, "UUID", cstring(raw_data(text[:])))
	case .Rpath:
		add_text(info, "rPath", command.rpath.name)
	case .Encryption_Info, .Encryption_Info_64:
		add_members(info, &command.encryption_info, encryption_members[:])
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
		add_members(info, &command.linkedit, linkedit_members[:])
	case .Dyld_Info, .Dyld_Info_Only:
		add_members(info, &command.dyld_info, dyld_info_members[:])
	case .Version_Min_Macosx, .Version_Min_Iphoneos, .Version_Min_Tvos, .Version_Min_Watchos:
		add_version(info, "Version", command.version_min.version)
		add_version(info, "SDK", command.version_min.sdk)
	case .Source_Version:
		add_source_version(info, "Version", command.source_version.version)
	case .Build_Version:
		return add_build_version(info, &command.build_version)
	case .Main:
		add_members(info, &command.entry_point, entry_point_members[:])
	case .Thread, .Unix_Thread:
		add_members(info, &command.thread, thread_members[:])
	case .Symseg:
		add_members(info, &command.symseg, symseg_members[:])
	case .Load_Fvmlib, .Id_Fvmlib:
		add_text(info, "Name", command.fvmlib.name)
		add_number(info, "MinorVersion", command.fvmlib.fvmlib.minor_version)
		add_number(info, "HeaderAddr", command.fvmlib.fvmlib.header_addr, true)
	case .Fvmfile:
		add_text(info, "Name", command.fvmfile.name)
		add_number(info, "HeaderAddr", command.fvmfile.command.header_addr, true)
	case .Ident:
		return add_strings(info, "Strings", command.strings.strings)
	case .Linker_Option:
		add_number(info, "Count", command.strings.count)
		return add_strings(info, "Options", command.strings.strings)
	case .Prebound_Dylib:
		add_text(info, "Name", command.prebound_dylib.name)
		add_number(info, "nModules", command.prebound_dylib.command.nmodules)
		add_number(info, "LinkedModulesOff", command.prebound_dylib.command.linked_modules, true)
	case .Routines, .Routines_64:
		add_members(info, &command.routines, routines_members[:])
	case .Sub_Framework:
		add_text(info, "Umbrella", command.sub.name)
	case .Sub_Umbrella:
		add_text(info, "SubUmbrella", command.sub.name)
	case .Sub_Client:
		add_text(info, "Client", command.sub.name)
	case .Sub_Library:
		add_text(info, "SubLibrary", command.sub.name)
	case .Two_Level_Hints:
		add_members(info, &command.twolevel_hints, two_level_hints_members[:])
	case .Prebind_Cksum:
		add_number(info, "CheckSum", command.prebind_cksum.cksum, true)
	case .Note:
		add_fixed_text(info, "DataOwner", &command.note.data_owner)
		add_number(info, "NoteOff", command.note.offset, true)
		add_number(info, "NoteSize", command.note.size)
	case .Target_Triple:
		add_text(info, "Triple", command.target_triple.name)
	case .Fileset_Entry:
		add_text(info, "EntryId", command.fileset_entry.entry_id)
		add_number(info, "VmAddr", command.fileset_entry.command.vmaddr, true)
		add_number(info, "FileOff", command.fileset_entry.command.fileoff, true)
	}
	return true
}

@(private = "file")
add_commands :: proc "contextless" (mach0: Data, object: ^Mach0_Object($W)) -> bool {
	commands := util.rz_structured_data_map_add_array(mach0, "LoadCommands")
	if commands == nil {
		return false
	}
	for &command in vector_elements(&object.load_commands, Mach0_Load_Command(W)) {
		info := util.rz_structured_data_array_add_map(commands)
		if info == nil {
			return false
		}
		name := mach0_command_name(command.cmd)
		if !util.str_is_empty(name) {
			util.rz_structured_data_map_add_string(info, "LcType", name)
		} else {
			add_number(info, "LcType", u32(command.cmd), true)
		}
		add_number(info, "Offset", command.offset, true)
		add_number(info, "CmdSize", command.cmdsize)
		if command.cmdsize == 0 {
			log_error("mach0: invalid size for a load command\n", "mach_structure")
			break
		}
		if command.has_data {
			add_command_data(info, &command) or_return
		}
	}
	return true
}

@(private = "file")
slot_name :: proc "contextless" (slot: u32) -> cstring {
	switch slot {
	case MACH0_SLOT_CODE_DIRECTORY:
		return "CodeDirectory"
	case MACH0_SLOT_INFO:
		return "InfoSlot"
	case MACH0_SLOT_REQUIREMENTS:
		return "Requirements"
	case MACH0_SLOT_RESOURCE_DIR:
		return "ResourceDir"
	case MACH0_SLOT_APPLICATION:
		return "Application"
	case MACH0_SLOT_ENTITLEMENTS:
		return "Entitlements"
	case MACH0_SLOT_DER_ENTITLEMENTS:
		return "DerEntitlements"
	case MACH0_SLOT_CMS_SIGNATURE:
		return "CmsSignature"
	}
	if slot - MACH0_SLOT_ALTERNATE_CODE_DIRECTORIES < MACH0_SLOT_ALTERNATE_CODE_DIRECTORY_MAX {
		return "AlternateCodeDirectory"
	}
	return nil
}

@(private = "file")
add_code_directory :: proc "contextless" (directories: Data, directory: ^Mach0_Code_Directory) -> bool {
	info := util.rz_structured_data_array_add_map(directories)
	if info == nil {
		return false
	}
	header := &directory.cd
	add_number(info, "Slot", directory.slot, true)
	add_number(info, "Offset", directory.offset, true)
	add_members(info, header, code_directory_members[:])
	add_number(info, "HashSize", header.hash_size)
	add_number(info, "HashType", header.hash_type)
	add_number(info, "Platform", header.platform)
	add_number(info, "PageSize", u64(1) << min(header.page_size, 63) if header.page_size != 0 else 0, true)
	if header.version >= MACH0_CODE_DIRECTORY_SCATTER_VERSION {
		add_number(info, "ScatterOffset", header.scatter_offset, true)
	}
	if header.version >= MACH0_CODE_DIRECTORY_TEAM_ID_VERSION {
		add_number(info, "TeamIdOffset", header.team_id_offset, true)
	}
	if directory.identity != nil {
		util.rz_structured_data_map_add_string(info, "Identity", directory.identity)
	}
	if directory.team_id != nil {
		util.rz_structured_data_map_add_string(info, "TeamId", directory.team_id)
	}
	if directory.hash_algo != nil {
		util.rz_structured_data_map_add_string(info, "HashAlgorithm", directory.hash_algo)
	}
	if directory.cdhash != nil && directory.cdhash_size != 0 {
		text := cstring(util.rz_hex_bin2strdup(directory.cdhash, i32(directory.cdhash_size)))
		if text != nil {
			util.rz_structured_data_map_add_string(info, "CDHash", text)
			util.free(rawptr(text))
		}
	}
	return true
}

@(private = "file")
add_code_signature :: proc "contextless" (
	mach0: Data,
	signature: ^Mach0_Code_Signature,
	entitlements: cstring,
) -> bool {
	if !signature.present {
		return true
	}
	info := util.rz_structured_data_map_add_map(mach0, "CodeSignature")
	if info == nil {
		return false
	}
	add_number(info, "Offset", signature.offset, true)
	add_number(info, "Size", signature.size)
	add_number(info, "Magic", signature.magic, true)
	add_number(info, "Length", signature.length)
	add_number(info, "Count", signature.count)

	blobs := util.rz_structured_data_map_add_array(info, "Blobs")
	if blobs == nil {
		return false
	}
	for &blob in vector_elements(&signature.blobs, Mach0_Code_Signature_Blob) {
		entry := util.rz_structured_data_array_add_map(blobs)
		if entry == nil {
			return false
		}
		if type := slot_name(blob.type); type != nil {
			util.rz_structured_data_map_add_string(entry, "Type", type)
		} else {
			add_number(entry, "Type", blob.type, true)
		}
		add_number(entry, "Offset", blob.offset, true)
		if blob.has_header {
			add_number(entry, "Magic", blob.magic, true)
			add_number(entry, "Length", blob.length)
		}
	}

	if signature.code_directories.len != 0 {
		directories := util.rz_structured_data_map_add_array(info, "CodeDirectories")
		if directories == nil {
			return false
		}
		for &directory in vector_elements(&signature.code_directories, Mach0_Code_Directory) {
			add_code_directory(directories, &directory) or_return
		}
	}
	if signature.requirements_ident != nil {
		util.rz_structured_data_map_add_string(info, "RequirementsIdentifier", signature.requirements_ident)
	}
	if entitlements != nil {
		util.rz_structured_data_map_add_string(info, "Entitlements", entitlements)
	}
	if signature.cms != nil {
		cms := util.rz_pkcs7_cms_to_structure(signature.cms)
		if cms != nil && !util.rz_structured_data_map_add(info, "CMS", cms) {
			return false
		}
	}
	return true
}

@(private = "file")
add_file :: proc "contextless" (info: Data, object: ^Mach0_Object($W)) -> bool {
	mach0 := util.rz_structured_data_map_add_map(info, "mach0_64" if W == u64 else "mach0")
	if mach0 == nil {
		return false
	}
	header := &object.hdr
	add_number(mach0, "Magic", u32(header.magic), true)
	if name := cpu_name(header.cputype); name != nil {
		util.rz_structured_data_map_add_string(mach0, "CpuType", name)
	} else {
		add_number(mach0, "CpuType", u32(header.cputype), true)
	}
	add_number(mach0, "CpuSubType", header.cpusubtype, true)
	add_number(mach0, "FileType", u32(header.filetype), true)
	add_number(mach0, "nCmds", header.ncmds)
	add_number(mach0, "sizeOfCmds", header.sizeofcmds)
	add_number(mach0, "Flags", transmute(u32)header.flags, true)
	for number in header.reserved {
		add_number(mach0, "Reserved", number, true)
	}
	if header.ncmds == 0 {
		return true
	}
	add_commands(mach0, object) or_return
	return add_code_signature(mach0, &object.code_signature, object.signature)
}

// Returns the header, load commands and code signature, nil on error.
mach0_structure :: proc "contextless" (object: ^Mach0_Object($W)) -> ^util.Structured_Data {
	info := util.rz_structured_data_new_map()
	if info == nil {
		return nil
	}
	if !add_file(info, object) {
		util.warn_if_reached()
		util.rz_structured_data_free(info)
		return nil
	}
	return info
}

@(private = "file")
add_field :: proc "contextless" (fields: ^util.Pointer_Vector, address: u64, name, format: cstring) {
	append_pointer(fields, rz_bin_field_new(address, address, 1, name, format, format, true))
}

// Adds a field for each element of an array in the file.
@(private = "file")
add_array_fields :: proc "contextless" (
	fields: ^util.Pointer_Vector,
	address: u64,
	count: uint,
	size: u64,
	name, format: cstring,
) {
	text: [32]u8
	for i in 0 ..< count {
		util.snprintf(raw_data(text[:]), len(text), "%s_%zu", name, i)
		add_field(fields, address + u64(i) * size, cstring(raw_data(text[:])), format)
	}
}

// Returns a Bin_Field for the header, each load command and the sections and
// tools in them. base is added to the paddr of the fields.
mach0_fields :: proc "contextless" (object: ^Mach0_Object($W), base: u64) -> ^util.Pointer_Vector {
	// Only the lower bits of a valid size are used.
	SIZE_MASK :: 0xffffff
	BUILD_VERSION_SIZE :: 24
	BUILD_TOOL_SIZE :: 8
	fields := util.rz_pvector_new(util.Pointer_Free(rz_bin_field_free))
	if fields == nil {
		return nil
	}
	add_field(fields, base, "header", "mach0_header")
	for &command, i in vector_elements(&object.load_commands, Mach0_Load_Command(W)) {
		if command.offset + size_of(Mach0_Command_Header) > object.size {
			break
		}
		if command.cmdsize == 0 {
			log_error("mach0: invalid size for a load command\n", "mach_fields")
			break
		}
		if command.cmdsize & SIZE_MASK == 0 {
			break
		}
		address := base + command.offset
		if format := mach0_command_format(command.cmd); format != nil {
			name: [128]u8
			util.snprintf(
				raw_data(name[:]),
				len(name),
				"load_command_%zu_%s",
				uint(i),
				mach0_command_name(command.cmd),
			)
			add_field(fields, address, cstring(raw_data(name[:])), format)
		}
		if !command.has_data {
			continue
		}
		#partial switch command.cmd {
		case .Build_Version:
			// Only the tools that were read, ntools can be wrong.
			if tools := command.build_version.tools; tools != nil {
				add_array_fields(
					fields,
					address + BUILD_VERSION_SIZE,
					tools.len,
					BUILD_TOOL_SIZE,
					"tool",
					"mach0_build_version_tool",
				)
			}
		case .Segment, .Segment_64:
			if sections := command.segment.sections; sections != nil {
				add_array_fields(
					fields,
					address + size_of(Mach0_Segment_Command(W)),
					sections.len,
					size_of(Mach0_Section_Header(W)),
					"section",
					"mach0_section64" if W == u64 else "mach0_section",
				)
			}
		}
	}
	return fields
}

// Reads only the header. big_endian is optional.
mach0_header_new :: proc "contextless" (
	$W: typeid,
	buffer: ^util.Buffer,
	big_endian: ^bool,
) -> ^Mach0_Header(W) {
	header := (^Mach0_Header(W))(util.calloc(1, size_of(Mach0_Header(W))))
	if header == nil {
		return nil
	}
	magic: [4]u8
	if !mach0_read_bytes(buffer, 0, raw_data(magic[:]), len(magic)) {
		util.free(header)
		return nil
	}
	is_big, _ := mach0_read_magic(buffer, 0)
	if big_endian != nil {
		big_endian^ = is_big
	}
	offset := u64(0)
	if !mach0_read_words(Mach0_Source{buffer, is_big}, &offset, header) {
		util.free(header)
		return nil
	}
	return header
}
