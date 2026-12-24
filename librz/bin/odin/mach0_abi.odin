// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2003-2010 University of Illinois at Urbana-Champaign.
// SPDX-License-Identifier: LGPL-3.0-only AND NCSA

package rz_bin

import "core:c"
import hash "rz:hash/odin"
import util "rz:util/odin"

// This file mirrors mach0.h, mach0_specs.h, mach0_defines.h and fatmach0.h. The
// Objective-C, dyld cache and kernel cache code accesses the members directly.
// test_mach0_layout.c checks the C side of the same layouts.
//
// Types that are different for 32 and 64 bits have the parameter W, the type of
// an address: u32 for the C name without suffix, u64 for the one with _64.
//
// The members named "paddr" are offsets in the buffer from which the object is
// parsed, "offset" in the structures of the file are relative to the beginning
// of the file. See the explanation in mach0.h.

Mach0_Magic :: enum u32 {
	Mach_32         = 0xfeedface,
	Mach_32_Swapped = 0xcefaedfe,
	Mach_64         = 0xfeedfacf,
	Mach_64_Swapped = 0xcffaedfe,
	Fat             = 0xcafebabe,
	Fat_Swapped     = 0xbebafeca,
}

// Mirrors enum HeaderFileType, MH_*.
Mach0_File_Type :: enum u32 {
	Object      = 1,
	Execute     = 2,
	Fvmlib      = 3,
	Core        = 4,
	Preload     = 5,
	Dylib       = 6,
	Dylinker    = 7,
	Bundle      = 8,
	Dylib_Stub  = 9,
	Dsym        = 10,
	Kext_Bundle = 11,
	Fileset     = 12,
}

// The flags of the header, MH_* in C. The names are the positions of the bits.
Mach0_Header_Flag :: enum u32 {
	No_Undefs                = 0,
	Incr_Link                = 1,
	Dyld_Link                = 2,
	Bind_At_Load             = 3,
	Prebound                 = 4,
	Split_Segs               = 5,
	Lazy_Init                = 6,
	Two_Level                = 7,
	Force_Flat               = 8,
	No_Multi_Defs            = 9,
	No_Fix_Prebinding        = 10,
	Prebindable              = 11,
	All_Mods_Bound           = 12,
	Subsections_Via_Symbols  = 13,
	Canonical                = 14,
	Weak_Defines             = 15,
	Binds_To_Weak            = 16,
	Allow_Stack_Execution    = 17,
	Root_Safe                = 18,
	Setuid_Safe              = 19,
	No_Reexported_Dylibs     = 20,
	Pie                      = 21,
	Dead_Strippable_Dylib    = 22,
	Has_Tlv_Descriptors      = 23,
	No_Heap_Execution        = 24,
	App_Extension_Safe       = 25,
}

Mach0_Header_Flags :: bit_set[Mach0_Header_Flag;u32]

// Mirrors enum LoadCommandType, LC_*.
Mach0_Command :: enum u32 {
	Segment                  = 0x01,
	Symtab                   = 0x02,
	Symseg                   = 0x03,
	Thread                   = 0x04,
	Unix_Thread              = 0x05,
	Load_Fvmlib              = 0x06,
	Id_Fvmlib                = 0x07,
	Ident                    = 0x08,
	Fvmfile                  = 0x09,
	Prepage                  = 0x0a,
	Dysymtab                 = 0x0b,
	Load_Dylib               = 0x0c,
	Id_Dylib                 = 0x0d,
	Load_Dylinker            = 0x0e,
	Id_Dylinker              = 0x0f,
	Prebound_Dylib           = 0x10,
	Routines                 = 0x11,
	Sub_Framework            = 0x12,
	Sub_Umbrella             = 0x13,
	Sub_Client               = 0x14,
	Sub_Library              = 0x15,
	Two_Level_Hints          = 0x16,
	Prebind_Cksum            = 0x17,
	Load_Weak_Dylib          = 0x80000018,
	Segment_64               = 0x19,
	Routines_64              = 0x1a,
	Uuid                     = 0x1b,
	Rpath                    = 0x8000001c,
	Code_Signature           = 0x1d,
	Segment_Split_Info       = 0x1e,
	Reexport_Dylib           = 0x8000001f,
	Lazy_Load_Dylib          = 0x20,
	Encryption_Info          = 0x21,
	Dyld_Info                = 0x22,
	Dyld_Info_Only           = 0x80000022,
	Load_Upward_Dylib        = 0x80000023,
	Version_Min_Macosx       = 0x24,
	Version_Min_Iphoneos     = 0x25,
	Function_Starts          = 0x26,
	Dyld_Environment         = 0x27,
	Main                     = 0x80000028,
	Data_In_Code             = 0x29,
	Source_Version           = 0x2a,
	Dylib_Code_Sign_Drs      = 0x2b,
	Encryption_Info_64       = 0x2c,
	Linker_Option            = 0x2d,
	Linker_Optimization_Hint = 0x2e,
	Version_Min_Tvos         = 0x2f,
	Version_Min_Watchos      = 0x30,
	Note                     = 0x31,
	Build_Version            = 0x32,
	Dyld_Exports_Trie        = 0x80000033,
	Dyld_Chained_Fixups      = 0x80000034,
	Fileset_Entry            = 0x80000035,
	Atom_Info                = 0x36,
	Function_Variants        = 0x37,
	Function_Variant_Fixups  = 0x38,
	Target_Triple            = 0x39,
	Lazy_Load_Dylib_Info     = 0x3a,
}

// The masks for the flags of a section.
MACH0_SECTION_TYPE :: 0x000000ff
MACH0_SECTION_ATTRIBUTES :: 0xffffff00

// Mirrors enum SectionType, S_*.
Mach0_Section_Type :: enum u8 {
	Regular                             = 0x00,
	Zerofill                            = 0x01,
	Cstring_Literals                    = 0x02,
	Literals_4_Byte                     = 0x03,
	Literals_8_Byte                     = 0x04,
	Literal_Pointers                    = 0x05,
	Non_Lazy_Symbol_Pointers            = 0x06,
	Lazy_Symbol_Pointers                = 0x07,
	// The size of a stub is in reserved2 of the section.
	Symbol_Stubs                        = 0x08,
	Mod_Init_Func_Pointers              = 0x09,
	Mod_Term_Func_Pointers              = 0x0a,
	Coalesced                           = 0x0b,
	Gb_Zerofill                         = 0x0c,
	Interposing                         = 0x0d,
	Literals_16_Byte                    = 0x0e,
	Dtrace_Dof                          = 0x0f,
	Lazy_Dylib_Symbol_Pointers          = 0x10,
	Thread_Local_Regular                = 0x11,
	Thread_Local_Zerofill               = 0x12,
	Thread_Local_Variables              = 0x13,
	Thread_Local_Variable_Pointers      = 0x14,
	Thread_Local_Init_Function_Pointers = 0x15,
}

// S_ATTR_* in C.
MACH0_SECTION_PURE_INSTRUCTIONS :: 0x80000000
MACH0_SECTION_NO_TOC :: 0x40000000
MACH0_SECTION_STRIP_STATIC_SYMS :: 0x20000000
MACH0_SECTION_NO_DEAD_STRIP :: 0x10000000
MACH0_SECTION_LIVE_SUPPORT :: 0x08000000
MACH0_SECTION_SELF_MODIFYING_CODE :: 0x04000000
MACH0_SECTION_DEBUG :: 0x02000000
MACH0_SECTION_SOME_INSTRUCTIONS :: 0x00000400
MACH0_SECTION_EXT_RELOC :: 0x00000200
MACH0_SECTION_LOC_RELOC :: 0x00000100

// Mirrors enum BindOpcode, BIND_OPCODE_*. The low four bits of the byte are the
// immediate value.
Mach0_Bind_Opcode :: enum u8 {
	Done                             = 0x00,
	Set_Dylib_Ordinal_Imm            = 0x10,
	Set_Dylib_Ordinal_Uleb           = 0x20,
	Set_Dylib_Special_Imm            = 0x30,
	Set_Symbol_Trailing_Flags_Imm    = 0x40,
	Set_Type_Imm                     = 0x50,
	Set_Addend_Sleb                  = 0x60,
	Set_Segment_And_Offset_Uleb      = 0x70,
	Add_Addr_Uleb                    = 0x80,
	Do_Bind                          = 0x90,
	Do_Bind_Add_Addr_Uleb            = 0xa0,
	Do_Bind_Add_Addr_Imm_Scaled      = 0xb0,
	Do_Bind_Uleb_Times_Skipping_Uleb = 0xc0,
	Threaded                         = 0xd0,
}

MACH0_BIND_OPCODE_MASK :: 0xf0
MACH0_BIND_IMMEDIATE_MASK :: 0x0f
MACH0_BIND_THREADED_SET_TABLE_SIZE :: 0x00
MACH0_BIND_THREADED_APPLY :: 0x01

MACH0_BIND_TYPE_POINTER :: 1
MACH0_BIND_TYPE_TEXT_ABSOLUTE32 :: 2
MACH0_BIND_TYPE_TEXT_PCREL32 :: 3

MACH0_EXPORT_REEXPORT :: 0x08
MACH0_EXPORT_STUB_AND_RESOLVER :: 0x10

// The bits of n_type and n_desc of a symbol, N_* in C.
MACH0_SYMBOL_STAB :: 0xe0
MACH0_SYMBOL_PEXT :: 0x10
MACH0_SYMBOL_TYPE :: 0x0e
MACH0_SYMBOL_EXT :: 0x01
MACH0_SYMBOL_ARM_THUMB_DEF :: 0x0008

MACH0_RELOC_X86_64_UNSIGNED :: 0
MACH0_RELOC_X86_64_BRANCH :: 2

MACH0_PROT_READ :: 1
MACH0_PROT_WRITE :: 2
MACH0_PROT_EXECUTE :: 4

// The capability bits of the CPU type.
MACH0_CPU_ABI64 :: 0x01000000
MACH0_CPU_ABI32 :: 0x02000000

// Mirrors enum CPUType, CPU_TYPE_*.
Mach0_Cpu_Type :: enum u32 {
	Vax       = 1,
	Mc680x0   = 6,
	X86       = 7,
	X86_64    = 7 | MACH0_CPU_ABI64,
	Mips      = 8,
	Mc98000   = 10,
	Hppa      = 11,
	Arm       = 12,
	Arm64     = 12 | MACH0_CPU_ABI64,
	Arm64_32  = 12 | MACH0_CPU_ABI32,
	Mc88000   = 13,
	Sparc     = 14,
	I860      = 15,
	Powerpc   = 18,
	Powerpc64 = 18 | MACH0_CPU_ABI64,
	Any       = 0xffffffff,
}

// The capability bits of the CPU subtype, CPU_SUBTYPE_MASK in C.
MACH0_CPU_SUBTYPE_CAPABILITIES :: 0xff000000
MACH0_CPU_SUBTYPE_ARM_V7 :: 9
MACH0_CPU_SUBTYPE_ARM_V7K :: 12
MACH0_CPU_SUBTYPE_ARM64E :: 2

// Mirrors enum mach0_platform.
Mach0_Platform :: enum u32 {
	Macos              = 1,
	Ios                = 2,
	Tvos               = 3,
	Watchos            = 4,
	Bridgeos           = 5,
	Ios_Mac            = 6,
	Ios_Simulator      = 7,
	Tvos_Simulator     = 8,
	Watchos_Simulator  = 9,
	Driverkit          = 10,
	Visionos           = 11,
	Visionos_Simulator = 12,
	// The file does not tell.
	Unknown            = 0xffffffff,
}

MACH0_DYLIB_USE_MARKER :: 0x1a741800
MACH0_DYLIB_USE_NAME_OFFSET :: 28

Mach0_Header :: struct($W: typeid) {
	magic:      Mach0_Magic,
	cputype:    Mach0_Cpu_Type,
	cpusubtype: u32,
	filetype:   Mach0_File_Type,
	ncmds:      u32,
	sizeofcmds: u32,
	flags:      Mach0_Header_Flags,
	// Only one element for 64 bits.
	reserved:   [size_of(W) / 8]u32,
}

// Mirrors struct load_command, thread_command and ident_command.
Mach0_Command_Header :: struct {
	cmd:     Mach0_Command,
	cmdsize: u32,
}

Mach0_Segment_Command :: struct($W: typeid) {
	using header: Mach0_Command_Header,
	// Not terminated if all 16 bytes are used.
	segname:      [16]u8,
	vmaddr:       W,
	vmsize:       W,
	fileoff:      W,
	filesize:     W,
	maxprot:      u32,
	initprot:     u32,
	nsects:       u32,
	flags:        u32,
}

Mach0_Section_Header :: struct($W: typeid) {
	// Not terminated if all 16 bytes are used, like segname.
	sectname:  [16]u8,
	segname:   [16]u8,
	addr:      W,
	size:      W,
	offset:    u32,
	align:     u32,
	reloff:    u32,
	nreloc:    u32,
	flags:     u32,
	reserved1: u32,
	reserved2: u32,
	// Only one element for 64 bits.
	reserved3: [size_of(W) / 8]u32,
}

Mach0_Fvmlib :: struct {
	name:          u32,
	minor_version: u32,
	header_addr:   u32,
}

Mach0_Dylib :: struct {
	name:                  u32,
	timestamp:             u32,
	current_version:       u32,
	compatibility_version: u32,
}

// Mirrors the commands that have one string: dylinker_command, rpath_command
// and target_triple_command.
Mach0_String_Command :: struct {
	using header: Mach0_Command_Header,
	// From the beginning of the command.
	name:         u32,
}

Mach0_Prebound_Dylib_Command :: struct {
	using header:   Mach0_Command_Header,
	name:           u32,
	nmodules:       u32,
	linked_modules: u32,
}

// Mirrors routines_command_64.
Mach0_Routines_Command :: struct {
	using header: Mach0_Command_Header,
	init_address: u64,
	init_module:  u64,
	reserved:     [6]u64,
}

Mach0_Symtab_Command :: struct {
	using header: Mach0_Command_Header,
	symoff:       u32,
	nsyms:        u32,
	stroff:       u32,
	strsize:      u32,
}

Mach0_Dysymtab_Command :: struct {
	using header:   Mach0_Command_Header,
	ilocalsym:      u32,
	nlocalsym:      u32,
	iextdefsym:     u32,
	nextdefsym:     u32,
	iundefsym:      u32,
	nundefsym:      u32,
	tocoff:         u32,
	ntoc:           u32,
	modtaboff:      u32,
	nmodtab:        u32,
	extrefsymoff:   u32,
	nextrefsyms:    u32,
	indirectsymoff: u32,
	nindirectsyms:  u32,
	extreloff:      u32,
	nextrel:        u32,
	locreloff:      u32,
	nlocrel:        u32,
}

Mach0_Dylib_Table_Of_Contents :: struct {
	symbol_index: u32,
	module_index: u32,
}

Mach0_Dylib_Module :: struct($W: typeid) {
	module_name:      u32,
	iextdefsym:       u32,
	nextdefsym:       u32,
	irefsym:          u32,
	nrefsym:          u32,
	ilocalsym:        u32,
	nlocalsym:        u32,
	iextrel:          u32,
	nextrel:          u32,
	iinit_iterm:      u32,
	ninit_nterm:      u32,
	// 32 bits: the address and the size, 64 bits: the size and the address.
	objc_module_info: [1 + size_of(W) / 4]u32,
}

Mach0_Two_Level_Hints_Command :: struct {
	using header: Mach0_Command_Header,
	offset:       u32,
	nhints:       u32,
}

Mach0_Prebind_Cksum_Command :: struct {
	using header: Mach0_Command_Header,
	cksum:        u32,
}

Mach0_Uuid_Command :: struct {
	using header: Mach0_Command_Header,
	uuid:         [16]u8,
}

Mach0_Linkedit_Data_Command :: struct {
	using header: Mach0_Command_Header,
	dataoff:      u32,
	datasize:     u32,
}

Mach0_Source_Version_Command :: struct {
	using header: Mach0_Command_Header,
	version:      u64,
}

Mach0_Encryption_Info_Command :: struct {
	using header: Mach0_Command_Header,
	cryptoff:     u32,
	cryptsize:    u32,
	cryptid:      u32,
}

Mach0_Version_Min_Command :: struct {
	using header: Mach0_Command_Header,
	// Encoded in nibbles, xxxx.yy.zz.
	version:      u32,
	sdk:          u32,
}

Mach0_Dyld_Info_Command :: struct {
	using header:   Mach0_Command_Header,
	rebase_off:     u32,
	rebase_size:    u32,
	bind_off:       u32,
	bind_size:      u32,
	weak_bind_off:  u32,
	weak_bind_size: u32,
	lazy_bind_off:  u32,
	lazy_bind_size: u32,
	export_off:     u32,
	export_size:    u32,
}

Mach0_Symseg_Command :: struct {
	using header: Mach0_Command_Header,
	offset:       u32,
	size:         u32,
}

Mach0_Fvmfile_Command :: struct {
	using header: Mach0_Command_Header,
	name:         u32,
	header_addr:  u32,
}

Mach0_Note_Command :: struct {
	using header: Mach0_Command_Header,
	data_owner:   [16]u8,
	offset:       u64,
	size:         u64,
}

Mach0_Fileset_Entry_Command :: struct {
	using header: Mach0_Command_Header,
	vmaddr:       u64,
	fileoff:      u64,
	entry_id:     u32,
	reserved:     u32,
}

Mach0_Entry_Point_Command :: struct {
	using header: Mach0_Command_Header,
	entryoff:     u64,
	stacksize:    u64,
}

// Mirrors struct nlist and nlist_64.
Mach0_Symbol_Entry :: struct($W: typeid) {
	n_strx:  u32,
	n_type:  u8,
	n_sect:  u8,
	n_desc:  u16,
	n_value: W,
}

// The states of the thread of LC_THREAD and LC_UNIXTHREAD. Only the program
// counters have a name, the rest are the registers before and after them.
Mach0_Thread_X86_32 :: struct {
	registers: [10]u32,
	eip:       u32,
	segments:  [5]u32,
}

Mach0_Thread_X86_64 :: struct {
	registers: [16]u64,
	rip:       u64,
	rest:      [4]u64,
}

Mach0_Thread_Ppc_32 :: struct {
	srr0: u32,
	rest: [39]u32,
}

Mach0_Thread_Ppc_64 :: struct {
	srr0:      u64,
	srr1:      u64,
	registers: [32]u64,
	cr:        u32,
	xer:       u64,
	lr:        u64,
	ctr:       u64,
	vrsave:    u32,
}

Mach0_Thread_Arm_32 :: struct {
	// r15 is the program counter, r16 is the status register.
	r: [17]u32,
}

Mach0_Thread_Arm_64 :: struct {
	x:     [29]u64,
	fp:    u64,
	lr:    u64,
	sp:    u64,
	pc:    u64,
	cpsr:  u32,
	flags: u32,
}

Mach0_Thread_Sparc :: struct {
	psr:  u32,
	pc:   u32,
	rest: [17]u32,
}

Mach0_Thread_Mc680x0 :: struct {
	registers: [16]u32,
	pad0:      u16,
	sr:        u16,
	pc:        u32,
}

Mach0_Thread_Hppa :: struct {
	pcsq_front: u32,
	pcsq_back:  u32,
	// The lowest 2 bits are the privilege level.
	pcoq_front: u32,
	rest:       [8]u32,
}

Mach0_Thread_M88k :: struct {
	registers: [31]u32,
	// The executing instruction, the lowest 2 bits are flags.
	xip:       u32,
	xip_in_bd: u32,
	nip:       u32,
}

Mach0_Thread_I860 :: struct {
	registers: [64]u32,
	pc:        u32,
}

Mach0_Thread_State :: struct #raw_union {
	x86_32:  Mach0_Thread_X86_32,
	x86_64:  Mach0_Thread_X86_64,
	ppc_32:  Mach0_Thread_Ppc_32,
	ppc_64:  Mach0_Thread_Ppc_64,
	arm_32:  Mach0_Thread_Arm_32,
	arm_64:  Mach0_Thread_Arm_64,
	sparc:   Mach0_Thread_Sparc,
	mc680x0: Mach0_Thread_Mc680x0,
	hppa:    Mach0_Thread_Hppa,
	m88k:    Mach0_Thread_M88k,
	i860:    Mach0_Thread_I860,
}

Mach0_Fat_Header :: struct {
	magic:     u32,
	nfat_arch: u32,
}

Mach0_Fat_Arch :: struct {
	cputype:    u32,
	cpusubtype: u32,
	offset:     u32,
	size:       u32,
	align:      u32,
}

// Mirrors struct fatmach0_obj_t.
Mach0_Fat_Object :: struct {
	file:      cstring,
	size:      u64,
	nfat_arch: u32,
	hdr:       Mach0_Fat_Header,
	archs:     [^]Mach0_Fat_Arch,
	b:         ^util.Buffer,
}

// Mirrors struct fatmach0_arch_t.
Mach0_Fat_Slice :: struct {
	size:   u32,
	offset: u32,
	b:      ^util.Buffer,
	last:   c.int,
}

// The code signature. MACH0_SLOT_* are CSSLOT_* in C.
MACH0_CODE_DIRECTORY_MAGIC :: 0xfade0c02
MACH0_SLOT_CODE_DIRECTORY :: 0
MACH0_SLOT_INFO :: 1
MACH0_SLOT_REQUIREMENTS :: 2
MACH0_SLOT_RESOURCE_DIR :: 3
MACH0_SLOT_APPLICATION :: 4
MACH0_SLOT_ENTITLEMENTS :: 5
MACH0_SLOT_DER_ENTITLEMENTS :: 7
MACH0_SLOT_ALTERNATE_CODE_DIRECTORIES :: 0x1000
MACH0_SLOT_ALTERNATE_CODE_DIRECTORY_MAX :: 5
MACH0_SLOT_CMS_SIGNATURE :: 0x10000

// The first versions of the code directory that have scatter_offset and
// team_id_offset.
MACH0_CODE_DIRECTORY_SCATTER_VERSION :: 0x20100
MACH0_CODE_DIRECTORY_TEAM_ID_VERSION :: 0x20200

// Mirrors CSCodeDirectory.
Mach0_Code_Directory_Header :: struct {
	magic:           u32,
	length:          u32,
	version:         u32,
	flags:           u32,
	hash_offset:     u32,
	ident_offset:    u32,
	n_special_slots: u32,
	n_code_slots:    u32,
	code_limit:      u32,
	hash_size:       u8,
	hash_type:       u8,
	platform:        u8,
	// The logarithm to base 2, 0 is infinite.
	page_size:       u8,
	spare2:          u32,
	// The members below are only in newer versions.
	scatter_offset:  u32,
	team_id_offset:  u32,
}

Mach0_Code_Directory :: struct {
	slot:        u32,
	// The paddr of the blob.
	offset:      u64,
	cd:          Mach0_Code_Directory_Header,
	// nil if missing, like team_id.
	identity:    cstring,
	team_id:     cstring,
	// A constant, nil if the algorithm is not known.
	hash_algo:   cstring,
	// The hash of the whole code directory, nil if it was not computed.
	cdhash:      [^]u8,
	cdhash_size: u32,
}

Mach0_Code_Signature_Blob :: struct {
	type:       u32,
	// From the beginning of the super blob.
	offset:     u32,
	// Whether the members below were read.
	has_header: c.bool,
	magic:      u32,
	length:     u32,
}

Mach0_Code_Signature :: struct {
	// Whether the header of the super blob was read.
	present:            c.bool,
	offset:             u64,
	size:               u32,
	magic:              u32,
	length:             u32,
	count:              u32,
	// Elements are Mach0_Code_Signature_Blob.
	blobs:              util.Vector,
	// Elements are Mach0_Code_Directory.
	code_directories:   util.Vector,
	requirements_ident: cstring,
	cms:                ^util.Pkcs7_Cms,
}

MACH0_STRING_LENGTH :: 256

// Mirrors struct section_t. The last element of an array has last set, and no
// other member. This is the same for the types below that have the member.
Mach0_Section :: struct {
	offset: u64,
	addr:   u64,
	// The size in the file and in memory.
	size:   u64,
	vsize:  u64,
	align:  u32,
	flags:  u32,
	perm:   c.int,
	name:   [MACH0_STRING_LENGTH]u8,
	last:   c.int,
}

MACH0_SYMBOL_TYPE_EXT :: 0
MACH0_SYMBOL_TYPE_LOCAL :: 1

// Mirrors struct symbol_t.
Mach0_Symbol :: struct {
	// The paddr.
	offset:      u64,
	addr:        u64,
	size:        u64,
	bits:        c.int,
	type:        c.int,
	is_imported: c.bool,
	name:        cstring,
	last:        c.bool,
}

Mach0_Reloc_Flags :: bit_field u8 {
	external:    bool | 1,
	pc_relative: bool | 1,
	chained:     bool | 1,
}

// Mirrors struct reloc_t.
Mach0_Reloc :: struct {
	// The paddr of the location to relocate.
	offset:      u64,
	addr:        u64,
	addend:      i64,
	type:        u8,
	ord:         c.int,
	last:        c.int,
	name:        [256]u8,
	using flags: Mach0_Reloc_Flags,
	size:        u8,
	// The address in the map of the targets, set when patching.
	target:      u64,
}

// Mirrors struct addr_t.
Mach0_Address :: struct {
	// The paddr.
	offset: u64,
	addr:   u64,
	// The paddr of the member of the header which defines it.
	haddr:  u64,
	last:   c.int,
}

// Mirrors struct lib_t.
Mach0_Library :: struct {
	name: [MACH0_STRING_LENGTH]u8,
	last: c.int,
}

// Mirrors struct opts_t, which is the same for 32 and 64 bits.
Mach0_Options :: struct {
	// The paddr of the header.
	header_at:    u64,
	// Added to the file offsets of the symbols and exports to get their paddr.
	symbols_off:  u64,
	patch_relocs: c.bool,
}

// Mirrors rz_dyld_chained_starts_in_segment.
Mach0_Chained_Starts :: struct {
	size:               u32,
	page_size:          u16,
	pointer_format:     Mach0_Pointer_Format,
	segment_offset:     u64,
	max_valid_pointer:  u32,
	page_count:         u16,
	// The offset of the first pointer of each page, MACH0_CHAINED_START_NONE or
	// an index into chain_starts if MACH0_CHAINED_START_MULTI is set.
	page_start:         [^]u16,
	chain_starts_count: u16,
	// The last start of a page has MACH0_CHAINED_START_LAST set.
	chain_starts:       [^]u16,
}

MACH0_CHAINED_START_NONE :: 0xffff
MACH0_CHAINED_START_MULTI :: 0x8000
MACH0_CHAINED_START_LAST :: 0x8000

// Mirrors DYLD_CHAINED_PTR_*.
Mach0_Pointer_Format :: enum u16 {
	// Stride 8, the target of a pointer without authentication is an address.
	Arm64e              = 1,
	// The target is an address.
	Ptr_64              = 2,
	Ptr_32              = 3,
	Ptr_32_Cache        = 4,
	Ptr_32_Firmware     = 5,
	// The target is an offset from the base address.
	Ptr_64_Offset       = 6,
	// Stride 4, the target is an offset from the base address.
	Arm64e_Kernel       = 7,
	Kernel_Cache_64     = 8,
	// Stride 8, the target is an offset from the base address.
	Arm64e_Userland     = 9,
	// Stride 4, the target is an address.
	Arm64e_Firmware     = 10,
	// Stride 1.
	Kernel_Cache_X86_64 = 11,
	// Stride 8, the target is an offset, the ordinal of a bind has 24 bits.
	Arm64e_Userland24   = 12,
	// Stride 8, all targets are offsets.
	Arm64e_Shared_Cache = 13,
}

// The chained pointers. A value of the file is converted with transmute.
Mach0_Arm64e_Rebase :: bit_field u64 {
	target: u64  | 43,
	high8:  u64  | 8,
	next:   u64  | 11,
	bind:   bool | 1,
	auth:   bool | 1,
}

Mach0_Arm64e_Bind :: bit_field u64 {
	ordinal: u32  | 16,
	zero:    u64  | 16,
	addend:  u64  | 19,
	next:    u64  | 11,
	bind:    bool | 1,
	auth:    bool | 1,
}

Mach0_Arm64e_Auth_Rebase :: bit_field u64 {
	target:    u64  | 32,
	diversity: u64  | 16,
	addr_div:  bool | 1,
	key:       u64  | 2,
	next:      u64  | 11,
	bind:      bool | 1,
	auth:      bool | 1,
}

Mach0_Arm64e_Auth_Bind :: bit_field u64 {
	ordinal:   u32  | 16,
	zero:      u64  | 16,
	diversity: u64  | 16,
	addr_div:  bool | 1,
	key:       u64  | 2,
	next:      u64  | 11,
	bind:      bool | 1,
	auth:      bool | 1,
}

Mach0_Ptr_64_Rebase :: bit_field u64 {
	target:   u64  | 36,
	high8:    u64  | 8,
	reserved: u64  | 7,
	next:     u64  | 12,
	bind:     bool | 1,
}

Mach0_Ptr_64_Bind :: bit_field u64 {
	ordinal:  u32  | 24,
	addend:   u64  | 8,
	reserved: u64  | 19,
	next:     u64  | 12,
	bind:     bool | 1,
}

Mach0_Kernel_Cache_Rebase :: bit_field u64 {
	target:      u64  | 30,
	cache_level: u64  | 2,
	diversity:   u64  | 16,
	addr_div:    bool | 1,
	key:         u64  | 2,
	next:        u64  | 12,
	is_auth:     bool | 1,
}

Mach0_Shared_Cache_Rebase :: bit_field u64 {
	runtime_offset: u64  | 34,
	high8:          u64  | 8,
	unused:         u64  | 10,
	next:           u64  | 11,
	auth:           bool | 1,
}

Mach0_Shared_Cache_Auth_Rebase :: bit_field u64 {
	runtime_offset: u64  | 34,
	diversity:      u64  | 16,
	addr_div:       bool | 1,
	key_is_data:    bool | 1,
	next:           u64  | 11,
	auth:           bool | 1,
}

Mach0_Arm64e_Bind24 :: bit_field u64 {
	ordinal: u32  | 24,
	zero:    u64  | 8,
	addend:  u64  | 19,
	next:    u64  | 11,
	bind:    bool | 1,
	auth:    bool | 1,
}

Mach0_Arm64e_Auth_Bind24 :: bit_field u64 {
	ordinal:   u32  | 24,
	zero:      u64  | 8,
	diversity: u64  | 16,
	addr_div:  bool | 1,
	key:       u64  | 2,
	next:      u64  | 11,
	bind:      bool | 1,
	auth:      bool | 1,
}

Mach0_Ptr_32_Rebase :: bit_field u32 {
	target: u32  | 26,
	next:   u32  | 5,
	bind:   bool | 1,
}

Mach0_Ptr_32_Bind :: bit_field u32 {
	ordinal: u32  | 20,
	addend:  u32  | 6,
	next:    u32  | 5,
	bind:    bool | 1,
}

Mach0_Ptr_32_Cache_Rebase :: bit_field u32 {
	target: u32 | 30,
	next:   u32 | 2,
}

Mach0_Ptr_32_Firmware_Rebase :: bit_field u32 {
	target: u32 | 26,
	next:   u32 | 6,
}

// Mirrors enum dyld_chained_import_format.
Mach0_Import_Format :: enum c.int {
	// Only in rizin, the imports are Mach0_Chained_Import_Threaded.
	Threaded = -1,
	Invalid  = 0,
	Import   = 1,
	Addend   = 2,
	Addend64 = 3,
}

// Mirrors RzDyldChainedImportThreaded, an import of BIND_OPCODE_THREADED.
Mach0_Chained_Import_Threaded :: struct {
	sym_name: cstring,
	lib_ord:  c.int,
	addend:   i64,
}

Mach0_Chained_Import_Bits :: bit_field u32 {
	lib_ordinal: u32  | 8,
	weak_import: bool | 1,
	name_offset: u32  | 23,
}

Mach0_Chained_Import_Addend :: struct {
	bits:   Mach0_Chained_Import_Bits,
	addend: i32,
}

Mach0_Chained_Import_Bits64 :: bit_field u64 {
	lib_ordinal: u32  | 16,
	weak_import: bool | 1,
	reserved:    u32  | 15,
	name_offset: u32  | 32,
}

Mach0_Chained_Import_Addend64 :: struct {
	bits:   Mach0_Chained_Import_Bits64,
	addend: i64,
}

// Mirrors struct chained_import_t, an import in any of the formats above.
Mach0_Chained_Import :: struct {
	lib_ordinal: i32,
	weak_import: c.bool,
	name_offset: u32,
	// Borrowed. name_offset is used if it is nil.
	name:        cstring,
	addend:      i64,
}

// Mirrors struct mach0_chained_fixup_t.
Mach0_Chained_Fixup :: struct {
	paddr:        u64,
	size:         u32,
	// The value to write.
	result:       u64,
	is_bind:      c.bool,
	addend:       u64,
	// The ordinal of the import if is_bind.
	bind_ordinal: u32,
}

// Mirrors struct mach0_chained_fixups_t.
Mach0_Chained_Fixups :: struct {
	starts:             [^]^Mach0_Chained_Starts,
	starts_count:       u32,
	imports_format:     Mach0_Import_Format,
	// The type of the elements depends on imports_format.
	imports:            util.Vector,
	// The paddr of the names, max(u64) if they are not supported.
	symbols_base_paddr: u64,
	// A copy of the names.
	symbols:            [^]u8,
	symbols_size:       u64,
	// All pointers, elements are Mach0_Chained_Fixup.
	fixups:             util.Vector,
}

// Mirrors struct mach0_patch_t.
Mach0_Patch :: struct {
	paddr: u64,
	size:  u32,
	value: u64,
}

// Mirrors struct mach0_build_tool_t.
Mach0_Build_Tool :: struct {
	tool:        u32,
	version:     u32,
	has_version: c.bool,
}

Mach0_Command_Build_Version :: struct {
	platform: Mach0_Platform,
	minos:    u32,
	sdk:      u32,
	ntools:   u32,
	// Elements are Mach0_Build_Tool.
	tools:    ^util.Vector,
}

Mach0_Command_Dylib :: struct {
	dylib:          Mach0_Dylib,
	name:           cstring,
	// The layout since macOS 15, use_flags are only valid in this case.
	is_use_command: c.bool,
	use_flags:      u32,
}

// For the dylinker, rpath and target triple.
Mach0_Command_String :: struct {
	command: Mach0_String_Command,
	name:    cstring,
}

Mach0_Command_Segment :: struct($W: typeid) {
	command:  Mach0_Segment_Command(W),
	// Elements are Mach0_Section_Header(W), nil if cmdsize does not match nsects.
	sections: ^util.Vector,
}

Mach0_Command_Thread :: struct {
	command: Mach0_Command_Header,
	flavor:  u32,
	count:   u32,
}

Mach0_Command_Fvmlib :: struct {
	fvmlib: Mach0_Fvmlib,
	name:   cstring,
}

Mach0_Command_Fvmfile :: struct {
	command: Mach0_Fvmfile_Command,
	name:    cstring,
}

Mach0_Command_Strings :: struct {
	// Only for LC_LINKER_OPTION.
	count:   u32,
	strings: ^util.Pointer_Vector,
}

Mach0_Command_Prebound_Dylib :: struct {
	command: Mach0_Prebound_Dylib_Command,
	name:    cstring,
}

Mach0_Command_Sub :: struct {
	// From the beginning of the command.
	offset: u32,
	name:   cstring,
}

Mach0_Command_Fileset_Entry :: struct {
	command:  Mach0_Fileset_Entry_Command,
	entry_id: cstring,
}

// The member which is valid depends on the command, see mach0_load_command_t.
Mach0_Command_Data :: struct($W: typeid) #raw_union {
	build_version:   Mach0_Command_Build_Version,
	entry_point:     Mach0_Entry_Point_Command,
	dylib:           Mach0_Command_Dylib,
	dylinker:        Mach0_Command_String,
	uuid:            Mach0_Uuid_Command,
	segment:         Mach0_Command_Segment(W),
	rpath:           Mach0_Command_String,
	encryption_info: Mach0_Encryption_Info_Command,
	linkedit:        Mach0_Linkedit_Data_Command,
	symtab:          Mach0_Symtab_Command,
	dysymtab:        Mach0_Dysymtab_Command,
	dyld_info:       Mach0_Dyld_Info_Command,
	version_min:     Mach0_Version_Min_Command,
	source_version:  Mach0_Source_Version_Command,
	thread:          Mach0_Command_Thread,
	symseg:          Mach0_Symseg_Command,
	fvmlib:          Mach0_Command_Fvmlib,
	fvmfile:         Mach0_Command_Fvmfile,
	strings:         Mach0_Command_Strings,
	prebound_dylib:  Mach0_Command_Prebound_Dylib,
	// The members of the command for 32 bits are extended.
	routines:        Mach0_Routines_Command,
	sub:             Mach0_Command_Sub,
	twolevel_hints:  Mach0_Two_Level_Hints_Command,
	prebind_cksum:   Mach0_Prebind_Cksum_Command,
	note:            Mach0_Note_Command,
	fileset_entry:   Mach0_Command_Fileset_Entry,
	target_triple:   Mach0_Command_String,
}

// Mirrors struct mach0_load_command_t.
Mach0_Load_Command :: struct($W: typeid) {
	// The paddr of the command.
	offset:     u64,
	cmd:        Mach0_Command,
	cmdsize:    u32,
	// Whether cmdsize is valid. If not, this is the last command.
	is_valid:   c.bool,
	// Whether the data was parsed.
	has_data:   c.bool,
	using data: Mach0_Command_Data(W),
}

// Mirrors struct mach0_export_t, an entry of the export trie.
Mach0_Export :: struct {
	name:   cstring,
	flags:  u64,
	// The paddr of the export or of its resolver.
	offset: u64,
}

// The name is owned by the callback.
Mach0_Import_Callback :: proc "c" (name: cstring, ordinal: c.int, user: rawptr)
Mach0_Fixup_Callback :: proc "c" (fixup: ^Mach0_Chained_Fixup, user: rawptr)
Mach0_Table_Size_Callback :: proc "c" (table_size: u64, user: rawptr)
Mach0_Bind_Callback :: proc "c" (
	paddr, vaddr: u64,
	addend: i64,
	reloc_type: u8,
	library_ordinal, symbol_ordinal: c.int,
	symbol_name: cstring,
	user: rawptr,
)
Mach0_Threaded_Apply_Callback :: proc "c" (segment: c.int, segment_offset: u64, user: rawptr)

// Returns the paddr of an address in the opened file, 0 if it is not mapped.
// offset gets the offset in the map and left the number of bytes to its end,
// both are optional.
Mach0_Va2pa :: proc "c" (address: u64, offset, left: ^u32, user: rawptr) -> u64

// Mirrors struct obj_t.
Mach0_Object :: struct($W: typeid) {
	options:                Mach0_Options,
	hdr:                    Mach0_Header(W),
	segs:                   [^]Mach0_Segment_Command(W),
	intrp:                  cstring,
	compiler:               cstring,
	nsegs:                  c.int,
	chained_fixups:         Mach0_Chained_Fixups,
	sects:                  [^]Mach0_Section_Header(W),
	nsects:                 c.int,
	symtab:                 [^]Mach0_Symbol_Entry(W),
	symstr:                 [^]u8,
	// The data of LC_FUNCTION_STARTS, func_size bytes.
	func_start:             [^]u8,
	symstrlen:              c.int,
	nsymtab:                c.int,
	indirectsyms:           [^]u32,
	nindirectsyms:          u32,
	// Elements are ^Bin_Import or nil. The ordinals are those of the chained
	// imports, if there are any, or of the undefined symbols.
	imports_by_ord:         util.Pointer_Vector,
	// Other imports which have only a name.
	imports_by_name:        ^util.HtPP,
	dysymtab:               Mach0_Dysymtab_Command,
	main_cmd:               Mach0_Command_Header,
	dyld_info:              ^Mach0_Dyld_Info_Command,
	toc:                    [^]Mach0_Dylib_Table_Of_Contents,
	ntoc:                   u32,
	modtab:                 [^]Mach0_Dylib_Module(W),
	nmodtab:                u32,
	thread:                 Mach0_Command_Header,
	signature:              cstring,
	// Of the thread that defines the entrypoint.
	thread_state:           Mach0_Thread_State,
	libs:                   [^][MACH0_STRING_LENGTH]u8,
	nlibs:                  c.int,
	// The size of the buffer, the upper bound of any paddr.
	size:                   u64,
	baddr:                  u64,
	// LC_MAIN: the offset of main from baddr, otherwise an address.
	entry:                  u64,
	big_endian:             c.bool,
	file:                   cstring,
	platform:               Mach0_Platform,
	kv:                     ^util.Sdb,
	has_pac_sections:       c.bool,
	is_encrypted:           c.bool,
	has_blocks_ext:         c.bool,
	dbg_info:               c.int,
	lang:                   cstring,
	uuidn:                  c.int,
	func_size:              c.int,
	// Passed to va2pa.
	user:                   rawptr,
	// Used by the Objective-C parser instead of the sections if it is not nil.
	va2pa:                  Mach0_Va2pa,
	// Created on demand by get_symbols.
	symbols:                [^]Mach0_Symbol,
	// 0 if not found, max(u64) if not searched yet.
	main_addr:              u64,
	// Elements are Mach0_Load_Command(W).
	load_commands:          util.Vector,
	// Elements are Mach0_Export.
	exports:                util.Vector,
	// The number which the trie declares, can be larger than the vector.
	exports_count:          c.size_t,
	// Valid if has_entrypoint.
	entrypoint:             Mach0_Address,
	has_entrypoint:         c.bool,
	// The address of main from a heuristic, used if LC_MAIN points to 0.
	main_fallback:          u64,
	sections_cache:         ^util.Pointer_Vector,
	// Elements are ^Mach0_Reloc, nil on error.
	relocs:                 ^util.Skip_List,
	reloc_targets_map_base: u64,
	// Elements are ^Mach0_Reloc, borrowed from relocs.
	patchable_relocs:       ^util.Pointer_Vector,
	// Elements are Mach0_Patch.
	patches:                util.Vector,
	has_patched_vfile:      c.bool,
	code_signature:         Mach0_Code_Signature,
	hash:                   ^hash.Hash,
}

MACH0_VFILE_NAME_RELOC_TARGETS :: "reloc-targets"
MACH0_VFILE_NAME_PATCHED :: "patched"

when size_of(rawptr) == 8 {
	#assert(offset_of(Mach0_Header(u32), cpusubtype) == 8)
	#assert(offset_of(Mach0_Header(u64), cpusubtype) == 8)
	#assert(offset_of(Mach0_Header(u32), filetype) == 12)
	#assert(offset_of(Mach0_Header(u64), filetype) == 12)
	#assert(offset_of(Mach0_Header(u32), flags) == 24)
	#assert(offset_of(Mach0_Header(u64), flags) == 24)
	#assert(size_of(Mach0_Header(u32)) == 28)
	#assert(size_of(Mach0_Header(u64)) == 32)
	#assert(offset_of(Mach0_Command_Header, cmdsize) == 4)
	#assert(size_of(Mach0_Command_Header) == 8)
	#assert(offset_of(Mach0_Segment_Command(u32), segname) == 8)
	#assert(offset_of(Mach0_Segment_Command(u64), segname) == 8)
	#assert(offset_of(Mach0_Segment_Command(u32), vmaddr) == 24)
	#assert(offset_of(Mach0_Segment_Command(u64), vmaddr) == 24)
	#assert(offset_of(Mach0_Segment_Command(u32), fileoff) == 32)
	#assert(offset_of(Mach0_Segment_Command(u64), fileoff) == 40)
	#assert(offset_of(Mach0_Segment_Command(u32), filesize) == 36)
	#assert(offset_of(Mach0_Segment_Command(u64), filesize) == 48)
	#assert(offset_of(Mach0_Segment_Command(u32), maxprot) == 40)
	#assert(offset_of(Mach0_Segment_Command(u64), maxprot) == 56)
	#assert(offset_of(Mach0_Segment_Command(u32), flags) == 52)
	#assert(offset_of(Mach0_Segment_Command(u64), flags) == 68)
	#assert(size_of(Mach0_Segment_Command(u32)) == 56)
	#assert(size_of(Mach0_Segment_Command(u64)) == 72)
	#assert(offset_of(Mach0_Section_Header(u32), segname) == 16)
	#assert(offset_of(Mach0_Section_Header(u64), segname) == 16)
	#assert(offset_of(Mach0_Section_Header(u32), addr) == 32)
	#assert(offset_of(Mach0_Section_Header(u64), addr) == 32)
	#assert(offset_of(Mach0_Section_Header(u32), size) == 36)
	#assert(offset_of(Mach0_Section_Header(u64), size) == 40)
	#assert(offset_of(Mach0_Section_Header(u32), offset) == 40)
	#assert(offset_of(Mach0_Section_Header(u64), offset) == 48)
	#assert(offset_of(Mach0_Section_Header(u32), flags) == 56)
	#assert(offset_of(Mach0_Section_Header(u64), flags) == 64)
	#assert(offset_of(Mach0_Section_Header(u32), reserved2) == 64)
	#assert(offset_of(Mach0_Section_Header(u64), reserved2) == 72)
	#assert(size_of(Mach0_Section_Header(u32)) == 68)
	#assert(size_of(Mach0_Section_Header(u64)) == 80)
	#assert(offset_of(Mach0_Fvmlib, header_addr) == 8)
	#assert(size_of(Mach0_Fvmlib) == 12)
	#assert(offset_of(Mach0_Dylib, timestamp) == 4)
	#assert(offset_of(Mach0_Dylib, compatibility_version) == 12)
	#assert(size_of(Mach0_Dylib) == 16)
	#assert(offset_of(Mach0_String_Command, name) == 8)
	#assert(size_of(Mach0_String_Command) == 12)
	#assert(offset_of(Mach0_Prebound_Dylib_Command, name) == 8)
	#assert(offset_of(Mach0_Prebound_Dylib_Command, linked_modules) == 16)
	#assert(size_of(Mach0_Prebound_Dylib_Command) == 20)
	#assert(offset_of(Mach0_Routines_Command, init_address) == 8)
	#assert(offset_of(Mach0_Routines_Command, init_module) == 16)
	#assert(offset_of(Mach0_Routines_Command, reserved) == 24)
	#assert(size_of(Mach0_Routines_Command) == 72)
	#assert(offset_of(Mach0_Symtab_Command, symoff) == 8)
	#assert(offset_of(Mach0_Symtab_Command, strsize) == 20)
	#assert(size_of(Mach0_Symtab_Command) == 24)
	#assert(offset_of(Mach0_Dysymtab_Command, ilocalsym) == 8)
	#assert(offset_of(Mach0_Dysymtab_Command, tocoff) == 32)
	#assert(offset_of(Mach0_Dysymtab_Command, nmodtab) == 44)
	#assert(offset_of(Mach0_Dysymtab_Command, indirectsymoff) == 56)
	#assert(offset_of(Mach0_Dysymtab_Command, nlocrel) == 76)
	#assert(size_of(Mach0_Dysymtab_Command) == 80)
	#assert(offset_of(Mach0_Dylib_Table_Of_Contents, module_index) == 4)
	#assert(size_of(Mach0_Dylib_Table_Of_Contents) == 8)
	#assert(offset_of(Mach0_Dylib_Module(u32), ninit_nterm) == 40)
	#assert(offset_of(Mach0_Dylib_Module(u64), ninit_nterm) == 40)
	#assert(size_of(Mach0_Dylib_Module(u32)) == 52)
	#assert(size_of(Mach0_Dylib_Module(u64)) == 56)
	#assert(offset_of(Mach0_Two_Level_Hints_Command, nhints) == 12)
	#assert(size_of(Mach0_Two_Level_Hints_Command) == 16)
	#assert(offset_of(Mach0_Prebind_Cksum_Command, cksum) == 8)
	#assert(size_of(Mach0_Prebind_Cksum_Command) == 12)
	#assert(offset_of(Mach0_Uuid_Command, uuid) == 8)
	#assert(size_of(Mach0_Uuid_Command) == 24)
	#assert(offset_of(Mach0_Linkedit_Data_Command, dataoff) == 8)
	#assert(offset_of(Mach0_Linkedit_Data_Command, datasize) == 12)
	#assert(size_of(Mach0_Linkedit_Data_Command) == 16)
	#assert(offset_of(Mach0_Source_Version_Command, version) == 8)
	#assert(size_of(Mach0_Source_Version_Command) == 16)
	#assert(offset_of(Mach0_Encryption_Info_Command, cryptoff) == 8)
	#assert(offset_of(Mach0_Encryption_Info_Command, cryptid) == 16)
	#assert(size_of(Mach0_Encryption_Info_Command) == 20)
	#assert(offset_of(Mach0_Version_Min_Command, version) == 8)
	#assert(offset_of(Mach0_Version_Min_Command, sdk) == 12)
	#assert(size_of(Mach0_Version_Min_Command) == 16)
	#assert(offset_of(Mach0_Dyld_Info_Command, rebase_off) == 8)
	#assert(offset_of(Mach0_Dyld_Info_Command, bind_off) == 16)
	#assert(offset_of(Mach0_Dyld_Info_Command, lazy_bind_off) == 32)
	#assert(offset_of(Mach0_Dyld_Info_Command, export_size) == 44)
	#assert(size_of(Mach0_Dyld_Info_Command) == 48)
	#assert(offset_of(Mach0_Symseg_Command, offset) == 8)
	#assert(offset_of(Mach0_Symseg_Command, size) == 12)
	#assert(size_of(Mach0_Symseg_Command) == 16)
	#assert(offset_of(Mach0_Fvmfile_Command, name) == 8)
	#assert(offset_of(Mach0_Fvmfile_Command, header_addr) == 12)
	#assert(size_of(Mach0_Fvmfile_Command) == 16)
	#assert(offset_of(Mach0_Note_Command, data_owner) == 8)
	#assert(offset_of(Mach0_Note_Command, offset) == 24)
	#assert(offset_of(Mach0_Note_Command, size) == 32)
	#assert(size_of(Mach0_Note_Command) == 40)
	#assert(offset_of(Mach0_Fileset_Entry_Command, vmaddr) == 8)
	#assert(offset_of(Mach0_Fileset_Entry_Command, fileoff) == 16)
	#assert(offset_of(Mach0_Fileset_Entry_Command, entry_id) == 24)
	#assert(size_of(Mach0_Fileset_Entry_Command) == 32)
	#assert(offset_of(Mach0_Entry_Point_Command, entryoff) == 8)
	#assert(offset_of(Mach0_Entry_Point_Command, stacksize) == 16)
	#assert(size_of(Mach0_Entry_Point_Command) == 24)
	#assert(offset_of(Mach0_Symbol_Entry(u32), n_type) == 4)
	#assert(offset_of(Mach0_Symbol_Entry(u64), n_type) == 4)
	#assert(offset_of(Mach0_Symbol_Entry(u32), n_sect) == 5)
	#assert(offset_of(Mach0_Symbol_Entry(u64), n_sect) == 5)
	#assert(offset_of(Mach0_Symbol_Entry(u32), n_desc) == 6)
	#assert(offset_of(Mach0_Symbol_Entry(u64), n_desc) == 6)
	#assert(offset_of(Mach0_Symbol_Entry(u32), n_value) == 8)
	#assert(offset_of(Mach0_Symbol_Entry(u64), n_value) == 8)
	#assert(size_of(Mach0_Symbol_Entry(u32)) == 12)
	#assert(size_of(Mach0_Symbol_Entry(u64)) == 16)
	#assert(offset_of(Mach0_Thread_X86_32, eip) == 40)
	#assert(size_of(Mach0_Thread_X86_32) == 64)
	#assert(offset_of(Mach0_Thread_X86_64, rip) == 128)
	#assert(size_of(Mach0_Thread_X86_64) == 168)
	#assert(offset_of(Mach0_Thread_Ppc_32, srr0) == 0)
	#assert(size_of(Mach0_Thread_Ppc_32) == 160)
	#assert(offset_of(Mach0_Thread_Ppc_64, srr0) == 0)
	#assert(offset_of(Mach0_Thread_Ppc_64, cr) == 272)
	#assert(offset_of(Mach0_Thread_Ppc_64, xer) == 280)
	#assert(offset_of(Mach0_Thread_Ppc_64, vrsave) == 304)
	#assert(size_of(Mach0_Thread_Ppc_64) == 312)
	#assert(size_of(Mach0_Thread_Arm_32) == 68)
	#assert(offset_of(Mach0_Thread_Arm_64, pc) == 256)
	#assert(offset_of(Mach0_Thread_Arm_64, flags) == 268)
	#assert(size_of(Mach0_Thread_Arm_64) == 272)
	#assert(offset_of(Mach0_Thread_Sparc, pc) == 4)
	#assert(size_of(Mach0_Thread_Sparc) == 76)
	#assert(offset_of(Mach0_Thread_Mc680x0, sr) == 66)
	#assert(offset_of(Mach0_Thread_Mc680x0, pc) == 68)
	#assert(size_of(Mach0_Thread_Mc680x0) == 72)
	#assert(offset_of(Mach0_Thread_Hppa, pcoq_front) == 8)
	#assert(size_of(Mach0_Thread_Hppa) == 44)
	#assert(offset_of(Mach0_Thread_M88k, xip) == 124)
	#assert(size_of(Mach0_Thread_M88k) == 136)
	#assert(offset_of(Mach0_Thread_I860, pc) == 256)
	#assert(size_of(Mach0_Thread_I860) == 260)
	#assert(offset_of(Mach0_Fat_Header, nfat_arch) == 4)
	#assert(size_of(Mach0_Fat_Header) == 8)
	#assert(offset_of(Mach0_Fat_Arch, offset) == 8)
	#assert(offset_of(Mach0_Fat_Arch, size) == 12)
	#assert(offset_of(Mach0_Fat_Arch, align) == 16)
	#assert(size_of(Mach0_Fat_Arch) == 20)
	#assert(offset_of(Mach0_Fat_Object, size) == 8)
	#assert(offset_of(Mach0_Fat_Object, nfat_arch) == 16)
	#assert(offset_of(Mach0_Fat_Object, hdr) == 20)
	#assert(offset_of(Mach0_Fat_Object, archs) == 32)
	#assert(offset_of(Mach0_Fat_Object, b) == 40)
	#assert(size_of(Mach0_Fat_Object) == 48)
	#assert(offset_of(Mach0_Fat_Slice, offset) == 4)
	#assert(offset_of(Mach0_Fat_Slice, b) == 8)
	#assert(offset_of(Mach0_Fat_Slice, last) == 16)
	#assert(size_of(Mach0_Fat_Slice) == 24)
	#assert(offset_of(Mach0_Code_Directory_Header, hash_offset) == 16)
	#assert(offset_of(Mach0_Code_Directory_Header, code_limit) == 32)
	#assert(offset_of(Mach0_Code_Directory_Header, hash_type) == 37)
	#assert(offset_of(Mach0_Code_Directory_Header, page_size) == 39)
	#assert(offset_of(Mach0_Code_Directory_Header, scatter_offset) == 44)
	#assert(offset_of(Mach0_Code_Directory_Header, team_id_offset) == 48)
	#assert(size_of(Mach0_Code_Directory_Header) == 52)
	#assert(offset_of(Mach0_Code_Directory, offset) == 8)
	#assert(offset_of(Mach0_Code_Directory, cd) == 16)
	#assert(offset_of(Mach0_Code_Directory, identity) == 72)
	#assert(offset_of(Mach0_Code_Directory, team_id) == 80)
	#assert(offset_of(Mach0_Code_Directory, hash_algo) == 88)
	#assert(offset_of(Mach0_Code_Directory, cdhash) == 96)
	#assert(offset_of(Mach0_Code_Directory, cdhash_size) == 104)
	#assert(size_of(Mach0_Code_Directory) == 112)
	#assert(offset_of(Mach0_Code_Signature_Blob, has_header) == 8)
	#assert(offset_of(Mach0_Code_Signature_Blob, magic) == 12)
	#assert(offset_of(Mach0_Code_Signature_Blob, length) == 16)
	#assert(size_of(Mach0_Code_Signature_Blob) == 20)
	#assert(offset_of(Mach0_Code_Signature, offset) == 8)
	#assert(offset_of(Mach0_Code_Signature, size) == 16)
	#assert(offset_of(Mach0_Code_Signature, count) == 28)
	#assert(offset_of(Mach0_Code_Signature, blobs) == 32)
	#assert(offset_of(Mach0_Code_Signature, code_directories) == 88)
	#assert(offset_of(Mach0_Code_Signature, requirements_ident) == 144)
	#assert(offset_of(Mach0_Code_Signature, cms) == 152)
	#assert(size_of(Mach0_Code_Signature) == 160)
	#assert(offset_of(Mach0_Section, addr) == 8)
	#assert(offset_of(Mach0_Section, vsize) == 24)
	#assert(offset_of(Mach0_Section, flags) == 36)
	#assert(offset_of(Mach0_Section, perm) == 40)
	#assert(offset_of(Mach0_Section, name) == 44)
	#assert(offset_of(Mach0_Section, last) == 300)
	#assert(size_of(Mach0_Section) == 304)
	#assert(offset_of(Mach0_Symbol, size) == 16)
	#assert(offset_of(Mach0_Symbol, type) == 28)
	#assert(offset_of(Mach0_Symbol, is_imported) == 32)
	#assert(offset_of(Mach0_Symbol, name) == 40)
	#assert(offset_of(Mach0_Symbol, last) == 48)
	#assert(size_of(Mach0_Symbol) == 56)
	#assert(offset_of(Mach0_Reloc, addend) == 16)
	#assert(offset_of(Mach0_Reloc, type) == 24)
	#assert(offset_of(Mach0_Reloc, ord) == 28)
	#assert(offset_of(Mach0_Reloc, last) == 32)
	#assert(offset_of(Mach0_Reloc, name) == 36)
	#assert(offset_of(Mach0_Reloc, size) == 293)
	#assert(offset_of(Mach0_Reloc, target) == 296)
	#assert(size_of(Mach0_Reloc) == 304)
	#assert(offset_of(Mach0_Address, haddr) == 16)
	#assert(offset_of(Mach0_Address, last) == 24)
	#assert(size_of(Mach0_Address) == 32)
	#assert(offset_of(Mach0_Library, last) == 256)
	#assert(size_of(Mach0_Library) == 260)
	#assert(offset_of(Mach0_Options, symbols_off) == 8)
	#assert(offset_of(Mach0_Options, patch_relocs) == 16)
	#assert(size_of(Mach0_Options) == 24)
	#assert(offset_of(Mach0_Chained_Starts, page_size) == 4)
	#assert(offset_of(Mach0_Chained_Starts, pointer_format) == 6)
	#assert(offset_of(Mach0_Chained_Starts, segment_offset) == 8)
	#assert(offset_of(Mach0_Chained_Starts, max_valid_pointer) == 16)
	#assert(offset_of(Mach0_Chained_Starts, page_count) == 20)
	#assert(offset_of(Mach0_Chained_Starts, page_start) == 24)
	#assert(offset_of(Mach0_Chained_Starts, chain_starts_count) == 32)
	#assert(offset_of(Mach0_Chained_Starts, chain_starts) == 40)
	#assert(size_of(Mach0_Chained_Starts) == 48)
	#assert(offset_of(Mach0_Chained_Import_Threaded, lib_ord) == 8)
	#assert(offset_of(Mach0_Chained_Import_Threaded, addend) == 16)
	#assert(size_of(Mach0_Chained_Import_Threaded) == 24)
	#assert(size_of(Mach0_Chained_Import_Bits) == 4)
	#assert(offset_of(Mach0_Chained_Import_Addend, addend) == 4)
	#assert(size_of(Mach0_Chained_Import_Addend) == 8)
	#assert(offset_of(Mach0_Chained_Import_Addend64, addend) == 8)
	#assert(size_of(Mach0_Chained_Import_Addend64) == 16)
	#assert(offset_of(Mach0_Chained_Import, weak_import) == 4)
	#assert(offset_of(Mach0_Chained_Import, name_offset) == 8)
	#assert(offset_of(Mach0_Chained_Import, name) == 16)
	#assert(offset_of(Mach0_Chained_Import, addend) == 24)
	#assert(size_of(Mach0_Chained_Import) == 32)
	#assert(offset_of(Mach0_Chained_Fixup, size) == 8)
	#assert(offset_of(Mach0_Chained_Fixup, result) == 16)
	#assert(offset_of(Mach0_Chained_Fixup, is_bind) == 24)
	#assert(offset_of(Mach0_Chained_Fixup, addend) == 32)
	#assert(offset_of(Mach0_Chained_Fixup, bind_ordinal) == 40)
	#assert(size_of(Mach0_Chained_Fixup) == 48)
	#assert(offset_of(Mach0_Chained_Fixups, starts_count) == 8)
	#assert(offset_of(Mach0_Chained_Fixups, imports_format) == 12)
	#assert(offset_of(Mach0_Chained_Fixups, imports) == 16)
	#assert(offset_of(Mach0_Chained_Fixups, symbols_base_paddr) == 72)
	#assert(offset_of(Mach0_Chained_Fixups, symbols) == 80)
	#assert(offset_of(Mach0_Chained_Fixups, symbols_size) == 88)
	#assert(offset_of(Mach0_Chained_Fixups, fixups) == 96)
	#assert(size_of(Mach0_Chained_Fixups) == 152)
	#assert(offset_of(Mach0_Patch, size) == 8)
	#assert(offset_of(Mach0_Patch, value) == 16)
	#assert(size_of(Mach0_Patch) == 24)
	#assert(offset_of(Mach0_Build_Tool, version) == 4)
	#assert(offset_of(Mach0_Build_Tool, has_version) == 8)
	#assert(size_of(Mach0_Build_Tool) == 12)
	#assert(offset_of(Mach0_Export, flags) == 8)
	#assert(offset_of(Mach0_Export, offset) == 16)
	#assert(size_of(Mach0_Export) == 24)
	#assert(offset_of(Mach0_Load_Command(u32), cmd) == 8)
	#assert(offset_of(Mach0_Load_Command(u64), cmd) == 8)
	#assert(offset_of(Mach0_Load_Command(u32), cmdsize) == 12)
	#assert(offset_of(Mach0_Load_Command(u64), cmdsize) == 12)
	#assert(offset_of(Mach0_Load_Command(u32), is_valid) == 16)
	#assert(offset_of(Mach0_Load_Command(u64), is_valid) == 16)
	#assert(offset_of(Mach0_Load_Command(u32), has_data) == 17)
	#assert(offset_of(Mach0_Load_Command(u64), has_data) == 17)
	#assert(offset_of(Mach0_Load_Command(u32), data) == 24)
	#assert(offset_of(Mach0_Load_Command(u64), data) == 24)
	#assert(offset_of(Mach0_Command_Build_Version, tools) == 16)
	#assert(offset_of(Mach0_Command_Dylib, name) == 16)
	#assert(offset_of(Mach0_Command_Dylib, is_use_command) == 24)
	#assert(offset_of(Mach0_Command_Dylib, use_flags) == 28)
	#assert(offset_of(Mach0_Command_String, name) == 16)
	#assert(offset_of(Mach0_Command_Segment(u32), sections) == 56)
	#assert(offset_of(Mach0_Command_Segment(u64), sections) == 72)
	#assert(offset_of(Mach0_Command_Thread, flavor) == 8)
	#assert(offset_of(Mach0_Command_Thread, count) == 12)
	#assert(offset_of(Mach0_Command_Fvmlib, name) == 16)
	#assert(offset_of(Mach0_Command_Fvmfile, name) == 16)
	#assert(offset_of(Mach0_Command_Strings, strings) == 8)
	#assert(offset_of(Mach0_Command_Prebound_Dylib, name) == 24)
	#assert(offset_of(Mach0_Command_Sub, name) == 8)
	#assert(offset_of(Mach0_Command_Fileset_Entry, entry_id) == 32)
	#assert(size_of(Mach0_Load_Command(u32)) == 104)
	#assert(size_of(Mach0_Load_Command(u64)) == 104)
	#assert(offset_of(Mach0_Object(u32), hdr) == 24)
	#assert(offset_of(Mach0_Object(u64), hdr) == 24)
	#assert(offset_of(Mach0_Object(u32), segs) == 56)
	#assert(offset_of(Mach0_Object(u64), segs) == 56)
	#assert(offset_of(Mach0_Object(u32), intrp) == 64)
	#assert(offset_of(Mach0_Object(u64), intrp) == 64)
	#assert(offset_of(Mach0_Object(u32), nsegs) == 80)
	#assert(offset_of(Mach0_Object(u64), nsegs) == 80)
	#assert(offset_of(Mach0_Object(u32), chained_fixups) == 88)
	#assert(offset_of(Mach0_Object(u64), chained_fixups) == 88)
	#assert(offset_of(Mach0_Object(u32), sects) == 240)
	#assert(offset_of(Mach0_Object(u64), sects) == 240)
	#assert(offset_of(Mach0_Object(u32), nsects) == 248)
	#assert(offset_of(Mach0_Object(u64), nsects) == 248)
	#assert(offset_of(Mach0_Object(u32), symtab) == 256)
	#assert(offset_of(Mach0_Object(u64), symtab) == 256)
	#assert(offset_of(Mach0_Object(u32), symstr) == 264)
	#assert(offset_of(Mach0_Object(u64), symstr) == 264)
	#assert(offset_of(Mach0_Object(u32), func_start) == 272)
	#assert(offset_of(Mach0_Object(u64), func_start) == 272)
	#assert(offset_of(Mach0_Object(u32), symstrlen) == 280)
	#assert(offset_of(Mach0_Object(u64), symstrlen) == 280)
	#assert(offset_of(Mach0_Object(u32), nsymtab) == 284)
	#assert(offset_of(Mach0_Object(u64), nsymtab) == 284)
	#assert(offset_of(Mach0_Object(u32), indirectsyms) == 288)
	#assert(offset_of(Mach0_Object(u64), indirectsyms) == 288)
	#assert(offset_of(Mach0_Object(u32), nindirectsyms) == 296)
	#assert(offset_of(Mach0_Object(u64), nindirectsyms) == 296)
	#assert(offset_of(Mach0_Object(u32), imports_by_ord) == 304)
	#assert(offset_of(Mach0_Object(u64), imports_by_ord) == 304)
	#assert(offset_of(Mach0_Object(u32), imports_by_name) == 360)
	#assert(offset_of(Mach0_Object(u64), imports_by_name) == 360)
	#assert(offset_of(Mach0_Object(u32), dysymtab) == 368)
	#assert(offset_of(Mach0_Object(u64), dysymtab) == 368)
	#assert(offset_of(Mach0_Object(u32), main_cmd) == 448)
	#assert(offset_of(Mach0_Object(u64), main_cmd) == 448)
	#assert(offset_of(Mach0_Object(u32), dyld_info) == 456)
	#assert(offset_of(Mach0_Object(u64), dyld_info) == 456)
	#assert(offset_of(Mach0_Object(u32), toc) == 464)
	#assert(offset_of(Mach0_Object(u64), toc) == 464)
	#assert(offset_of(Mach0_Object(u32), ntoc) == 472)
	#assert(offset_of(Mach0_Object(u64), ntoc) == 472)
	#assert(offset_of(Mach0_Object(u32), modtab) == 480)
	#assert(offset_of(Mach0_Object(u64), modtab) == 480)
	#assert(offset_of(Mach0_Object(u32), nmodtab) == 488)
	#assert(offset_of(Mach0_Object(u64), nmodtab) == 488)
	#assert(offset_of(Mach0_Object(u32), thread) == 492)
	#assert(offset_of(Mach0_Object(u64), thread) == 492)
	#assert(offset_of(Mach0_Object(u32), signature) == 504)
	#assert(offset_of(Mach0_Object(u64), signature) == 504)
	#assert(offset_of(Mach0_Object(u32), thread_state) == 512)
	#assert(offset_of(Mach0_Object(u64), thread_state) == 512)
	#assert(offset_of(Mach0_Object(u32), libs) == 824)
	#assert(offset_of(Mach0_Object(u64), libs) == 824)
	#assert(offset_of(Mach0_Object(u32), nlibs) == 832)
	#assert(offset_of(Mach0_Object(u64), nlibs) == 832)
	#assert(offset_of(Mach0_Object(u32), size) == 840)
	#assert(offset_of(Mach0_Object(u64), size) == 840)
	#assert(offset_of(Mach0_Object(u32), baddr) == 848)
	#assert(offset_of(Mach0_Object(u64), baddr) == 848)
	#assert(offset_of(Mach0_Object(u32), entry) == 856)
	#assert(offset_of(Mach0_Object(u64), entry) == 856)
	#assert(offset_of(Mach0_Object(u32), big_endian) == 864)
	#assert(offset_of(Mach0_Object(u64), big_endian) == 864)
	#assert(offset_of(Mach0_Object(u32), file) == 872)
	#assert(offset_of(Mach0_Object(u64), file) == 872)
	#assert(offset_of(Mach0_Object(u32), platform) == 880)
	#assert(offset_of(Mach0_Object(u64), platform) == 880)
	#assert(offset_of(Mach0_Object(u32), kv) == 888)
	#assert(offset_of(Mach0_Object(u64), kv) == 888)
	#assert(offset_of(Mach0_Object(u32), has_pac_sections) == 896)
	#assert(offset_of(Mach0_Object(u64), has_pac_sections) == 896)
	#assert(offset_of(Mach0_Object(u32), is_encrypted) == 897)
	#assert(offset_of(Mach0_Object(u64), is_encrypted) == 897)
	#assert(offset_of(Mach0_Object(u32), has_blocks_ext) == 898)
	#assert(offset_of(Mach0_Object(u64), has_blocks_ext) == 898)
	#assert(offset_of(Mach0_Object(u32), dbg_info) == 900)
	#assert(offset_of(Mach0_Object(u64), dbg_info) == 900)
	#assert(offset_of(Mach0_Object(u32), lang) == 904)
	#assert(offset_of(Mach0_Object(u64), lang) == 904)
	#assert(offset_of(Mach0_Object(u32), uuidn) == 912)
	#assert(offset_of(Mach0_Object(u64), uuidn) == 912)
	#assert(offset_of(Mach0_Object(u32), func_size) == 916)
	#assert(offset_of(Mach0_Object(u64), func_size) == 916)
	#assert(offset_of(Mach0_Object(u32), user) == 920)
	#assert(offset_of(Mach0_Object(u64), user) == 920)
	#assert(offset_of(Mach0_Object(u32), va2pa) == 928)
	#assert(offset_of(Mach0_Object(u64), va2pa) == 928)
	#assert(offset_of(Mach0_Object(u32), symbols) == 936)
	#assert(offset_of(Mach0_Object(u64), symbols) == 936)
	#assert(offset_of(Mach0_Object(u32), main_addr) == 944)
	#assert(offset_of(Mach0_Object(u64), main_addr) == 944)
	#assert(offset_of(Mach0_Object(u32), load_commands) == 952)
	#assert(offset_of(Mach0_Object(u64), load_commands) == 952)
	#assert(offset_of(Mach0_Object(u32), exports) == 1008)
	#assert(offset_of(Mach0_Object(u64), exports) == 1008)
	#assert(offset_of(Mach0_Object(u32), exports_count) == 1064)
	#assert(offset_of(Mach0_Object(u64), exports_count) == 1064)
	#assert(offset_of(Mach0_Object(u32), entrypoint) == 1072)
	#assert(offset_of(Mach0_Object(u64), entrypoint) == 1072)
	#assert(offset_of(Mach0_Object(u32), has_entrypoint) == 1104)
	#assert(offset_of(Mach0_Object(u64), has_entrypoint) == 1104)
	#assert(offset_of(Mach0_Object(u32), main_fallback) == 1112)
	#assert(offset_of(Mach0_Object(u64), main_fallback) == 1112)
	#assert(offset_of(Mach0_Object(u32), sections_cache) == 1120)
	#assert(offset_of(Mach0_Object(u64), sections_cache) == 1120)
	#assert(offset_of(Mach0_Object(u32), relocs) == 1128)
	#assert(offset_of(Mach0_Object(u64), relocs) == 1128)
	#assert(offset_of(Mach0_Object(u32), reloc_targets_map_base) == 1136)
	#assert(offset_of(Mach0_Object(u64), reloc_targets_map_base) == 1136)
	#assert(offset_of(Mach0_Object(u32), patchable_relocs) == 1144)
	#assert(offset_of(Mach0_Object(u64), patchable_relocs) == 1144)
	#assert(offset_of(Mach0_Object(u32), patches) == 1152)
	#assert(offset_of(Mach0_Object(u64), patches) == 1152)
	#assert(offset_of(Mach0_Object(u32), has_patched_vfile) == 1208)
	#assert(offset_of(Mach0_Object(u64), has_patched_vfile) == 1208)
	#assert(offset_of(Mach0_Object(u32), code_signature) == 1216)
	#assert(offset_of(Mach0_Object(u64), code_signature) == 1216)
	#assert(offset_of(Mach0_Object(u32), hash) == 1376)
	#assert(offset_of(Mach0_Object(u64), hash) == 1376)
	#assert(size_of(Mach0_Object(u32)) == 1384)
	#assert(size_of(Mach0_Object(u64)) == 1384)
}
