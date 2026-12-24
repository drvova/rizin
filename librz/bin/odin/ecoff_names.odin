// SPDX-FileCopyrightText: 2025-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import io "rz:io/odin"
import util "rz:util/odin"

Ecoff_Flag :: struct {
	value:   u32,
	// The bits of the flags which have to be equal to the value.
	mask:    u32,
	name:    cstring,
	// The next two only for sections.
	perm:    u32,
	is_data: bool,
}

// Mirrors ECOFF_F_FLAGS_*.
@(rodata)
ecoff_file_flags := [?]Ecoff_Flag {
	{0x0001, 0x0001, "F_RELFLG", 0, false},
	{0x0002, 0x0002, "F_EXEC", 0, false},
	{0x0004, 0x0004, "F_LNNO", 0, false},
	{0x0008, 0x0008, "F_LSYMS", 0, false},
	{0x0010, 0x0010, "F_NO_SHARED", 0, false},
	{0x0020, 0x0020, "F_NO_CALL_SHARED", 0, false},
	{0x0040, 0x0040, "F_LOMAP", 0, false},
	{0x4000, 0x4000, "F_NO_REORG", 0, false},
	{0x8000, 0x8000, "F_NO_REMOVE", 0, false},
}

// Mirrors ECOFF_F_FLAGS_ALPHA_*, the flags which only Alpha has.
@(rodata)
ecoff_file_flags_alpha := [?]Ecoff_Flag {
	{0x1000, 0x3000, "NO_SHARED", 0, false},
	{0x2000, 0x3000, "SHARABLE", 0, false},
	{0x3000, 0x3000, "CALL_SHARED", 0, false},
}

@(private = "file")
EXTENDED_MASK :: 0x0ff00000

// Mirrors ECOFF_SECTION_TYPE_* and ECOFF_SECTION_EXT_TYPE_*.
@(rodata)
ecoff_section_flags := [?]Ecoff_Flag {
	{0x00000020, 0x00000020, "STYP_TEXT", io.PERM_RW, false},
	{0x00000040, 0x00000040, "STYP_DATA", io.PERM_RW, true},
	{0x00000080, 0x00000080, "STYP_BSS", io.PERM_RW, true},
	{0x00000100, 0x00000100, "STYP_RDATA", io.PERM_R, true},
	{0x00000200, 0x00000200, "STYP_SDATA", io.PERM_RW, true},
	{0x00000400, 0x00000400, "STYP_SBSS", io.PERM_RW, true},
	{0x00000800, 0x00000800, "STYP_UCODE", io.PERM_RX, false},
	{0x00001000, 0x00001000, "STYP_GOT1", io.PERM_R, false},
	{0x00002000, 0x00002000, "STYP_DYNAMIC1", io.PERM_R, false},
	{0x00004000, 0x00004000, "STYP_DYNSYM1", io.PERM_R, false},
	{0x00008000, 0x00008000, "STYP_REL_DYN1", io.PERM_R, false},
	{0x00010000, 0x00010000, "STYP_DYNSTR1", io.PERM_R, false},
	{0x00020000, 0x00020000, "STYP_HASH1", io.PERM_R, false},
	{0x00040000, 0x00040000, "STYP_DSOLIST1", io.PERM_R | io.PERM_SHAR, false},
	{0x00080000, 0x00080000, "STYP_MSYM1", io.PERM_R, false},
	{0x10000000, 0x10000000, "STYP_LIT4", io.PERM_R, false},
	{0x20000000, 0x20000000, "STYP_NRELOC_OVFL2", io.PERM_R, false},
	{0x40000000, 0x40000000, "STYP_LIB", io.PERM_RX | io.PERM_SHAR, false},
	{0x80000000, 0x80000000, "STYP_INIT", io.PERM_RX, false},
	{0x00100000, EXTENDED_MASK, "STYP_CONFLICT1", io.PERM_R, false},
	{0x00200000, EXTENDED_MASK, "STYP_RESOURCE", io.PERM_R, true},
	{0x01000000, EXTENDED_MASK, "STYP_FINI", io.PERM_RX, false},
	{0x02000000, EXTENDED_MASK, "STYP_COMMENT1", 0, false},
	{0x02100000, EXTENDED_MASK, "STYP_COMMENT2", 0, false},
	{0x02200000, EXTENDED_MASK, "STYP_RCONST", io.PERM_R, true},
	{0x02400000, EXTENDED_MASK, "STYP_XDATA", io.PERM_R, true},
	{0x02500000, EXTENDED_MASK, "STYP_TLSDATA", io.PERM_RW, true},
	{0x02600000, EXTENDED_MASK, "STYP_TLSBSS", io.PERM_RW, true},
	{0x02700000, EXTENDED_MASK, "STYP_TLSINIT", io.PERM_R, false},
	{0x02800000, EXTENDED_MASK, "STYP_PDATA", io.PERM_R, true},
	{0x04000000, EXTENDED_MASK, "STYP_LITA", io.PERM_R, false},
	{0x08000000, EXTENDED_MASK, "STYP_LIT8", io.PERM_R, false},
}

// The type of a section without flags, which has all permissions.
ECOFF_REGULAR_SECTION: cstring : "STYP_REG"

ecoff_has_flag :: #force_inline proc "contextless" (flags: u32, flag: ^Ecoff_Flag) -> bool {
	return flags & flag.mask == flag.value
}

// Returns a list of borrowed names.
ecoff_new_flag_names :: proc "contextless" (flags: u64) -> ^util.List {
	names := util.rz_list_new()
	if names == nil {
		return nil
	}
	if flags == 0 {
		regular := ECOFF_REGULAR_SECTION
		util.rz_list_append(names, rawptr(regular))
		return names
	}
	for &flag in ecoff_section_flags {
		if ecoff_has_flag(u32(flags), &flag) {
			util.rz_list_append(names, rawptr(flag.name))
		}
	}
	return names
}

// Mirrors ECOFF_LOCAL_SYM_SC_*. The number says where a symbol is.
Ecoff_Storage_Class :: enum u32 {
	Text       = 1,
	Data       = 2,
	Bss        = 3,
	Info       = 11,
	Sdata      = 13,
	Sbss       = 14,
	Rdata      = 15,
	Common     = 17,
	Scommon    = 18,
	Init       = 22,
	Xdata      = 24,
	Pdata      = 25,
	Fini       = 26,
	Rconst     = 27,
	Tls_Common = 29,
	Tls_Data   = 30,
	Tls_Bss    = 31,
}

Ecoff_Storage_Classes :: bit_set[Ecoff_Storage_Class;u32]

// Mirrors ECOFF_LOCAL_SYM_ST_PROC and ECOFF_LOCAL_SYM_ST_STATICPROC.
ECOFF_SYMBOL_PROCEDURE :: 6
ECOFF_SYMBOL_STATIC_PROCEDURE :: 14

Ecoff_Symbol_Kind :: struct {
	name:      cstring,
	// BIN_TYPE_*
	type:      cstring,
	// The value is an address or a size for these classes.
	addresses: Ecoff_Storage_Classes,
	sizes:     Ecoff_Storage_Classes,
}

@(private = "file")
IN_DATA :: Ecoff_Storage_Classes{.Sdata, .Data, .Sbss, .Bss, .Rdata, .Rconst}
@(private = "file")
IN_CODE :: Ecoff_Storage_Classes{.Text, .Init, .Fini}
@(private = "file")
IN_TLS :: Ecoff_Storage_Classes{.Tls_Data, .Tls_Bss}

// Mirrors ECOFF_LOCAL_SYM_ST_*. The name of unknown types is nil.
@(rodata)
ecoff_symbol_kinds := [64]Ecoff_Symbol_Kind {
	0 = {"Nil", BIN_TYPE_NOTYPE_STR, {}, {}},
	1 = {"Global Var", BIN_TYPE_STATIC_STR, IN_DATA, {.Common, .Scommon, .Tls_Common}},
	2 = {"Static Var", BIN_TYPE_STATIC_STR, IN_DATA, {}},
	3 = {"Procedure Arg", BIN_TYPE_FIELD_STR, IN_DATA, {}},
	4 = {"Local Var", BIN_TYPE_FIELD_STR, IN_DATA | IN_CODE | IN_TLS, {}},
	5 = {"Label", BIN_TYPE_NOTYPE_STR, IN_DATA | IN_CODE | IN_TLS | {.Xdata, .Pdata}, {}},
	ECOFF_SYMBOL_PROCEDURE = {"Global Procedure", BIN_TYPE_FUNC_STR, {.Text}, {}},
	7 = {"Block", BIN_TYPE_OBJECT_STR, {}, {.Info, .Common}},
	8 = {"End", BIN_TYPE_NOTYPE_STR, {}, {.Text}},
	9 = {"Member", BIN_TYPE_OBJECT_STR, {}, {}},
	10 = {"Typedef", BIN_TYPE_NOTYPE_STR, {}, {}},
	11 = {"Source File", BIN_TYPE_FILE_STR, {}, {}},
	12 = {"Register Relocation", BIN_TYPE_NOTYPE_STR, {}, {}},
	13 = {"Forwarding Address", BIN_TYPE_NOTYPE_STR, {}, {}},
	ECOFF_SYMBOL_STATIC_PROCEDURE = {"Static Procedure", BIN_TYPE_FUNC_STR, IN_CODE, {}},
	15 = {"Constant", BIN_TYPE_STATIC_STR, IN_DATA, {}},
	16 = {"Static Param", BIN_TYPE_FIELD_STR, {}, {}},
	17 = {"Base", BIN_TYPE_OBJECT_STR, {}, {}},
	18 = {"VirtBase", BIN_TYPE_IFACE_STR, {}, {}},
	19 = {"Tag", BIN_TYPE_OBJECT_STR, {}, {}},
	20 = {"Interlude", BIN_TYPE_NOTYPE_STR, {}, {}},
	// The next two are also used for modules and their views in Fortran 90.
	22 = {"Namespace", BIN_TYPE_OBJECT_STR, {}, {}},
	23 = {"Using", BIN_TYPE_NOTYPE_STR, {}, {}},
	24 = {"Alias", BIN_TYPE_NOTYPE_STR, {}, {}},
	26 = {"Struct", BIN_TYPE_OBJECT_STR, {}, {}},
	27 = {"Union", BIN_TYPE_OBJECT_STR, {}, {}},
	28 = {"Enum", BIN_TYPE_OBJECT_STR, {}, {}},
	34 = {"Indirect", BIN_TYPE_NOTYPE_STR, {}, {}},
	60 = {"String", BIN_TYPE_STATIC_STR, {}, {}},
	61 = {"Number", BIN_TYPE_NUM_STR, {}, {}},
	62 = {"Expr", BIN_TYPE_OBJECT_STR, {}, {}},
	63 = {"Type", BIN_TYPE_NOTYPE_STR, {}, {}},
}

@(rodata, private = "file")
storage_classes := [?]cstring {
	0  = "nil",
	1  = ".text",
	2  = ".data",
	3  = ".bss",
	4  = "register",
	5  = "abs",
	6  = "undefined",
	7  = "unallocated",
	9  = "tls undefined",
	11 = "debugger info",
	13 = ".sdata",
	14 = ".sbss",
	15 = ".rdata",
	16 = "var",
	17 = "common",
	18 = "small common",
	19 = "var register",
	// COBOL uses it for file descriptors.
	20 = "variant",
	21 = "small undefined",
	22 = ".init",
	23 = "report descriptor",
	24 = ".xdata",
	25 = ".pdata",
	26 = ".fini",
	27 = ".rconst",
	29 = "tls common",
	30 = "tls .data",
	31 = "tls .bss",
}

// Mirrors ECOFF_FDE_LANG_*.
@(rodata, private = "file")
languages := [?]cstring {
	"C",
	"Pascal",
	"Fortran",
	"Assembly",
	"Machine",
	"Nil",
	"Ada",
	"Pl1",
	"Cobol",
	"stdC",
	"Mips C++",
	"Dec C++",
	"C++",
	"Fortran 90",
	"Bliss",
	"PTAL",
	"C++v1",
	"C++v2",
}

// Mirrors ECOFF_FDE_GLEVEL_*.
@(rodata, private = "file")
debug_levels := [?]cstring{"-g2", "-g1", "-g0", "-g3"}

// Mirrors ECOFF_SYMBOL_OLD_SC_*.
@(rodata, private = "file")
old_classes := [?]cstring {
	0   = "C_NULL",
	1   = "C_AUTO",
	2   = "C_EXT",
	3   = "C_STAT",
	4   = "C_REG",
	5   = "C_EXTDEF",
	6   = "C_LABEL",
	7   = "C_ULABEL",
	8   = "C_MOS",
	9   = "C_ARG",
	10  = "C_STRTAG",
	11  = "C_MOU",
	12  = "C_UNTAG",
	13  = "C_TPDEF",
	14  = "C_USTATIC",
	15  = "C_ENTAG",
	16  = "C_MOE",
	17  = "C_REGPARM",
	18  = "C_FIELD",
	100 = "C_BLOCK",
	101 = "C_FCN",
	102 = "C_EOS",
	103 = "C_FILE",
	104 = "C_LINE",
	105 = "C_ALIAS",
	106 = "C_HIDDEN",
	255 = "C_EFCN",
}

@(private = "file")
name_of :: #force_inline proc "contextless" (names: []cstring, index: u32, unknown: cstring) -> cstring {
	if int(index) < len(names) && names[index] != nil {
		return names[index]
	}
	return unknown
}

ecoff_symbol_type_name :: proc "contextless" (type: u32) -> cstring {
	name := ecoff_symbol_kinds[type].name
	return name if name != nil else "Unknown"
}

ecoff_storage_class_name :: proc "contextless" (class: u32) -> cstring {
	return name_of(storage_classes[:], class, "Unknown")
}

ecoff_language_name :: proc "contextless" (language: u32) -> cstring {
	return name_of(languages[:], language, "unknown")
}

ecoff_debug_level_name :: proc "contextless" (level: u32) -> cstring {
	return name_of(debug_levels[:], level, "unknown")
}

ecoff_old_class_name :: proc "contextless" (class: u8) -> cstring {
	return name_of(old_classes[:], u32(class), "unknown")
}

// Mirrors ECOFF_AOUTHDR_*.
ecoff_optional_magic_name :: proc "contextless" (magic: u16) -> cstring {
	switch magic {
	case 0x0107:
		return "OMAGIC (0x0107)"
	case 0x0108:
		return "NMAGIC (0x0108)"
	case 0x0109:
		return "SMAGIC (0x0109)"
	case 0x010b:
		return "ZMAGIC (0x010b)"
	case 0x0123:
		return "LIBMAGIC (0x0123)"
	}
	return "unknown"
}
