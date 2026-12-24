// SPDX-FileCopyrightText: 2025-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import util "rz:util/odin"

// The records of ECOFF differ in the width of addresses, which have 32 bits for
// MIPS and 64 bits for Alpha, and in the order of the members, which depends on
// the version of the symbols. Their structures have the widest type for each
// member. A table with the members in the order of the file describes how to read
// a record and how to show it.

Ecoff_Kind :: enum u8 {
	// These have the width of an address. The value is a u64, or i64 if it is signed.
	Address,
	Signed_Address,
	// These have 32 bits.
	Signed,
	Mask,
	// Signed, but shown as unsigned 64 bits.
	Size,
	Section_Flags,
	// One element of an array. The first one has the name of the array.
	Element,
	// These have 16 bits.
	Half,
	Signed_Half,
	// Two numbers separated by a dot.
	Version,
	Optional_Magic,
	// Bit fields, stored as u32. They are not shown, but the next members are.
	Bits_32,
	Bits_16,
	// These are parts of the bit fields and not read.
	Boolean,
	Unsigned,
	Decimal,
	// The value is a power of two.
	Alignment,
	Language,
	Debug_Level,
	Symbol_Type,
	Storage_Class,
	// The first procedure of the file, not read.
	Procedure,
}

Ecoff_Member :: struct {
	name:   cstring,
	// Of the member in the structure.
	offset: u16,
	kind:   Ecoff_Kind,
	// Only for parts of bit fields.
	shift:  u8,
	bits:   u8,
}

// The old format has no symbolic header.
Ecoff_Format :: enum u8 {
	None,
	// The version of MIPS, with the magic number 0x7009.
	Mips,
	// The version of Alpha, with the magic number 0x1992.
	Alpha,
}

Ecoff_Header :: struct {
	magic:          u16,
	section_count:  u16,
	time_date:      i32,
	symbols_offset: i64,
	// The number of symbols in the old format, else the size of the symbolic header.
	symbol_count:   i32,
	optional_size:  u16,
	flags:          u16,
}

@(rodata)
ecoff_header_members := [?]Ecoff_Member {
	{"f_magic", u16(offset_of(Ecoff_Header, magic)), .Half, 0, 0},
	{"f_nscns", u16(offset_of(Ecoff_Header, section_count)), .Half, 0, 0},
	{"f_timdat", u16(offset_of(Ecoff_Header, time_date)), .Signed, 0, 0},
	{"f_symptr", u16(offset_of(Ecoff_Header, symbols_offset)), .Signed_Address, 0, 0},
	{"f_nsyms", u16(offset_of(Ecoff_Header, symbol_count)), .Signed, 0, 0},
	{"f_opthdr", u16(offset_of(Ecoff_Header, optional_size)), .Half, 0, 0},
	{"f_flags", u16(offset_of(Ecoff_Header, flags)), .Half, 0, 0},
}

Ecoff_Optional_Header :: struct {
	magic:              u16,
	version:            u16,
	// The next two and fpr_mask only for Alpha.
	build_revision:     u16,
	padding:            u16,
	text_size:          u64,
	data_size:          u64,
	uninitialized_size: u64,
	entry:              u64,
	text_start:         u64,
	data_start:         u64,
	bss_start:          u64,
	gpr_mask:           u32,
	fpr_mask:           u32,
	// Only for MIPS.
	cpr_masks:          [4]u32,
	gp_value:           u64,
}

@(rodata)
ecoff_optional_members_alpha := [?]Ecoff_Member {
	{"magic", u16(offset_of(Ecoff_Optional_Header, magic)), .Optional_Magic, 0, 0},
	{"vstamp", u16(offset_of(Ecoff_Optional_Header, version)), .Version, 0, 0},
	{"bldrev", u16(offset_of(Ecoff_Optional_Header, build_revision)), .Half, 0, 0},
	{"padding", u16(offset_of(Ecoff_Optional_Header, padding)), .Half, 0, 0},
	{"tsize", u16(offset_of(Ecoff_Optional_Header, text_size)), .Address, 0, 0},
	{"dsize", u16(offset_of(Ecoff_Optional_Header, data_size)), .Address, 0, 0},
	{"bsize", u16(offset_of(Ecoff_Optional_Header, uninitialized_size)), .Address, 0, 0},
	{"entry", u16(offset_of(Ecoff_Optional_Header, entry)), .Address, 0, 0},
	{"text_start", u16(offset_of(Ecoff_Optional_Header, text_start)), .Address, 0, 0},
	{"data_start", u16(offset_of(Ecoff_Optional_Header, data_start)), .Address, 0, 0},
	{"bss_start", u16(offset_of(Ecoff_Optional_Header, bss_start)), .Address, 0, 0},
	{"gpr_mask", u16(offset_of(Ecoff_Optional_Header, gpr_mask)), .Mask, 0, 0},
	{"fpr_mask", u16(offset_of(Ecoff_Optional_Header, fpr_mask)), .Mask, 0, 0},
	{"gp_value", u16(offset_of(Ecoff_Optional_Header, gp_value)), .Address, 0, 0},
}

@(rodata)
ecoff_optional_members_mips := [?]Ecoff_Member {
	{"magic", u16(offset_of(Ecoff_Optional_Header, magic)), .Optional_Magic, 0, 0},
	{"vstamp", u16(offset_of(Ecoff_Optional_Header, version)), .Version, 0, 0},
	{"tsize", u16(offset_of(Ecoff_Optional_Header, text_size)), .Address, 0, 0},
	{"dsize", u16(offset_of(Ecoff_Optional_Header, data_size)), .Address, 0, 0},
	{"bsize", u16(offset_of(Ecoff_Optional_Header, uninitialized_size)), .Address, 0, 0},
	{"entry", u16(offset_of(Ecoff_Optional_Header, entry)), .Address, 0, 0},
	{"text_start", u16(offset_of(Ecoff_Optional_Header, text_start)), .Address, 0, 0},
	{"data_start", u16(offset_of(Ecoff_Optional_Header, data_start)), .Address, 0, 0},
	{"bss_start", u16(offset_of(Ecoff_Optional_Header, bss_start)), .Address, 0, 0},
	{"gpr_mask", u16(offset_of(Ecoff_Optional_Header, gpr_mask)), .Mask, 0, 0},
	{"cpr_mask", u16(offset_of(Ecoff_Optional_Header, cpr_masks)), .Element, 0, 0},
	{nil, u16(offset_of(Ecoff_Optional_Header, cpr_masks)) + 4, .Element, 0, 0},
	{nil, u16(offset_of(Ecoff_Optional_Header, cpr_masks)) + 8, .Element, 0, 0},
	{nil, u16(offset_of(Ecoff_Optional_Header, cpr_masks)) + 12, .Element, 0, 0},
	{"gp_value", u16(offset_of(Ecoff_Optional_Header, gp_value)), .Address, 0, 0},
}

Ecoff_Section :: struct {
	// Owned, never nil.
	name:          cstring,
	paddr:         u64,
	vaddr:         u64,
	size:          u64,
	data_offset:   u64,
	relocs_offset: u64,
	lines_offset:  u64,
	reloc_count:   u16,
	line_count:    u16,
	flags:         u32,
}

// Without the name.
@(rodata)
ecoff_section_members := [?]Ecoff_Member {
	{"s_paddr", u16(offset_of(Ecoff_Section, paddr)), .Address, 0, 0},
	{"s_vaddr", u16(offset_of(Ecoff_Section, vaddr)), .Address, 0, 0},
	{"s_size", u16(offset_of(Ecoff_Section, size)), .Address, 0, 0},
	{"s_scnptr", u16(offset_of(Ecoff_Section, data_offset)), .Address, 0, 0},
	{"s_relptr", u16(offset_of(Ecoff_Section, relocs_offset)), .Address, 0, 0},
	{"s_lnnoptr", u16(offset_of(Ecoff_Section, lines_offset)), .Address, 0, 0},
	{"s_nreloc", u16(offset_of(Ecoff_Section, reloc_count)), .Half, 0, 0},
	{"s_nlnno", u16(offset_of(Ecoff_Section, line_count)), .Half, 0, 0},
	{"s_flags", u16(offset_of(Ecoff_Section, flags)), .Section_Flags, 0, 0},
}

// The tables with the symbols. All sizes are numbers of elements, except those of
// the strings.
Ecoff_Symbolic_Header :: struct {
	magic:                 u16,
	version:               u16,
	line_count:            i32,
	dense_count:           i32,
	procedure_count:       i32,
	symbol_count:          i32,
	optimization_count:    i32,
	auxiliary_count:       i32,
	strings_size:          i32,
	external_strings_size: i32,
	file_count:            i32,
	relative_file_count:   i32,
	external_count:        i32,
	lines_size:            i64,
	lines:                 u64,
	dense_numbers:         u64,
	procedures:            u64,
	symbols:               u64,
	optimizations:         u64,
	auxiliaries:           u64,
	strings:               u64,
	external_strings:      u64,
	files:                 u64,
	relative_files:        u64,
	externals:             u64,
}

// Of both versions.
@(rodata)
ecoff_symbolic_members := [?]Ecoff_Member {
	{"magic", u16(offset_of(Ecoff_Symbolic_Header, magic)), .Half, 0, 0},
	{"vstamp", u16(offset_of(Ecoff_Symbolic_Header, version)), .Version, 0, 0},
}

// Without those in ecoff_symbolic_members, like the next one.
@(rodata)
ecoff_symbolic_members_alpha := [?]Ecoff_Member {
	{"iline_max", u16(offset_of(Ecoff_Symbolic_Header, line_count)), .Signed, 0, 0},
	{"idn_max", u16(offset_of(Ecoff_Symbolic_Header, dense_count)), .Signed, 0, 0},
	{"ipd_max", u16(offset_of(Ecoff_Symbolic_Header, procedure_count)), .Signed, 0, 0},
	{"isym_max", u16(offset_of(Ecoff_Symbolic_Header, symbol_count)), .Signed, 0, 0},
	{"iopt_max", u16(offset_of(Ecoff_Symbolic_Header, optimization_count)), .Signed, 0, 0},
	{"iaux_max", u16(offset_of(Ecoff_Symbolic_Header, auxiliary_count)), .Signed, 0, 0},
	{"iss_max", u16(offset_of(Ecoff_Symbolic_Header, strings_size)), .Size, 0, 0},
	{"iss_ext_max", u16(offset_of(Ecoff_Symbolic_Header, external_strings_size)), .Size, 0, 0},
	{"ifd_max", u16(offset_of(Ecoff_Symbolic_Header, file_count)), .Signed, 0, 0},
	{"crfd", u16(offset_of(Ecoff_Symbolic_Header, relative_file_count)), .Signed, 0, 0},
	{"iext_max", u16(offset_of(Ecoff_Symbolic_Header, external_count)), .Signed, 0, 0},
	{"cb_line", u16(offset_of(Ecoff_Symbolic_Header, lines_size)), .Signed_Address, 0, 0},
	{"cb_line_offset", u16(offset_of(Ecoff_Symbolic_Header, lines)), .Address, 0, 0},
	{"cb_dn_offset", u16(offset_of(Ecoff_Symbolic_Header, dense_numbers)), .Address, 0, 0},
	{"cb_pd_offset", u16(offset_of(Ecoff_Symbolic_Header, procedures)), .Address, 0, 0},
	{"cb_sym_offset", u16(offset_of(Ecoff_Symbolic_Header, symbols)), .Address, 0, 0},
	{"cb_opt_offset", u16(offset_of(Ecoff_Symbolic_Header, optimizations)), .Address, 0, 0},
	{"cb_aux_offset", u16(offset_of(Ecoff_Symbolic_Header, auxiliaries)), .Address, 0, 0},
	{"cb_ss_offset", u16(offset_of(Ecoff_Symbolic_Header, strings)), .Address, 0, 0},
	{"cb_ss_ext_offset", u16(offset_of(Ecoff_Symbolic_Header, external_strings)), .Address, 0, 0},
	{"cb_fd_offset", u16(offset_of(Ecoff_Symbolic_Header, files)), .Address, 0, 0},
	{"cb_rfd_offset", u16(offset_of(Ecoff_Symbolic_Header, relative_files)), .Address, 0, 0},
	{"cb_ext_offset", u16(offset_of(Ecoff_Symbolic_Header, externals)), .Address, 0, 0},
}

@(rodata)
ecoff_symbolic_members_mips := [?]Ecoff_Member {
	{"iline_max", u16(offset_of(Ecoff_Symbolic_Header, line_count)), .Signed, 0, 0},
	{"cb_line", u16(offset_of(Ecoff_Symbolic_Header, lines_size)), .Signed_Address, 0, 0},
	{"cb_line_offset", u16(offset_of(Ecoff_Symbolic_Header, lines)), .Address, 0, 0},
	{"idn_max", u16(offset_of(Ecoff_Symbolic_Header, dense_count)), .Signed, 0, 0},
	{"cb_dn_offset", u16(offset_of(Ecoff_Symbolic_Header, dense_numbers)), .Address, 0, 0},
	{"ipd_max", u16(offset_of(Ecoff_Symbolic_Header, procedure_count)), .Signed, 0, 0},
	{"cb_pd_offset", u16(offset_of(Ecoff_Symbolic_Header, procedures)), .Address, 0, 0},
	{"isym_max", u16(offset_of(Ecoff_Symbolic_Header, symbol_count)), .Signed, 0, 0},
	{"cb_sym_offset", u16(offset_of(Ecoff_Symbolic_Header, symbols)), .Address, 0, 0},
	{"iopt_max", u16(offset_of(Ecoff_Symbolic_Header, optimization_count)), .Signed, 0, 0},
	{"cb_opt_offset", u16(offset_of(Ecoff_Symbolic_Header, optimizations)), .Address, 0, 0},
	{"iaux_max", u16(offset_of(Ecoff_Symbolic_Header, auxiliary_count)), .Signed, 0, 0},
	{"cb_aux_offset", u16(offset_of(Ecoff_Symbolic_Header, auxiliaries)), .Address, 0, 0},
	{"iss_max", u16(offset_of(Ecoff_Symbolic_Header, strings_size)), .Size, 0, 0},
	{"cb_ss_offset", u16(offset_of(Ecoff_Symbolic_Header, strings)), .Address, 0, 0},
	{"iss_ext_max", u16(offset_of(Ecoff_Symbolic_Header, external_strings_size)), .Size, 0, 0},
	{"cb_ss_ext_offset", u16(offset_of(Ecoff_Symbolic_Header, external_strings)), .Address, 0, 0},
	{"ifd_max", u16(offset_of(Ecoff_Symbolic_Header, file_count)), .Signed, 0, 0},
	{"cb_fd_offset", u16(offset_of(Ecoff_Symbolic_Header, files)), .Address, 0, 0},
	{"crfd", u16(offset_of(Ecoff_Symbolic_Header, relative_file_count)), .Signed, 0, 0},
	{"cb_rfd_offset", u16(offset_of(Ecoff_Symbolic_Header, relative_files)), .Address, 0, 0},
	{"iext_max", u16(offset_of(Ecoff_Symbolic_Header, external_count)), .Signed, 0, 0},
	{"cb_ext_offset", u16(offset_of(Ecoff_Symbolic_Header, externals)), .Address, 0, 0},
}

// Describes a source file. The bases are indices of the first element of the file
// in a table, or offsets for the strings.
Ecoff_File :: struct {
	address:            u64,
	lines:              i64,
	// Only for Alpha.
	lines_size:         i64,
	strings_size:       i64,
	// Of the name, or -1.
	name:               i32,
	strings_base:       i32,
	symbols_base:       i32,
	symbol_count:       i32,
	// Only for Alpha.
	line_base:          i32,
	line_count:         i32,
	optimizations_base: i32,
	optimization_count: i32,
	procedures_base:    i32,
	procedure_count:    i32,
	auxiliaries_base:   i32,
	auxiliary_count:    i32,
	// Of the relative files for Alpha, of the indirect symbols for MIPS.
	references_base:    i32,
	reference_count:    i32,
	bits:               u32,
	// The next two only for Alpha.
	version:            u16,
	reserved:           u32,
}

@(rodata)
ecoff_file_members_alpha := [?]Ecoff_Member {
	{"adr", u16(offset_of(Ecoff_File, address)), .Address, 0, 0},
	{"cb_line_offset", u16(offset_of(Ecoff_File, lines)), .Signed_Address, 0, 0},
	{"cb_line", u16(offset_of(Ecoff_File, lines_size)), .Signed_Address, 0, 0},
	{"cb_ss", u16(offset_of(Ecoff_File, strings_size)), .Signed_Address, 0, 0},
	{"rss", u16(offset_of(Ecoff_File, name)), .Signed, 0, 0},
	{"iss_base", u16(offset_of(Ecoff_File, strings_base)), .Signed, 0, 0},
	{"isym_base", u16(offset_of(Ecoff_File, symbols_base)), .Signed, 0, 0},
	{"csym", u16(offset_of(Ecoff_File, symbol_count)), .Signed, 0, 0},
	{"iline_base", u16(offset_of(Ecoff_File, line_base)), .Signed, 0, 0},
	{"cline", u16(offset_of(Ecoff_File, line_count)), .Signed, 0, 0},
	{"iopt_base", u16(offset_of(Ecoff_File, optimizations_base)), .Signed, 0, 0},
	{"copt", u16(offset_of(Ecoff_File, optimization_count)), .Signed, 0, 0},
	{"ipd_first", u16(offset_of(Ecoff_File, procedures_base)), .Signed, 0, 0},
	{"pde", u16(offset_of(Ecoff_File, procedures_base)), .Procedure, 0, 0},
	{"cpd", u16(offset_of(Ecoff_File, procedure_count)), .Signed, 0, 0},
	{"iaux_base", u16(offset_of(Ecoff_File, auxiliaries_base)), .Signed, 0, 0},
	{"caux", u16(offset_of(Ecoff_File, auxiliary_count)), .Signed, 0, 0},
	{"rfd_base", u16(offset_of(Ecoff_File, references_base)), .Signed, 0, 0},
	{"crfd", u16(offset_of(Ecoff_File, reference_count)), .Signed, 0, 0},
	{nil, u16(offset_of(Ecoff_File, bits)), .Bits_16, 0, 0},
	{"lang", u16(offset_of(Ecoff_File, bits)), .Language, 0, 5},
	{"f_merge", u16(offset_of(Ecoff_File, bits)), .Boolean, 5, 1},
	{"f_readin", u16(offset_of(Ecoff_File, bits)), .Boolean, 6, 1},
	{"f_bigendian", u16(offset_of(Ecoff_File, bits)), .Boolean, 7, 1},
	{"glevel", u16(offset_of(Ecoff_File, bits)), .Debug_Level, 8, 2},
	{"f_trim", u16(offset_of(Ecoff_File, bits)), .Boolean, 10, 1},
	{"reserved", u16(offset_of(Ecoff_File, bits)), .Unsigned, 11, 5},
	{"vstamp", u16(offset_of(Ecoff_File, version)), .Version, 0, 0},
	{"reserved2", u16(offset_of(Ecoff_File, reserved)), .Mask, 0, 0},
}

@(rodata)
ecoff_file_members_mips := [?]Ecoff_Member {
	{"adr", u16(offset_of(Ecoff_File, address)), .Address, 0, 0},
	{"rss", u16(offset_of(Ecoff_File, name)), .Signed, 0, 0},
	{"iss_base", u16(offset_of(Ecoff_File, strings_base)), .Signed, 0, 0},
	{"cb_ss", u16(offset_of(Ecoff_File, strings_size)), .Signed_Address, 0, 0},
	{"isym_base", u16(offset_of(Ecoff_File, symbols_base)), .Signed, 0, 0},
	{"csym", u16(offset_of(Ecoff_File, symbol_count)), .Signed, 0, 0},
	{"iopt_base", u16(offset_of(Ecoff_File, optimizations_base)), .Signed, 0, 0},
	{"copt", u16(offset_of(Ecoff_File, optimization_count)), .Signed, 0, 0},
	{"ipd_first", u16(offset_of(Ecoff_File, procedures_base)), .Signed, 0, 0},
	{"pde", u16(offset_of(Ecoff_File, procedures_base)), .Procedure, 0, 0},
	{"cpd", u16(offset_of(Ecoff_File, procedure_count)), .Signed, 0, 0},
	{"iaux_base", u16(offset_of(Ecoff_File, auxiliaries_base)), .Signed, 0, 0},
	{"caux", u16(offset_of(Ecoff_File, auxiliary_count)), .Signed, 0, 0},
	{"iind_base", u16(offset_of(Ecoff_File, references_base)), .Signed, 0, 0},
	{"cind", u16(offset_of(Ecoff_File, reference_count)), .Signed, 0, 0},
	{nil, u16(offset_of(Ecoff_File, bits)), .Bits_32, 0, 0},
	{"lang", u16(offset_of(Ecoff_File, bits)), .Language, 0, 5},
	{"f_merge", u16(offset_of(Ecoff_File, bits)), .Boolean, 5, 1},
	{"f_readin", u16(offset_of(Ecoff_File, bits)), .Boolean, 6, 1},
	{"f_bigendian", u16(offset_of(Ecoff_File, bits)), .Boolean, 7, 1},
	{"glevel", u16(offset_of(Ecoff_File, bits)), .Debug_Level, 8, 2},
	{"reserved", u16(offset_of(Ecoff_File, bits)), .Unsigned, 10, 22},
	{"cb_line_offset", u16(offset_of(Ecoff_File, lines)), .Signed_Address, 0, 0},
	{"cline", u16(offset_of(Ecoff_File, line_count)), .Signed, 0, 0},
}

Ecoff_Procedure :: struct {
	// All bits are set if it has no code.
	address:           u64,
	lines:             i64,
	// The index of its first symbol in those of the file.
	symbol:            i32,
	line:              i32,
	regmask:           u32,
	regoffset:         i32,
	optimization:      i32,
	fregmask:          u32,
	fregoffset:        i32,
	frame_offset:      i32,
	// The next three only for Alpha.
	first_source_line: i32,
	last_source_line:  i32,
	bits:              u32,
	frame_register:    i16,
	pc_register:       i16,
	// The next two only for MIPS.
	last_line:         i32,
	line_offset:       i32,
}

@(rodata)
ecoff_procedure_members_alpha := [?]Ecoff_Member {
	{"adr", u16(offset_of(Ecoff_Procedure, address)), .Address, 0, 0},
	{"cb_line_offset", u16(offset_of(Ecoff_Procedure, lines)), .Signed_Address, 0, 0},
	{"isym", u16(offset_of(Ecoff_Procedure, symbol)), .Signed, 0, 0},
	{"iline", u16(offset_of(Ecoff_Procedure, line)), .Signed, 0, 0},
	{"regmask", u16(offset_of(Ecoff_Procedure, regmask)), .Mask, 0, 0},
	{"regoffset", u16(offset_of(Ecoff_Procedure, regoffset)), .Signed, 0, 0},
	{"iopt", u16(offset_of(Ecoff_Procedure, optimization)), .Signed, 0, 0},
	{"fregmask", u16(offset_of(Ecoff_Procedure, fregmask)), .Mask, 0, 0},
	{"fregoffset", u16(offset_of(Ecoff_Procedure, fregoffset)), .Signed, 0, 0},
	{"frameoffset", u16(offset_of(Ecoff_Procedure, frame_offset)), .Signed, 0, 0},
	{"ln_low", u16(offset_of(Ecoff_Procedure, first_source_line)), .Signed, 0, 0},
	{"ln_high", u16(offset_of(Ecoff_Procedure, last_source_line)), .Signed, 0, 0},
	{nil, u16(offset_of(Ecoff_Procedure, bits)), .Bits_32, 0, 0},
	{"gp_prologue", u16(offset_of(Ecoff_Procedure, bits)), .Unsigned, 0, 8},
	{"gp_used", u16(offset_of(Ecoff_Procedure, bits)), .Boolean, 8, 1},
	{"reg_frame", u16(offset_of(Ecoff_Procedure, bits)), .Boolean, 9, 1},
	{"prof", u16(offset_of(Ecoff_Procedure, bits)), .Boolean, 10, 1},
	{"reserved", u16(offset_of(Ecoff_Procedure, bits)), .Unsigned, 11, 13},
	{"localoff", u16(offset_of(Ecoff_Procedure, bits)), .Unsigned, 24, 8},
	{"framereg", u16(offset_of(Ecoff_Procedure, frame_register)), .Signed_Half, 0, 0},
	{"pcreg", u16(offset_of(Ecoff_Procedure, pc_register)), .Signed_Half, 0, 0},
}

@(rodata)
ecoff_procedure_members_mips := [?]Ecoff_Member {
	{"adr", u16(offset_of(Ecoff_Procedure, address)), .Address, 0, 0},
	{"isym", u16(offset_of(Ecoff_Procedure, symbol)), .Signed, 0, 0},
	{"cb_line_offset", u16(offset_of(Ecoff_Procedure, lines)), .Signed_Address, 0, 0},
	{"regmask", u16(offset_of(Ecoff_Procedure, regmask)), .Mask, 0, 0},
	{"regoffset", u16(offset_of(Ecoff_Procedure, regoffset)), .Signed, 0, 0},
	{"iopt", u16(offset_of(Ecoff_Procedure, optimization)), .Signed, 0, 0},
	{"fregmask", u16(offset_of(Ecoff_Procedure, fregmask)), .Mask, 0, 0},
	{"fregoffset", u16(offset_of(Ecoff_Procedure, fregoffset)), .Signed, 0, 0},
	{"frameoffset", u16(offset_of(Ecoff_Procedure, frame_offset)), .Signed, 0, 0},
	{"framereg", u16(offset_of(Ecoff_Procedure, frame_register)), .Signed_Half, 0, 0},
	{"pcreg", u16(offset_of(Ecoff_Procedure, pc_register)), .Signed_Half, 0, 0},
	{"sline", u16(offset_of(Ecoff_Procedure, line)), .Signed, 0, 0},
	{"eline", u16(offset_of(Ecoff_Procedure, last_line)), .Signed, 0, 0},
	{"oline", u16(offset_of(Ecoff_Procedure, line_offset)), .Signed, 0, 0},
}

Ecoff_Symbol :: struct {
	// Owned, can be nil.
	name:          cstring,
	// An address, size, offset or index, which depends on the type and the class.
	value:         u64,
	// The offset in the strings of the file, or -1.
	name_offset:   i32,
	bits:          u32,
	// The next two only for external symbols.
	external_bits: u32,
	// The index of the file, or -1.
	file:          i32,
}

@(private = "file")
SYMBOL_TYPE_BITS :: 6
@(private = "file")
SYMBOL_CLASS_BITS :: 5

ecoff_symbol_type :: #force_inline proc "contextless" (symbol: ^Ecoff_Symbol) -> u32 {
	return symbol.bits & (1 << SYMBOL_TYPE_BITS - 1)
}

ecoff_symbol_class :: #force_inline proc "contextless" (symbol: ^Ecoff_Symbol) -> u32 {
	return symbol.bits >> SYMBOL_TYPE_BITS & (1 << SYMBOL_CLASS_BITS - 1)
}

@(rodata)
ecoff_symbol_members := [?]Ecoff_Member {
	{"value", u16(offset_of(Ecoff_Symbol, value)), .Address, 0, 0},
	{"iss", u16(offset_of(Ecoff_Symbol, name_offset)), .Signed, 0, 0},
	{nil, u16(offset_of(Ecoff_Symbol, bits)), .Bits_32, 0, 0},
	{"st", u16(offset_of(Ecoff_Symbol, bits)), .Symbol_Type, 0, SYMBOL_TYPE_BITS},
	{"sc", u16(offset_of(Ecoff_Symbol, bits)), .Storage_Class, SYMBOL_TYPE_BITS, SYMBOL_CLASS_BITS},
	{"reserved", u16(offset_of(Ecoff_Symbol, bits)), .Unsigned, 11, 1},
	{"index", u16(offset_of(Ecoff_Symbol, bits)), .Decimal, 12, 20},
}

// These are after the members of all symbols.
@(rodata)
ecoff_external_members := [?]Ecoff_Member {
	{nil, u16(offset_of(Ecoff_Symbol, external_bits)), .Bits_32, 0, 0},
	{"jmptbl", u16(offset_of(Ecoff_Symbol, external_bits)), .Boolean, 0, 1},
	{"cobol_main", u16(offset_of(Ecoff_Symbol, external_bits)), .Boolean, 1, 1},
	{"weakext", u16(offset_of(Ecoff_Symbol, external_bits)), .Boolean, 2, 1},
	{"alignment", u16(offset_of(Ecoff_Symbol, external_bits)), .Alignment, 3, 4},
	{"xport", u16(offset_of(Ecoff_Symbol, external_bits)), .Boolean, 7, 1},
	{"multiext", u16(offset_of(Ecoff_Symbol, external_bits)), .Boolean, 8, 1},
	{"reserved", u16(offset_of(Ecoff_Symbol, external_bits)), .Unsigned, 9, 23},
	{"ifd", u16(offset_of(Ecoff_Symbol, file)), .Signed, 0, 0},
}

// The position in the file.
Ecoff_Reader :: struct {
	buffer:     ^util.Buffer,
	offset:     u64,
	is_64:      bool,
	big_endian: bool,
}

@(private = "file")
size_in_file :: #force_inline proc "contextless" (kind: Ecoff_Kind, is_64: bool) -> int {
	switch kind {
	case .Address, .Signed_Address:
		return 8 if is_64 else 4
	case .Signed, .Mask, .Size, .Section_Flags, .Element, .Bits_32:
		return 4
	case .Half, .Signed_Half, .Version, .Optional_Magic, .Bits_16:
		return 2
	case .Boolean, .Unsigned, .Decimal, .Alignment, .Language, .Debug_Level, .Symbol_Type, .Storage_Class, .Procedure:
	}
	return 0
}

@(private = "file")
load :: #force_inline proc "contextless" (bytes: [^]u8, size: int, big_endian: bool) -> u64 {
	value :: #force_inline proc "contextless" (bytes: [^]u8, big_endian: bool, $T: typeid) -> T {
		return pe_byte_order(intrinsics.unaligned_load((^T)(bytes)), big_endian)
	}
	switch size {
	case 8:
		return value(bytes, big_endian, u64)
	case 4:
		return u64(value(bytes, big_endian, u32))
	}
	return u64(value(bytes, big_endian, u16))
}

@(private = "file")
store :: #force_inline proc "contextless" (destination: rawptr, kind: Ecoff_Kind, value: u64, size: int) {
	switch kind {
	case .Address:
		(^u64)(destination)^ = value
	case .Signed_Address:
		(^i64)(destination)^ = i64(value) if size == 8 else i64(i32(value))
	case .Signed, .Mask, .Size, .Section_Flags, .Element, .Bits_32, .Bits_16:
		(^u32)(destination)^ = u32(value)
	case .Half, .Signed_Half, .Version, .Optional_Magic:
		(^u16)(destination)^ = u16(value)
	case .Boolean, .Unsigned, .Decimal, .Alignment, .Language, .Debug_Level, .Symbol_Type, .Storage_Class, .Procedure:
	}
}

// Reads the members and moves on to the next record. Fails if one of them is not
// in the file.
ecoff_read :: proc "contextless" (reader: ^Ecoff_Reader, record: rawptr, members: []Ecoff_Member) -> bool {
	MAX_SIZE :: 160
	size := 0
	for &member in members {
		size += size_in_file(member.kind, reader.is_64)
	}
	data: [MAX_SIZE]u8 = ---
	bytes := raw_data(data[:])
	is_complete :=
		buffer_reads_records(reader.buffer) &&
		util.rz_buf_read_at(reader.buffer, reader.offset, bytes, u64(size)) == i64(size)
	position := 0
	for &member in members {
		width := size_in_file(member.kind, reader.is_64)
		if width == 0 {
			continue
		}
		at := bytes[position:]
		// The buffer can return less than the requested size although there is more.
		if !is_complete &&
		   util.rz_buf_read_at(reader.buffer, reader.offset + u64(position), at, u64(width)) != i64(width) {
			return false
		}
		destination := rawptr(uintptr(record) + uintptr(member.offset))
		store(destination, member.kind, load(at, width, reader.big_endian), width)
		position += width
	}
	reader.offset += u64(size)
	return true
}
