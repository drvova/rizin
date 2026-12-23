// SPDX-FileCopyrightText: 2021-2022 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2016 jfrankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_sign, exported through the C ABI declared in
// librz/include/rz_flirt.h. See doc/odin.md for the porting rules.
//
// This file has the types which the files of the package share. Those of
// rz_flirt.h are checked on the C side by test_flirt_layout.
package rz_sign

import "core:c"
import flag "rz:flag/odin"
import util "rz:util/odin"

FLIRT_NAME_MAX :: 1024
FLIRT_LIBRARY_NAME_MAX :: 0xff
// Number of bytes at the start of a function which are in the pattern. The
// checksum starts behind them.
FLIRT_MAX_PRELUDE_SIZE :: 32

// Matches the signatures of every architecture. All smaller numbers are the
// known architectures of enum rz_flirt_sig_arch_t.
FLIRT_ARCH_ANY :: 76

// Mirrors RzFlirtTailByte.
Flirt_Tail_Byte :: struct {
	// Relative to the end of the bytes which the checksum covers.
	offset: u16,
	value:  u8,
}

#assert(size_of(Flirt_Tail_Byte) == 4)

// Mirrors RzFlirtFunction.
Flirt_Function :: struct {
	name:            [FLIRT_NAME_MAX]u8,
	// Relative to the start of the module.
	offset:          u32,
	// Only used for referenced functions.
	negative_offset: c.bool,
	is_local:        c.bool,
	is_collision:    c.bool,
}

#assert(offset_of(Flirt_Function, offset) == FLIRT_NAME_MAX)
#assert(offset_of(Flirt_Function, is_collision) == FLIRT_NAME_MAX + 6)
#assert(size_of(Flirt_Function) == FLIRT_NAME_MAX + 8)

// Mirrors RzFlirtModule.
Flirt_Module :: struct {
	crc_length:           u32,
	crc16:                u32,
	// Size of the whole module.
	length:               u32,
	// Lists of ^Flirt_Function, ^Flirt_Tail_Byte and ^Flirt_Function. Each can
	// be nil.
	public_functions:     ^util.List,
	tail_bytes:           ^util.List,
	referenced_functions: ^util.List,
}

#assert(offset_of(Flirt_Module, length) == 8)
#assert(offset_of(Flirt_Module, public_functions) == (16 when size_of(rawptr) == 8 else 12))
#assert(size_of(Flirt_Module) == offset_of(Flirt_Module, public_functions) + 3 * size_of(rawptr))

// Mirrors RzFlirtNode. The path from the root to a node has the pattern of the
// modules of this node.
Flirt_Node :: struct {
	// Lists of ^Flirt_Node and ^Flirt_Module. Each can be nil.
	child_list:    ^util.List,
	module_list:   ^util.List,
	// Number of the pattern bytes.
	length:        u32,
	// Bit length - 1 - i is set if byte i of the pattern matches everything.
	variant_mask:  u64,
	pattern_bytes: [^]u8,
	// 0xff for each byte that has to match, 0 for the variant ones.
	pattern_mask:  [^]u8,
}

#assert(offset_of(Flirt_Node, length) == 2 * size_of(rawptr))
#assert(offset_of(Flirt_Node, pattern_bytes) == offset_of(Flirt_Node, variant_mask) + 8)
when size_of(rawptr) == 8 {
	#assert(size_of(Flirt_Node) == 48)
}

// Mirrors enum rz_flirt_node_optimization_t, which is passed as u32.
Flirt_Optimization :: enum u32 {
	None,
	// Merge common prefixes.
	Normal,
	// Also drop the tail bytes.
	Max,
}

// Mirrors RzFlirtFileType.
Flirt_File_Type :: enum c.int {
	Unknown,
	Sig,
	Pat,
}

// Mirrors RzFlirtSigInfo.
Flirt_Sig_Info :: struct {
	version:      u8,
	architecture: u8,
	n_modules:    u32,
	// Owned by the info, release it with free().
	name:         cstring,
}

#assert(offset_of(Flirt_Sig_Info, n_modules) == 4)
#assert(offset_of(Flirt_Sig_Info, name) == 8)

// Mirrors RzFlirtPatInfo.
Flirt_Pat_Info :: struct {
	n_modules: u32,
}

// Mirrors RzFlirtInfo.
Flirt_Info :: struct {
	type: Flirt_File_Type,
	u:    struct #raw_union {
		sig: Flirt_Sig_Info,
		pat: Flirt_Pat_Info,
	},
}

#assert(offset_of(Flirt_Info, u) == size_of(rawptr))
#assert(size_of(Flirt_Info) == size_of(rawptr) + 8 + size_of(rawptr))

// Mirrors RzFlirtCompressedOptions.
Flirt_Compressed_Options :: struct {
	// From 5 to 10.
	version: u8,
	arch:    u8,
	file:    u32,
	os:      u16,
	app:     u16,
	deflate: c.bool,
	libname: cstring,
}

#assert(offset_of(Flirt_Compressed_Options, file) == 4)
#assert(offset_of(Flirt_Compressed_Options, app) == 10)
#assert(offset_of(Flirt_Compressed_Options, deflate) == 12)
#assert(offset_of(Flirt_Compressed_Options, libname) == 16)

// Mirrors RzSigDBEntry.
Signature_Entry :: struct {
	bin_name:   cstring,
	arch_name:  cstring,
	arch_bits:  u32,
	// Both point into file_path.
	base_name:  cstring,
	short_path: cstring,
	file_path:  cstring,
	details:    cstring,
	n_modules:  u32,
}

#assert(offset_of(Signature_Entry, base_name) == 3 * size_of(rawptr))
#assert(offset_of(Signature_Entry, n_modules) == 7 * size_of(rawptr))
#assert(size_of(Signature_Entry) == 8 * size_of(rawptr))

// Mirrors RzSigDb.
Signature_Database :: struct {
	// The keys are ^Signature_Entry, the values have no meaning.
	entries: ^util.HtPU,
}

// RzAnalysis and RzAnalysisBlock of rz_arch, which is still in C. Only its
// functions look into them.
Analysis :: struct {}
Analysis_Block :: struct {}

// RZ_ANALYSIS_FCN_TYPE_SYM
ANALYSIS_FUNCTION_SYMBOL :: c.int(1 << 2)

// Mirrors RzAnalysisFunction in rz_analysis.h.
Analysis_Function :: struct {
	name:         cstring,
	bits:         c.int,
	type:         c.int,
	cc:           cstring,
	addr:         u64,
	labels:       ^util.HtUP,
	label_addrs:  ^util.HtSP,
	vars:         util.Pointer_Vector,
	ret_type:     rawptr,
	inst_vars:    ^util.HtUP,
	bp_off:       i64,
	stack:        i64,
	maxstack:     c.int,
	ninstr:       c.int,
	flags:        bit_field u8 {
		is_pure:       bool | 1,
		is_variadic:   bool | 1,
		has_changed:   bool | 1,
		has_debuginfo: bool | 1,
		bp_frame:      bool | 1,
		is_noreturn:   bool | 1,
	},
	argnum:       c.int,
	// Elements are ^Analysis_Block.
	bbs:          ^util.Pointer_Vector,
	meta:         struct {
		min, max:     u64,
		numrefs:      c.int,
		numcallrefs:  c.int,
	},
	imports:      ^util.List,
	analysis:     ^Analysis,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Analysis_Function, addr) == 24)
	#assert(offset_of(Analysis_Function, vars) == 48)
	#assert(offset_of(Analysis_Function, ninstr) == 140)
	#assert(offset_of(Analysis_Function, bbs) == 152)
	#assert(size_of(Analysis_Function) == 200)
}

// The start of RzIOBind in rz_io.h. Always use it through a pointer, because
// the rest of the fields is not here.
IO_Bind :: struct {
	init:           c.int,
	io:             rawptr,
	fd_get_current: rawptr,
	desc_use:       rawptr,
	desc_get:       rawptr,
	desc_size:      rawptr,
	open:           rawptr,
	open_at:        rawptr,
	close:          rawptr,
	read_at:        proc "c" (io: rawptr, address: u64, data: [^]u8, length: c.size_t) -> c.bool,
}

#assert(offset_of(IO_Bind, io) == size_of(rawptr))
#assert(offset_of(IO_Bind, read_at) == 9 * size_of(rawptr))

@(default_calling_convention = "c")
foreign {
	rz_analysis_get_io_bind :: proc(analysis: ^Analysis) -> ^IO_Bind ---
	rz_analysis_get_flag_bind :: proc(analysis: ^Analysis) -> ^flag.Flag_Bind ---
	// Returns the list of the analysis itself with ^Analysis_Function.
	rz_analysis_function_list :: proc(analysis: ^Analysis) -> ^util.List ---
	rz_analysis_function_list_size :: proc(analysis: ^Analysis) -> c.size_t ---
	rz_analysis_get_function_at :: proc(analysis: ^Analysis, address: u64) -> ^Analysis_Function ---
	rz_analysis_function_exists_with_name :: proc(analysis: ^Analysis, name: cstring) -> c.bool ---
	rz_analysis_function_rename :: proc(function: ^Analysis_Function, name: cstring) -> c.bool ---
	rz_analysis_function_delete :: proc(function: ^Analysis_Function) -> c.bool ---
	rz_analysis_function_add_block :: proc(function: ^Analysis_Function, block: ^Analysis_Block) ---
	rz_analysis_function_resize :: proc(function: ^Analysis_Function, size: c.int) -> c.int ---
	// Both recalculate the range of the function if it is not known.
	rz_analysis_function_linear_size :: proc(function: ^Analysis_Function) -> u64 ---
	rz_analysis_function_size_from_entry :: proc(function: ^Analysis_Function) -> u64 ---
	rz_analysis_trim_jmprefs :: proc(analysis: ^Analysis, function: ^Analysis_Function) ---
	// Returns size bytes, which the caller frees.
	rz_analysis_mask :: proc(analysis: ^Analysis, size: u32, data: [^]u8, address: u64) -> [^]u8 ---
}

@(export)
rz_sign_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

list_length :: #force_inline proc "contextless" (list: ^util.List) -> u32 {
	return list.length if list != nil else 0
}

list_first :: #force_inline proc "contextless" (list: ^util.List) -> ^util.List_Node {
	return list.head if list != nil else nil
}

is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

// Log a message without arguments. Its text must not have a '%'.
log_error :: #force_no_inline proc "contextless" (message, procedure: cstring, location := #caller_location) {
	util.rz_log(procedure, #file, u32(location.line), .Error, nil, message)
}
