// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Mirrors the types of rz_analysis.h and librz/arch/analysis_private.h. The plugins,
// which are still in C, rz_core and rz_debug access the members directly.
// test_arch_layout.c checks the C side.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import hash "rz:hash/odin"
import il "rz:il/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import syscall "rz:syscall/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Mirrors RzAnalysis.
Analysis :: struct {
	core:                     rawptr,
	ptr_alignment_I:          u8,
	// analysis.cpu
	cpu:                      cstring,
	// asm.os
	os:                       cstring,
	// asm.bits
	bits:                     c.int,
	// asm.lines.width
	lineswidth:               c.int,
	// cfg.bigendian
	big_endian:               c.int,
	// analysis.sleep, sleep some usecs before analyzing more (avoid 100% cpu usages)
	sleep:                    u64,
	// analysis.cpp.abi
	cpp_abi:                  Analysis_Cpp_Abi,
	// Size of last_disasm_reg in bytes
	last_disasm_reg_size:     c.int,
	plugin_data:              rawptr,
	// analysis.gp, global pointer. used for mips. but can be used by other arches too in the future
	gp:                       u64,
	// All basic blocks by address. They can overlap each other, but must never start at the same address.
	bb_tree:                  ^util.RB_Node,
	// Of ^Analysis_Function
	fcns:                     ^util.List,
	// Address => function
	ht_addr_fun:              ^util.HtUP,
	// Name => function
	ht_name_fun:              ^util.HtSP,
	reg:                      ^regs.Reg,
	last_disasm_reg:          [^]u8,
	syscall:                  ^syscall.Syscall,
	iob:                      io.Io_Bind,
	flb:                      flag.Flag_Bind,
	// Set only from core when an analysis plugin is called.
	binb:                     binary.Bin_Bind,
	coreb:                    util.Core_Bind,
	// asm.lines.maxref
	maxreflines:              c.int,
	// asm.pcalign
	pcalign:                  u32,
	// Esil configuration.
	esil_config:              Esil_Config,
	esil:                     ^Esil,
	// User-faced VM, NEVER use this for any analysis passes!
	il_vm:                    ^Analysis_IL_VM,
	cur:                      ^Analysis_Plugin,
	// analysis.from, analysis.to
	limit:                    util.Address_Interval,
	// Of ^Analysis_Plugin
	plugins:                  ^util.HtSP,
	sdb_noret:                ^util.Sdb,
	sdb_fmts:                 ^util.Sdb,
	ht_xrefs_from:            ^util.HtUP,
	ht_xrefs_to:              ^util.HtUP,
	// analysis.rnr
	recursive_noreturn:       c.bool,
	// Root
	sdb:                      ^util.Sdb,
	// Of util.Vector<Analysis_Addr_Hint_Record>
	// All hints that correspond to a single address
	addr_hints:               ^util.HtUP,
	// Of the records of arch hints, see hint.c
	arch_hints:               ^util.RB_Node,
	// Of the records of bits hints, see hint.c
	bits_hints:               ^util.RB_Node,
	hint_cbs:                 Hint_Callbacks,
	meta:                     util.Interval_Tree,
	meta_spaces:              util.Spaces,
	// Types management
	typedb:                   ^types.Type_DB,
	// Calling conventions
	sdb_cc:                   ^util.Sdb,
	sdb_classes:              ^util.Sdb,
	sdb_classes_attrs:        ^util.Sdb,
	cb:                       Analysis_Callbacks,
	opt:                      Analysis_Options,
	// Of ^Analysis_Refline
	reflines:                 ^util.Pointer_Vector,
	column_sort:              util.List_Compare,
	seggrn:                   c.int,
	ev:                       ^util.Event,
	// Of cstring
	// Global imports
	imports:                  ^util.List,
	visited:                  ^util.HtUP,
	constpool:                util.String_Const_Pool,
	// Of ^AnalysisLeAddrPair
	leaddrs:                  ^util.List,
	arch_target:              ^Platform_Target,
	platform_target:          ^Platform_Target_Index,
	// Global variables
	ht_global_var:            ^util.HtSP,
	// Cache gadget semantic information
	ht_gadget_semantics:      ^util.HtUP,
	// 3 separate caches 0=ROP, 1=JOP and 2=COP gadgets
	gadget_cache:             [3]^Gadget_Cache,
	// Global variables by address. must not overlap
	global_var_tree:          ^util.RB_Node,
	hash:                     ^hash.Hash,
	// Store all debug info parsed from DWARF, etc..
	debug_info:               ^Analysis_Debug_Info,
	// System path prefix, whether created in initialization or passed by rz_core.
	sdb_types_path:           cstring,
	// Last compare value for jump table.
	cmpval:                   u64,
	// Jump table x86 lea ip
	lea_jmptbl_ip:            u64,
	// Address of a `__gnu_thumb1_case_uqi_addr` function (specific to ARM / Thumb-1)
	gnu_thumb1_case_uqi_addr: u64,
	// Of cstring, ^util.HtUP
	// Addresses of virtual function calls
	ht_virtual_xrefs:         ^util.HtSP,
	// Interrupt handler for cancellation and timeouts
	intr:                     ^util.Interrupt,
}

// Mirrors RzAnalysisBlock.
Analysis_Block :: struct {
	// Private, node in the RBTree
	_rb:                   util.RB_Node,
	// Private, augmented value for RBTree
	_max_end:              u64,
	addr:                  u64,
	size:                  u64,
	jump:                  u64,
	fail:                  u64,
	traced:                c.bool,
	colorize:              u32,
	cond:                  ^Analysis_Cond,
	switch_op:             ^Analysis_Switch_Op,
	op_pos:                [^]u16,
	// Of i16
	sp_delta:              util.Vector,
	sp_entry:              Stack_Addr,
	op_bytes:              [^]u8,
	parent_reg_arena:      [^]u8,
	// Size of the op_pos array
	op_pos_size:           c.int,
	ninstr:                c.int,
	cmpval:                u64,
	cmpreg:                cstring,
	// Calculated with xxhash
	bbhash:                u32,
	// Size of parent_reg_arena in bytes
	parent_reg_arena_size: c.int,
	// Of ^Analysis_Function
	fcns:                  ^util.List,
	analysis:              ^Analysis,
	ref:                   c.int,
}

// Mirrors RzAnalysisMetaUserItem.
Analysis_Meta_User_Item :: struct {
	analysis: ^Analysis,
	type:     c.int,
	cb:       Sdb_Foreach,
	user:     rawptr,
	count:    c.int,
	fcn:      ^Analysis_Function,
	pj:       ^util.Pj,
}

// Mirrors RzGadgetCache.
Gadget_Cache :: struct {
	// Root node
	tree:              ^util.RB_Node,
	// Cached address range start
	from:              u64,
	// Cached address range end
	to:                u64,
	// gadget.len used during cache build
	max_instr:         c.size_t,
	// gadget.conditional used during cache build
	allow_conditional: c.bool,
	// The custom free function that frees a node of the tree
	free:              util.RB_Free,
}

// Mirrors RzAnalysisDataInfoType.
Analysis_Data_Info_Type :: enum c.uint {
	Null     = 0,
	Unknown  = 1,
	String   = 2,
	Pointer  = 3,
	Number   = 4,
	Invalid  = 5,
	Header   = 6,
	Sequence = 7,
	Pattern  = 8,
}

// Mirrors RzAnalysisInfoType.
Analysis_Info_Type :: enum c.uint {
	Min_Op_Size      = 0,
	Max_Op_Size      = 1,
	Text_Align       = 2,
	Data_Align       = 3,
	Can_Use_Pointers = 4,
	Enum_Size        = 5,
}

// Mirrors RzAnalysisFcnType, a set of flags.
FCN_TYPE_NULL :: 0
FCN_TYPE_FCN :: 1
FCN_TYPE_LOC :: 2
FCN_TYPE_SYM :: 4
FCN_TYPE_IMP :: 8
FCN_TYPE_INT :: 0x10
FCN_TYPE_ROOT :: 0x20
FCN_TYPE_ANY :: -1

// Mirrors RzAnalysisAttr.
Analysis_Attr :: struct {
	key:   cstring,
	value: c.long,
	next:  ^Analysis_Attr,
}

// Mirrors RzAnalysisFcnMeta.
Analysis_Fcn_Meta :: struct {
	// PRIVATE, min address, use rz_analysis_function_min_addr() to access
	_min:        u64,
	// PRIVATE, max address, use rz_analysis_function_max_addr() to access
	_max:        u64,
	// Number of cross references
	numrefs:     c.int,
	// Number of calls
	numcallrefs: c.int,
}

// Mirrors RzAnalysisFunction.
Analysis_Function :: struct {
	name:        cstring,
	// ((> bits 0) (set-bits bits))
	bits:        c.int,
	type:        c.int,
	// Calling convention, should come from Analysis.constpool
	cc:          cstring,
	addr:        u64,
	// Of u64, cstring
	labels:      ^util.HtUP,
	// Of cstring, ^u64
	label_addrs: ^util.HtSP,
	// Of ^Analysis_Var
	vars:        util.Pointer_Vector,
	ret_type:    ^types.Type,
	// Of i64, util.Pointer_Vector<^Analysis_Var>
	inst_vars:   ^util.HtUP,
	// Offset of bp inside owned stack frame
	bp_off:      i64,
	// Stack frame size
	stack:       i64,
	maxstack:    c.int,
	ninstr:      c.int,
	using _:     bit_field u8 {
		is_pure:       bool | 1,
		is_variadic:   bool | 1,
		has_changed:   bool | 1,
		// True if function has debug informations
		has_debuginfo: bool | 1,
		bp_frame:      bool | 1,
		// True if function does not return
		is_noreturn:   bool | 1,
	},
	// Number of arguments;
	argnum:      c.int,
	// Of ^Analysis_Block
	bbs:         ^util.Pointer_Vector,
	meta:        Analysis_Fcn_Meta,
	// Of cstring
	// Maybe bound to class?
	imports:     ^util.List,
	// This function is associated with this instance
	analysis:    ^Analysis,
}

// Mirrors RzAnalysisFuncArg.
Analysis_Func_Arg :: struct {
	name:        cstring,
	fmt:         cstring,
	cc_source:   cstring,
	orig_c_type: ^types.Type,
	c_type:      ^types.Type,
	size:        u64,
	// Function-call argument value or pointer to it
	src:         u64,
}

// Mirrors RzAnalysisMetaType.
Analysis_Meta_Type :: enum c.int {
	None      = 0,
	Any       = -1,
	Data      = 1,
	Code      = 2,
	String    = 3,
	Format    = 4,
	Magic     = 5,
	Hide      = 6,
	Comment   = 7,
	Highlight = 8,
	Vartype   = 9,
}

// Mirrors RzAnalysisMetaItem.
Analysis_Meta_Item :: struct {
	type:    Analysis_Meta_Type,
	subtype: c.int,
	str:     cstring,
	size:    c.size_t,
	space:   ^util.Space,
}

// Mirrors RzAnalysisOpFamily.
Analysis_Op_Family :: enum c.int {
	Unknown  = -1,
	Cpu      = 0,
	Fpu      = 1,
	Mmx      = 2,
	Sse      = 3,
	Priv     = 4,
	Crypto   = 5,
	Thread   = 6,
	Virt     = 7,
	Security = 8,
	Io       = 9,
	Last     = 10,
}

// Mirrors RzAnalysisOpPrefix, a set of flags.
OP_PREFIX_COND :: 1
OP_PREFIX_REP :: 2
OP_PREFIX_REPNE :: 4
OP_PREFIX_LOCK :: 8
OP_PREFIX_LIKELY :: 0x10
OP_PREFIX_UNLIKELY :: 0x20
OP_PREFIX_HWLOOP_END :: 0x40

// Mirrors RzAnalysisOpType, a set of flags.
OP_TYPE_COND :: 0x80000000
OP_TYPE_REP :: 0x40000000
OP_TYPE_MEM :: 0x20000000
OP_TYPE_REG :: 0x10000000
OP_TYPE_IND :: 0x8000000
OP_TYPE_SIMD :: 0x4000000
OP_TYPE_TAIL :: 0x2000000
OP_TYPE_NULL :: 0
OP_TYPE_JMP :: 1
OP_TYPE_UJMP :: 2
OP_TYPE_RJMP :: 0x10000002
OP_TYPE_IJMP :: 0x8000002
OP_TYPE_IRJMP :: 0x18000002
OP_TYPE_CJMP :: 0x80000001
OP_TYPE_RCJMP :: 0x90000001
OP_TYPE_MJMP :: 0x20000001
OP_TYPE_MCJMP :: 0xa0000001
OP_TYPE_UCJMP :: 0x80000002
OP_TYPE_CALL :: 3
OP_TYPE_UCALL :: 4
OP_TYPE_RCALL :: 0x10000004
OP_TYPE_ICALL :: 0x8000004
OP_TYPE_IRCALL :: 0x18000004
OP_TYPE_CCALL :: 0x80000003
OP_TYPE_UCCALL :: 0x80000004
OP_TYPE_RET :: 5
OP_TYPE_CRET :: 0x80000005
OP_TYPE_ILL :: 6
OP_TYPE_UNK :: 7
OP_TYPE_NOP :: 8
OP_TYPE_MOV :: 9
OP_TYPE_CMOV :: 0x80000009
OP_TYPE_TRAP :: 0xa
OP_TYPE_SWI :: 0xb
OP_TYPE_CSWI :: 0x8000000b
OP_TYPE_UPUSH :: 0xc
OP_TYPE_RPUSH :: 0x1000000c
OP_TYPE_PUSH :: 0xd
OP_TYPE_POP :: 0xe
OP_TYPE_CMP :: 0xf
OP_TYPE_ACMP :: 0x10
OP_TYPE_ADD :: 0x11
OP_TYPE_SUB :: 0x12
OP_TYPE_IO :: 0x13
OP_TYPE_MUL :: 0x14
OP_TYPE_DIV :: 0x15
OP_TYPE_SHR :: 0x16
OP_TYPE_SHL :: 0x17
OP_TYPE_SAL :: 0x18
OP_TYPE_SAR :: 0x19
OP_TYPE_OR :: 0x1a
OP_TYPE_AND :: 0x1b
OP_TYPE_XOR :: 0x1c
OP_TYPE_NOR :: 0x1d
OP_TYPE_NOT :: 0x1e
OP_TYPE_STORE :: 0x1f
OP_TYPE_LOAD :: 0x20
OP_TYPE_LEA :: 0x21
OP_TYPE_LEAVE :: 0x22
OP_TYPE_ROR :: 0x23
OP_TYPE_ROL :: 0x24
OP_TYPE_XCHG :: 0x25
OP_TYPE_MOD :: 0x26
OP_TYPE_SWITCH :: 0x27
OP_TYPE_CASE :: 0x28
OP_TYPE_LENGTH :: 0x29
OP_TYPE_CAST :: 0x2a
OP_TYPE_NEW :: 0x2b
OP_TYPE_ABS :: 0x2c
OP_TYPE_CPL :: 0x2d
OP_TYPE_CRYPTO :: 0x2e
OP_TYPE_SYNC :: 0x2f
OP_TYPE_BCNT :: 0x30
OP_TYPE_REV :: 0x31
OP_TYPE_REDUCE :: 0x32
OP_TYPE_LAST :: 0x33

// Mirrors RzAnalysisOpMask, a set of flags.
OP_MASK_BASIC :: 0
OP_MASK_ESIL :: 1
OP_MASK_VAL :: 2
OP_MASK_HINT :: 4
OP_MASK_OPEX :: 8
OP_MASK_DISASM :: 0x10
OP_MASK_IL :: 0x20
OP_MASK_INSN_PKT :: 0x40
OP_MASK_INPUT_SIZE :: 0x80
OP_MASK_ALL :: 0x3f

// Mirrors RzAnalysisStackOp.
Analysis_Stack_Op :: enum c.uint {
	Null  = 0,
	Nop   = 1,
	Inc   = 2,
	Dec   = 3,
	Get   = 4,
	Set   = 5,
	Reset = 6,
	Align = 7,
}

// Mirrors RzAnalysisBBEndCause.
Analysis_Block_End_Cause :: enum c.int {
	Nop    = 0,
	Error  = -1,
	End    = -4,
	Branch = -5,
	Cond   = -6,
}

// Mirrors RzAnalysisCaseOp.
Analysis_Case_Op :: struct {
	addr:  u64,
	jump:  u64,
	value: u64,
}

// Mirrors RzAnalysisSwitchOp.
Analysis_Switch_Op :: struct {
	addr:      u64,
	min_val:   u64,
	def_val:   u64,
	max_val:   u64,
	// Of ^Analysis_Case_Op
	cases:     ^util.List,
	enum_type: ^types.Type,
}

// Mirrors RzAnalysisCallbacks.
Analysis_Callbacks :: struct {
	on_fcn_new:    proc "c" (^Analysis, rawptr, ^Analysis_Function) -> c.int,
	on_fcn_delete: proc "c" (^Analysis, rawptr, ^Analysis_Function) -> c.int,
	on_fcn_rename: proc "c" (^Analysis, rawptr, ^Analysis_Function, cstring) -> c.int,
	on_fcn_bb_new: proc "c" (^Analysis, rawptr, ^Analysis_Function, ^Analysis_Block) -> c.int,
	flg_class_set: Flag_Set,
	flg_class_get: Flag_Get,
	flg_fcn_set:   Flag_Set,
	flag_get:      Flag_Get_At,
	log:           proc "c" (^Analysis, cstring) -> c.bool,
	read_at:       proc "c" (^Analysis, u64, [^]u8, c.int) -> c.bool,
}

// Mirrors RzAnalysisILTrace.
Analysis_IL_Trace :: struct {
	idx:          c.int,
	end_idx:      c.int,
	registers:    ^util.HtUP,
	memory:       ^util.HtUP,
	arena:        [13]^regs.Arena,
	stack_addr:   u64,
	stack_size:   u64,
	stack_data:   [^]u8,
	// Of ^IL_Trace_Instruction
	instructions: ^util.Pointer_Vector,
}

// Mirrors RzAnalysisOptions.
Analysis_Options :: struct {
	depth:                c.int,
	graph_depth:          c.int,
	// Analysisyze local var and arguments
	vars:                 c.bool,
	cjmpref:              c.int,
	jmpref:               c.int,
	jmpabove:             c.int,
	ijmp:                 c.bool,
	// Continue analysis after jmp into middle of insn
	jmpmid:               c.bool,
	loads:                c.bool,
	ignbithints:          c.bool,
	followdatarefs:       c.int,
	searchstringrefs:     c.int,
	followbrokenfcnsrefs: c.int,
	bb_max_size:          c.int,
	fcn_max_size:         c.int,
	trycatch:             c.bool,
	norevisit:            c.bool,
	// Continue analysis after jmp eax or forward jmp // option
	afterjmp:             c.int,
	// Continue analysis after trap instructions
	aftertrap:            c.int,
	// Continue on recurse analysis mode
	recont:               c.int,
	noncode:              c.int,
	// Skip nops at the beginning of functions
	nopskip:              c.int,
	// Skip `mov reg,reg` and `lea reg,[reg]`
	hpskip:               c.int,
	// Analyze jump tables
	jmptbl:               c.int,
	// Maximum amount of entries to analyse in a jump table
	jmptbl_maxcount:      c.int,
	// Maximum offset from the jump table jump instruction to consider it valid
	jmptbl_maxoffset:     u32,
	nonull:               c.int,
	// Analyze push+ret as jmp
	pushret:              c.bool,
	armthumb:             c.bool,
	delay:                c.bool,
	retpoline:            c.bool,
}

// Mirrors RzAnalysisCPPABI.
Analysis_Cpp_Abi :: enum c.uint {
	Itanium = 0,
	Msvc    = 1,
}

// Mirrors RHintCb.
Hint_Callbacks :: struct {
	on_bits: proc "c" (^Analysis, u64, c.int, c.bool),
}

// Mirrors RzAnalysisILVM.
Analysis_IL_VM :: struct {
	ctx: ^Analysis_IL_Context,
	vm:  ^il.Vm,
}

// Mirrors RzAnalysisDebugInfo.
Analysis_Debug_Info :: struct {
	// Of u64, ^Analysis_Dwarf_Function
	// Store all functions parsed from DWARF by DIE offset
	function_by_offset:     ^util.HtUP,
	// Of u64, ^Analysis_Dwarf_Function
	// Store all functions parsed from DWARF by address (some functions may have the same address)
	function_by_addr:       ^util.HtUP,
	// Of u64, ^Analysis_Dwarf_Variable
	// Store all variables parsed from DWARF by DIE offset
	variable_by_offset:     ^util.HtUP,
	// Of u64, ^types.Callable
	// Store all callables parsed from DWARF by DIE offset
	callable_by_offset:     ^util.HtUP,
	// Of u64, ^types.Type
	// Store all types.Type parsed from DWARF by DIE offset
	type_by_offset:         ^util.HtUP,
	// Of u64, ^types.Base_Type
	// Store all types.Base_Type parsed from DWARF by DIE offset
	base_type_by_offset:    ^util.HtUP,
	// Of cstring, util.Pointer_Vector<^types.Base_Type>
	// Store all types.Base_Type parsed from DWARF by DIE offset
	base_types_by_name:     ^util.HtSP,
	// Store the mapping function between DWARF registers number and register name in current architecture
	dwarf_register_mapping: binary.Dwarf_Register_Mapping,
	// Holds ownership of it, avoid releasing it prematurely
	dw:                     ^binary.Dwarf,
	visited:                ^util.HtUP,
}

// Mirrors RzAnalysisAddrHintType.
Analysis_Addr_Hint_Type :: enum c.uint {
	Immbase     = 0,
	Jump        = 1,
	Fail        = 2,
	Stackframe  = 3,
	Ptr         = 4,
	Nword       = 5,
	Ret         = 6,
	New_Bits    = 7,
	Size        = 8,
	Syntax      = 9,
	Optype      = 10,
	Opcode      = 11,
	Type_Offset = 12,
	Esil        = 13,
	High        = 14,
	Val         = 15,
	Enum        = 16,
}

// Mirrors RzAnalysisAddrHintRecord.
Analysis_Addr_Hint_Record :: struct {
	type: Analysis_Addr_Hint_Type,
	using _: struct #raw_union {
		type_offset: cstring,
		nword:       c.int,
		jump:        u64,
		fail:        u64,
		newbits:     c.int,
		immbase:     c.int,
		ptr:         u64,
		retval:      u64,
		syntax:      cstring,
		opcode:      cstring,
		esil:        cstring,
		optype:      c.int,
		size:        u64,
		stackframe:  u64,
		val:         u64,
		enum_name:   cstring,
	},
}

// Mirrors RzAnalysisHint.
Analysis_Hint :: struct {
	addr:       u64,
	ptr:        u64,
	// Used to hint jmp rax
	val:        u64,
	jump:       u64,
	fail:       u64,
	// Hint for function ret values
	ret:        u64,
	arch:       cstring,
	opcode:     cstring,
	syntax:     cstring,
	esil:       cstring,
	offset:     cstring,
	type:       u32,
	size:       u64,
	bits:       c.int,
	// Change asm.bits after evaluating this instruction
	new_bits:   c.int,
	immbase:    c.int,
	// Highlight hint
	high:       c.bool,
	nword:      c.int,
	stackframe: u64,
	enum_name:  cstring,
}

// Mirrors RzAnalysisGetFcnIn.
Analysis_Get_Fcn_In :: proc "c" (^Analysis, u64, c.int) -> ^Analysis_Function

// Mirrors RzAnalysisGetHint.
Analysis_Get_Hint :: proc "c" (^Analysis, u64) -> ^Analysis_Hint

// Mirrors RzAnalysisBind.
Analysis_Bind :: struct {
	analysis:   ^Analysis,
	get_fcn_in: Analysis_Get_Fcn_In,
	get_hint:   Analysis_Get_Hint,
}

// Mirrors RzAnalysisLabelAt.
Analysis_Label_At :: proc "c" (^Analysis_Function, u64) -> cstring

// Mirrors RzStackAddr.
Stack_Addr :: i64

// Mirrors RzAnalysisVarAccessType, a set of flags.
VAR_ACCESS_TYPE_PTR :: 0
VAR_ACCESS_TYPE_READ :: 1
VAR_ACCESS_TYPE_WRITE :: 2

// Mirrors RzAnalysisVarAccess.
Analysis_Var_Access :: struct {
	// Address relative to the function's entrypoint where the access happens
	offset:     i64,
	reg:        cstring,
	reg_addend: i64,
	// VAR_ACCESS_TYPE_*
	type:       u8,
}

// Mirrors RzAnalysisVarStorageType.
Analysis_Var_Storage_Type :: enum c.uint {
	Stack        = 0,
	Reg          = 1,
	Composite    = 2,
	Eval_Pending = 3,
}

// Mirrors RzAnalysisVarStoragePiece.
Analysis_Var_Storage_Piece :: struct {
	offset_in_bits: u32,
	size_in_bits:   u32,
	storage:        ^Analysis_Var_Storage,
}

// Mirrors RzAnalysisVarStorage.
Analysis_Var_Storage :: struct {
	type: Analysis_Var_Storage_Type,
	using _: struct #raw_union {
		stack_off:  Stack_Addr,
		reg:        cstring,
		// Of ^Analysis_Var_Storage_Piece
		composite:  ^util.Vector,
		// DIE offset of the variable
		dw_var_off: u64,
	},
}

// Mirrors RzAnalysisVarKind.
Analysis_Var_Kind :: enum c.uint {
	Invalid          = 0,
	Formal_Parameter = 1,
	Variable         = 2,
	End              = 3,
}

// Mirrors RzAnalysisDwarfVariable.
Analysis_Dwarf_Variable :: struct {
	// DIE offset of the variable
	offset:      u64,
	location:    ^binary.Dwarf_Location,
	name:        cstring,
	link_name:   cstring,
	// Prefer name of the variable, reference to name or link_name depends on language
	prefer_name: cstring,
	type:        ^types.Type,
	kind:        Analysis_Var_Kind,
	// Compile unit index
	cu_index:    u32,
}

// Mirrors RzAnalysisVarOriginKind.
Analysis_Var_Origin_Kind :: enum c.uint {
	None  = 0,
	Dwarf = 1,
	End   = 2,
}

// Mirrors RzAnalysisVar.
Analysis_Var :: struct {
	// Function containing this variable
	fcn:         ^Analysis_Function,
	name:        cstring,
	type:        ^types.Type,
	storage:     Analysis_Var_Storage,
	// Of Analysis_Var_Access
	// Ordered by offset, touch this only through API or expect uaf
	accesses:    util.Vector,
	comment:     cstring,
	// Of types.Constraint
	constraints: util.Vector,
	kind:        Analysis_Var_Kind,
	argnum:      c.int,
	origin:      struct {
		kind: Analysis_Var_Origin_Kind,
		using _: struct #raw_union {
			// Variable description from DWARF
			dw_var: ^Analysis_Dwarf_Variable,
		},
	},
}

// Mirrors RzAnalysisDeclCoord.
Analysis_Decl_Coord :: struct {
	decl_line: u32,
	decl_col:  u32,
	decl_file: cstring,
}

// Mirrors RzAnalysisVarGlobal.
Analysis_Var_Global :: struct {
	// RBTree node for address management
	rb:          util.RB_Node,
	name:        cstring,
	addr:        u64,
	type:        ^types.Type,
	// Of types.Constraint
	constraints: util.Vector,
	// Analysis pertaining to this global variable
	analysis:    ^Analysis,
	coord:       Analysis_Decl_Coord,
}

// Mirrors RzAnalysisDwarfFunction.
Analysis_Dwarf_Function :: struct {
	// DIE offset
	offset:        u64,
	low_pc:        u64,
	// Max address of the function (relative to low_pc)
	high_pc:       u64,
	// The address of the first executable instruction
	entry_pc:      u64,
	name:          cstring,
	// Object file linkage name
	link_name:     cstring,
	// Demangled of link_name
	demangle_name: cstring,
	// Prefer name (depends on the language)
	prefer_name:   cstring,
	vtable_addr:   u64,
	// Normal || program || nocall
	call_conv:     u64,
	ret_type:      ^types.Type,
	// Of Analysis_Dwarf_Variable
	// Function variables, includes parameters and variables
	variables:     util.Vector,
	// Public = 1, protected = 2, private = 3, if not set assume private
	access:        u8,
	using _:       bit_field u8 {
		// Has unspecified parameters. See Analysis_Function.is_variadic
		has_unspecified_parameters: bool | 1,
		// Is visable outside of the compilation unit
		is_external:                bool | 1,
		// Is class/struct method
		is_method:                  bool | 1,
		// Is virtual function
		is_virtual:                 bool | 1,
		// Intermediary in making call to another func
		is_trampoline:              bool | 1,
	},
}

// Mirrors RzAnalysisValueAccess, a set of flags.
ACC_UNKNOWN :: 0
ACC_R :: 1
ACC_W :: 2

// Mirrors RzAnalysisValueType.
Analysis_Value_Type :: enum c.uint {
	Unk = 0,
	Reg = 1,
	Mem = 2,
	Imm = 3,
}

// Mirrors RzAnalysisValue.
Analysis_Value :: struct {
	type:            Analysis_Value_Type,
	access:          c.uint,
	// If true, unsigned cast is used
	absolute:        c.int,
	// Is memory reference? which size? 1, 2 ,4, 8
	memref:          c.int,
	base:            u64,
	delta:           i64,
	imm:             i64,
	// Multiplier (reg*4+base)
	mul:             u64,
	// Segment selector register
	seg:             ^regs.Item,
	// Register / register base used (-1 if no reg)
	reg:             ^regs.Item,
	// Register index used (-1 if no reg)
	regdelta:        ^regs.Item,
	// Can be used differently by each analysis plugin.
	plugin_specific: u64,
}

// Mirrors RzAnalysisOpDirection, a set of flags.
OP_DIR_READ :: 1
OP_DIR_WRITE :: 2
OP_DIR_EXEC :: 4
OP_DIR_REF :: 8

// Mirrors RzAnalysisDataType.
Analysis_Data_Type :: enum c.uint {
	Null    = 0,
	Array   = 1,
	Object  = 2,
	String  = 3,
	Class   = 4,
	Boolean = 5,
	Int16   = 6,
	Int32   = 7,
	Int64   = 8,
	Float   = 9,
}

// Mirrors RzAnalysisLiftedILOp.
Analysis_Lifted_IL_Op :: ^il.Effect

// Mirrors RzAnalysisOp.
Analysis_Op :: struct {
	// Mnemonic.. it actually contains the args too, we should replace rasm with this
	mnemonic:      cstring,
	addr:          u64,
	type:          u32,
	// Type of opcode prefix (rep,lock,..)
	prefix:        c.uint,
	// Used by java
	type2:         u32,
	// Operation on stack?
	stackop:       Analysis_Stack_Op,
	cond:          types.Condition,
	// Size in bytes of opcode
	size:          c.int,
	nopcode:       c.int,
	// Cpu-cycles taken by instruction
	cycles:        c.int,
	// Conditional cpu-cycles
	failcycles:    c.int,
	family:        Analysis_Op_Family,
	id:            c.int,
	// End of block (boolean)
	eob:           c.bool,
	// Operates on signed values, false by default
	sign:          c.bool,
	// Delay N slots (mips, ..)
	delay:         c.int,
	// True jmp
	jump:          u64,
	// False jmp
	fail:          u64,
	direction:     c.uint,
	ptr:           i64,
	val:           u64,
	// Analyzable values
	analysis_vals: [6]Analysis_Value,
	// f.ex: zero extends for 8, 16 or 32 bits only
	ptrsize:       c.int,
	// Stack pointer
	stackptr:      i64,
	refptr:        c.int,
	// Used MMIO count
	mmios_count:   u8,
	// MMIO addresses
	mmios:         [4]u64,
	src:           [8]^Analysis_Value,
	dst:           ^Analysis_Value,
	// Of ^Analysis_Value
	// Analysis_Value access information
	access:        ^util.List,
	esil:          util.String_Buffer,
	opex:          ^util.Structured_Data,
	il_op:         Analysis_Lifted_IL_Op,
	// Destination register
	reg:           cstring,
	// Register used for indirect memory computation
	ireg:          cstring,
	scale:         u64,
	disp:          u64,
	switch_op:     ^Analysis_Switch_Op,
	hint:          Analysis_Hint,
	datatype:      Analysis_Data_Type,
}

// Mirrors RzAnalysisCond.
Analysis_Cond :: struct {
	// Filled by CJMP opcode
	type: types.Condition,
	// Filled by CMP opcode
	arg:  [2]^Analysis_Value,
}

// Mirrors RzAnalysisTaskItem.
Analysis_Task_Item :: struct {
	// Current function
	fcn:           ^Analysis_Function,
	// Block being analyzed
	block:         ^Analysis_Block,
	// Stack pointer value for variable analysis
	sp:            Stack_Addr,
	// If block = NULL, creates block at address, else continues analysis from here
	start_address: u64,
}

// Mirrors RzAnalysisXRefType.
Xref_Type :: enum c.uint {
	Null      = 0,
	Code      = 'c',
	Call      = 'C',
	Data      = 'd',
	String    = 's',
	Mem_Write = 'w',
}
XREF_TYPE_MEM_READ :: Xref_Type.Data

// Mirrors RzAnalysisXRef.
Xref :: struct {
	from: u64,
	to:   u64,
	type: Xref_Type,
}

// Mirrors RzAnalysisRefline.
Analysis_Refline :: struct {
	from:      u64,
	to:        u64,
	index:     c.int,
	level:     c.int,
	type:      c.int,
	direction: c.int,
}

// Mirrors RzAnalysisCycleFrame.
Analysis_Cycle_Frame :: struct {
	// Next addr
	naddr: u64,
	// Of ^Analysis_Cycle_Hook
	hooks: ^util.List,
	prev:  ^Analysis_Cycle_Frame,
}

// Mirrors RzAnalysisCycleHook.
Analysis_Cycle_Hook :: struct {
	addr:   u64,
	cycles: c.int,
}

// Mirrors RzAnalysisRefStr.
Analysis_Ref_Str :: struct {
	str:  cstring,
	cols: cstring,
}

// Mirrors RzAnalysisILInitStateVar.
Analysis_IL_Init_State_Var :: struct {
	name: cstring,
	val:  ^il.Value,
}

// Mirrors RzAnalysisILInitCallback.
Analysis_IL_Init_Callback :: proc "c" (^Analysis_IL_VM, ^regs.Reg)

// Mirrors RzAnalysisILInitState.
Analysis_IL_Init_State :: struct {
	// Of Analysis_IL_Init_State_Var
	// Contents of global variables
	vars: util.Vector,
	// Callback to run after the initial state has been set up
	cb:   Analysis_IL_Init_Callback,
}

// Mirrors RzAnalysisILConfig.
Analysis_IL_Config :: struct {
	// Size of the program counter in bits
	pc_size:      u32,
	big_endian:   c.bool,
	reg_bindings: [^]cstring,
	// Address size for memory 0, bound against IO
	mem_key_size: u32,
	// Of ^il.Label
	// Global labels, primarily for syscall/hook callbacks
	labels:       util.Pointer_Vector,
	// Optional, initial contents for variables/registers, etc.
	init_state:   ^Analysis_IL_Init_State,
}

// Mirrors RzAnalysisILMemType.
Analysis_IL_Mem_Type :: enum c.uint {
	Io = 0,
}

// Mirrors RzAnalysisILMem.
Analysis_IL_Mem :: struct {
	type:     Analysis_IL_Mem_Type,
	// Address size
	key_size: u32,
	base_buf: ^util.Buffer,
}

// Mirrors RzAnalysisILContext.
Analysis_IL_Context :: struct {
	// Config this context is resolved from, defined by arch plugin
	config:      ^Analysis_IL_Config,
	// Specifies which (global) variables are bound to registers
	reg_binding: ^il.Register_Bindings,
	// Of Analysis_IL_Mem
	// Specifies the available IL memories
	memory:      util.Vector,
}

// Mirrors RzAnalysisILStepResult.
Analysis_IL_Step_Result :: enum c.uint {
	Success          = 0,
	Not_Set_Up       = 1,
	Il_Runtime_Error = 2,
	Unimplemented_Il = 3,
	Invalid_Op       = 4,
}

// Mirrors RzAnalysisOpCallback.
Analysis_Op_Callback :: proc "c" (^Analysis, ^Analysis_Op, u64, [^]u8, c.int, c.uint) -> c.int

// Mirrors RzAnalysisRegProfGetCallback.
Analysis_Reg_Prof_Get_Callback :: proc "c" (^Analysis) -> cstring

// Mirrors RzAnalysisILConfigCB.
Analysis_IL_Config_Callback :: proc "c" (^Analysis) -> ^Analysis_IL_Config

// Mirrors RzAnalysisPlugin.
Analysis_Plugin :: struct {
	name:            cstring,
	desc:            cstring,
	license:         cstring,
	arch:            cstring,
	author:          cstring,
	version:         cstring,
	bits:            c.int,
	// Can do esil or not
	esil:            c.int,
	fileformat_type: c.int,
	init:            proc "c" (^rawptr) -> c.bool,
	fini:            proc "c" (rawptr) -> c.bool,
	archinfo:        proc "c" (^Analysis, Analysis_Info_Type) -> c.int,
	analysis_mask:   proc "c" (^Analysis, c.int, [^]u8, u64) -> [^]u8,
	preludes:        proc "c" (^Analysis) -> ^util.List,
	address_bits:    proc "c" (^Analysis, c.int) -> c.int,
	op:              Analysis_Op_Callback,
	get_reg_profile: Analysis_Reg_Prof_Get_Callback,
	// Return an IL config to execute lifted code of the given analysis' arch/cpu/bits
	il_config:       Analysis_IL_Config_Callback,
	esil_init:       proc "c" (rawptr) -> c.bool,
	esil_fini:       proc "c" (rawptr) -> c.bool,
}

// Mirrors RzILTraceOpType.
IL_Trace_Op_Type :: enum c.uint {
	Read  = 0,
	Write = 1,
}

// Mirrors RzILTraceMemOp.
IL_Trace_Mem_Op :: struct {
	// Memory address
	addr:     u64,
	// Read or write, see IL_Trace_Op_Type enums
	behavior: IL_Trace_Op_Type,
	// Data either written to or read from
	data_buf: [32]u8,
	// Data length
	data_len: c.int,
}

// Mirrors RzILTraceRegOp.
IL_Trace_Reg_Op :: struct {
	reg_name: cstring,
	// READ or WRITE, see IL_Trace_Op_Type enums
	behavior: IL_Trace_Op_Type,
	// Data either written to or read from
	value:    u64,
}

// Mirrors RzILTraceInsOp.
IL_Trace_Ins_Op :: enum c.uint {
	Mem_R = 1,
	Mem_W = 2,
	Reg_R = 4,
	Reg_W = 8,
}

// Mirrors RzILTraceInstruction.
IL_Trace_Instruction :: struct {
	addr:          u64,
	// Has write/read to reg/mem ? see ^RZ_IL_TRACE_INS_HAS_ enums
	stats:         u32,
	// Of ^IL_Trace_Mem_Op
	// Vector<IL_Trace_Mem_Op>
	write_mem_ops: ^util.Pointer_Vector,
	// Of ^IL_Trace_Mem_Op
	// Vector<IL_Trace_Mem_Op>
	read_mem_ops:  ^util.Pointer_Vector,
	// Of ^IL_Trace_Reg_Op
	// Vector<IL_Trace_Reg_Op>
	write_reg_ops: ^util.Pointer_Vector,
	// Of ^IL_Trace_Reg_Op
	// Vector<IL_Trace_Reg_Op>
	read_reg_ops:  ^util.Pointer_Vector,
}

// Mirrors RzAnalysisBlockCb.
Analysis_Block_Callback :: proc "c" (^Analysis_Block, rawptr) -> c.bool

// Mirrors RzAnalysisAddrCb.
Analysis_Addr_Callback :: proc "c" (u64, rawptr) -> c.bool

// Mirrors RzAnalysisSpTrack.
Analysis_Sp_Track :: struct {
	valid:      c.bool,
	after_call: c.bool,
	val:        u64,
	reg:        [16]i8,
}

// Mirrors RzAnalysisILVMCondCallback.
Analysis_IL_VM_Cond_Callback :: proc "c" (^Analysis_IL_VM, rawptr) -> c.bool

// Mirrors RzAnalysisRefCmp.
Analysis_Ref_Cmp :: proc "c" (^Xref, rawptr) -> c.bool

// Mirrors RzAnalysisFcnVarsCache.
Analysis_Fcn_Vars_Cache :: struct {
	// Of ^Analysis_Var
	sorted_vars: ^util.List,
	// Of ^Analysis_Var
	arg_vars:    ^util.List,
}

// Mirrors RzAnalysisSimilarity.
Analysis_Similarity :: enum c.uint {
	Complete = 99,
	Partial  = 112,
	Unlike   = 117,
}

// Mirrors RzAnalysisMatchThreadInfo.
Analysis_Match_Thread_Info :: struct {
	// Total number of element left in the queue.
	queue_len:  u32,
	// Progress made by the search thread.
	percentage: u32,
}

// Mirrors RzAnalysisMatchThreadInfoCb.
Analysis_Match_Thread_Info_Callback :: proc "c" (c.size_t, c.size_t, rawptr) -> c.bool

// Mirrors RzAnalysisMatchOpt.
Analysis_Match_Opt :: struct {
	// Analysis context for the first input
	analysis_a: ^Analysis,
	// Analysis context for the second input (can be the same as analysis_a)
	analysis_b: ^Analysis,
	// When set allows to get the thread information
	callback:   Analysis_Match_Thread_Info_Callback,
	// User pointer to pass to the callback function for the thread info
	user:       rawptr,
}

// Mirrors RzAnalysisMatchPair.
Analysis_Match_Pair :: struct {
	// Match pair from input A (the pointers are either Analysis_Block or Analysis_Function)
	pair_a:     rawptr,
	// Match pair from input B (the pointers are either Analysis_Block or Analysis_Function)
	pair_b:     rawptr,
	// Similarity score (from 0 to 1.0, where 1 is perfect match and 0 is complete mismatch)
	similarity: f64,
}

// Mirrors RzAnalysisMatchResult.
Analysis_Match_Result :: struct {
	// Of ^Analysis_Match_Pair
	// List of matched pairs between input A and B
	matches:   ^util.List,
	// Of ^void
	// List of unmatched elements from input A (the pointers are either Analysis_Block or Analysis_Function)
	unmatch_a: ^util.List,
	// Of ^void
	// List of unmatched elements from input B (the pointers are either Analysis_Block or Analysis_Function)
	unmatch_b: ^util.List,
}

// Mirrors RzAnalysisJmpTableParams.
Analysis_Jmp_Table_Params :: struct {
	jmp_address:  u64,
	// Shift that is added to get the real number of the case.
	case_shift:   i64,
	jmptbl_loc:   u64,
	// Address of the indirect case table
	casetbl_loc:  u64,
	// Base of the jump table
	jmptbl_off:   u64,
	// Size in bytes of each case entry inside the jump table
	entry_size:   u64,
	// Count of cases inside the jump table
	table_count:  u64,
	// Code address of the default case of the switch
	default_case: u64,
	// Value of the stack pointer after the jump instruction is executed
	sp:           Stack_Addr,
	// Of Analysis_Task_Item
	// util.Vector of Analysis_Task_Item to add new tasks to
	tasks:        ^util.Vector,
	// Entries are signed 32-bit offsets from jmptbl_off, even if mapped as addresses.
	relative:     c.bool,
}

// Mirrors RzAnalysisReflineDecode.
Analysis_Refline_Decode :: proc "c" (rawptr, u64, ^Analysis_Op) -> c.int

// Mirrors RzAnalysisData.
Analysis_Data :: struct {
	addr: u64,
	type: c.int,
	ptr:  u64,
	str:  cstring,
	len:  c.int,
	buf:  [^]u8,
	sbuf: [8]u8,
}

// Mirrors RzAnalysisDataKind.
Analysis_Data_Kind :: enum c.uint {
	Unknown = 0,
	Invalid = 1,
	Code    = 2,
	String  = 3,
	Data    = 4,
}

// Mirrors RzAnalysisAddrHintRecordsCb.
Analysis_Addr_Hint_Records_Callback :: proc "c" (u64, ^util.Vector, rawptr) -> c.bool

// Mirrors RzAnalysisArchHintCb.
Analysis_Arch_Hint_Callback :: proc "c" (u64, cstring, rawptr) -> c.bool

// Mirrors RzAnalysisBitsHintCb.
Analysis_Bits_Hint_Callback :: proc "c" (u64, c.int, rawptr) -> c.bool

// Mirrors RVTableContext.
Vtable_Context :: struct {
	analysis:  ^Analysis,
	abi:       Analysis_Cpp_Abi,
	word_size: u8,
	read_addr: proc "c" (^Analysis, u64, ^u64) -> c.bool,
}

// Mirrors RVTableInfo.
Vtable_Info :: struct {
	// Starting address
	saddr:   u64,
	// Of RVTableMethodInfo
	methods: util.Vector,
}

// Mirrors RVTableMethodInfo.
Vtable_Method_Info :: struct {
	// Addr of the function
	addr:          u64,
	// Offset inside the vtable
	vtable_offset: u64,
}

// Mirrors RzCppVariableBook.
Cpp_Variable_Book :: struct {
	// Function to analyze
	function:        ^Analysis_Function,
	// Of u64, ^Analysis_Var_Global
	// Hash map of stack address and variables that store objects
	class_variables: ^util.HtUP,
	// Of ^CppVariable
	// List of all stack variables
	stack_variables: ^util.List,
	// Of ^CppVariable
	// List of all variables that store objects
	class_var_list:  ^util.List,
}

// Mirrors RzAnalysisMethodType.
Analysis_Method_Type :: enum c.uint {
	Default            = 0,
	Virtual            = 1,
	Virtual_Destructor = 2,
	Destructor         = 3,
	Constructor        = 4,
}

// Mirrors RzAnalysisMethod.
Analysis_Method :: struct {
	name:          cstring,
	real_name:     cstring,
	addr:          u64,
	// >= 0 if method is virtual, else -1
	vtable_offset: i64,
	method_type:   Analysis_Method_Type,
}

// Mirrors RzAnalysisBaseClass.
Analysis_Base_Class :: struct {
	// Id to identify the class attr
	id:         cstring,
	// Offset of the base class inside the derived class
	offset:     u64,
	class_name: cstring,
}

// Mirrors RzAnalysisVTable.
Class_Vtable :: struct {
	// Id to identify the class attr
	id:     cstring,
	// Offset inside the class
	offset: u64,
	// Where the content of the vtable is
	addr:   u64,
	// Size (in bytes) of the vtable
	size:   u64,
}

// Mirrors RzAnalysisClassErr.
Analysis_Class_Err :: enum c.uint {
	Success           = 0,
	Clash             = 1,
	Nonexistent_Attr  = 2,
	Nonexistent_Class = 3,
	Other             = 4,
}

// Mirrors RzSerializeAnalysisVarParser.
Serialize_Analysis_Var_Parser :: rawptr

// Mirrors RzSerializeAnalysisGlobalVarParser.
Serialize_Analysis_Global_Var_Parser :: rawptr

// Mirrors RzSerializeAnalysisFunctionLoadCtx.
Serialize_Analysis_Function_Load_Ctx :: struct {
	analysis:       ^Analysis,
	parser:         ^util.HtSP,
	var_parser:     Serialize_Analysis_Var_Parser,
	storage_parser: ^util.HtSP,
	piece_parser:   ^util.HtSP,
}

// Mirrors AnalysisLeAddrPair.
Analysis_Le_Addr_Pair :: struct {
	op_addr:  u64,
	le_addr:  u64,
	reg_name: cstring,
}
