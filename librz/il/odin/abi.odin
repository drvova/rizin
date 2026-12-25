// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_il, exported through the C ABI declared in
// librz/include/rz_il. See doc/odin.md for the porting rules.
//
// This file has the types which all files of the package share.
// test_rz_il_layout in test_il_definitions.c checks the C side of all layouts.
package rz_il

import "core:c"
import util "rz:util/odin"

// Mirrors RzILBool.
Bool :: struct {
	b: c.bool,
}

// Mirrors RzILTypePure.
Pure_Type :: enum c.uint {
	Bool,
	Bit_Vector,
	Float,
}

// Mirrors RzILSortPure. type selects the valid member of props.
Sort :: struct {
	type:  Pure_Type,
	props: struct #raw_union {
		bv: struct {
			length: u32,
		},
		f:  struct {
			format: util.Float_Format,
		},
	},
}

sort_is_equal :: #force_inline proc "contextless" (a, b: Sort) -> bool {
	if a.type != b.type {
		return false
	}
	#partial switch a.type {
	case .Bit_Vector:
		return a.props.bv.length == b.props.bv.length
	case .Float:
		return a.props.f.format == b.props.f.format
	}
	return true
}

sort_bool :: #force_inline proc "contextless" () -> Sort {
	return {}
}

sort_bv :: #force_inline proc "contextless" (length: u32) -> (sort: Sort) {
	sort.type = .Bit_Vector
	sort.props.bv.length = length
	return
}

sort_float :: #force_inline proc "contextless" (format: util.Float_Format) -> (sort: Sort) {
	sort.type = .Float
	sort.props.f.format = format
	return
}

// Mirrors RzILTypeEffect. Without a flag the effect does nothing.
Effect_Type_Flag :: enum {
	// Changes memory or variables.
	Data,
	// Jumps.
	Control,
}
Effect_Type :: distinct bit_set[Effect_Type_Flag;c.uint]

// Mirrors RzILVal, which owns its data.
Value :: struct {
	type: Pure_Type,
	data: struct #raw_union {
		bv: ^util.Bit_Vector,
		b:  ^Bool,
		f:  ^util.Float,
	},
}

// Mirrors RzILVar.
Variable :: struct {
	// Owned
	name: cstring,
	sort: Sort,
}

// Mirrors RzILVarSet.
Variable_Set :: struct {
	// Name to ^Variable
	vars:     ^util.HtSP,
	// Name to ^Value
	contents: ^util.HtSP,
}

// Mirrors RzILVarKind.
Variable_Kind :: enum c.uint {
	Global,
	Local,
	// Bound by a let expression.
	Local_Pure,
}

// Mirrors RzILEffectLabelType.
Label_Type :: enum c.uint {
	Address,
	Syscall,
	Hook,
}

// Mirrors RzILEffectLabel, which owns the name and the address.
Label :: struct {
	name:   cstring,
	target: struct #raw_union {
		// Only valid for .Address. Can be nil.
		address: ^util.Bit_Vector,
		hook:    rawptr,
	},
	type:   Label_Type,
}

// Mirrors RzILMemIndex.
Memory_Index :: u32

// Mirrors RzILMem.
Memory :: struct {
	buffer:   ^util.Buffer,
	// Number of bits of an address
	key_size: u32,
}

// Mirrors RzILOpPureCode.
Pure_Code :: enum c.uint {
	Var,
	Ite,
	Let,
	B0,
	B1,
	Inv,
	And,
	Or,
	Xor,
	Bitv,
	Msb,
	Lsb,
	Is_Zero,
	Neg,
	Lognot,
	Add,
	Sub,
	Mul,
	Div,
	Sdiv,
	Mod,
	Smod,
	Logand,
	Logor,
	Logxor,
	Shiftr,
	Shiftl,
	Eq,
	Sle,
	Ule,
	Cast,
	Append,
	Float,
	Fbits,
	Is_Finite,
	Is_Nan,
	Is_Inf,
	Is_Fzero,
	Is_Fneg,
	Is_Fpos,
	Fneg,
	Fabs,
	Fcast_Int,
	Fcast_Sint,
	Fcast_Float,
	Fcast_Sfloat,
	Fconvert,
	Frequal,
	Fsucc,
	Fpred,
	Forder,
	Fround,
	Fsqrt,
	Frsqrt,
	Fadd,
	Fsub,
	Fmul,
	Fdiv,
	Fmod,
	Fhypot,
	Fpow,
	Fmad,
	Frootn,
	Fpown,
	Fcompound,
	Fexcept,
	Load,
	Loadw,
}

// Mirrors RzILOpArgFloatRModeKind.
Rounding_Kind :: enum c.uint {
	Static,
	// The mode is the value of an expression with 32 bits.
	Dynamic,
}

// Mirrors RzILOpArgFloatRMode.
Rounding :: struct {
	kind:  Rounding_Kind,
	value: struct #raw_union {
		static_mode:  util.Float_Rounding_Mode,
		// Owned
		dynamic_mode: ^Pure,
	},
}

// Mirrors RzILOpPure, which owns its operands, but no names. The comments list
// the opcodes of the members which several of them share, and the members of
// the C union which have the same layout.
Pure :: struct {
	code: Pure_Code,
	op:   struct #raw_union {
		var:           struct {
			name: cstring,
			// rz_il_var_name_hash() of the name
			hash: u64,
			kind: Variable_Kind,
		},
		ite:           struct {
			condition: ^Pure,
			// One of them can be nil.
			x, y:      ^Pure,
		},
		let:           struct {
			name:  cstring,
			hash:  u64,
			value: ^Pure,
			// The scope of the variable, which gives the result.
			body:  ^Pure,
		},
		// Inv, Msb, Lsb, Is_Zero, Neg, Lognot, and all operations on a single
		// float without rounding mode: Fbits, Is_Finite, Is_Nan, Is_Inf,
		// Is_Fzero, Is_Fneg, Is_Fpos, Fneg, Fabs, Fsucc, Fpred
		unop:          struct {
			x: ^Pure,
		},
		// And, Or, Xor, Add to Logxor, Eq, Sle, Ule, Forder
		binop:         struct {
			x, y: ^Pure,
		},
		bitv:          struct {
			// Owned
			value: ^util.Bit_Vector,
		},
		// Shiftl, Shiftr
		shift:         struct {
			fill_bit, x, y: ^Pure,
		},
		cast_:         struct {
			length:      u32,
			fill, value: ^Pure,
		},
		append:        struct {
			high, low: ^Pure,
		},
		load:          struct {
			memory: Memory_Index,
			key:    ^Pure,
		},
		loadw:         struct {
			memory: Memory_Index,
			key:    ^Pure,
			n_bits: u32,
		},
		// Float (float_)
		float:         struct {
			format: util.Float_Format,
			bits:   ^Pure,
		},
		// Fcast_Int, Fcast_Sint
		fcast_int:     struct {
			length:   u32,
			rounding: Rounding,
			x:        ^Pure,
		},
		// Fcast_Float, Fcast_Sfloat
		fcast_float:   struct {
			format:   util.Float_Format,
			rounding: Rounding,
			bits:     ^Pure,
		},
		fconvert:      struct {
			format:   util.Float_Format,
			rounding: Rounding,
			x:        ^Pure,
		},
		frequal:       struct {
			x, y: util.Float_Rounding_Mode,
		},
		fexcept:       struct {
			// The numeric value of the constant, not a flag
			exception: util.Float_Exceptions,
			x:         ^Pure,
		},
		// Fround, Fsqrt, Frsqrt
		unop_rounded:  struct {
			rounding: Rounding,
			x:        ^Pure,
		},
		// Fadd, Fsub, Fmul, Fdiv, Fmod, Fhypot, Fpow (binop_float_alg)
		binop_rounded: struct {
			rounding: Rounding,
			x, y:     ^Pure,
		},
		fmad:          struct {
			rounding: Rounding,
			x, y, z:  ^Pure,
		},
		// Frootn, Fpown, Fcompound (binop_float_alg_hybrid)
		hybrid:        struct {
			rounding: Rounding,
			x:        ^Pure,
			// A bit vector
			n:        ^Pure,
		},
	},
}

// Mirrors RzILOpEffectCode.
Effect_Code :: enum c.uint {
	Store,
	Storew,
	Empty,
	Nop,
	Set,
	Jmp,
	Goto,
	Seq,
	Blk,
	Repeat,
	Branch,
}

// Mirrors RzILOpEffect, which owns its operands, but no names.
Effect :: struct {
	code: Effect_Code,
	op:   struct #raw_union {
		set:    struct {
			name:     cstring,
			hash:     u64,
			is_local: c.bool,
			x:        ^Pure,
		},
		jmp:    struct {
			destination: ^Pure,
		},
		goto_:  struct {
			label: cstring,
		},
		seq:    struct {
			x, y: ^Effect,
		},
		blk:    struct {
			// Can be nil.
			label:                       cstring,
			data_effect, control_effect: ^Effect,
		},
		repeat: struct {
			condition:   ^Pure,
			data_effect: ^Effect,
		},
		branch: struct {
			condition:                 ^Pure,
			true_effect, false_effect: ^Effect,
		},
		// Both RZ_IL_OP_STORE and RZ_IL_OP_STOREW
		store:  struct {
			memory:     Memory_Index,
			key, value: ^Pure,
		},
	},
}

// Mirrors RzILStringifyCtx.
Stringify_Context :: struct {
	indent:           c.size_t,
	indent_increment: c.size_t,
}

// Mirrors RzILEventId.
Event_Type :: enum c.uint {
	Exception,
	Pc_Write,
	Mem_Read,
	Var_Read,
	Mem_Write,
	Var_Write,
}

// Mirrors RzILEventException, whose lowest bit is not used.
Exception :: enum {
	Div_Zero      = 1,
	Fp_Invalid_Op = 2,
	Fp_Div_Zero   = 3,
	Fp_Overflow   = 4,
	Fp_Underflow  = 5,
	Fp_Inexact    = 6,
}
Exceptions :: distinct bit_set[Exception;c.uint]

// Mirrors RzILEvent, which owns all its members.
Event :: struct {
	type: Event_Type,
	data: struct #raw_union {
		exception: Exceptions,
		pc_write:  struct {
			old_pc, new_pc: ^util.Bit_Vector,
		},
		mem_read:  struct {
			index:          Memory_Index,
			address, value: ^util.Bit_Vector,
		},
		mem_write: struct {
			index:                         Memory_Index,
			address, old_value, new_value: ^util.Bit_Vector,
		},
		var_read:  struct {
			variable: cstring,
			value:    ^Value,
		},
		var_write: struct {
			variable:             cstring,
			old_value, new_value: ^Value,
		},
	},
}

// Mirrors RzILOpPureHandler. The result is a ^Bool, ^util.Bit_Vector or
// ^util.Float which depends on type, or nil on failure.
Pure_Handler :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr

// Mirrors RzILOpEffectHandler.
Effect_Handler :: proc "c" (vm: ^Vm, op: ^Effect) -> c.bool

// Mirrors RzILVmHook.
Vm_Hook :: proc "c" (vm: ^Vm, op: ^Effect)

// Mirrors RzILVM.
Vm :: struct {
	global_vars:             Variable_Set,
	local_vars:              Variable_Set,
	local_pure_vars:         Variable_Set,
	// Of ^Memory, some of them can be nil.
	vm_memory:               util.Pointer_Vector,
	val_count:               u32,
	lab_count:               u32,
	addr_size:               u32,
	// Name to ^Label
	vm_global_label_table:   ^util.HtSP,
	vm_local_label_table:    ^util.HtSP,
	pc:                      ^util.Bit_Vector,
	// Indexed by the opcodes
	op_handler_pure_table:   [^]Pure_Handler,
	op_handler_effect_table: [^]Effect_Handler,
	// Of ^Event
	events:                  ^util.Pointer_Vector,
	big_endian:              c.bool,
	halt_exceptions:         Exceptions,
	halt:                    c.bool,
}

// Mirrors RzILRegBindingItem.
Register_Binding :: struct {
	// Owned
	name: cstring,
	size: u32,
}

// Mirrors RzILRegBinding.
Register_Bindings :: struct {
	regs_count: c.size_t,
	regs:       [^]Register_Binding,
}

// Mirrors RzILValidateGlobalContext, which is opaque in C.
Validate_Context :: struct {
	// Name to ^Sort
	global_vars: ^util.HtSP,
	// Memory_Index to the key size << 32 | value size
	mems:        ^util.HtUU,
	pc_size:     u32,
}

#assert(size_of(Bool) == 1)
#assert(transmute(c.uint)Exceptions{.Div_Zero, .Fp_Inexact} == 1 << 1 | 1 << 6)
#assert(transmute(c.uint)Effect_Type{.Control} == 1 << 1)
#assert(size_of(Sort) == 8)
#assert(offset_of(Sort, props) == 4)
#assert(offset_of(Value, data) == size_of(rawptr))
#assert(size_of(Value) == 2 * size_of(rawptr))
#assert(offset_of(Variable, sort) == size_of(rawptr))
#assert(size_of(Variable) == size_of(rawptr) + 8)
#assert(size_of(Variable_Set) == 2 * size_of(rawptr))
#assert(offset_of(Label, target) == size_of(rawptr))
#assert(offset_of(Label, type) == 2 * size_of(rawptr))
#assert(size_of(Label) == 3 * size_of(rawptr))
#assert(offset_of(Memory, key_size) == size_of(rawptr))
#assert(size_of(Memory) == 2 * size_of(rawptr))
#assert(len(Pure_Code) == 68)
#assert(len(Effect_Code) == 11)
#assert(offset_of(Rounding, value) == size_of(rawptr))
#assert(size_of(Rounding) == 2 * size_of(rawptr))
#assert(offset_of(Stringify_Context, indent_increment) == size_of(rawptr))
#assert(offset_of(Register_Binding, size) == size_of(rawptr))
#assert(size_of(Register_Binding) == 2 * size_of(rawptr))
#assert(offset_of(Register_Bindings, regs) == size_of(rawptr))
#assert(size_of(Register_Bindings) == 2 * size_of(rawptr))

when size_of(rawptr) == 8 {
	#assert(offset_of(Pure, op) == 8)
	#assert(size_of(Pure) == 48)
	#assert(offset_of(type_of(Pure{}.op.var), hash) == 8)
	#assert(offset_of(type_of(Pure{}.op.var), kind) == 16)
	#assert(offset_of(type_of(Pure{}.op.ite), x) == 8)
	#assert(offset_of(type_of(Pure{}.op.ite), y) == 16)
	#assert(offset_of(type_of(Pure{}.op.let), hash) == 8)
	#assert(offset_of(type_of(Pure{}.op.let), value) == 16)
	#assert(offset_of(type_of(Pure{}.op.let), body) == 24)
	#assert(offset_of(type_of(Pure{}.op.binop), y) == 8)
	#assert(offset_of(type_of(Pure{}.op.shift), x) == 8)
	#assert(offset_of(type_of(Pure{}.op.shift), y) == 16)
	#assert(offset_of(type_of(Pure{}.op.cast_), fill) == 8)
	#assert(offset_of(type_of(Pure{}.op.cast_), value) == 16)
	#assert(offset_of(type_of(Pure{}.op.append), low) == 8)
	#assert(offset_of(type_of(Pure{}.op.load), key) == 8)
	#assert(offset_of(type_of(Pure{}.op.loadw), key) == 8)
	#assert(offset_of(type_of(Pure{}.op.loadw), n_bits) == 16)
	#assert(offset_of(type_of(Pure{}.op.float), bits) == 8)
	#assert(offset_of(type_of(Pure{}.op.fcast_int), rounding) == 8)
	#assert(offset_of(type_of(Pure{}.op.fcast_int), x) == 24)
	#assert(offset_of(type_of(Pure{}.op.fcast_float), rounding) == 8)
	#assert(offset_of(type_of(Pure{}.op.fcast_float), bits) == 24)
	#assert(offset_of(type_of(Pure{}.op.fconvert), rounding) == 8)
	#assert(offset_of(type_of(Pure{}.op.fconvert), x) == 24)
	#assert(offset_of(type_of(Pure{}.op.frequal), y) == 4)
	#assert(offset_of(type_of(Pure{}.op.fexcept), x) == 8)
	#assert(offset_of(type_of(Pure{}.op.unop_rounded), x) == 16)
	#assert(offset_of(type_of(Pure{}.op.binop_rounded), x) == 16)
	#assert(offset_of(type_of(Pure{}.op.binop_rounded), y) == 24)
	#assert(offset_of(type_of(Pure{}.op.fmad), x) == 16)
	#assert(offset_of(type_of(Pure{}.op.fmad), y) == 24)
	#assert(offset_of(type_of(Pure{}.op.fmad), z) == 32)
	#assert(offset_of(type_of(Pure{}.op.hybrid), x) == 16)
	#assert(offset_of(type_of(Pure{}.op.hybrid), n) == 24)
	#assert(offset_of(Effect, op) == 8)
	#assert(size_of(Effect) == 40)
	#assert(offset_of(type_of(Effect{}.op.set), hash) == 8)
	#assert(offset_of(type_of(Effect{}.op.set), is_local) == 16)
	#assert(offset_of(type_of(Effect{}.op.set), x) == 24)
	#assert(offset_of(type_of(Effect{}.op.seq), y) == 8)
	#assert(offset_of(type_of(Effect{}.op.blk), data_effect) == 8)
	#assert(offset_of(type_of(Effect{}.op.blk), control_effect) == 16)
	#assert(offset_of(type_of(Effect{}.op.repeat), data_effect) == 8)
	#assert(offset_of(type_of(Effect{}.op.branch), true_effect) == 8)
	#assert(offset_of(type_of(Effect{}.op.branch), false_effect) == 16)
	#assert(offset_of(type_of(Effect{}.op.store), key) == 8)
	#assert(offset_of(type_of(Effect{}.op.store), value) == 16)
	#assert(offset_of(Event, data) == 8)
	#assert(size_of(Event) == 40)
	#assert(offset_of(type_of(Event{}.data.pc_write), new_pc) == 8)
	#assert(offset_of(type_of(Event{}.data.mem_read), address) == 8)
	#assert(offset_of(type_of(Event{}.data.mem_read), value) == 16)
	#assert(offset_of(type_of(Event{}.data.mem_write), address) == 8)
	#assert(offset_of(type_of(Event{}.data.mem_write), old_value) == 16)
	#assert(offset_of(type_of(Event{}.data.mem_write), new_value) == 24)
	#assert(offset_of(type_of(Event{}.data.var_read), value) == 8)
	#assert(offset_of(type_of(Event{}.data.var_write), old_value) == 8)
	#assert(offset_of(type_of(Event{}.data.var_write), new_value) == 16)
	#assert(offset_of(Vm, local_vars) == 16)
	#assert(offset_of(Vm, local_pure_vars) == 32)
	#assert(offset_of(Vm, vm_memory) == 48)
	#assert(offset_of(Vm, val_count) == 104)
	#assert(offset_of(Vm, lab_count) == 108)
	#assert(offset_of(Vm, addr_size) == 112)
	#assert(offset_of(Vm, vm_global_label_table) == 120)
	#assert(offset_of(Vm, vm_local_label_table) == 128)
	#assert(offset_of(Vm, pc) == 136)
	#assert(offset_of(Vm, op_handler_pure_table) == 144)
	#assert(offset_of(Vm, op_handler_effect_table) == 152)
	#assert(offset_of(Vm, events) == 160)
	#assert(offset_of(Vm, big_endian) == 168)
	#assert(offset_of(Vm, halt_exceptions) == 172)
	#assert(offset_of(Vm, halt) == 176)
	#assert(size_of(Vm) == 184)
}
