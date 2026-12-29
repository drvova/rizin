// SPDX-FileCopyrightText: 2017-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017-2020 cgvwzq
// SPDX-License-Identifier: LGPL-3.0-only

// http://webassembly.org/docs/binary-encoding/#module-structure

#include <rz_asm.h>
#include <rz_lib.h>
#include <string.h>

#include "wasm.h"
#include "../../../bin/format/wasm/wasm.h"

static WasmOpDef opcodes[256] = {
	[WASM_OP_TRAP] = { "trap", 1, 1 },
	[WASM_OP_NOP] = { "nop", 1, 1 },
	[WASM_OP_BLOCK] = { "block", 2, 2 },
	[WASM_OP_LOOP] = { "loop", 2, 2 },
	[WASM_OP_IF] = { "if", 2, 2 },
	[WASM_OP_ELSE] = { "else", 1, 1 },
	[WASM_OP_END] = { "end", 1, 1 },
	[WASM_OP_BR] = { "br", 2, 2 },
	[WASM_OP_BRIF] = { "br_if", 2, 2 },
	[WASM_OP_BRTABLE] = { "brtable", 3, 0 },
	[WASM_OP_RETURN] = { "return", 1, 1 },
	[WASM_OP_CALL] = { "call", 2, 2 },
	[WASM_OP_CALLINDIRECT] = { "call_indirect", 3, 3 },
	[WASM_OP_RETURNCALL] = { "return_call", 2, 2 },
	[WASM_OP_RETURNCALLINDIRECT] = { "return_call_indirect", 3, 3 },
	[WASM_OP_DROP] = { "drop", 1, 1 },
	[WASM_OP_SELECT] = { "select", 1, 1 },
	[WASM_OP_SELECTTYPED] = { "select", 3, 0 },
	[WASM_OP_GETLOCAL] = { "get_local", 2, 2 },
	[WASM_OP_SETLOCAL] = { "set_local", 2, 2 },
	[WASM_OP_TEELOCAL] = { "tee_local", 2, 2 },
	[WASM_OP_GETGLOBAL] = { "get_global", 2, 2 },
	[WASM_OP_SETGLOBAL] = { "set_global", 2, 2 },
	[WASM_OP_TABLEGET] = { "table.get", 2, 2 },
	[WASM_OP_TABLESET] = { "table.set", 2, 2 },
	[WASM_OP_I32LOAD] = { "i32.load", 3, 3 },
	[WASM_OP_I64LOAD] = { "i64.load", 3, 3 },
	[WASM_OP_F32LOAD] = { "f32.load", 3, 3 },
	[WASM_OP_F64LOAD] = { "f64.load", 3, 3 },
	[WASM_OP_I32LOAD8S] = { "i32.load8_s", 3, 3 },
	[WASM_OP_I32LOAD8U] = { "i32.load8_u", 3, 3 },
	[WASM_OP_I32LOAD16S] = { "i32.load16_s", 3, 3 },
	[WASM_OP_I32LOAD16U] = { "i32.load16_u", 3, 3 },
	[WASM_OP_I64LOAD8S] = { "i64.load8_s", 3, 3 },
	[WASM_OP_I64LOAD8U] = { "i64.load8_u", 3, 3 },
	[WASM_OP_I64LOAD16S] = { "i64.load16_s", 3, 3 },
	[WASM_OP_I64LOAD16U] = { "i64.load16_u", 3, 3 },
	[WASM_OP_I64LOAD32S] = { "i64.load32_s", 3, 3 },
	[WASM_OP_I64LOAD32U] = { "i64.load32_u", 3, 3 },
	[WASM_OP_I32STORE] = { "i32.store", 3, 3 },
	[WASM_OP_I64STORE] = { "i64.store", 3, 3 },
	[WASM_OP_F32STORE] = { "f32.store", 3, 3 },
	[WASM_OP_F64STORE] = { "f64.store", 3, 3 },
	[WASM_OP_I32STORE8] = { "i32.store8", 3, 3 },
	[WASM_OP_I32STORE16] = { "i32.store16", 3, 3 },
	[WASM_OP_I64STORE8] = { "i64.store8", 3, 3 },
	[WASM_OP_I64STORE16] = { "i64.store16", 3, 3 },
	[WASM_OP_I64STORE32] = { "i64.store32", 3, 3 },
	[WASM_OP_CURRENTMEMORY] = { "current_memory", 2, 2 },
	[WASM_OP_GROWMEMORY] = { "grow_memory", 2, 2 },
	[WASM_OP_I32CONST] = { "i32.const", 2, 2 },
	[WASM_OP_I64CONST] = { "i64.const", 2, 2 },
	[WASM_OP_F32CONST] = { "f32.const", 2, 2 },
	[WASM_OP_F64CONST] = { "f64.const", 2, 2 },
	[WASM_OP_I32EQZ] = { "i32.eqz", 1, 1 },
	[WASM_OP_I32EQ] = { "i32.eq", 1, 1 },
	[WASM_OP_I32NE] = { "i32.ne", 1, 1 },
	[WASM_OP_I32LTS] = { "i32.lt_s", 1, 1 },
	[WASM_OP_I32LTU] = { "i32.lt_u", 1, 1 },
	[WASM_OP_I32GTS] = { "i32.gt_s", 1, 1 },
	[WASM_OP_I32GTU] = { "i32.gt_u", 1, 1 },
	[WASM_OP_I32LES] = { "i32.le_s", 1, 1 },
	[WASM_OP_I32LEU] = { "i32.le_u", 1, 1 },
	[WASM_OP_I32GES] = { "i32.ge_s", 1, 1 },
	[WASM_OP_I32GEU] = { "i32.ge_u", 1, 1 },
	[WASM_OP_I64EQZ] = { "i64.eqz", 1, 1 },
	[WASM_OP_I64EQ] = { "i64.eq", 1, 1 },
	[WASM_OP_I64NE] = { "i64.ne", 1, 1 },
	[WASM_OP_I64LTS] = { "i64.lt_s", 1, 1 },
	[WASM_OP_I64LTU] = { "i64.lt_u", 1, 1 },
	[WASM_OP_I64GTS] = { "i64.gt_s", 1, 1 },
	[WASM_OP_I64GTU] = { "i64.gt_u", 1, 1 },
	[WASM_OP_I64LES] = { "i64.le_s", 1, 1 },
	[WASM_OP_I64LEU] = { "i64.le_u", 1, 1 },
	[WASM_OP_I64GES] = { "i64.ge_s", 1, 1 },
	[WASM_OP_I64GEU] = { "i64.ge_u", 1, 1 },
	[WASM_OP_F32EQ] = { "f32.eq", 1, 1 },
	[WASM_OP_F32NE] = { "f32.ne", 1, 1 },
	[WASM_OP_F32LT] = { "f32.lt", 1, 1 },
	[WASM_OP_F32GT] = { "f32.gt", 1, 1 },
	[WASM_OP_F32LE] = { "f32.le", 1, 1 },
	[WASM_OP_F32GE] = { "f32.ge", 1, 1 },
	[WASM_OP_F64EQ] = { "f64.eq", 1, 1 },
	[WASM_OP_F64NE] = { "f64.ne", 1, 1 },
	[WASM_OP_F64LT] = { "f64.lt", 1, 1 },
	[WASM_OP_F64GT] = { "f64.gt", 1, 1 },
	[WASM_OP_F64LE] = { "f64.le", 1, 1 },
	[WASM_OP_F64GE] = { "f64.ge", 1, 1 },
	[WASM_OP_I32CLZ] = { "i32.clz", 1, 1 },
	[WASM_OP_I32CTZ] = { "i32.ctz", 1, 1 },
	[WASM_OP_I32POPCNT] = { "i32.popcnt", 1, 1 },
	[WASM_OP_I32ADD] = { "i32.add", 1, 1 },
	[WASM_OP_I32SUB] = { "i32.sub", 1, 1 },
	[WASM_OP_I32MUL] = { "i32.mul", 1, 1 },
	[WASM_OP_I32DIVS] = { "i32.div_s", 1, 1 },
	[WASM_OP_I32DIVU] = { "i32.div_u", 1, 1 },
	[WASM_OP_I32REMS] = { "i32.rem_s", 1, 1 },
	[WASM_OP_I32REMU] = { "i32.rem_u", 1, 1 },
	[WASM_OP_I32AND] = { "i32.and", 1, 1 },
	[WASM_OP_I32OR] = { "i32.or", 1, 1 },
	[WASM_OP_I32XOR] = { "i32.xor", 1, 1 },
	[WASM_OP_I32SHL] = { "i32.shl", 1, 1 },
	[WASM_OP_I32SHRS] = { "i32.shr_s", 1, 1 },
	[WASM_OP_I32SHRU] = { "i32.shr_u", 1, 1 },
	[WASM_OP_I32ROTL] = { "i32.rotl", 1, 1 },
	[WASM_OP_I32ROTR] = { "i32.rotr", 1, 1 },
	[WASM_OP_I64CLZ] = { "i64.clz", 1, 1 },
	[WASM_OP_I64CTZ] = { "i64.ctz", 1, 1 },
	[WASM_OP_I64POPCNT] = { "i64.popcnt", 1, 1 },
	[WASM_OP_I64ADD] = { "i64.add", 1, 1 },
	[WASM_OP_I64SUB] = { "i64.sub", 1, 1 },
	[WASM_OP_I64MUL] = { "i64.mul", 1, 1 },
	[WASM_OP_I64DIVS] = { "i64.div_s", 1, 1 },
	[WASM_OP_I64DIVU] = { "i64.div_u", 1, 1 },
	[WASM_OP_I64REMS] = { "i64.rem_s", 1, 1 },
	[WASM_OP_I64REMU] = { "i64.rem_u", 1, 1 },
	[WASM_OP_I64AND] = { "i64.and", 1, 1 },
	[WASM_OP_I64OR] = { "i64.or", 1, 1 },
	[WASM_OP_I64XOR] = { "i64.xor", 1, 1 },
	[WASM_OP_I64SHL] = { "i64.shl", 1, 1 },
	[WASM_OP_I64SHRS] = { "i64.shr_s", 1, 1 },
	[WASM_OP_I64SHRU] = { "i64.shr_u", 1, 1 },
	[WASM_OP_I64ROTL] = { "i64.rotl", 1, 1 },
	[WASM_OP_I64ROTR] = { "i64.rotr", 1, 1 },
	[WASM_OP_F32ABS] = { "f32.abs", 1, 1 },
	[WASM_OP_F32NEG] = { "f32.neg", 1, 1 },
	[WASM_OP_F32CEIL] = { "f32.ceil", 1, 1 },
	[WASM_OP_F32FLOOR] = { "f32.floor", 1, 1 },
	[WASM_OP_F32TRUNC] = { "f32.trunc", 1, 1 },
	[WASM_OP_F32NEAREST] = { "f32.nearest", 1, 1 },
	[WASM_OP_F32SQRT] = { "f32.sqrt", 1, 1 },
	[WASM_OP_F32ADD] = { "f32.add", 1, 1 },
	[WASM_OP_F32SUB] = { "f32.sub", 1, 1 },
	[WASM_OP_F32MUL] = { "f32.mul", 1, 1 },
	[WASM_OP_F32DIV] = { "f32.div", 1, 1 },
	[WASM_OP_F32MIN] = { "f32.min", 1, 1 },
	[WASM_OP_F32MAX] = { "f32.max", 1, 1 },
	[WASM_OP_F32COPYSIGN] = { "f32.copysign", 1, 1 },
	[WASM_OP_F64ABS] = { "f64.abs", 1, 1 },
	[WASM_OP_F64NEG] = { "f64.neg", 1, 1 },
	[WASM_OP_F64CEIL] = { "f64.ceil", 1, 1 },
	[WASM_OP_F64FLOOR] = { "f64.floor", 1, 1 },
	[WASM_OP_F64TRUNC] = { "f64.trunc", 1, 1 },
	[WASM_OP_F64NEAREST] = { "f64.nearest", 1, 1 },
	[WASM_OP_F64SQRT] = { "f64.sqrt", 1, 1 },
	[WASM_OP_F64ADD] = { "f64.add", 1, 1 },
	[WASM_OP_F64SUB] = { "f64.sub", 1, 1 },
	[WASM_OP_F64MUL] = { "f64.mul", 1, 1 },
	[WASM_OP_F64DIV] = { "f64.div", 1, 1 },
	[WASM_OP_F64MIN] = { "f64.min", 1, 1 },
	[WASM_OP_F64MAX] = { "f64.max", 1, 1 },
	[WASM_OP_F64COPYSIGN] = { "f64.copysign", 1, 1 },
	[WASM_OP_I32WRAPI64] = { "i32.wrap/i64", 1, 1 },
	[WASM_OP_I32TRUNCSF32] = { "i32.trunc_s/f32", 1, 1 },
	[WASM_OP_I32TRUNCUF32] = { "i32.trunc_u/f32", 1, 1 },
	[WASM_OP_I32TRUNCSF64] = { "i32.trunc_s/f64", 1, 1 },
	[WASM_OP_I32TRUNCUF64] = { "i32.trunc_u/f64", 1, 1 },
	[WASM_OP_I64EXTENDSI32] = { "i64.extend_s/i32", 1, 1 },
	[WASM_OP_I64EXTENDUI32] = { "i64.extend_u/i32", 1, 1 },
	[WASM_OP_I64TRUNCSF32] = { "i64.trunc_s/f32", 1, 1 },
	[WASM_OP_I64TRUNCUF32] = { "i64.trunc_u/f32", 1, 1 },
	[WASM_OP_I64TRUNCSF64] = { "i64.trunc_s/f64", 1, 1 },
	[WASM_OP_I64TRUNCUF64] = { "i64.trunc_u/f64", 1, 1 },
	[WASM_OP_F32CONVERTSI32] = { "f32.convert_s/i32", 1, 1 },
	[WASM_OP_F32CONVERTUI32] = { "f32.convert_u/i32", 1, 1 },
	[WASM_OP_F32CONVERTSI64] = { "f32.convert_s/i64", 1, 1 },
	[WASM_OP_F32CONVERTUI64] = { "f32.convert_u/i64", 1, 1 },
	[WASM_OP_F32DEMOTEF64] = { "f32.demote/f64", 1, 1 },
	[WASM_OP_F64CONVERTSI32] = { "f64.convert_s/i32", 1, 1 },
	[WASM_OP_F64CONVERTUI32] = { "f64.convert_u/i32", 1, 1 },
	[WASM_OP_F64CONVERTSI64] = { "f64.convert_s/i64", 1, 1 },
	[WASM_OP_F64CONVERTUI64] = { "f64.convert_u/i64", 1, 1 },
	[WASM_OP_F64PROMOTEF32] = { "f64.promote/f32", 1, 1 },
	[WASM_OP_I32REINTERPRETF32] = { "i32.reinterpret/f32", 1, 1 },
	[WASM_OP_I64REINTERPRETF64] = { "i64.reinterpret/f64", 1, 1 },
	[WASM_OP_F32REINTERPRETI32] = { "f32.reinterpret/i32", 1, 1 },
	[WASM_OP_F64REINTERPRETI64] = { "f64.reinterpret/i64", 1, 1 },

	// Sign extensions
	[WASM_OP_I32EXTEND8S] = { "i32.extend8_s", 1, 1 },
	[WASM_OP_I32EXTEND16S] = { "i32.extend16_s", 1, 1 },
	[WASM_OP_I64EXTEND8S] = { "i64.extend8_s", 1, 1 },
	[WASM_OP_I64EXTEND16S] = { "i64.extend16_s", 1, 1 },
	[WASM_OP_I64EXTEND32S] = { "i64.extend32_s", 1, 1 },
	[WASM_OP_REFNULL] = { "ref.null", 2, 2 },
	[WASM_OP_REFISNULL] = { "ref.is_null", 1, 1 },
	[WASM_OP_REFFUNC] = { "ref.func", 2, 2 },
};

static WasmOpDef opcodes_threads[256] = {
	[WASM_OP_ATOMICNOTIFY] = { "atomic.notify", 3, 3 },
	[WASM_OP_I32ATOMICWAIT] = { "i32.atomic.wait", 3, 3 },
	[WASM_OP_I64ATOMICWAIT] = { "i64.atomic.wait", 3, 3 },
	[WASM_OP_ATOMICFENCE] = { "atomic.fence", 2, 2 },
	[WASM_OP_I32ATOMICLOAD] = { "i32.atomic.load", 3, 3 },
	[WASM_OP_I64ATOMICLOAD] = { "i64.atomic.load", 3, 3 },
	[WASM_OP_I32ATOMICLOAD8U] = { "i32.atomic.load8_u", 3, 3 },
	[WASM_OP_I32ATOMICLOAD16U] = { "i32.atomic.load16_u", 3, 3 },
	[WASM_OP_I64ATOMICLOAD8U] = { "i64.atomic.load8_u", 3, 3 },
	[WASM_OP_I64ATOMICLOAD16U] = { "i64.atomic.load16_u", 3, 3 },
	[WASM_OP_I64ATOMICLOAD32U] = { "i64.atomic.load32_u", 3, 3 },
	[WASM_OP_I32ATOMICSTORE] = { "i32.atomic.store", 3, 3 },
	[WASM_OP_I64ATOMICSTORE] = { "i64.atomic.store", 3, 3 },
	[WASM_OP_I32ATOMICSTORE8] = { "i32.atomic.store8", 3, 3 },
	[WASM_OP_I32ATOMICSTORE16] = { "i32.atomic.store16", 3, 3 },
	[WASM_OP_I64ATOMICSTORE8] = { "i64.atomic.store8", 3, 3 },
	[WASM_OP_I64ATOMICSTORE16] = { "i64.atomic.store16", 3, 3 },
	[WASM_OP_I64ATOMICSTORE32] = { "i64.atomic.store32", 3, 3 },
	[WASM_OP_I32ATOMICRMWADD] = { "i32.atomic.rmw.add", 3, 3 },
	[WASM_OP_I64ATOMICRMWADD] = { "i64.atomic.rmw.add", 3, 3 },
	[WASM_OP_I32ATOMICRMW8UADD] = { "i32.atomic.rmw8_u.add", 3, 3 },
	[WASM_OP_I32ATOMICRMW16UADD] = { "i32.atomic.rmw16_u.add", 3, 3 },
	[WASM_OP_I64ATOMICRMW8UADD] = { "i64.atomic.rmw8_u.add", 3, 3 },
	[WASM_OP_I64ATOMICRMW16UADD] = { "i64.atomic.rmw16_u.add", 3, 3 },
	[WASM_OP_I64ATOMICRMW32UADD] = { "i64.atomic.rmw32_u.add", 3, 3 },
	[WASM_OP_I32ATOMICRMW8USUB] = { "i32.atomic.rmw8_u.sub", 3, 3 },
	[WASM_OP_I32ATOMICRMW16USUB] = { "i32.atomic.rmw16_u.sub", 3, 3 },
	[WASM_OP_I32ATOMICRMWSUB] = { "i32.atomic.rmw.sub", 3, 3 },
	[WASM_OP_I64ATOMICRMW8USUB] = { "i64.atomic.rmw8_u.sub", 3, 3 },
	[WASM_OP_I64ATOMICRMW16USUB] = { "i64.atomic.rmw16_u.sub", 3, 3 },
	[WASM_OP_I64ATOMICRMW32USUB] = { "i64.atomic.rmw32_u.sub", 3, 3 },
	[WASM_OP_I64ATOMICRMWSUB] = { "i64.atomic.rmw.sub", 3, 3 },
	[WASM_OP_I32ATOMICRMWAND] = { "i32.atomic.rmw.and", 3, 3 },
	[WASM_OP_I64ATOMICRMWAND] = { "i64.atomic.rmw.and", 3, 3 },
	[WASM_OP_I32ATOMICRMW8UAND] = { "i32.atomic.rmw8_u.and", 3, 3 },
	[WASM_OP_I32ATOMICRMW16UAND] = { "i32.atomic.rmw16_u.and", 3, 3 },
	[WASM_OP_I64ATOMICRMW8UAND] = { "i64.atomic.rmw8_u.and", 3, 3 },
	[WASM_OP_I64ATOMICRMW16UAND] = { "i64.atomic.rmw16_u.and", 3, 3 },
	[WASM_OP_I64ATOMICRMW32UAND] = { "i64.atomic.rmw32_u.and", 3, 3 },
	[WASM_OP_I32ATOMICRMWOR] = { "i32.atomic.rmw.or", 3, 3 },
	[WASM_OP_I64ATOMICRMWOR] = { "i64.atomic.rmw.or", 3, 3 },
	[WASM_OP_I32ATOMICRMW8UOR] = { "i32.atomic.rmw8_u.or", 3, 3 },
	[WASM_OP_I32ATOMICRMW16UOR] = { "i32.atomic.rmw16_u.or", 3, 3 },
	[WASM_OP_I64ATOMICRMW8UOR] = { "i64.atomic.rmw8_u.or", 3, 3 },
	[WASM_OP_I64ATOMICRMW16UOR] = { "i64.atomic.rmw16_u.or", 3, 3 },
	[WASM_OP_I64ATOMICRMW32UOR] = { "i64.atomic.rmw32_u.or", 3, 3 },
	[WASM_OP_I32ATOMICRMWXOR] = { "i32.atomic.rmw.xor", 3, 3 },
	[WASM_OP_I64ATOMICRMWXOR] = { "i64.atomic.rmw.xor", 3, 3 },
	[WASM_OP_I32ATOMICRMW8UXOR] = { "i32.atomic.rmw8_u.xor", 3, 3 },
	[WASM_OP_I32ATOMICRMW16UXOR] = { "i32.atomic.rmw16_u.xor", 3, 3 },
	[WASM_OP_I64ATOMICRMW8UXOR] = { "i64.atomic.rmw8_u.xor", 3, 3 },
	[WASM_OP_I64ATOMICRMW16UXOR] = { "i64.atomic.rmw16_u.xor", 3, 3 },
	[WASM_OP_I64ATOMICRMW32UXOR] = { "i64.atomic.rmw32_u.xor", 3, 3 },
	[WASM_OP_I32ATOMICRMWXCHG] = { "i32.atomic.rmw.xchg", 3, 3 },
	[WASM_OP_I64ATOMICRMWXCHG] = { "i64.atomic.rmw.xchg", 3, 3 },
	[WASM_OP_I32ATOMICRMW8UXCHG] = { "i32.atomic.rmw8_u.xchg", 3, 3 },
	[WASM_OP_I32ATOMICRMW16UXCHG] = { "i32.atomic.rmw16_u.xchg", 3, 3 },
	[WASM_OP_I64ATOMICRMW8UXCHG] = { "i64.atomic.rmw8_u.xchg", 3, 3 },
	[WASM_OP_I64ATOMICRMW16UXCHG] = { "i64.atomic.rmw16_u.xchg", 3, 3 },
	[WASM_OP_I64ATOMICRMW32UXCHG] = { "i64.atomic.rmw32_u.xchg", 3, 3 },
	[WASM_OP_I32ATOMICRMWCMPXCHG] = { "i32.atomic.rmw.cmpxchg", 3, 3 },
	[WASM_OP_I64ATOMICRMWCMPXCHG] = { "i64.atomic.rmw.cmpxchg", 3, 3 },
	[WASM_OP_I32ATOMICRMW8UCMPXCHG] = { "i32.atomic.rmw8_u.cmpxchg", 3, 3 },
	[WASM_OP_I32ATOMICRMW16UCMPXCHG] = { "i32.atomic.rmw16_u.cmpxchg", 3, 3 },
	[WASM_OP_I64ATOMICRMW8UCMPXCHG] = { "i64.atomic.rmw8_u.cmpxchg", 3, 3 },
	[WASM_OP_I64ATOMICRMW16UCMPXCHG] = { "i64.atomic.rmw16_u.cmpxchg", 3, 3 },
	[WASM_OP_I64ATOMICRMW32UCMPXCHG] = { "i64.atomic.rmw32_u.cmpxchg", 3, 3 }
};

/// The operands which follow the opcode of a vector instruction.
typedef enum {
	SIMD_NONE,
	SIMD_MEMORY, ///< alignment and offset
	SIMD_MEMORY_AND_LANE,
	SIMD_BYTES,
	SIMD_LANE,
} SimdOperands;

typedef struct {
	const char *txt; ///< NULL if the opcode does not exist
	SimdOperands operands;
} SimdOpDef;

// After the prefix 0xfd, as LEB128 number. The numbers from 0x100 on are the relaxed instructions.
static const SimdOpDef opcodes_simd[] = {
	[0x00] = { "v128.load", SIMD_MEMORY },
	[0x01] = { "v128.load8x8_s", SIMD_MEMORY },
	[0x02] = { "v128.load8x8_u", SIMD_MEMORY },
	[0x03] = { "v128.load16x4_s", SIMD_MEMORY },
	[0x04] = { "v128.load16x4_u", SIMD_MEMORY },
	[0x05] = { "v128.load32x2_s", SIMD_MEMORY },
	[0x06] = { "v128.load32x2_u", SIMD_MEMORY },
	[0x07] = { "v128.load8_splat", SIMD_MEMORY },
	[0x08] = { "v128.load16_splat", SIMD_MEMORY },
	[0x09] = { "v128.load32_splat", SIMD_MEMORY },
	[0x0a] = { "v128.load64_splat", SIMD_MEMORY },
	[0x0b] = { "v128.store", SIMD_MEMORY },
	[0x0c] = { "v128.const", SIMD_BYTES },
	[0x0d] = { "i8x16.shuffle", SIMD_BYTES },
	[0x0e] = { "i8x16.swizzle" },
	[0x0f] = { "i8x16.splat" },
	[0x10] = { "i16x8.splat" },
	[0x11] = { "i32x4.splat" },
	[0x12] = { "i64x2.splat" },
	[0x13] = { "f32x4.splat" },
	[0x14] = { "f64x2.splat" },
	[0x15] = { "i8x16.extract_lane_s", SIMD_LANE },
	[0x16] = { "i8x16.extract_lane_u", SIMD_LANE },
	[0x17] = { "i8x16.replace_lane", SIMD_LANE },
	[0x18] = { "i16x8.extract_lane_s", SIMD_LANE },
	[0x19] = { "i16x8.extract_lane_u", SIMD_LANE },
	[0x1a] = { "i16x8.replace_lane", SIMD_LANE },
	[0x1b] = { "i32x4.extract_lane", SIMD_LANE },
	[0x1c] = { "i32x4.replace_lane", SIMD_LANE },
	[0x1d] = { "i64x2.extract_lane", SIMD_LANE },
	[0x1e] = { "i64x2.replace_lane", SIMD_LANE },
	[0x1f] = { "f32x4.extract_lane", SIMD_LANE },
	[0x20] = { "f32x4.replace_lane", SIMD_LANE },
	[0x21] = { "f64x2.extract_lane", SIMD_LANE },
	[0x22] = { "f64x2.replace_lane", SIMD_LANE },
	[0x23] = { "i8x16.eq" },
	[0x24] = { "i8x16.ne" },
	[0x25] = { "i8x16.lt_s" },
	[0x26] = { "i8x16.lt_u" },
	[0x27] = { "i8x16.gt_s" },
	[0x28] = { "i8x16.gt_u" },
	[0x29] = { "i8x16.le_s" },
	[0x2a] = { "i8x16.le_u" },
	[0x2b] = { "i8x16.ge_s" },
	[0x2c] = { "i8x16.ge_u" },
	[0x2d] = { "i16x8.eq" },
	[0x2e] = { "i16x8.ne" },
	[0x2f] = { "i16x8.lt_s" },
	[0x30] = { "i16x8.lt_u" },
	[0x31] = { "i16x8.gt_s" },
	[0x32] = { "i16x8.gt_u" },
	[0x33] = { "i16x8.le_s" },
	[0x34] = { "i16x8.le_u" },
	[0x35] = { "i16x8.ge_s" },
	[0x36] = { "i16x8.ge_u" },
	[0x37] = { "i32x4.eq" },
	[0x38] = { "i32x4.ne" },
	[0x39] = { "i32x4.lt_s" },
	[0x3a] = { "i32x4.lt_u" },
	[0x3b] = { "i32x4.gt_s" },
	[0x3c] = { "i32x4.gt_u" },
	[0x3d] = { "i32x4.le_s" },
	[0x3e] = { "i32x4.le_u" },
	[0x3f] = { "i32x4.ge_s" },
	[0x40] = { "i32x4.ge_u" },
	[0x41] = { "f32x4.eq" },
	[0x42] = { "f32x4.ne" },
	[0x43] = { "f32x4.lt" },
	[0x44] = { "f32x4.gt" },
	[0x45] = { "f32x4.le" },
	[0x46] = { "f32x4.ge" },
	[0x47] = { "f64x2.eq" },
	[0x48] = { "f64x2.ne" },
	[0x49] = { "f64x2.lt" },
	[0x4a] = { "f64x2.gt" },
	[0x4b] = { "f64x2.le" },
	[0x4c] = { "f64x2.ge" },
	[0x4d] = { "v128.not" },
	[0x4e] = { "v128.and" },
	[0x4f] = { "v128.andnot" },
	[0x50] = { "v128.or" },
	[0x51] = { "v128.xor" },
	[0x52] = { "v128.bitselect" },
	[0x53] = { "v128.any_true" },
	[0x54] = { "v128.load8_lane", SIMD_MEMORY_AND_LANE },
	[0x55] = { "v128.load16_lane", SIMD_MEMORY_AND_LANE },
	[0x56] = { "v128.load32_lane", SIMD_MEMORY_AND_LANE },
	[0x57] = { "v128.load64_lane", SIMD_MEMORY_AND_LANE },
	[0x58] = { "v128.store8_lane", SIMD_MEMORY_AND_LANE },
	[0x59] = { "v128.store16_lane", SIMD_MEMORY_AND_LANE },
	[0x5a] = { "v128.store32_lane", SIMD_MEMORY_AND_LANE },
	[0x5b] = { "v128.store64_lane", SIMD_MEMORY_AND_LANE },
	[0x5c] = { "v128.load32_zero", SIMD_MEMORY },
	[0x5d] = { "v128.load64_zero", SIMD_MEMORY },
	[0x5e] = { "f32x4.demote_f64x2_zero" },
	[0x5f] = { "f64x2.promote_low_f32x4" },
	[0x60] = { "i8x16.abs" },
	[0x61] = { "i8x16.neg" },
	[0x62] = { "i8x16.popcnt" },
	[0x63] = { "i8x16.all_true" },
	[0x64] = { "i8x16.bitmask" },
	[0x65] = { "i8x16.narrow_i16x8_s" },
	[0x66] = { "i8x16.narrow_i16x8_u" },
	[0x67] = { "f32x4.ceil" },
	[0x68] = { "f32x4.floor" },
	[0x69] = { "f32x4.trunc" },
	[0x6a] = { "f32x4.nearest" },
	[0x6b] = { "i8x16.shl" },
	[0x6c] = { "i8x16.shr_s" },
	[0x6d] = { "i8x16.shr_u" },
	[0x6e] = { "i8x16.add" },
	[0x6f] = { "i8x16.add_sat_s" },
	[0x70] = { "i8x16.add_sat_u" },
	[0x71] = { "i8x16.sub" },
	[0x72] = { "i8x16.sub_sat_s" },
	[0x73] = { "i8x16.sub_sat_u" },
	[0x74] = { "f64x2.ceil" },
	[0x75] = { "f64x2.floor" },
	[0x76] = { "i8x16.min_s" },
	[0x77] = { "i8x16.min_u" },
	[0x78] = { "i8x16.max_s" },
	[0x79] = { "i8x16.max_u" },
	[0x7a] = { "f64x2.trunc" },
	[0x7b] = { "i8x16.avgr_u" },
	[0x7c] = { "i16x8.extadd_pairwise_i8x16_s" },
	[0x7d] = { "i16x8.extadd_pairwise_i8x16_u" },
	[0x7e] = { "i32x4.extadd_pairwise_i16x8_s" },
	[0x7f] = { "i32x4.extadd_pairwise_i16x8_u" },
	[0x80] = { "i16x8.abs" },
	[0x81] = { "i16x8.neg" },
	[0x82] = { "i16x8.q15mulr_sat_s" },
	[0x83] = { "i16x8.all_true" },
	[0x84] = { "i16x8.bitmask" },
	[0x85] = { "i16x8.narrow_i32x4_s" },
	[0x86] = { "i16x8.narrow_i32x4_u" },
	[0x87] = { "i16x8.extend_low_i8x16_s" },
	[0x88] = { "i16x8.extend_high_i8x16_s" },
	[0x89] = { "i16x8.extend_low_i8x16_u" },
	[0x8a] = { "i16x8.extend_high_i8x16_u" },
	[0x8b] = { "i16x8.shl" },
	[0x8c] = { "i16x8.shr_s" },
	[0x8d] = { "i16x8.shr_u" },
	[0x8e] = { "i16x8.add" },
	[0x8f] = { "i16x8.add_sat_s" },
	[0x90] = { "i16x8.add_sat_u" },
	[0x91] = { "i16x8.sub" },
	[0x92] = { "i16x8.sub_sat_s" },
	[0x93] = { "i16x8.sub_sat_u" },
	[0x94] = { "f64x2.nearest" },
	[0x95] = { "i16x8.mul" },
	[0x96] = { "i16x8.min_s" },
	[0x97] = { "i16x8.min_u" },
	[0x98] = { "i16x8.max_s" },
	[0x99] = { "i16x8.max_u" },
	[0x9b] = { "i16x8.avgr_u" },
	[0x9c] = { "i16x8.extmul_low_i8x16_s" },
	[0x9d] = { "i16x8.extmul_high_i8x16_s" },
	[0x9e] = { "i16x8.extmul_low_i8x16_u" },
	[0x9f] = { "i16x8.extmul_high_i8x16_u" },
	[0xa0] = { "i32x4.abs" },
	[0xa1] = { "i32x4.neg" },
	[0xa3] = { "i32x4.all_true" },
	[0xa4] = { "i32x4.bitmask" },
	[0xa7] = { "i32x4.extend_low_i16x8_s" },
	[0xa8] = { "i32x4.extend_high_i16x8_s" },
	[0xa9] = { "i32x4.extend_low_i16x8_u" },
	[0xaa] = { "i32x4.extend_high_i16x8_u" },
	[0xab] = { "i32x4.shl" },
	[0xac] = { "i32x4.shr_s" },
	[0xad] = { "i32x4.shr_u" },
	[0xae] = { "i32x4.add" },
	[0xb1] = { "i32x4.sub" },
	[0xb5] = { "i32x4.mul" },
	[0xb6] = { "i32x4.min_s" },
	[0xb7] = { "i32x4.min_u" },
	[0xb8] = { "i32x4.max_s" },
	[0xb9] = { "i32x4.max_u" },
	[0xba] = { "i32x4.dot_i16x8_s" },
	[0xbc] = { "i32x4.extmul_low_i16x8_s" },
	[0xbd] = { "i32x4.extmul_high_i16x8_s" },
	[0xbe] = { "i32x4.extmul_low_i16x8_u" },
	[0xbf] = { "i32x4.extmul_high_i16x8_u" },
	[0xc0] = { "i64x2.abs" },
	[0xc1] = { "i64x2.neg" },
	[0xc3] = { "i64x2.all_true" },
	[0xc4] = { "i64x2.bitmask" },
	[0xc7] = { "i64x2.extend_low_i32x4_s" },
	[0xc8] = { "i64x2.extend_high_i32x4_s" },
	[0xc9] = { "i64x2.extend_low_i32x4_u" },
	[0xca] = { "i64x2.extend_high_i32x4_u" },
	[0xcb] = { "i64x2.shl" },
	[0xcc] = { "i64x2.shr_s" },
	[0xcd] = { "i64x2.shr_u" },
	[0xce] = { "i64x2.add" },
	[0xd1] = { "i64x2.sub" },
	[0xd5] = { "i64x2.mul" },
	[0xd6] = { "i64x2.eq" },
	[0xd7] = { "i64x2.ne" },
	[0xd8] = { "i64x2.lt_s" },
	[0xd9] = { "i64x2.gt_s" },
	[0xda] = { "i64x2.le_s" },
	[0xdb] = { "i64x2.ge_s" },
	[0xdc] = { "i64x2.extmul_low_i32x4_s" },
	[0xdd] = { "i64x2.extmul_high_i32x4_s" },
	[0xde] = { "i64x2.extmul_low_i32x4_u" },
	[0xdf] = { "i64x2.extmul_high_i32x4_u" },
	[0xe0] = { "f32x4.abs" },
	[0xe1] = { "f32x4.neg" },
	[0xe3] = { "f32x4.sqrt" },
	[0xe4] = { "f32x4.add" },
	[0xe5] = { "f32x4.sub" },
	[0xe6] = { "f32x4.mul" },
	[0xe7] = { "f32x4.div" },
	[0xe8] = { "f32x4.min" },
	[0xe9] = { "f32x4.max" },
	[0xea] = { "f32x4.pmin" },
	[0xeb] = { "f32x4.pmax" },
	[0xec] = { "f64x2.abs" },
	[0xed] = { "f64x2.neg" },
	[0xef] = { "f64x2.sqrt" },
	[0xf0] = { "f64x2.add" },
	[0xf1] = { "f64x2.sub" },
	[0xf2] = { "f64x2.mul" },
	[0xf3] = { "f64x2.div" },
	[0xf4] = { "f64x2.min" },
	[0xf5] = { "f64x2.max" },
	[0xf6] = { "f64x2.pmin" },
	[0xf7] = { "f64x2.pmax" },
	[0xf8] = { "i32x4.trunc_sat_f32x4_s" },
	[0xf9] = { "i32x4.trunc_sat_f32x4_u" },
	[0xfa] = { "f32x4.convert_i32x4_s" },
	[0xfb] = { "f32x4.convert_i32x4_u" },
	[0xfc] = { "i32x4.trunc_sat_f64x2_s_zero" },
	[0xfd] = { "i32x4.trunc_sat_f64x2_u_zero" },
	[0xfe] = { "f64x2.convert_low_i32x4_s" },
	[0xff] = { "f64x2.convert_low_i32x4_u" },
	[0x100] = { "i8x16.relaxed_swizzle" },
	[0x101] = { "i32x4.relaxed_trunc_f32x4_s" },
	[0x102] = { "i32x4.relaxed_trunc_f32x4_u" },
	[0x103] = { "i32x4.relaxed_trunc_f64x2_s_zero" },
	[0x104] = { "i32x4.relaxed_trunc_f64x2_u_zero" },
	[0x105] = { "f32x4.relaxed_madd" },
	[0x106] = { "f32x4.relaxed_nmadd" },
	[0x107] = { "f64x2.relaxed_madd" },
	[0x108] = { "f64x2.relaxed_nmadd" },
	[0x109] = { "i8x16.relaxed_laneselect" },
	[0x10a] = { "i16x8.relaxed_laneselect" },
	[0x10b] = { "i32x4.relaxed_laneselect" },
	[0x10c] = { "i64x2.relaxed_laneselect" },
	[0x10d] = { "f32x4.relaxed_min" },
	[0x10e] = { "f32x4.relaxed_max" },
	[0x10f] = { "f64x2.relaxed_min" },
	[0x110] = { "f64x2.relaxed_max" },
	[0x111] = { "i16x8.relaxed_q15mulr_s" },
	[0x112] = { "i16x8.relaxed_dot_i8x16_i7x16_s" },
	[0x113] = { "i32x4.relaxed_dot_i8x16_i7x16_add_s" },
};

typedef enum {
	MISC_NONE,
	MISC_INDEX,
	MISC_TWO_INDICES,
	MISC_SEGMENT_AND_INDEX, ///< the text has the index of the memory or table first
} MiscOperands;

typedef struct {
	const char *txt;
	MiscOperands operands;
} MiscOpDef;

// opcodes after the prefix 0xfc
static const MiscOpDef opcodes_misc[] = {
	[WASM_OP_I32TRUNCSATF32S] = { "i32.trunc_sat_f32_s" },
	[WASM_OP_I32TRUNCSATF32U] = { "i32.trunc_sat_f32_u" },
	[WASM_OP_I32TRUNCSATF64S] = { "i32.trunc_sat_f64_s" },
	[WASM_OP_I32TRUNCSATF64U] = { "i32.trunc_sat_f64_u" },
	[WASM_OP_I64TRUNCSATF32S] = { "i64.trunc_sat_f32_s" },
	[WASM_OP_I64TRUNCSATF32U] = { "i64.trunc_sat_f32_u" },
	[WASM_OP_I64TRUNCSATF64S] = { "i64.trunc_sat_f64_s" },
	[WASM_OP_I64TRUNCSATF64U] = { "i64.trunc_sat_f64_u" },
	[WASM_OP_MEMORYINIT] = { "memory.init", MISC_SEGMENT_AND_INDEX },
	[WASM_OP_DATADROP] = { "data.drop", MISC_INDEX },
	[WASM_OP_MEMORYCOPY] = { "memory.copy", MISC_TWO_INDICES },
	[WASM_OP_MEMORYFILL] = { "memory.fill", MISC_INDEX },
	[WASM_OP_TABLEINIT] = { "table.init", MISC_SEGMENT_AND_INDEX },
	[WASM_OP_ELEMDROP] = { "elem.drop", MISC_INDEX },
	[WASM_OP_TABLECOPY] = { "table.copy", MISC_TWO_INDICES },
	[WASM_OP_TABLEGROW] = { "table.grow", MISC_INDEX },
	[WASM_OP_TABLESIZE] = { "table.size", MISC_INDEX },
	[WASM_OP_TABLEFILL] = { "table.fill", MISC_INDEX },
};

#ifndef WASM_NO_ASM
// assembles the given line of wasm assembly.
RZ_IPI int wasm_asm(const char *str, unsigned char *buf, int buf_len) {
	int i = 0, len = 0;
	char tmp[256];
	WasmOpDef *opdef = NULL;
	while ((i < sizeof(tmp) - 1) && str[i] && str[i] != ' ') {
		tmp[i] = str[i];
		i++;
	}
	tmp[i] = 0;
	// Find opcode
	for (i = 0; i < 0xff; i++) {
		opdef = &opcodes[i];
		if (opdef->txt) {
			if (!strcmp(opdef->txt, tmp)) {
				buf[len++] = i;
				break;
			}
		}
	}
	// Check extensions
	if (len == 0) {
		for (i = 0; i < 0xff; i++) {
			opdef = &opcodes_threads[i];
			if (opdef->txt) {
				if (!strcmp(opdef->txt, tmp)) {
					buf[len++] = 0xfe;
					buf[len++] = i;
					break;
				}
			}
		}
	}
	for (i = 0; !len && i < RZ_ARRAY_SIZE(opcodes_misc); i++) {
		if (!strcmp(opcodes_misc[i].txt, tmp)) {
			buf[len++] = 0xfc;
			buf[len++] = i;
		}
	}
	// Abort
	if (len == 0) {
		goto err;
	}
	return len;
err:
	return -1;
}
#endif

typedef struct {
	bool has_memory; ///< the index of the memory is encoded, it is 0 otherwise
	ut32 memory;
	ut32 align;
	ut64 offset;
} MemoryArgument;

/**
 * \brief Read the memory argument behind the first op->len bytes of an instruction and add its size to op->len
 *
 * The bit 6 of the alignment tells that the index of the memory follows. Values from 128 on are not valid.
 */
static bool read_memory_argument(WasmOp *op, const ut8 *buf, int buf_len, MemoryArgument *argument) {
	*argument = (MemoryArgument){ 0 };
	const ut8 *end = buf + buf_len;
	size_t n = read_u32_leb128(buf + op->len, end, &argument->align);
	if (!n) {
		return false;
	}
	op->len += n;
	argument->has_memory = argument->align >= 0x40 && argument->align < 0x80;
	if (argument->has_memory) {
		argument->align -= 0x40;
		n = read_u32_leb128(buf + op->len, end, &argument->memory);
		if (!n) {
			return false;
		}
		op->len += n;
	}
	n = read_u64_leb128(buf + op->len, end, &argument->offset);
	op->len += n;
	return n;
}

static void append_memory_index(RzStrBuf *sb, const MemoryArgument *argument) {
	if (argument->has_memory) {
		rz_strbuf_appendf(sb, " %u", argument->memory);
	}
}

/**
 * \brief Tells if a number in the encoding of a value type or heap type stands for an abstract heap type
 */
static bool is_abstract_heap_type(st64 type) {
	return type >= -0x17 && type <= -0xc;
}

/**
 * \brief Append a heap type, which is the index of a type or an abstract type
 *
 * \return Number of read bytes or 0
 */
static size_t append_heap_type(RzStrBuf *sb, const ut8 *buf, const ut8 *end) {
	st64 type;
	const size_t n = read_i64_leb128(buf, end, &type);
	if (!n || (type < 0 && !is_abstract_heap_type(type))) {
		return 0;
	}
	if (type >= 0) {
		rz_strbuf_appendf(sb, "%" PFMT64d, type);
	} else if (type == -0x10) {
		rz_strbuf_append(sb, "func");
	} else if (type == -0x11) {
		rz_strbuf_append(sb, "extern");
	} else {
		rz_strbuf_append(sb, "?");
	}
	return n;
}

/**
 * \brief Append a value type: a number, vector or reference
 *
 * \return Number of read bytes or 0 if it is no value type
 */
static size_t append_value_type(RzStrBuf *sb, const ut8 *buf, const ut8 *end) {
	if (buf >= end) {
		return 0;
	}
	size_t n = 0;
	switch (*buf) {
	case 0x7f: rz_strbuf_append(sb, "i32"); break;
	case 0x7e: rz_strbuf_append(sb, "i64"); break;
	case 0x7d: rz_strbuf_append(sb, "f32"); break;
	case 0x7c: rz_strbuf_append(sb, "f64"); break;
	case 0x7b: rz_strbuf_append(sb, "v128"); break;
	case 0x70: rz_strbuf_append(sb, "funcref"); break;
	case 0x6f: rz_strbuf_append(sb, "externref"); break;
	case 0x63: // may be null
	case 0x64:
		rz_strbuf_append(sb, *buf == 0x63 ? "(ref null " : "(ref ");
		n = append_heap_type(sb, buf + 1, end);
		if (!n) {
			return 0;
		}
		rz_strbuf_append(sb, ")");
		break;
	default:
		if (!is_abstract_heap_type(*buf - 0x80)) {
			return 0;
		}
		rz_strbuf_append(sb, "?");
		break;
	}
	return 1 + n;
}

// disassemble an instruction from the given buffer.
RZ_IPI int wasm_dis(WasmOp *op, const unsigned char *buf, int buf_len) {
	RzStrBuf *sb = rz_strbuf_new("");
	op->needed = 0;
	if (buf_len < 1) {
		goto err;
	}
	int id = buf[0];
	if (id <= WASM_OP_REFFUNC) {
		op->type = WASM_TYPE_OP_CORE;
		op->op.core = id;
		op->len = 1;
		WasmOpDef *opdef = &opcodes[id];
		switch (id) {
		case WASM_OP_TRAP:
		case WASM_OP_NOP:
		case WASM_OP_ELSE:
		case WASM_OP_RETURN:
		case WASM_OP_DROP:
		case WASM_OP_SELECT:
		case WASM_OP_I32EQZ:
		case WASM_OP_I32EQ:
		case WASM_OP_I32NE:
		case WASM_OP_I32LTS:
		case WASM_OP_I32LTU:
		case WASM_OP_I32GTS:
		case WASM_OP_I32GTU:
		case WASM_OP_I32LES:
		case WASM_OP_I32LEU:
		case WASM_OP_I32GES:
		case WASM_OP_I32GEU:
		case WASM_OP_I64EQZ:
		case WASM_OP_I64EQ:
		case WASM_OP_I64NE:
		case WASM_OP_I64LTS:
		case WASM_OP_I64LTU:
		case WASM_OP_I64GTS:
		case WASM_OP_I64GTU:
		case WASM_OP_I64LES:
		case WASM_OP_I64LEU:
		case WASM_OP_I64GES:
		case WASM_OP_I64GEU:
		case WASM_OP_F32EQ:
		case WASM_OP_F32NE:
		case WASM_OP_F32LT:
		case WASM_OP_F32GT:
		case WASM_OP_F32LE:
		case WASM_OP_F32GE:
		case WASM_OP_F64EQ:
		case WASM_OP_F64NE:
		case WASM_OP_F64LT:
		case WASM_OP_F64GT:
		case WASM_OP_F64LE:
		case WASM_OP_F64GE:
		case WASM_OP_I32CLZ:
		case WASM_OP_I32CTZ:
		case WASM_OP_I32POPCNT:
		case WASM_OP_I32ADD:
		case WASM_OP_I32SUB:
		case WASM_OP_I32MUL:
		case WASM_OP_I32DIVS:
		case WASM_OP_I32DIVU:
		case WASM_OP_I32REMS:
		case WASM_OP_I32REMU:
		case WASM_OP_I32AND:
		case WASM_OP_I32OR:
		case WASM_OP_I32XOR:
		case WASM_OP_I32SHL:
		case WASM_OP_I32SHRS:
		case WASM_OP_I32SHRU:
		case WASM_OP_I32ROTL:
		case WASM_OP_I32ROTR:
		case WASM_OP_I64CLZ:
		case WASM_OP_I64CTZ:
		case WASM_OP_I64POPCNT:
		case WASM_OP_I64ADD:
		case WASM_OP_I64SUB:
		case WASM_OP_I64MUL:
		case WASM_OP_I64DIVS:
		case WASM_OP_I64DIVU:
		case WASM_OP_I64REMS:
		case WASM_OP_I64REMU:
		case WASM_OP_I64AND:
		case WASM_OP_I64OR:
		case WASM_OP_I64XOR:
		case WASM_OP_I64SHL:
		case WASM_OP_I64SHRS:
		case WASM_OP_I64SHRU:
		case WASM_OP_I64ROTL:
		case WASM_OP_I64ROTR:
		case WASM_OP_F32ABS:
		case WASM_OP_F32NEG:
		case WASM_OP_F32CEIL:
		case WASM_OP_F32FLOOR:
		case WASM_OP_F32TRUNC:
		case WASM_OP_F32NEAREST:
		case WASM_OP_F32SQRT:
		case WASM_OP_F32ADD:
		case WASM_OP_F32SUB:
		case WASM_OP_F32MUL:
		case WASM_OP_F32DIV:
		case WASM_OP_F32MIN:
		case WASM_OP_F32MAX:
		case WASM_OP_F32COPYSIGN:
		case WASM_OP_F64ABS:
		case WASM_OP_F64NEG:
		case WASM_OP_F64CEIL:
		case WASM_OP_F64FLOOR:
		case WASM_OP_F64TRUNC:
		case WASM_OP_F64NEAREST:
		case WASM_OP_F64SQRT:
		case WASM_OP_F64ADD:
		case WASM_OP_F64SUB:
		case WASM_OP_F64MUL:
		case WASM_OP_F64DIV:
		case WASM_OP_F64MIN:
		case WASM_OP_F64MAX:
		case WASM_OP_F64COPYSIGN:
		case WASM_OP_I32WRAPI64:
		case WASM_OP_I32TRUNCSF32:
		case WASM_OP_I32TRUNCUF32:
		case WASM_OP_I32TRUNCSF64:
		case WASM_OP_I32TRUNCUF64:
		case WASM_OP_I64EXTENDSI32:
		case WASM_OP_I64EXTENDUI32:
		case WASM_OP_I64TRUNCSF32:
		case WASM_OP_I64TRUNCUF32:
		case WASM_OP_I64TRUNCSF64:
		case WASM_OP_I64TRUNCUF64:
		case WASM_OP_F32CONVERTSI32:
		case WASM_OP_F32CONVERTUI32:
		case WASM_OP_F32CONVERTSI64:
		case WASM_OP_F32CONVERTUI64:
		case WASM_OP_F32DEMOTEF64:
		case WASM_OP_F64CONVERTSI32:
		case WASM_OP_F64CONVERTUI32:
		case WASM_OP_F64CONVERTSI64:
		case WASM_OP_F64CONVERTUI64:
		case WASM_OP_F64PROMOTEF32:
		case WASM_OP_I32REINTERPRETF32:
		case WASM_OP_I64REINTERPRETF64:
		case WASM_OP_F32REINTERPRETI32:
		case WASM_OP_F64REINTERPRETI64:
		case WASM_OP_I32EXTEND8S:
		case WASM_OP_I32EXTEND16S:
		case WASM_OP_I64EXTEND8S:
		case WASM_OP_I64EXTEND16S:
		case WASM_OP_I64EXTEND32S:
		case WASM_OP_REFISNULL:
		case WASM_OP_END: {
			rz_strbuf_set(sb, opdef->txt);
		} break;
		case WASM_OP_BLOCK:
		case WASM_OP_LOOP:
		case WASM_OP_IF: {
			st32 val = 0;
			size_t n = read_i32_leb128(buf + 1, buf + buf_len, &val);
			if (!(n > 0 && n < buf_len)) {
				goto err;
			}
			// The value types are negative numbers with one byte, others are the index of a function type.
			rz_strbuf_set(sb, opdef->txt);
			if (val != -RZ_BIN_WASM_VALUETYPE_EMPTY) {
				rz_strbuf_append(sb, " (result ");
				if (val >= 0 || n > 1) {
					rz_strbuf_append(sb, "?");
				} else if (!(n = append_value_type(sb, buf + 1, buf + buf_len))) {
					goto err;
				}
				rz_strbuf_append(sb, ")");
			}
			op->len += n;
		} break;
		case WASM_OP_SELECTTYPED: {
			ut32 count;
			size_t n = read_u32_leb128(buf + 1, buf + buf_len, &count);
			if (!n) {
				goto err;
			}
			op->len += n;
			rz_strbuf_setf(sb, "%s (result", opdef->txt);
			for (ut32 i = 0; i < count; i++) {
				rz_strbuf_append(sb, " ");
				n = append_value_type(sb, buf + op->len, buf + buf_len);
				if (!n) {
					goto err;
				}
				op->len += n;
			}
			rz_strbuf_append(sb, ")");
		} break;
		case WASM_OP_REFNULL: {
			rz_strbuf_setf(sb, "%s ", opdef->txt);
			size_t n = append_heap_type(sb, buf + 1, buf + buf_len);
			if (!n) {
				goto err;
			}
			op->len += n;
		} break;
		case WASM_OP_BR:
		case WASM_OP_BRIF:
		case WASM_OP_RETURNCALL:
		case WASM_OP_REFFUNC:
		case WASM_OP_CALL: {
			ut32 val = 0;
			size_t n = read_u32_leb128(buf + 1, buf + buf_len, &val);
			if (!(n > 0 && n < buf_len)) {
				goto err;
			}
			rz_strbuf_setf(sb, "%s %u", opdef->txt, val);
			op->len += n;
		} break;
		case WASM_OP_BRTABLE: {
			ut32 count;
			size_t n = read_u32_leb128(buf + 1, buf + buf_len, &count);
			if (!n) {
				if (buf_len < 6) {
					op->needed = buf_len + 1;
				}
				goto err;
			}
			if (count >= 0xffff) {
				goto err;
			}
			op->len += n;
			rz_strbuf_setf(sb, "%s %u", opdef->txt, count);
			// Each target and the default label require at least one more byte.
			for (ut32 i = 0; i <= count; i++) {
				ut32 label;
				int remaining = buf_len - op->len;
				if (remaining < (int)(count - i + 1)) {
					op->needed = op->len + (int)(count - i + 1);
					goto err;
				}
				n = read_u32_leb128(buf + op->len, buf + buf_len, &label);
				if (!n) {
					if (remaining < 5) {
						op->needed = buf_len + 1 + (int)(count - i);
					}
					goto err;
				}
				op->len += n;
				rz_strbuf_appendf(sb, " %u", label);
			}
			break;
		}
		case WASM_OP_RETURNCALLINDIRECT:
		case WASM_OP_CALLINDIRECT: {
			ut32 val = 0, table = 0;
			size_t n = read_u32_leb128(buf + 1, buf + buf_len, &val);
			if (!(n > 0 && n < buf_len)) {
				goto err;
			}
			op->len += n;
			n = read_u32_leb128(buf + op->len, buf + buf_len, &table);
			if (!n) {
				goto err;
			}
			rz_strbuf_setf(sb, "%s %u %u", opdef->txt, val, table);
			op->len += n;
		} break;
		case WASM_OP_GETLOCAL:
		case WASM_OP_SETLOCAL:
		case WASM_OP_TEELOCAL:
		case WASM_OP_GETGLOBAL:
		case WASM_OP_SETGLOBAL:
		case WASM_OP_TABLEGET:
		case WASM_OP_TABLESET: {
			ut32 val = 0;
			size_t n = read_u32_leb128(buf + 1, buf + buf_len, &val);
			if (!(n > 0 && n < buf_len)) {
				goto err;
			}
			rz_strbuf_setf(sb, "%s %u", opdef->txt, val);
			op->len += n;
		} break;
		case WASM_OP_I32LOAD:
		case WASM_OP_I64LOAD:
		case WASM_OP_F32LOAD:
		case WASM_OP_F64LOAD:
		case WASM_OP_I32LOAD8S:
		case WASM_OP_I32LOAD8U:
		case WASM_OP_I32LOAD16S:
		case WASM_OP_I32LOAD16U:
		case WASM_OP_I64LOAD8S:
		case WASM_OP_I64LOAD8U:
		case WASM_OP_I64LOAD16S:
		case WASM_OP_I64LOAD16U:
		case WASM_OP_I64LOAD32S:
		case WASM_OP_I64LOAD32U:
		case WASM_OP_I32STORE:
		case WASM_OP_I64STORE:
		case WASM_OP_F32STORE:
		case WASM_OP_F64STORE:
		case WASM_OP_I32STORE8:
		case WASM_OP_I32STORE16:
		case WASM_OP_I64STORE8:
		case WASM_OP_I64STORE16:
		case WASM_OP_I64STORE32: {
			MemoryArgument memory;
			if (!read_memory_argument(op, buf, buf_len, &memory)) {
				goto err;
			}
			rz_strbuf_set(sb, opdef->txt);
			append_memory_index(sb, &memory);
			rz_strbuf_appendf(sb, " %u %" PFMT64u, memory.align, memory.offset);
		} break;
		case WASM_OP_CURRENTMEMORY:
		case WASM_OP_GROWMEMORY: {
			ut32 memory = 0;
			size_t n = read_u32_leb128(buf + 1, buf + buf_len, &memory);
			if (!n) {
				goto err;
			}
			rz_strbuf_setf(sb, "%s %u", opdef->txt, memory);
			op->len += n;
		} break;
		case WASM_OP_I32CONST: {
			st32 val = 0;
			size_t n = read_i32_leb128(buf + 1, buf + buf_len, &val);
			if (!(n > 0 && n < buf_len)) {
				goto err;
			}
			rz_strbuf_setf(sb, "%s %" PFMT32d, opdef->txt, val);
			op->len += n;
		} break;
		case WASM_OP_I64CONST: {
			st64 val = 0;
			size_t n = read_i64_leb128(buf + 1, buf + buf_len, &val);
			if (!(n > 0 && n < buf_len)) {
				goto err;
			}
			rz_strbuf_setf(sb, "%s %" PFMT64d, opdef->txt, val);
			op->len += n;
		} break;
		case WASM_OP_F32CONST:
			if (buf_len > 4) {
				union fi {
					ut32 v;
					float f;
				} u;
				u.v = rz_read_at_le32(buf, 1);
				rz_strbuf_setf(sb, "%s %f", opdef->txt, u.f);
				op->len += 4;
			} else {
				goto err;
			}
			break;
		case WASM_OP_F64CONST:
			if (buf_len > 8) {
				union di {
					ut64 v;
					double f;
				} u;
				u.v = rz_read_at_le64(buf, 1);
				rz_strbuf_setf(sb, "%s %f", opdef->txt, u.f);
				op->len += 8;
			} else {
				goto err;
			}
			break;
		default:
			goto err;
		}
	} else if (id == 0xfe) {
		op->type = WASM_TYPE_OP_ATOMIC;
		if (buf_len < 2)
			goto err;
		op->len = 2;
		id = buf[1]; // skip 0xfe
		op->op.atomic = id;
		WasmOpDef *opdef = &opcodes_threads[id];
		switch (id) {
		case WASM_OP_ATOMICNOTIFY:
		case WASM_OP_I32ATOMICWAIT:
		case WASM_OP_I64ATOMICWAIT:
		case WASM_OP_I32ATOMICLOAD:
		case WASM_OP_I64ATOMICLOAD:
		case WASM_OP_I32ATOMICLOAD8U:
		case WASM_OP_I32ATOMICLOAD16U:
		case WASM_OP_I64ATOMICLOAD8U:
		case WASM_OP_I64ATOMICLOAD16U:
		case WASM_OP_I64ATOMICLOAD32U:
		case WASM_OP_I32ATOMICSTORE:
		case WASM_OP_I64ATOMICSTORE:
		case WASM_OP_I32ATOMICSTORE8:
		case WASM_OP_I32ATOMICSTORE16:
		case WASM_OP_I64ATOMICSTORE8:
		case WASM_OP_I64ATOMICSTORE16:
		case WASM_OP_I64ATOMICSTORE32:
		case WASM_OP_I32ATOMICRMWADD:
		case WASM_OP_I64ATOMICRMWADD:
		case WASM_OP_I32ATOMICRMW8UADD:
		case WASM_OP_I32ATOMICRMW16UADD:
		case WASM_OP_I64ATOMICRMW8UADD:
		case WASM_OP_I64ATOMICRMW16UADD:
		case WASM_OP_I64ATOMICRMW32UADD:
		case WASM_OP_I32ATOMICRMW8USUB:
		case WASM_OP_I32ATOMICRMW16USUB:
		case WASM_OP_I32ATOMICRMWSUB:
		case WASM_OP_I64ATOMICRMW8USUB:
		case WASM_OP_I64ATOMICRMW16USUB:
		case WASM_OP_I64ATOMICRMW32USUB:
		case WASM_OP_I64ATOMICRMWSUB:
		case WASM_OP_I32ATOMICRMWAND:
		case WASM_OP_I64ATOMICRMWAND:
		case WASM_OP_I32ATOMICRMW8UAND:
		case WASM_OP_I32ATOMICRMW16UAND:
		case WASM_OP_I64ATOMICRMW8UAND:
		case WASM_OP_I64ATOMICRMW16UAND:
		case WASM_OP_I64ATOMICRMW32UAND:
		case WASM_OP_I32ATOMICRMWOR:
		case WASM_OP_I64ATOMICRMWOR:
		case WASM_OP_I32ATOMICRMW8UOR:
		case WASM_OP_I32ATOMICRMW16UOR:
		case WASM_OP_I64ATOMICRMW8UOR:
		case WASM_OP_I64ATOMICRMW16UOR:
		case WASM_OP_I64ATOMICRMW32UOR:
		case WASM_OP_I32ATOMICRMWXOR:
		case WASM_OP_I64ATOMICRMWXOR:
		case WASM_OP_I32ATOMICRMW8UXOR:
		case WASM_OP_I32ATOMICRMW16UXOR:
		case WASM_OP_I64ATOMICRMW8UXOR:
		case WASM_OP_I64ATOMICRMW16UXOR:
		case WASM_OP_I64ATOMICRMW32UXOR:
		case WASM_OP_I32ATOMICRMWXCHG:
		case WASM_OP_I64ATOMICRMWXCHG:
		case WASM_OP_I32ATOMICRMW8UXCHG:
		case WASM_OP_I32ATOMICRMW16UXCHG:
		case WASM_OP_I64ATOMICRMW8UXCHG:
		case WASM_OP_I64ATOMICRMW16UXCHG:
		case WASM_OP_I64ATOMICRMW32UXCHG:
		case WASM_OP_I32ATOMICRMWCMPXCHG:
		case WASM_OP_I64ATOMICRMWCMPXCHG:
		case WASM_OP_I32ATOMICRMW8UCMPXCHG:
		case WASM_OP_I32ATOMICRMW16UCMPXCHG:
		case WASM_OP_I64ATOMICRMW8UCMPXCHG:
		case WASM_OP_I64ATOMICRMW16UCMPXCHG:
		case WASM_OP_I64ATOMICRMW32UCMPXCHG: {
			MemoryArgument memory;
			if (!read_memory_argument(op, buf, buf_len, &memory)) {
				goto err;
			}
			rz_strbuf_set(sb, opdef->txt);
			append_memory_index(sb, &memory);
			rz_strbuf_appendf(sb, " %u %" PFMT64u, memory.align, memory.offset);
		} break;
		case WASM_OP_ATOMICFENCE:
			// The byte is reserved for the memory order.
			if (buf_len < 3 || buf[2]) {
				goto err;
			}
			rz_strbuf_set(sb, opdef->txt);
			op->len++;
			break;
		default:
			goto err;
		}
	} else if (id == 0xfc) {
		op->type = WASM_TYPE_OP_MISC;
		ut32 misc;
		size_t n = read_u32_leb128(buf + 1, buf + buf_len, &misc);
		if (!n || misc >= RZ_ARRAY_SIZE(opcodes_misc)) {
			goto err;
		}
		op->len = 1 + n;
		op->op.misc = misc;
		const MiscOpDef *opdef = &opcodes_misc[misc];
		ut32 first = 0, second = 0;
		if (opdef->operands != MISC_NONE) {
			n = read_u32_leb128(buf + op->len, buf + buf_len, &first);
			if (!n) {
				goto err;
			}
			op->len += n;
		}
		if (opdef->operands == MISC_TWO_INDICES || opdef->operands == MISC_SEGMENT_AND_INDEX) {
			n = read_u32_leb128(buf + op->len, buf + buf_len, &second);
			if (!n) {
				goto err;
			}
			op->len += n;
		}
		switch (opdef->operands) {
		case MISC_NONE:
			rz_strbuf_set(sb, opdef->txt);
			break;
		case MISC_INDEX:
			rz_strbuf_setf(sb, "%s %u", opdef->txt, first);
			break;
		case MISC_TWO_INDICES:
			rz_strbuf_setf(sb, "%s %u %u", opdef->txt, first, second);
			break;
		case MISC_SEGMENT_AND_INDEX:
			rz_strbuf_setf(sb, "%s %u %u", opdef->txt, second, first);
			break;
		}
	} else if (id == 0xfd) {
		if (buf_len < 2) {
			goto err;
		}
		ut32 simdop;
		op->type = WASM_TYPE_OP_SIMD;
		size_t n = read_u32_leb128(buf + 1, buf + buf_len, &simdop);
		if (!n || simdop >= RZ_ARRAY_SIZE(opcodes_simd) || !opcodes_simd[simdop].txt) {
			goto err;
		}
		op->len = 1 + n;
		op->op.simd = simdop;
		const SimdOpDef *opdef = &opcodes_simd[simdop];
		rz_strbuf_set(sb, opdef->txt);
		if (opdef->operands == SIMD_MEMORY || opdef->operands == SIMD_MEMORY_AND_LANE) {
			MemoryArgument memory;
			if (!read_memory_argument(op, buf, buf_len, &memory)) {
				goto err;
			}
			append_memory_index(sb, &memory);
			rz_strbuf_appendf(sb, " o:%" PFMT64u " a:2^%u", memory.offset, memory.align);
		}
		if (opdef->operands == SIMD_LANE || opdef->operands == SIMD_MEMORY_AND_LANE) {
			if (buf_len <= op->len) {
				goto err;
			}
			rz_strbuf_appendf(sb, " %d", buf[op->len++]);
		}
		if (opdef->operands == SIMD_BYTES) {
			if (buf_len < op->len + 16) {
				goto err;
			}
			for (int i = 0; i < 16; i++) {
				rz_strbuf_appendf(sb, " %02x", buf[op->len++]);
			}
		}
	} else {
		goto err;
	}
	op->txt = rz_strbuf_drain(sb);
	return op->len;

err:
	op->len = 1;
	rz_strbuf_set(sb, "invalid");
	op->txt = rz_strbuf_drain(sb);
	return op->len;
}

RZ_IPI bool wasm_init(void **user) {
	WasmContext *ctx = RZ_NEW0(WasmContext);
	if (!ctx) {
		return false;
	}
	ctx->scope_hint = UT64_MAX;
	ctx->addr_old = UT64_MAX;
	*user = ctx;
	return true;
}

RZ_IPI bool wasm_fini(void *user) {
	WasmContext *ctx = user;
	free(ctx);
	return true;
}