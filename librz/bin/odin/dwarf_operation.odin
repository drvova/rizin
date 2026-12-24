// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

Dwarf_Operation_Kind :: enum {
	// Pops an address, and an address space if space is set.
	Deref,
	Drop,
	// value is the index from the top of the stack.
	Pick,
	Swap,
	Rotate,
	// The opcode tells which operation.
	Unary,
	Binary,
	Plus_Constant,
	// Branches to offset if the popped value is not 0.
	Branch,
	Skip,
	Constant,
	Register,
	// base_type is 0 for the generic type.
	Register_Offset,
	Frame_Offset,
	Nop,
	Push_Object_Address,
	// value is the offset of the entry with the location.
	Call,
	Tls,
	Call_Frame_Cfa,
	// value is the size in bits.
	Piece,
	Implicit_Value,
	Stack_Value,
	// value is the offset of the entry, offset is in bytes.
	Implicit_Pointer,
	Entry_Value,
	Parameter_Ref,
	Address,
	Address_Index,
	Constant_Index,
	Typed_Literal,
	Convert,
	Reinterpret,
	Wasm_Location,
}

// A decoded operation. Only the members which the kind uses are set.
Dwarf_Operation :: struct {
	opcode:         Dwarf_Op,
	kind:           Dwarf_Operation_Kind,
	value:          u64,
	offset:         i64,
	// Offset of an entry in the unit.
	base_type:      u64,
	bit_offset:     u64,
	block:          Dwarf_Block,
	register:       u16,
	size:           u8,
	space:          bool,
	has_bit_offset: bool,
}

// Reads the location of WebAssembly, whose first byte is its kind.
@(private = "file")
read_wasm_location :: proc "contextless" (reader: ^Endian_Reader) -> (index: u64, ok: bool) {
	kind := reader_read(reader, u8) or_return
	switch kind {
	case 0, 1, 2:
		index = reader_read_unsigned(reader) or_return
	case 3:
		index = u64(reader_read(reader, u32) or_return)
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Unsupported wasm location index %d\n",
			c.int(kind),
		)
		return
	}
	return u64(u32(index)), true
}

operation_read :: proc "contextless" (
	reader: ^Endian_Reader,
	encoding: ^Dwarf_Encoding,
) -> (
	op: Dwarf_Operation,
	ok: bool,
) {
	op.opcode = Dwarf_Op(reader_read(reader, u8) or_return)
	#partial switch op.opcode {
	case .Addr:
		op.kind = .Address
		op.value = reader_read_address(reader, encoding.address_size) or_return
	case .Deref, .Xderef:
		op.kind = .Deref
		op.size = encoding.address_size
		op.space = op.opcode == .Xderef
	case .Deref_Size, .Xderef_Size:
		op.kind = .Deref
		op.size = reader_read(reader, u8) or_return
		op.space = op.opcode == .Xderef_Size
	case .Deref_Type, .GNU_Deref_Type, .Xderef_Type:
		op.kind = .Deref
		op.size = reader_read(reader, u8) or_return
		op.base_type = reader_read_unsigned(reader) or_return
		op.space = op.opcode == .Xderef_Type
	case .Const1u:
		op.kind = .Constant
		op.value = u64(reader_read(reader, u8) or_return)
	case .Const1s:
		op.kind = .Constant
		op.value = u64(i8(reader_read(reader, u8) or_return))
	case .Const2u:
		op.kind = .Constant
		op.value = u64(reader_read(reader, u16) or_return)
	case .Const2s:
		op.kind = .Constant
		op.value = u64(i16(reader_read(reader, u16) or_return))
	case .Const4u:
		op.kind = .Constant
		op.value = u64(reader_read(reader, u32) or_return)
	case .Const4s:
		op.kind = .Constant
		op.value = u64(i32(reader_read(reader, u32) or_return))
	case .Const8u, .Const8s:
		op.kind = .Constant
		op.value = reader_read(reader, u64) or_return
	case .Constu:
		op.kind = .Constant
		op.value = reader_read_unsigned(reader) or_return
	case .Consts:
		op.kind = .Constant
		op.value = u64(reader_read_signed(reader) or_return)
	case .Lit0 ..= .Lit31:
		op.kind = .Constant
		op.value = u64(op.opcode) - u64(Dwarf_Op.Lit0)
	case .Dup:
		op.kind = .Pick
	case .Over:
		op.kind = .Pick
		op.value = 1
	case .Pick:
		op.kind = .Pick
		op.value = u64(reader_read(reader, u8) or_return)
	case .Drop:
		op.kind = .Drop
	case .Swap:
		op.kind = .Swap
	case .Rot:
		op.kind = .Rotate
	case .Abs, .Neg, .Not:
		op.kind = .Unary
	case .And, .Div, .Minus, .Mod, .Mul, .Or, .Plus, .Shl, .Shr, .Shra, .Xor, .Eq, .Ge, .Gt, .Le, .Lt, .Ne:
		op.kind = .Binary
	case .Plus_Uconst:
		op.kind = .Plus_Constant
		op.value = reader_read_unsigned(reader) or_return
	case .Skip:
		op.kind = .Skip
		op.offset = i64(i16(reader_read(reader, u16) or_return))
	case .Bra:
		op.kind = .Branch
		op.offset = i64(i16(reader_read(reader, u16) or_return))
	case .Reg0 ..= .Reg31:
		op.kind = .Register
		op.register = u16(u32(op.opcode) - u32(Dwarf_Op.Reg0))
	case .Regx:
		op.kind = .Register
		op.register = u16(reader_read_unsigned(reader) or_return)
	case .Breg0 ..= .Breg31:
		op.kind = .Register_Offset
		op.register = u16(u32(op.opcode) - u32(Dwarf_Op.Breg0))
		op.offset = reader_read_signed(reader) or_return
	case .Bregx:
		op.kind = .Register_Offset
		op.register = u16(reader_read_unsigned(reader) or_return)
		op.offset = reader_read_signed(reader) or_return
	case .Regval_Type, .GNU_Regval_Type:
		op.kind = .Register_Offset
		op.register = u16(reader_read_unsigned(reader) or_return)
		op.base_type = reader_read_unsigned(reader) or_return
	case .Fbreg:
		op.kind = .Frame_Offset
		op.offset = reader_read_signed(reader) or_return
	case .Piece:
		op.kind = .Piece
		op.value = 8 * (reader_read_unsigned(reader) or_return)
	case .Bit_Piece:
		op.kind = .Piece
		op.value = reader_read_unsigned(reader) or_return
		op.bit_offset = reader_read_unsigned(reader) or_return
		op.has_bit_offset = true
	case .Nop:
		op.kind = .Nop
	case .Push_Object_Address:
		op.kind = .Push_Object_Address
	case .Call2:
		op.kind = .Call
		op.value = u64(reader_read(reader, u16) or_return)
	case .Call4:
		op.kind = .Call
		op.value = u64(reader_read(reader, u32) or_return)
	case .Call_Ref:
		op.kind = .Call
		op.value = reader_read_address(reader, encoding.address_size) or_return
	case .Form_Tls_Address, .GNU_Push_Tls_Address:
		op.kind = .Tls
	case .Call_Frame_Cfa:
		op.kind = .Call_Frame_Cfa
	case .Implicit_Value:
		op.kind = .Implicit_Value
		length := reader_read_unsigned(reader) or_return
		op.block = reader_read_block(reader, length) or_return
	case .Stack_Value:
		op.kind = .Stack_Value
	case .Implicit_Pointer, .GNU_Implicit_Pointer:
		op.kind = .Implicit_Pointer
		if encoding.version == 2 {
			op.value = reader_read_address(reader, encoding.address_size) or_return
		} else {
			op.value = reader_read_offset(reader, bool(encoding.is_64bit)) or_return
		}
		op.offset = reader_read_signed(reader) or_return
	case .Addrx, .GNU_Addr_Index:
		op.kind = .Address_Index
		op.value = reader_read_unsigned(reader) or_return
	case .Constx, .GNU_Const_Index:
		op.kind = .Constant_Index
		op.value = reader_read_unsigned(reader) or_return
	case .Entry_Value, .GNU_Entry_Value:
		op.kind = .Entry_Value
		length := reader_read_unsigned(reader) or_return
		op.block = reader_read_block(reader, length) or_return
	case .Const_Type, .GNU_Const_Type:
		op.kind = .Typed_Literal
		op.base_type = reader_read_unsigned(reader) or_return
		length := u64(reader_read(reader, u8) or_return)
		op.block = reader_read_block(reader, length) or_return
	case .Convert, .GNU_Convert:
		op.kind = .Convert
		op.base_type = reader_read_unsigned(reader) or_return
	case .Reinterpret, .GNU_Reinterpret:
		op.kind = .Reinterpret
		op.base_type = reader_read_unsigned(reader) or_return
	case .GNU_Parameter_Ref:
		op.kind = .Parameter_Ref
		op.value = u64(reader_read(reader, u32) or_return)
	case .WASM_Location:
		op.kind = .Wasm_Location
		op.value = read_wasm_location(reader) or_return
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Unsupported opcode %s 0x%x\n",
			rz_bin_dwarf_op(op.opcode),
			op.opcode,
		)
		return
	}
	return op, true
}

@(private = "file")
operation_dump :: proc "contextless" (op: ^Dwarf_Operation, sb: ^util.String_Buffer) {
	util.rz_strbuf_append(sb, text_or_null(rz_bin_dwarf_op(op.opcode)))
	switch op.kind {
	case .Drop, .Swap, .Rotate, .Unary, .Binary, .Tls, .Call_Frame_Cfa, .Nop, .Push_Object_Address, .Stack_Value:
	case .Deref:
		util.rz_strbuf_appendf(
			sb,
			" base_type: 0x%llx, size: %d, space: %d",
			op.base_type,
			c.int(op.size),
			c.int(op.space),
		)
	case .Pick,
	     .Plus_Constant,
	     .Constant,
	     .Call,
	     .Parameter_Ref,
	     .Address,
	     .Address_Index,
	     .Constant_Index,
	     .Wasm_Location:
		util.rz_strbuf_appendf(sb, " 0x%llx", op.value)
	case .Branch, .Skip:
		util.rz_strbuf_appendf(sb, " %lld", op.offset)
	case .Register:
		util.rz_strbuf_appendf(sb, " %u", c.uint(op.register))
	case .Register_Offset:
		util.rz_strbuf_appendf(sb, " %u %lld 0x%llx", c.uint(op.register), op.offset, op.base_type)
	case .Frame_Offset:
		util.rz_strbuf_appendf(sb, " 0x%llx", op.offset)
	case .Piece:
		util.rz_strbuf_appendf(sb, " %llu", op.value)
		if op.has_bit_offset {
			util.rz_strbuf_appendf(sb, " %llu", op.bit_offset)
		}
	case .Implicit_Value, .Entry_Value:
		rz_bin_dwarf_block_dump(&op.block, sb)
	case .Implicit_Pointer:
		util.rz_strbuf_appendf(sb, " 0x%llx %lld", op.value, op.offset)
	case .Typed_Literal:
		util.rz_strbuf_appendf(sb, " 0x%llx", op.base_type)
		rz_bin_dwarf_block_dump(&op.block, sb)
	case .Convert, .Reinterpret:
		util.rz_strbuf_appendf(sb, " 0x%llx", op.base_type)
	}
}

// Appends the operations before the end or the first malformed one.
@(export)
rz_bin_dwarf_expression_dump :: proc "c" (
	encoding: ^Dwarf_Encoding,
	block: ^Dwarf_Block,
	sb: ^util.String_Buffer,
	options: ^Dwarf_Dump_Options,
) {
	if !util.precondition(encoding != nil && block != nil && sb != nil && options != nil) {
		return
	}
	util.rz_strbuf_append(sb, "expressions: [")
	if options.expr_breaklines {
		util.rz_strbuf_append(sb, "\n")
	}
	indent := text_or_empty(options.expr_indent)
	reader := reader_rewound(block)
	for is_first := true; ; is_first = false {
		op, ok := operation_read(&reader, encoding)
		if !ok {
			break
		}
		if !is_first {
			util.rz_strbuf_append(sb, text_or_empty(options.expr_sep))
		}
		util.rz_strbuf_append(sb, indent)
		operation_dump(&op, sb)
	}
	if options.expr_breaklines {
		util.rz_strbuf_append(sb, "\n")
	}
	util.rz_strbuf_append(sb, indent)
	util.rz_strbuf_append(sb, "]")
}

// The caller frees the result.
@(export)
rz_bin_dwarf_expression_to_string :: proc "c" (
	encoding: ^Dwarf_Encoding,
	block: ^Dwarf_Block,
	options: ^Dwarf_Dump_Options,
) -> [^]u8 {
	if !util.precondition(encoding != nil && block != nil && options != nil) {
		return nil
	}
	sb: util.String_Buffer
	util.rz_strbuf_init(&sb)
	rz_bin_dwarf_expression_dump(encoding, block, &sb, options)
	return util.rz_strbuf_drain_nofree(&sb)
}
