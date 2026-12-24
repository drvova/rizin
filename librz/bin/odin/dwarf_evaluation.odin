// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Limit of the operations of one evaluation, as branches can be backwards.
@(private = "file")
MAX_ITERATIONS :: 0x10000

@(private = "file")
Step_Kind :: enum {
	// The operation yields location, which completes the expression or a piece.
	Complete,
	Incomplete,
	// The operation added a piece to the result.
	Piece,
	// The caller has to provide something.
	Waiting,
	// The operation needs the value of a location. It was not run.
	Waiting_Resolve,
	Decode_Error,
}

@(private = "file")
Step :: struct {
	kind:     Step_Kind,
	location: Dwarf_Location,
	waiting:  Dwarf_Evaluation_Waiting,
	result:   Dwarf_Evaluation_Result,
}

@(private = "file")
release_value :: proc "c" (element, user: rawptr) {
	value_fini((^Dwarf_Value)(element))
}

@(private = "file")
release_piece :: proc "c" (element, user: rawptr) {
	rz_bin_dwarf_location_free((^Dwarf_Piece)(element).location)
}

@(private = "file")
copy_value :: proc "c" (destination, source: rawptr) {
	(^Dwarf_Value)(destination)^ = value_clone((^Dwarf_Value)(source))
}

@(private = "file")
copy_frame :: proc "c" (destination, source: rawptr) {
	(^Dwarf_Expression_Frame)(destination)^ = (^Dwarf_Expression_Frame)(source)^
}

// Copies a piece with its location, for vectors.
dwarf_copy_piece :: proc "c" (destination, source: rawptr) {
	piece := (^Dwarf_Piece)(destination)
	piece^ = (^Dwarf_Piece)(source)^
	original := piece.location
	piece.location = (^Dwarf_Location)(util.calloc(1, size_of(Dwarf_Location)))
	if piece.location != nil && original != nil {
		dwarf_location_copy(piece.location, original)
	}
}

// The bytecode is borrowed, and has to exist as long as the evaluation. fn_die
// is the function which has the frame base, or nil.
@(export)
rz_bin_dwarf_evaluation_new :: proc "c" (
	bytecode: ^Endian_Reader,
	dw: ^Dwarf,
	unit: ^Dwarf_Unit,
	fn_die: ^Dwarf_Die,
) -> ^Dwarf_Evaluation {
	if !util.precondition(bytecode != nil && dw != nil && unit != nil) {
		return nil
	}
	evaluation := (^Dwarf_Evaluation)(util.calloc(1, size_of(Dwarf_Evaluation)))
	if evaluation == nil {
		return nil
	}
	evaluation.addr_mask = address_mask(unit.hdr.encoding.address_size)
	evaluation.max_iterations = MAX_ITERATIONS
	evaluation.encoding = &unit.hdr.encoding
	evaluation.bytecode = reader_rewound(bytecode)
	evaluation.pc = evaluation.bytecode
	evaluation.dw = dw
	evaluation.unit = unit
	evaluation.fn_die = fn_die
	util.rz_vector_init(&evaluation.stack, size_of(Dwarf_Value), release_value, nil)
	util.rz_vector_init(&evaluation.expression_stack, size_of(Dwarf_Expression_Frame), nil, nil)
	util.rz_vector_init(&evaluation.result, size_of(Dwarf_Piece), release_piece, nil)
	return evaluation
}

@(export)
rz_bin_dwarf_evaluation_new_from_block :: proc "c" (
	block: ^Dwarf_Block,
	dw: ^Dwarf,
	unit: ^Dwarf_Unit,
	die: ^Dwarf_Die,
) -> ^Dwarf_Evaluation {
	return rz_bin_dwarf_evaluation_new(block, dw, unit, die)
}

@(export)
rz_bin_dwarf_evaluation_free :: proc "c" (evaluation: ^Dwarf_Evaluation) {
	if evaluation == nil {
		return
	}
	util.rz_vector_fini(&evaluation.stack)
	util.rz_vector_fini(&evaluation.expression_stack)
	util.rz_vector_fini(&evaluation.result)
	util.free(evaluation)
}

dwarf_evaluation_copy :: proc "contextless" (destination, source: ^Dwarf_Evaluation) {
	destination^ = source^
	util.rz_vector_clone_intof(&destination.stack, &source.stack, copy_value)
	util.rz_vector_clone_intof(&destination.expression_stack, &source.expression_stack, copy_frame)
	util.rz_vector_clone_intof(&destination.result, &source.result, dwarf_copy_piece)
}

@(export)
RzBinDwarfEvaluationResult_free :: proc "c" (result: ^Dwarf_Evaluation_Result) {
	util.free(result)
}

@(private = "file")
pop :: proc "contextless" (evaluation: ^Dwarf_Evaluation) -> (value: Dwarf_Value, ok: bool) {
	if evaluation.stack.len == 0 {
		return
	}
	util.rz_vector_pop(&evaluation.stack, &value)
	return value, true
}

// Takes ownership of the value.
@(private = "file")
push :: proc "contextless" (evaluation: ^Dwarf_Evaluation, value: Dwarf_Value) -> bool {
	value := value
	if util.rz_vector_push(&evaluation.stack, &value) == nil {
		value_fini(&value)
		return false
	}
	return true
}

@(private = "file")
push_number :: proc "contextless" (evaluation: ^Dwarf_Evaluation, number: u64) -> bool {
	return push(evaluation, {type = .Generic, generic = number})
}

@(private = "file")
push_location :: proc "contextless" (evaluation: ^Dwarf_Evaluation, location: Dwarf_Location) -> bool {
	copy := (^Dwarf_Location)(util.malloc(size_of(Dwarf_Location)))
	if copy == nil {
		return false
	}
	copy^ = location
	return push(evaluation, {type = .Location, location = copy})
}

@(private = "file")
Named_Type :: struct {
	name:  cstring,
	// Type for 1, 2, 4 and 8 bytes. Other sizes do not have a type.
	types: [4]Dwarf_Value_Type,
	// Whether the name has a size, and the one of the entry is ignored.
	fixed: bool,
}

@(private = "file", rodata)
NAMED_TYPES := [?]Named_Type {
	{name = "int", types = {.I8, .I16, .I32, .I64}},
	{name = "unsigned", types = {.U8, .U16, .U32, .U64}},
	{name = "size_t", types = {.U8, .U16, .U32, .U64}},
	{name = "int8_t", types = {.I8, .I8, .I8, .I8}, fixed = true},
	{name = "int16_t", types = {.I16, .I16, .I16, .I16}, fixed = true},
	{name = "int32_t", types = {.I32, .I32, .I32, .I32}, fixed = true},
	{name = "int64_t", types = {.I64, .I64, .I64, .I64}, fixed = true},
	{name = "uint8_t", types = {.U8, .U8, .U8, .U8}, fixed = true},
	{name = "uint16_t", types = {.U16, .U16, .U16, .U16}, fixed = true},
	{name = "uint32_t", types = {.U32, .U32, .U32, .U32}, fixed = true},
	{name = "uint64_t", types = {.U64, .U64, .U64, .U64}, fixed = true},
}

@(private = "file")
type_by_name :: proc "contextless" (name: cstring, byte_size: u8) -> Dwarf_Value_Type {
	for &named in NAMED_TYPES {
		if util.strcmp(name, named.name) != 0 {
			continue
		}
		if named.fixed {
			return named.types[0]
		}
		switch byte_size {
		case 1:
			return named.types[0]
		case 2:
			return named.types[1]
		case 4:
			return named.types[2]
		case 8:
			return named.types[3]
		}
		break
	}
	return .Generic
}

// Returns the type of the entry at the offset in the unit, .Generic if it is
// not a known integer type.
@(private = "file")
type_of_die :: proc "contextless" (evaluation: ^Dwarf_Evaluation, offset: u64) -> Dwarf_Value_Type {
	info := evaluation.dw.info
	if info == nil {
		return .Generic
	}
	die := (^Dwarf_Die)(util.ht_up_find(info.die_by_offset, evaluation.unit.offset + offset, nil))
	if die == nil || die.tag != .Base_Type {
		return .Generic
	}
	byte_size: u8
	name: cstring
	encoding: Dwarf_Base_Type_Encoding
	for &attribute in vector_elements(&die.attrs, Dwarf_Attribute) {
		#partial switch attribute.at {
		case .Name:
			name = rz_bin_dwarf_attr_string(&attribute, evaluation.dw, 0)
		case .Byte_Size:
			byte_size = u8(attribute.value.unsigned)
		case .Encoding:
			encoding = Dwarf_Base_Type_Encoding(u32(attribute.value.unsigned))
		}
	}
	if !util.str_is_empty(name) {
		if type := type_by_name(name, byte_size); type != .Generic {
			return type
		}
	}
	is_signed := encoding == .Signed
	if !is_signed && encoding != .Unsigned {
		return .Generic
	}
	switch byte_size {
	case 1:
		return .I8 if is_signed else .U8
	case 2:
		return .I16 if is_signed else .U16
	case 4:
		return .I32 if is_signed else .U32
	case 8:
		return .I64 if is_signed else .U64
	case 16:
		return .I128 if is_signed else .U128
	}
	return .Generic
}

// Whether one of the operands is a location, whose value is not known.
@(private = "file")
has_location_operand :: proc "contextless" (evaluation: ^Dwarf_Evaluation, operand_count: int) -> bool {
	stack := vector_elements(&evaluation.stack, Dwarf_Value)
	if len(stack) < operand_count {
		return false
	}
	for value in stack[len(stack) - operand_count:] {
		if value.type == .Location {
			return true
		}
	}
	return false
}

@(private = "file")
operand_count_of :: proc "contextless" (kind: Dwarf_Operation_Kind) -> int {
	#partial switch kind {
	case .Deref, .Unary, .Plus_Constant, .Branch, .Convert, .Reinterpret:
		return 1
	case .Binary:
		return 2
	}
	return 0
}

@(private = "file")
dereference :: proc "contextless" (evaluation: ^Dwarf_Evaluation, op: ^Dwarf_Operation, step: ^Step) -> (ok: bool) {
	address := pop(evaluation) or_return
	defer value_fini(&address)
	memory := &step.result.requires_memory
	memory.address = value_to_u64(&address, evaluation.addr_mask) or_return
	if op.space {
		space := pop(evaluation) or_return
		defer value_fini(&space)
		number := value_to_u64(&space, evaluation.addr_mask) or_return
		memory.address_space.has_space = true
		memory.address_space.space = number
	}
	memory.address_space.size = op.size
	memory.base_type = op.base_type
	step.kind = .Waiting
	step.waiting = .Memory
	return true
}

@(private = "file")
calculate :: proc "contextless" (evaluation: ^Dwarf_Evaluation, op: ^Dwarf_Operation) -> (ok: bool) {
	mask := evaluation.addr_mask
	operand := pop(evaluation) or_return
	defer value_fini(&operand)
	result: Dwarf_Value
	#partial switch op.kind {
	case .Unary:
		result = value_unary(op.opcode, &operand, mask) or_return
	case .Binary:
		first := pop(evaluation) or_return
		defer value_fini(&first)
		result = value_binary(op.opcode, &first, &operand, mask) or_return
	case .Plus_Constant:
		constant := value_from_u64(operand.type, op.value) or_return
		result = value_binary(.Plus, &operand, &constant, mask) or_return
	case .Convert:
		result = value_convert(&operand, type_of_die(evaluation, op.base_type), mask) or_return
	case .Reinterpret:
		result = value_reinterpret(&operand, type_of_die(evaluation, op.base_type), mask) or_return
	case:
		return false
	}
	return push(evaluation, result)
}

// Pushes the frame base of the function plus the offset.
@(private = "file")
push_frame_offset :: proc "contextless" (evaluation: ^Dwarf_Evaluation, offset: i64, step: ^Step) -> (ok: bool) {
	if evaluation.fn_die == nil {
		step.kind = .Waiting
		step.waiting = .Fb_Reg
		return true
	}
	base := rz_bin_dwarf_die_get_attr(evaluation.fn_die, .Frame_Base)
	if base == nil {
		return false
	}
	#partial switch base.value.kind {
	case .UConstant:
		return push_location(evaluation, {kind = .Fb_Offset, offset = base.value.signed})
	case .Block:
		// Without the function, because the frame base must not depend on itself.
		location := rz_bin_dwarf_location_from_block(&base.value.block, evaluation.dw, evaluation.unit, nil)
		if location == nil {
			return false
		}
		#partial switch location.kind {
		case .Cfa_Offset:
		case .Register, .Register_Offset:
			location.kind = .Register_Offset
		case:
			rz_bin_dwarf_location_free(location)
			step.kind = .Waiting
			step.waiting = .Fb_Reg
			return true
		}
		location.offset += offset
		return push(evaluation, {type = .Location, location = location})
	}
	return true
}

// Adds a piece whose location is on the stack, an empty one if there is none.
@(private = "file")
add_piece_from_stack :: proc "contextless" (evaluation: ^Dwarf_Evaluation, op: ^Dwarf_Operation) -> (ok: bool) {
	location: ^Dwarf_Location
	value, has_value := pop(evaluation)
	if has_value && value.type == .Location {
		location = value.location
	} else {
		location = (^Dwarf_Location)(util.calloc(1, size_of(Dwarf_Location)))
		if location == nil {
			return false
		}
		if has_value {
			address, is_integer := value_to_u64(&value, evaluation.addr_mask)
			if !is_integer {
				util.free(location)
				return false
			}
			location.kind = .Address
			location.address = address
		}
	}
	return add_piece(evaluation, location, op)
}

// Takes ownership of the location. op has the size, or is nil if the piece is
// the whole object.
@(private = "file")
add_piece :: proc "contextless" (evaluation: ^Dwarf_Evaluation, location: ^Dwarf_Location, op: ^Dwarf_Operation) -> bool {
	piece := Dwarf_Piece {
		location = location,
	}
	if op != nil {
		piece.has_bit_offset = c.bool(op.has_bit_offset)
		piece.bit_offset = op.bit_offset
		piece.has_size_in_bits = true
		piece.size_in_bits = op.value
	}
	if util.rz_vector_push(&evaluation.result, &piece) == nil {
		rz_bin_dwarf_location_free(location)
		return false
	}
	return true
}

// Returns false if the operation is not valid.
@(private = "file")
run_operation :: proc "contextless" (evaluation: ^Dwarf_Evaluation) -> (step: Step, ok: bool) {
	pc := &evaluation.pc
	start := pc.offset
	op, is_valid := operation_read(pc, evaluation.encoding)
	if !is_valid {
		step.kind = .Decode_Error
		return step, true
	}
	if count := operand_count_of(op.kind); count > 0 && has_location_operand(evaluation, count) {
		pc.offset = start
		step.kind = .Waiting_Resolve
		return step, true
	}

	step.kind = .Incomplete
	switch op.kind {
	case .Deref:
		dereference(evaluation, &op, &step) or_return
	case .Unary, .Binary, .Plus_Constant, .Convert, .Reinterpret:
		calculate(evaluation, &op) or_return
	case .Drop:
		value := pop(evaluation) or_return
		value_fini(&value)
	case .Pick:
		stack := vector_elements(&evaluation.stack, Dwarf_Value)
		if op.value >= u64(len(stack)) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Pick index %d out of range\n",
				i32(op.value),
			)
			break
		}
		push(evaluation, value_clone(&stack[u64(len(stack)) - op.value - 1])) or_return
	case .Swap:
		a := pop(evaluation) or_return
		b, has_second := pop(evaluation)
		if !has_second {
			value_fini(&a)
			return
		}
		push(evaluation, a) or_return
		push(evaluation, b) or_return
	case .Rotate:
		a := pop(evaluation) or_return
		b, has_second := pop(evaluation)
		c, has_third := pop(evaluation)
		if !has_third {
			value_fini(&a)
			if has_second {
				value_fini(&b)
			}
			return
		}
		// The top becomes the third entry, the other two move up.
		push(evaluation, a) or_return
		push(evaluation, c) or_return
		push(evaluation, b) or_return
	case .Branch:
		value := pop(evaluation) or_return
		defer value_fini(&value)
		if (value_to_u64(&value, evaluation.addr_mask) or_return) != 0 {
			reader_move(pc, op.offset) or_return
		}
	case .Skip:
		reader_move(pc, op.offset) or_return
	case .Constant:
		push_number(evaluation, op.value) or_return
	case .Register:
		step.kind = .Complete
		step.location.kind = .Register
		step.location.register_number = u64(op.register)
	case .Register_Offset:
		push_location(
			evaluation,
			{kind = .Register_Offset, register_number = u64(op.register), offset = op.offset},
		) or_return
	case .Frame_Offset:
		push_frame_offset(evaluation, op.offset, &step) or_return
	case .Nop:
	case .Push_Object_Address:
		if evaluation.object_address == nil {
			log_error("object address not set\n", #procedure)
			return
		}
		push_number(evaluation, evaluation.object_address^) or_return
	case .Call_Frame_Cfa:
		push_location(evaluation, {kind = .Cfa_Offset}) or_return
	case .Piece:
		add_piece_from_stack(evaluation, &op) or_return
		step.kind = .Piece
	case .Implicit_Value:
		step.kind = .Complete
		step.location.kind = .Bytes
		step.location.bytes = op.block
	case .Stack_Value:
		value := pop(evaluation) or_return
		step.kind = .Complete
		if value.type == .Location {
			step.location = value.location^
			util.free(value.location)
		} else {
			step.location.kind = .Value
			step.location.value = value
		}
	case .Implicit_Pointer:
		step.kind = .Complete
		step.location.kind = .Implicit_Pointer
		step.location.implicit_pointer = op.value
		step.location.offset = op.offset
	case .Entry_Value:
		step.kind = .Waiting
		step.waiting = .Entry_Value
		step.result.requires_entry_value.expression = op.block
	case .Address:
		step.kind = .Complete
		step.location.kind = .Address
		step.location.address = op.value
	case .Address_Index:
		unit := evaluation.unit
		addr := dwarf_addr(evaluation.dw)
		address: u64
		if addr != nil &&
		   rz_bin_dwarf_addr_get(addr, &address, unit.hdr.encoding.address_size, unit.addr_base, op.value) {
			step.kind = .Complete
			step.location.kind = .Address
			step.location.address = address
			break
		}
		step.kind = .Waiting
		step.waiting = .Indexed_Address
		step.result.requires_indexed_address = {op.value, true}
	case .Constant_Index:
		step.kind = .Waiting
		step.waiting = .Indexed_Address
		step.result.requires_indexed_address = {op.value, false}
	case .Typed_Literal:
		value := value_read(&op.block, type_of_die(evaluation, op.base_type)) or_return
		push(evaluation, value) or_return
	case .Tls:
		step.kind = .Waiting
		step.waiting = .Tls
	case .Call:
		step.kind = .Waiting
		step.waiting = .At_Location
		step.result.requires_at_location.offset = op.value
	case .Parameter_Ref:
		step.kind = .Waiting
		step.waiting = .Parameter_Ref
		step.result.requires_parameter_ref.offset = op.value
	case .Wasm_Location:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"DWARF %s operation not supported\n",
			rz_bin_dwarf_op(op.opcode),
		)
		return
	}
	return step, true
}

// Continues with the next expression of the stack at the end of one.
@(private = "file")
is_at_end :: proc "contextless" (evaluation: ^Dwarf_Evaluation) -> bool {
	if evaluation.pc.offset < evaluation.pc.length {
		return false
	}
	if evaluation.expression_stack.len == 0 {
		return true
	}
	frame: Dwarf_Expression_Frame
	util.rz_vector_pop(&evaluation.expression_stack, &frame)
	evaluation.pc = frame.pc
	evaluation.bytecode = frame.bytecode
	return false
}

// Adds the location as the only piece, or as one whose size follows it.
@(private = "file")
complete_piece :: proc "contextless" (evaluation: ^Dwarf_Evaluation, location: Dwarf_Location) -> bool {
	op: ^Dwarf_Operation
	next: Dwarf_Operation
	if is_at_end(evaluation) {
		if evaluation.result.len != 0 {
			evaluation.state.kind = .Error
			return false
		}
	} else {
		ok: bool
		next, ok = operation_read(&evaluation.pc, evaluation.encoding)
		if !ok {
			return false
		}
		if next.kind != .Piece {
			evaluation.state.kind = .Error
			return false
		}
		op = &next
	}
	copy := (^Dwarf_Location)(util.malloc(size_of(Dwarf_Location)))
	if copy == nil {
		return false
	}
	copy^ = location
	return add_piece(evaluation, copy, op)
}

// Makes the value on the stack the result.
@(private = "file")
finish :: proc "contextless" (evaluation: ^Dwarf_Evaluation) -> bool {
	value, _ := pop(evaluation)
	location := value.location
	if value.type != .Location {
		address, ok := value_to_u64(&value, evaluation.addr_mask)
		if !ok {
			return false
		}
		location = (^Dwarf_Location)(util.calloc(1, size_of(Dwarf_Location)))
		if location != nil {
			location.kind = .Address
			location.address = address
		}
	}
	return location != nil && add_piece(evaluation, location, nil)
}

// Runs the expression until it is complete, or needs something of the caller.
// The state and out tell what. Returns false if the expression is not valid.
@(export)
rz_bin_dwarf_evaluation_evaluate :: proc "c" (
	evaluation: ^Dwarf_Evaluation,
	out: ^Dwarf_Evaluation_Result,
) -> c.bool {
	if !util.precondition(evaluation != nil && out != nil) {
		return false
	}
	#partial switch evaluation.state.kind {
	case .Start:
		if start := evaluation.state.start; start != nil {
			push(evaluation, start^) or_return
		}
		evaluation.state.kind = .Ready
	case .Error:
		return false
	case .Complete:
		return true
	}

	limit := evaluation.max_iterations
	for !is_at_end(evaluation) {
		evaluation.iteration += 1
		if limit != max(u32) && limit != 0 && evaluation.iteration > limit {
			evaluation.state.kind = .Error
			return false
		}
		step := run_operation(evaluation) or_return
		switch step.kind {
		case .Piece:
		case .Decode_Error:
			evaluation.state.kind = .Decode_Error
			return false
		case .Incomplete:
			if is_at_end(evaluation) && evaluation.result.len != 0 {
				evaluation.state.kind = .Error
				return false
			}
		case .Waiting:
			evaluation.state.kind = .Waiting
			evaluation.state.waiting = step.waiting
			out^ = step.result
			return true
		case .Waiting_Resolve:
			evaluation.state.kind = .Waiting_Resolve
			out.kind = .Requires_Resolve
			return true
		case .Complete:
			if !complete_piece(evaluation, step.location) {
				rz_bin_dwarf_location_fini(&step.location)
				return false
			}
		}
	}

	if evaluation.result.len == 0 && evaluation.stack.len != 0 {
		finish(evaluation) or_return
	}
	evaluation.state.kind = .Complete
	out.kind = .Complete
	return true
}

// Returns the pieces, which the evaluation owns, or nil if it is not complete.
@(export)
rz_bin_dwarf_evaluation_result :: proc "c" (evaluation: ^Dwarf_Evaluation) -> ^util.Vector {
	if evaluation.state.kind == .Complete {
		return &evaluation.result
	}
	log_error("Called `Evaluation::result` on an `Evaluation` that has not been completed\n", #procedure)
	return nil
}

// Takes ownership of the evaluation and the result unless it returns false.
@(private = "file")
set_location :: proc "contextless" (
	location: ^Dwarf_Location,
	evaluation: ^Dwarf_Evaluation,
	result: ^Dwarf_Evaluation_Result,
) -> bool {
	if evaluation.state.kind != .Complete || result.kind != .Complete {
		location.kind = .Evaluation_Waiting
		location.eval_waiting = {evaluation, result}
		return true
	}
	pieces := vector_elements(&evaluation.result, Dwarf_Piece)
	switch len(pieces) {
	case 0:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"DWARF expression in unit 0x%llx yields no location, it is invalid or unsupported\n",
			evaluation.unit.offset,
		)
		return false
	case 1:
		dwarf_location_copy(location, pieces[0].location)
	case:
		location.kind = .Composite
		location.composite = util.rz_vector_clonef(&evaluation.result, dwarf_copy_piece)
	}
	rz_bin_dwarf_evaluation_free(evaluation)
	RzBinDwarfEvaluationResult_free(result)
	return true
}

// Evaluates the expression. Returns a new location which can borrow data of dw,
// or nil if block is nil. An expression which is not valid yields an empty one
// or .Decode_Error.
@(export)
rz_bin_dwarf_location_from_block :: proc "c" (
	block: ^Dwarf_Block,
	dw: ^Dwarf,
	unit: ^Dwarf_Unit,
	die: ^Dwarf_Die,
) -> ^Dwarf_Location {
	if !util.precondition(dw != nil && unit != nil) || block == nil {
		return nil
	}
	location := (^Dwarf_Location)(util.calloc(1, size_of(Dwarf_Location)))
	if location == nil {
		return nil
	}
	location.encoding = unit.hdr.encoding
	if rz_bin_dwarf_block_empty(block) {
		return location
	}

	result := (^Dwarf_Evaluation_Result)(util.calloc(1, size_of(Dwarf_Evaluation_Result)))
	evaluation := rz_bin_dwarf_evaluation_new_from_block(block, dw, unit, die)
	if result == nil || evaluation == nil {
		rz_bin_dwarf_location_free(location)
		location = nil
	} else {
		if rz_bin_dwarf_evaluation_evaluate(evaluation, result) &&
		   set_location(location, evaluation, result) {
			return location
		}
		if evaluation.state.kind == .Decode_Error {
			location.kind = .Decode_Error
		}
	}
	rz_bin_dwarf_evaluation_free(evaluation)
	RzBinDwarfEvaluationResult_free(result)
	return location
}
