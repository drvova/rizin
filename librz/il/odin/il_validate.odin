// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Checks the types and references of operations. The first problem ends the
// validation with a report for the user.

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_vm_get_pc_len :: proc(vm: ^Vm) -> u32 ---
	rz_il_vm_get_all_vars :: proc(vm: ^Vm, kind: Variable_Kind) -> ^util.Pointer_Vector ---
	rz_il_op_pure_code_stringify :: proc(code: Pure_Code) -> cstring ---
	rz_il_sort_pure_stringify :: proc(sort: Sort) -> cstring ---
}

// Create a context without variables and memories.
@(export)
rz_il_validate_global_context_new_empty :: proc "c" (pc_size: u32) -> ^Validate_Context {
	if !util.precondition(pc_size != 0) {
		return nil
	}
	ctx := (^Validate_Context)(util.calloc(1, size_of(Validate_Context)))
	if ctx == nil {
		return nil
	}
	ctx.pc_size = pc_size
	ctx.global_vars = util.ht_sp_new(.Duplicate, nil, util.free)
	ctx.mems = util.ht_uu_new()
	if ctx.global_vars == nil || ctx.mems == nil {
		rz_il_validate_global_context_free(ctx)
		return nil
	}
	return ctx
}

@(export)
rz_il_validate_global_context_add_var :: proc "c" (ctx: ^Validate_Context, name: cstring, sort: Sort) {
	if !util.precondition(ctx != nil && name != nil) {
		return
	}
	add_sort(ctx.global_vars, name, sort)
}

@(export)
rz_il_validate_global_context_add_mem :: proc "c" (
	ctx: ^Validate_Context,
	index: Memory_Index,
	key_size, value_size: u32,
) {
	if !util.precondition(ctx != nil && key_size != 0 && value_size != 0) {
		return
	}
	util.ht_uu_update(ctx.mems, u64(index), u64(key_size) << 32 | u64(value_size))
}

// Create a context with the global variables and memories of vm.
@(export)
rz_il_validate_global_context_new_from_vm :: proc "c" (vm: ^Vm) -> ^Validate_Context {
	if !util.precondition(vm != nil) {
		return nil
	}
	ctx := rz_il_validate_global_context_new_empty(rz_il_vm_get_pc_len(vm))
	if ctx == nil {
		return nil
	}
	if variables := rz_il_vm_get_all_vars(vm, .Global); variables != nil {
		for element in util.pointers(variables) {
			variable := (^Variable)(element)
			rz_il_validate_global_context_add_var(ctx, variable.name, variable.sort)
		}
		util.rz_pvector_free(variables)
	}
	for element, index in util.pointers(&vm.vm_memory) {
		if element == nil {
			continue
		}
		memory := (^Memory)(element)
		rz_il_validate_global_context_add_mem(
			ctx,
			Memory_Index(index),
			rz_il_mem_key_len(memory),
			rz_il_mem_value_len(memory),
		)
	}
	return ctx
}

@(export)
rz_il_validate_global_context_free :: proc "c" (ctx: ^Validate_Context) {
	if ctx == nil {
		return
	}
	util.ht_sp_free(ctx.global_vars)
	util.ht_uu_free(ctx.mems)
	util.free(ctx)
}

// Returns the copy of sort in the table, or nil if memory is exhausted.
@(private = "file")
add_sort :: proc "contextless" (table: ^util.HtSP, name: cstring, sort: Sort) -> ^Sort {
	copy := (^Sort)(util.malloc(size_of(Sort)))
	if copy != nil {
		copy^ = sort
		util.ht_sp_update(table, name, copy)
	}
	return copy
}

// The local variables at one point of the control flow.
@(private = "file")
Locals :: struct {
	// The owned sort of every variable which was set somewhere before, because
	// all paths have to agree on it. A superset of available.
	known:     ^util.HtSP,
	// Those which are set on all paths to this point. Refers to the sorts in
	// known.
	available: ^util.HtSP,
}

@(private = "file")
init_locals :: proc "contextless" () -> (locals: Locals, ok: bool) {
	locals.known = util.ht_sp_new(.Duplicate, nil, util.free)
	locals.available = util.ht_sp_new(.Duplicate, nil, nil)
	if locals.known == nil || locals.available == nil {
		free_locals(locals)
		return {}, false
	}
	return locals, true
}

@(private = "file")
free_locals :: proc "contextless" (locals: Locals) {
	util.ht_sp_free(locals.known)
	util.ht_sp_free(locals.available)
}

@(private = "file")
copy_known :: proc "c" (user: rawptr, name: cstring, sort: rawptr) -> c.bool {
	return add_sort((^Locals)(user).known, name, (^Sort)(sort)^) != nil
}

@(private = "file")
copy_available :: proc "c" (user: rawptr, name: cstring, sort: rawptr) -> c.bool {
	locals := (^Locals)(user)
	copy := (^Sort)(util.ht_sp_find(locals.known, name, nil))
	if !util.precondition(copy != nil && sort_is_equal(copy^, (^Sort)(sort)^)) {
		return false
	}
	util.ht_sp_update(locals.available, name, copy)
	return true
}

@(private = "file")
copy_locals :: proc "contextless" (source: ^Locals) -> (copy: Locals, ok: bool) {
	copy = init_locals() or_return
	util.ht_sp_foreach(source.known, copy_known, rawptr(&copy))
	util.ht_sp_foreach(source.available, copy_available, rawptr(&copy))
	return copy, true
}

@(private = "file")
Merge :: struct {
	target:   ^Locals,
	source:   ^Locals,
	report:   ^util.String_Buffer,
	// For the report
	op_name:  cstring,
	conflict: bool,
}

@(private = "file")
merge_known :: proc "c" (user: rawptr, name: cstring, sort: rawptr) -> c.bool {
	merge := (^Merge)(user)
	source_sort := (^Sort)(sort)^
	target_sort := (^Sort)(util.ht_sp_find(merge.target.known, name, nil))
	if target_sort == nil {
		merge.conflict = add_sort(merge.target.known, name, source_sort) == nil
	} else if !sort_is_equal(source_sort, target_sort^) {
		source_name := rz_il_sort_pure_stringify(source_sort)
		target_name := rz_il_sort_pure_stringify(target_sort^)
		util.rz_strbuf_appendf(
			merge.report,
			"Control flow paths from %s op do not agree on the type of local variable \"%s\": %s vs. %s.\n",
			merge.op_name,
			name,
			source_name,
			target_name,
		)
		util.free(rawptr(source_name))
		util.free(rawptr(target_name))
		merge.conflict = true
	}
	return !merge.conflict
}

@(private = "file")
remove_unavailable :: proc "c" (user: rawptr, name: cstring, sort: rawptr) -> c.bool {
	merge := (^Merge)(user)
	if util.ht_sp_find(merge.source.available, name, nil) == nil {
		util.ht_sp_delete(merge.target.available, name)
	}
	return true
}

// Change target to the state after two paths meet: the known variables of both
// and the available ones which both have. Fails if they disagree on a sort.
@(private = "file")
merge_locals :: proc "contextless" (target, source: ^Locals, report: ^util.String_Buffer, op_name: cstring) -> bool {
	merge := Merge{target, source, report, op_name, false}
	util.ht_sp_foreach(source.known, merge_known, rawptr(&merge))
	if merge.conflict {
		return false
	}
	util.ht_sp_foreach(target.available, remove_unavailable, rawptr(&merge))
	return true
}

// A variable of the let expressions around an operation, the innermost first.
@(private = "file")
Let_Variable :: struct {
	name: cstring,
	sort: Sort,
	next: ^Let_Variable,
}

@(private = "file")
Scope :: struct {
	report: ^util.String_Buffer,
	global: ^Validate_Context,
	locals: ^Locals,
	// nil for effects
	lets:   ^Let_Variable,
}

// Counterpart of the condition of VALIDATOR_ASSERT(): invalid operations are a
// bug of the code which created them, so the log has the failed check.
@(private = "file")
check :: #force_inline proc "contextless" (ok: bool, location := #caller_location) -> bool {
	if !ok {
		util.warn_if_reached(location)
	}
	return ok
}

// Append to the report. Always returns false.
@(private = "file")
reject :: proc "c" (scope: ^Scope, format: cstring, #c_vararg args: ..any) -> bool {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	util.rz_strbuf_vappendf(scope.report, format, util.va_list_argument(&arguments))
	return false
}

// Validate an operand which must have the given type. The format gets the name
// of the operation, but doesn't have to use it.
@(private = "file")
validate_operand :: proc "contextless" (
	scope: ^Scope,
	operand: ^Pure,
	type: Pure_Type,
	format: cstring,
	code: Pure_Code,
	location := #caller_location,
) -> (
	sort: Sort,
	ok: bool,
) {
	sort = validate_pure(scope, operand) or_return
	if !check(sort.type == type, location) {
		return {}, reject(scope, format, rz_il_op_pure_code_stringify(code))
	}
	return sort, true
}

@(private = "file")
report_different_formats :: proc "contextless" (scope: ^Scope, code: Pure_Code, x, y: Sort) {
	x_name := rz_il_sort_pure_stringify(x)
	y_name := rz_il_sort_pure_stringify(y)
	reject(
		scope,
		"Op %s formats of left operand (%s) and right operand (%s) do not agree.\n",
		rz_il_op_pure_code_stringify(code),
		x_name,
		y_name,
	)
	util.free(rawptr(x_name))
	util.free(rawptr(y_name))
}

@(private = "file")
validate_rounding :: proc "contextless" (scope: ^Scope, rounding: ^Rounding, code: Pure_Code) -> bool {
	switch rounding.kind {
	case .Static:
		mode := rounding.value.static_mode
		if !check(mode >= min(util.Float_Rounding_Mode) && mode < .Unknown) {
			return reject(
				scope,
				"Static rounding-mode value of %s op is invalid.\n",
				rz_il_op_pure_code_stringify(code),
			)
		}
		return true
	case .Dynamic:
		if !check(rounding.value.dynamic_mode != nil) {
			return reject(scope, "Rounding-mode operand of %s op is NULL.\n", rz_il_op_pure_code_stringify(code))
		}
		sort := validate_operand(
			scope,
			rounding.value.dynamic_mode,
			.Bit_Vector,
			"Rounding-mode operand of %s op is not a bitvector.\n",
			code,
		) or_return
		if !check(sort.props.bv.length == 32) {
			return reject(
				scope,
				"Rounding-mode operand of %s op must be 32 bits, got %u.\n",
				rz_il_op_pure_code_stringify(code),
				sort.props.bv.length,
			)
		}
		return true
	}
	check(false)
	return reject(scope, "Rounding-mode argument kind of %s op is invalid.\n", rz_il_op_pure_code_stringify(code))
}

@(private = "file")
validate_var :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	name := op.op.var.name
	if !check(name != nil) {
		return {}, reject(scope, "Var name of var op is NULL.\n")
	}
	switch op.op.var.kind {
	case .Global:
		found := (^Sort)(util.ht_sp_find(scope.global.global_vars, name, nil))
		if !check(found != nil) {
			return {}, reject(scope, "Global variable \"%s\" referenced by var op does not exist.\n", name)
		}
		return found^, true
	case .Local:
		found := (^Sort)(util.ht_sp_find(scope.locals.available, name, nil))
		if !check(found != nil) {
			return {}, reject(scope, "Local variable \"%s\" is not available at var op.\n", name)
		}
		return found^, true
	case .Local_Pure:
		for variable := scope.lets; variable != nil; variable = variable.next {
			if libc.strcmp(variable.name, name) == 0 {
				return variable.sort, true
			}
		}
		check(false)
		return {}, reject(scope, "Local pure variable \"%s\" unbound at var op.\n", name)
	}
	check(false)
	return {}, reject(scope, "Var op has invalid kind.\n")
}

@(private = "file")
validate_ite :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.ite
	validate_operand(scope, args.condition, .Bool, "Condition of ite op is not boolean.\n", op.code) or_return
	x := validate_pure(scope, args.x) or_return
	y := validate_pure(scope, args.y) or_return
	if !check(sort_is_equal(x, y)) {
		x_name := rz_il_sort_pure_stringify(x)
		y_name := rz_il_sort_pure_stringify(y)
		reject(scope, "Types of ite branches do not agree: %s vs. %s.\n", x_name, y_name)
		util.free(rawptr(x_name))
		util.free(rawptr(y_name))
		return {}, false
	}
	return x, true
}

@(private = "file")
validate_let :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.let
	if !check(args.name != nil) {
		return {}, reject(scope, "Var name of let op is NULL.\n")
	}
	if !check(args.value != nil) {
		return {}, reject(scope, "Expression of let op is NULL.\n")
	}
	if !check(args.body != nil) {
		return {}, reject(scope, "Body of let op is NULL.\n")
	}
	value := validate_pure(scope, args.value) or_return
	variable := Let_Variable{args.name, value, scope.lets}
	inner := scope^
	inner.lets = (^Let_Variable)(rawptr(&variable))
	return validate_pure((^Scope)(rawptr(&inner)), args.body)
}

// Both operands have the same number of bits.
@(private = "file")
validate_bits_pair :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.binop
	x := validate_operand(
		scope,
		args.x,
		.Bit_Vector,
		"Left operand of %s op is not a bitvector.\n",
		op.code,
	) or_return
	y := validate_operand(
		scope,
		args.y,
		.Bit_Vector,
		"Right operand of %s op is not a bitvector.\n",
		op.code,
	) or_return
	if !check(x.props.bv.length == y.props.bv.length) {
		return {}, reject(
			scope,
			"Operand sizes of %s op do not agree: %u vs. %u.\n",
			rz_il_op_pure_code_stringify(op.code),
			x.props.bv.length,
			y.props.bv.length,
		)
	}
	return x, true
}

@(private = "file")
validate_shift :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.shift
	validate_operand(scope, args.fill_bit, .Bool, "Fill operand of %s op is not bool.\n", op.code) or_return
	sort = validate_operand(
		scope,
		args.x,
		.Bit_Vector,
		"Value operand of %s op is not a bitvector.\n",
		op.code,
	) or_return
	validate_operand(scope, args.y, .Bit_Vector, "Distance operand of %s op is not a bitvector.\n", op.code) or_return
	return sort, true
}

@(private = "file")
validate_cast :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.cast_
	if !check(args.length != 0) {
		return {}, reject(scope, "Length of cast op is 0.\n")
	}
	validate_operand(scope, args.fill, .Bool, "Fill operand of cast op is not bool.\n", op.code) or_return
	validate_operand(scope, args.value, .Bit_Vector, "Value operand of %s op is not a bitvector.\n", op.code) or_return
	return sort_bv(args.length), true
}

// Check the memory and the key of loads and stores. Returns the size of a value
// in the memory.
@(private = "file")
validate_access :: proc "contextless" (
	scope: ^Scope,
	index: Memory_Index,
	key: ^Pure,
	op_name: cstring,
) -> (
	value_size: u32,
	ok: bool,
) {
	found: c.bool
	sizes := util.ht_uu_find(scope.global.mems, u64(index), &found)
	if !check(bool(found)) {
		return 0, reject(scope, "Mem %u referenced by %s op does not exist.\n", index, op_name)
	}
	key_size := u32(sizes >> 32)
	sort := validate_pure(scope, key) or_return
	if !check(sort.type == .Bit_Vector) {
		return 0, reject(scope, "Key operand of %s op is not a bitvector.\n", op_name)
	}
	if !check(sort.props.bv.length == key_size) {
		return 0, reject(
			scope,
			"Length of key operand (%u) of %s op is not equal to key length %u of mem %u.\n",
			sort.props.bv.length,
			op_name,
			key_size,
			index,
		)
	}
	return u32(sizes), true
}

@(private = "file")
validate_float_operand :: #force_inline proc "contextless" (
	scope: ^Scope,
	operand: ^Pure,
	code: Pure_Code,
	location := #caller_location,
) -> (
	sort: Sort,
	ok: bool,
) {
	return validate_operand(scope, operand, .Float, "operand of %s op is not a float.\n", code, location)
}

@(private = "file")
validate_float_pair :: proc "contextless" (scope: ^Scope, x, y: ^Pure, code: Pure_Code) -> (sort: Sort, ok: bool) {
	x_sort := validate_operand(scope, x, .Float, "Left operand of %s op is not a float.\n", code) or_return
	y_sort := validate_operand(scope, y, .Float, "Right operand of %s op is not a float.\n", code) or_return
	if x_sort.props.f.format != y_sort.props.f.format {
		check(code != .Forder)
		report_different_formats(scope, code, x_sort, y_sort)
		return {}, false
	}
	return x_sort, true
}

@(private = "file")
validate_fcast_int :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.fcast_int
	validate_rounding(scope, &args.rounding, op.code) or_return
	validate_float_operand(scope, args.x, op.code) or_return
	if !check(args.length != 0) {
		return {}, reject(scope, "length of casted bitvector should not be 0.\n")
	}
	return sort_bv(args.length), true
}

@(private = "file")
validate_fconvert :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.fconvert
	validate_rounding(scope, &args.rounding, op.code) or_return
	if !check(args.format >= .Binary32 && args.format <= .Binary16) {
		return {}, reject(scope, "Target format of %s op is invalid.\n", rz_il_op_pure_code_stringify(op.code))
	}
	validate_float_operand(scope, args.x, op.code) or_return
	return sort_float(args.format), true
}

@(private = "file")
validate_fmad :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.fmad
	validate_rounding(scope, &args.rounding, op.code) or_return
	x := validate_operand(scope, args.x, .Float, "1st operand of %s op is not a float.\n", op.code) or_return
	y := validate_operand(scope, args.y, .Float, "2nd operand of %s op is not a float.\n", op.code) or_return
	z := validate_operand(scope, args.z, .Float, "3rd operand of %s op is not a float.\n", op.code) or_return
	if x.props.f.format != y.props.f.format || x.props.f.format != z.props.f.format {
		x_name := rz_il_sort_pure_stringify(x)
		y_name := rz_il_sort_pure_stringify(y)
		z_name := rz_il_sort_pure_stringify(z)
		reject(
			scope,
			"types of operand in op %s do not agree: operand1 (%s) operand2 (%s) operand3 (%s)",
			rz_il_op_pure_code_stringify(op.code),
			x_name,
			y_name,
			z_name,
		)
		util.free(rawptr(x_name))
		util.free(rawptr(y_name))
		util.free(rawptr(z_name))
		return {}, false
	}
	return x, true
}

@(private = "file")
validate_hybrid :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	args := &op.op.hybrid
	validate_rounding(scope, &args.rounding, op.code) or_return
	sort = validate_operand(scope, args.x, .Float, "1st operand of %s op is not a float.\n", op.code) or_return
	validate_operand(scope, args.n, .Bit_Vector, "2nd operand of %s op is not a bitv. \n", op.code) or_return
	return sort, true
}

// Returns the sort of the result.
@(private = "file")
validate_pure :: proc "contextless" (scope: ^Scope, op: ^Pure) -> (sort: Sort, ok: bool) {
	if !check(op != nil) {
		return {}, reject(scope, "Encountered NULL for pure op.\n")
	}
	switch op.code {
	case .Var:
		return validate_var(scope, op)
	case .Ite:
		return validate_ite(scope, op)
	case .Let:
		return validate_let(scope, op)
	case .B0, .B1, .Frequal:
		return sort_bool(), true
	case .Inv:
		return validate_operand(scope, op.op.unop.x, .Bool, "Operand of boolean inv op is not boolean.\n", op.code)
	case .And, .Or, .Xor:
		validate_operand(scope, op.op.binop.x, .Bool, "Left operand of %s op is not bool.\n", op.code) or_return
		return validate_operand(scope, op.op.binop.y, .Bool, "Right operand of %s op is not bool.\n", op.code)
	case .Bitv:
		if op.op.bitv.value == nil {
			return {}, reject(scope, "Bitvector in constant bitvector op is NULL.\n")
		}
		return sort_bv(op.op.bitv.value.len), true
	case .Msb, .Lsb, .Is_Zero:
		validate_operand(
			scope,
			op.op.unop.x,
			.Bit_Vector,
			"Operand of %s op is not a bitvector.\n",
			op.code,
		) or_return
		return sort_bool(), true
	case .Neg, .Lognot:
		return validate_operand(scope, op.op.unop.x, .Bit_Vector, "Operand of %s op is not a bitvector.\n", op.code)
	case .Add, .Sub, .Mul, .Div, .Sdiv, .Mod, .Smod, .Logand, .Logor, .Logxor:
		return validate_bits_pair(scope, op)
	case .Eq, .Sle, .Ule:
		validate_bits_pair(scope, op) or_return
		return sort_bool(), true
	case .Shiftr, .Shiftl:
		return validate_shift(scope, op)
	case .Cast:
		return validate_cast(scope, op)
	case .Append:
		args := &op.op.append
		high := validate_operand(
			scope,
			args.high,
			.Bit_Vector,
			"High operand of append op is not a bitvector.\n",
			op.code,
		) or_return
		low := validate_operand(
			scope,
			args.low,
			.Bit_Vector,
			"Low operand of append op is not a bitvector.\n",
			op.code,
		) or_return
		return sort_bv(high.props.bv.length + low.props.bv.length), true
	case .Load:
		value_size := validate_access(scope, op.op.load.memory, op.op.load.key, "load") or_return
		return sort_bv(value_size), true
	case .Loadw:
		if !check(op.op.loadw.n_bits != 0) {
			return {}, reject(scope, "Length of loadw op is 0.\n")
		}
		validate_access(scope, op.op.loadw.memory, op.op.loadw.key, "loadw") or_return
		return sort_bv(op.op.loadw.n_bits), true
	case .Float:
		validate_operand(
			scope,
			op.op.float.bits,
			.Bit_Vector,
			"Float bv operand is not bitvector.\n",
			op.code,
		) or_return
		return sort_float(op.op.float.format), true
	case .Fbits:
		operand := validate_float_operand(scope, op.op.unop.x, op.code) or_return
		return sort_bv(util.rz_float_get_format_info(operand.props.f.format, .Total_Length)), true
	case .Is_Finite, .Is_Nan, .Is_Inf, .Is_Fzero, .Is_Fneg, .Is_Fpos:
		validate_float_operand(scope, op.op.unop.x, op.code) or_return
		return sort_bool(), true
	case .Fneg, .Fabs, .Fsucc, .Fpred:
		return validate_float_operand(scope, op.op.unop.x, op.code)
	case .Fexcept:
		validate_float_operand(scope, op.op.fexcept.x, op.code) or_return
		return sort_bool(), true
	case .Fcast_Int, .Fcast_Sint:
		return validate_fcast_int(scope, op)
	case .Fcast_Float, .Fcast_Sfloat:
		args := &op.op.fcast_float
		validate_rounding(scope, &args.rounding, op.code) or_return
		validate_operand(scope, args.bits, .Bit_Vector, "operand of %s op is not a bitvector.\n", op.code) or_return
		return sort_float(args.format), true
	case .Fconvert:
		return validate_fconvert(scope, op)
	case .Forder:
		validate_float_pair(scope, op.op.binop.x, op.op.binop.y, op.code) or_return
		return sort_bool(), true
	case .Fround, .Fsqrt, .Frsqrt:
		validate_rounding(scope, &op.op.unop_rounded.rounding, op.code) or_return
		return validate_float_operand(scope, op.op.unop_rounded.x, op.code)
	case .Fadd, .Fsub, .Fmul, .Fdiv, .Fmod, .Fhypot, .Fpow:
		args := &op.op.binop_rounded
		validate_rounding(scope, &args.rounding, op.code) or_return
		return validate_float_pair(scope, args.x, args.y, op.code)
	case .Fmad:
		return validate_fmad(scope, op)
	case .Frootn, .Fpown, .Fcompound:
		return validate_hybrid(scope, op)
	}
	check(false)
	return {}, reject(scope, "Encountered invalid opcode %u for pure op.\n", u32(op.code))
}

// Returns the report for the user or nil if there is none.
@(private = "file")
finish_report :: proc "contextless" (buffer: ^util.String_Buffer) -> cstring {
	defer util.rz_strbuf_fini(buffer)
	if util.rz_strbuf_is_empty(buffer) {
		return nil
	}
	return cstring(util.rz_str_trim_tail(util.rz_strbuf_drain_nofree(buffer)))
}

// Check a single expression, for which nil is invalid too. Without success the
// sort is meaningless and the report has the reason. The caller must free it.
@(export)
rz_il_validate_pure :: proc "c" (
	op: ^Pure,
	ctx: ^Validate_Context,
	sort_out: ^Sort,
	report_out: ^cstring,
) -> c.bool {
	if report_out != nil {
		report_out^ = nil
	}
	locals, ready := init_locals()
	if !ready {
		return false
	}
	defer free_locals(locals)
	report: util.String_Buffer = ---
	util.rz_strbuf_init(&report)
	scope := Scope{&report, ctx, &locals, nil}
	sort, valid := validate_pure(&scope, op)
	if sort_out != nil {
		sort_out^ = sort
	}
	text := finish_report(&report)
	if report_out != nil {
		report_out^ = text
	} else {
		util.free(rawptr(text))
	}
	return valid
}

@(private = "file")
validate_store :: proc "contextless" (scope: ^Scope, op: ^Effect) -> (type: Effect_Type, ok: bool) {
	args := &op.op.store
	is_word := op.code == .Storew
	op_name: cstring = "storew" if is_word else "store"
	value_size := validate_access(scope, args.memory, args.key, op_name) or_return
	value := validate_pure(scope, args.value) or_return
	if !check(value.type == .Bit_Vector) {
		return {}, reject(scope, "Value operand of %s op is not a bitvector.\n", op_name)
	}
	if !check(is_word || value.props.bv.length == value_size) {
		return {}, reject(
			scope,
			"Length of value operand (%u) of store op is not equal to value length %u of mem %u.\n",
			value.props.bv.length,
			value_size,
			args.memory,
		)
	}
	return {.Data}, true
}

@(private = "file")
validate_set :: proc "contextless" (scope: ^Scope, op: ^Effect) -> (type: Effect_Type, ok: bool) {
	args := &op.op.set
	if !check(args.name != nil) {
		return {}, reject(scope, "Var name of set op is NULL.\n")
	}
	value := validate_pure(scope, args.x) or_return
	table := scope.locals.known if args.is_local else scope.global.global_vars
	sort := (^Sort)(util.ht_sp_find(table, args.name, nil))
	if !check(bool(args.is_local) || sort != nil) {
		return {}, reject(scope, "Global variable \"%s\" referenced by set op does not exist.\n", args.name)
	}
	if sort != nil && !sort_is_equal(sort^, value) {
		sort_name := rz_il_sort_pure_stringify(sort^)
		value_name := rz_il_sort_pure_stringify(value)
		reject(
			scope,
			"Types of %s variable \"%s\" and set op do not agree: %s vs. %s.\n",
			cstring("local") if args.is_local else cstring("global"),
			args.name,
			sort_name,
			value_name,
		)
		util.free(rawptr(sort_name))
		util.free(rawptr(value_name))
		return {}, false
	}
	if args.is_local {
		if sort == nil {
			sort = add_sort(scope.locals.known, args.name, value)
			if sort == nil {
				return {}, false
			}
		}
		util.ht_sp_update(scope.locals.available, args.name, sort)
	}
	return {.Data}, true
}

@(private = "file")
validate_jmp :: proc "contextless" (scope: ^Scope, op: ^Effect) -> (type: Effect_Type, ok: bool) {
	destination := validate_pure(scope, op.op.jmp.destination) or_return
	if !check(destination.type == .Bit_Vector) {
		return {}, reject(scope, "Dst operand of jmp op is not a bitvector.\n")
	}
	if !check(destination.props.bv.length == scope.global.pc_size) {
		return {}, reject(
			scope,
			"Length of dst operand (%u) of jmp op is not equal to pc length %u.\n",
			destination.props.bv.length,
			scope.global.pc_size,
		)
	}
	return {.Control}, true
}

@(private = "file")
validate_blk :: proc "contextless" (scope: ^Scope, op: ^Effect) -> (type: Effect_Type, ok: bool) {
	args := &op.op.blk
	data := validate_effect(scope, args.data_effect) or_return
	if !check(.Control not_in data) {
		return {}, reject(scope, "Data effect operand of blk op does not only perform data effects.")
	}
	control := validate_effect(scope, args.control_effect) or_return
	if !check(.Data not_in control) {
		return {}, reject(scope, "Control effect operand of blk op does not only perform control effects.")
	}
	return data | control, true
}

// The variables are the ones after the body and the ones without any run of it.
@(private = "file")
validate_repeat :: proc "contextless" (scope: ^Scope, op: ^Effect) -> (type: Effect_Type, ok: bool) {
	condition := validate_pure(scope, op.op.repeat.condition) or_return
	if !check(condition.type == .Bool) {
		return {}, reject(scope, "Condition of repeat op is not boolean.\n")
	}
	skipped := copy_locals(scope.locals) or_return
	defer free_locals(skipped)
	type = validate_effect(scope, op.op.repeat.data_effect) or_return
	// A jump would be followed by the next iteration, see .Seq.
	if .Control in type {
		return {}, reject(scope, "Body operand of repeat op does not only perform data effects.")
	}
	return type, merge_locals(scope.locals, (^Locals)(rawptr(&skipped)), scope.report, "repeat")
}

@(private = "file")
validate_branch :: proc "contextless" (scope: ^Scope, op: ^Effect) -> (type: Effect_Type, ok: bool) {
	args := &op.op.branch
	condition := validate_pure(scope, args.condition) or_return
	if !check(condition.type == .Bool) {
		return {}, reject(scope, "Condition of branch op is not boolean.\n")
	}
	false_locals := copy_locals(scope.locals) or_return
	defer free_locals(false_locals)
	true_type := validate_effect(scope, args.true_effect) or_return
	false_scope := scope^
	false_scope.locals = (^Locals)(rawptr(&false_locals))
	false_type := validate_effect((^Scope)(rawptr(&false_scope)), args.false_effect) or_return
	return true_type | false_type, merge_locals(scope.locals, false_scope.locals, scope.report, "branch")
}

// Returns what the effect does. If only the paths of a repeat or branch do not
// agree, this is also valid without success.
@(private = "file")
validate_effect :: proc "contextless" (scope: ^Scope, op: ^Effect) -> (type: Effect_Type, ok: bool) {
	if !check(op != nil) {
		return {}, reject(scope, "Encountered NULL for effect op.\n")
	}
	switch op.code {
	case .Empty, .Nop:
		return {}, true
	case .Store, .Storew:
		return validate_store(scope, op)
	case .Set:
		return validate_set(scope, op)
	case .Jmp:
		return validate_jmp(scope, op)
	case .Goto:
		// The label does not have to exist yet.
		if !check(op.op.goto_.label != nil) {
			return {}, reject(scope, "Label of goto op is NULL.\n")
		}
		return {.Control}, true
	case .Seq:
		first := validate_effect(scope, op.op.seq.x) or_return
		second := validate_effect(scope, op.op.seq.y) or_return
		// The second effect would be dead code. The analysis depends on this
		// restriction, for example the abstract interpretation.
		if !check(.Control not_in first || second == {}) {
			return {}, reject(scope, "Encountered further effects after a ctrl effect in seq op.")
		}
		return first | second, true
	case .Blk:
		return validate_blk(scope, op)
	case .Repeat:
		return validate_repeat(scope, op)
	case .Branch:
		return validate_branch(scope, op)
	}
	check(false)
	return {}, reject(scope, "Encountered invalid opcode %u for effect op.\n", u32(op.code))
}

// Check a single effect, see rz_il_validate_pure(). On success local_sorts_out
// returns the ^Sort of all local variables which it sets, and the caller must
// free the table.
@(export)
rz_il_validate_effect :: proc "c" (
	op: ^Effect,
	ctx: ^Validate_Context,
	local_sorts_out: ^^util.HtSP,
	type_out: ^Effect_Type,
	report_out: ^cstring,
) -> c.bool {
	if report_out != nil {
		report_out^ = nil
	}
	locals, ready := init_locals()
	if !ready {
		return false
	}
	report: util.String_Buffer = ---
	util.rz_strbuf_init(&report)
	scope := Scope{&report, ctx, &locals, nil}
	type, valid := validate_effect(&scope, op)
	if valid && local_sorts_out != nil {
		local_sorts_out^ = locals.known
		locals.known = nil
	}
	free_locals(locals)
	if type_out != nil {
		type_out^ = type
	}
	text := finish_report(&report)
	if report_out != nil {
		report_out^ = text
	} else {
		util.free(rawptr(text))
	}
	return valid
}
