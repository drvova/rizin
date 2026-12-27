// SPDX-FileCopyrightText: 2026 historicattle <sirigere.naren@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Resolves the calls of trait objects of Rust.
//
// Classes with names like "impl Type as Trait" have the virtual tables and the methods.
// The callers of the function are replayed to find the addresses of virtual tables in the
// argument registers. Then the function is replayed without and with these values.
// For the trait Any, the calls of type_id and comparisons with known ids are annotated.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
TYPE_ID_SIZE :: 16

@(private = "file")
Type_Id :: struct {
	// The second value is not always known
	values: [2]u64,
	count:  int,
}

// An implementation of the trait Any.
@(private = "file")
Any_Vtable :: struct {
	// max(u64) if there is no table
	addr:          u64,
	// No values if it is not known
	type_id:       Type_Id,
	// Owned
	concrete_type: cstring,
}

@(private = "file")
Trait_Objects :: struct {
	core:    ^Core,
	vtables: Known_Vtables,
	// Of Any_Vtable
	any:     util.Vector,
	// Address of a call => names of its methods
	calls:   ^util.HtUP,
}

// A part of the code of a function.
@(private = "file")
Code_Window :: struct {
	core:        ^Core,
	op:          ^arch.Analysis_Op,
	start, end:  u64,
	max_op_size: int,
	data:        [4096]u8,
}

@(private = "file")
Decode_Result :: enum {
	Ok,
	Invalid,
	Unreadable,
}

@(private = "file")
code_window_init :: proc "contextless" (window: ^Code_Window, core: ^Core) -> bool {
	DEFAULT_MAX_OP_SIZE :: 32
	size := int(arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size))
	window.core = core
	window.op = arch.rz_analysis_op_new()
	window.start = 0
	window.end = 0
	window.max_op_size = size if size > 0 else DEFAULT_MAX_OP_SIZE
	return window.op != nil
}

@(private = "file")
code_window_fini :: proc "contextless" (window: ^Code_Window) {
	arch.rz_analysis_op_free(window.op)
}

// The mapped code at the address, not after the end of the function. Moves the window
// if it does not have a whole instruction.
@(private = "file")
code_at :: proc "contextless" (window: ^Code_Window, addr, end: u64) -> []u8 {
	if window.max_op_size > len(window.data) {
		return nil
	}
	needed := min(u64(window.max_op_size), end - addr)
	if addr < window.start || addr >= window.end || window.end - addr < needed {
		size := min(len(window.data), end - addr)
		count := io.rz_io_nread_at(window.core.io, addr, raw_data(&window.data), c.size_t(size))
		if count <= 0 {
			return nil
		}
		window.start = addr
		window.end = addr + u64(count)
	}
	return window.data[addr - window.start:][:min(end - addr, window.end - addr)]
}

// Decodes an instruction to window.op, which has to be finished after it was used.
@(private = "file")
decode_op :: proc "contextless" (window: ^Code_Window, addr, end: u64) -> Decode_Result {
	code := code_at(window, addr, end)
	if len(code) == 0 {
		return .Unreadable
	}
	op := window.op
	length := arch.rz_analysis_op(
		window.core.analysis,
		op,
		addr,
		raw_data(code),
		u64(len(code)),
		arch.OP_MASK_ALL,
	)
	return .Ok if length > 0 && op.size >= 1 && int(op.size) <= len(code) else .Invalid
}

// Splits "impl Type as Trait" or "Type_as_Trait". The trait has at least one character,
// but the type can be empty.
@(private = "file")
split_implementation :: proc "contextless" (name: cstring) -> (type: string, trait: cstring, ok: bool) {
	if util.str_is_empty(name) {
		return
	}
	PREFIX :: "impl "
	separator: cstring = "_as_"
	start := 0
	if util.rz_str_startswith(name, PREFIX) {
		separator = " as "
		start = len(PREFIX)
	}
	found := util.rz_str_rstr(name, separator)
	if found == nil {
		return
	}
	at := int(uintptr(rawptr(found)) - uintptr(rawptr(name)))
	trait = cstring(([^]u8)(found)[len(separator):])
	if len(trait) == 0 || start == 0 && at == 0 {
		return
	}
	return string(name)[start:max(at, start)], trait, true
}

@(private = "file")
is_any_trait :: proc "contextless" (trait: cstring) -> bool {
	return bool(
		(util.rz_str_startswith(trait, "core") || util.rz_str_startswith(trait, "std")) &&
		(util.rz_str_endswith(trait, "any::Any") || util.rz_str_endswith(trait, "any::Any_")),
	)
}

@(private = "file")
returns_type_id :: proc "contextless" (method: ^arch.Analysis_Method) -> bool {
	if util.rz_str_startswith(method.name, "type_id") || util.rz_str_startswith(method.name, "get_type_id") {
		return true
	}
	return(
		method.real_name != nil &&
		(libc.strstr(method.real_name, "::type_id") != nil ||
				libc.strstr(method.real_name, "::get_type_id") != nil) \
	)
}

@(private = "file")
read_type_id :: proc "contextless" (core: ^Core, addr: u64) -> (values: [2]u64, ok: bool) {
	data: [TYPE_ID_SIZE]u8
	if addr == 0 ||
	   addr == max(u64) ||
	   !io.rz_io_read_at_mapped(core.io, addr, raw_data(&data), len(data)) {
		return
	}
	big_endian := bool(arch.rz_asm_is_big_endian_set(core.rasm))
	return {read_u64(raw_data(&data), big_endian), read_u64(raw_data(data[8:]), big_endian)}, true
}

@(private = "file")
add_immediate :: proc "contextless" (id: ^Type_Id, value: u64) {
	if value == max(u64) || id.count == 2 || id.count == 1 && id.values[0] == value {
		return
	}
	id.values[id.count] = value
	id.count += 1
}

// Finds the id in the code of a method which returns it, either in the memory or
// as two immediate values.
@(private = "file")
type_id_of_method :: proc "contextless" (core: ^Core, method: u64) -> (id: Type_Id) {
	function := arch.rz_analysis_get_fcn_in(core.analysis, method, arch.FCN_TYPE_NULL)
	if function == nil {
		return
	}
	window: Code_Window = ---
	if !code_window_init(&window, core) {
		return
	}
	defer code_window_fini(&window)
	op := window.op
	end := arch.rz_analysis_function_max_addr(function)
	for addr := function.addr; addr < end && id.count < 2; {
		if decode_op(&window, addr, end) != .Ok {
			break
		}
		if op.refptr >= TYPE_ID_SIZE {
			if values, ok := read_type_id(core, u64(op.ptr)); ok {
				return {values, 2}
			}
		}
		type := op.type & arch.OP_TYPE_MASK
		if type == arch.OP_TYPE_MOV || type == arch.OP_TYPE_CMOV {
			add_immediate(&id, op.val)
			for value in op.analysis_vals {
				if value.imm != max(i64) && value.imm != 0 {
					add_immediate(&id, u64(value.imm))
				}
			}
		}
		if type == arch.OP_TYPE_RET {
			break
		}
		addr += u64(op.size)
		arch.rz_analysis_op_fini(op)
	}
	return
}

@(private = "file")
add_any_vtable :: proc "contextless" (
	objects: ^Trait_Objects,
	concrete_type: string,
	vtable: ^arch.Class_Vtable,
	method: ^arch.Analysis_Method,
) {
	if len(concrete_type) == 0 || method.addr == 0 || method.addr == max(u64) {
		return
	}
	if vtable != nil && (vtable.addr == 0 || vtable.addr == max(u64)) {
		return
	}
	entry := Any_Vtable {
		addr          = vtable.addr if vtable != nil else max(u64),
		type_id       = type_id_of_method(objects.core, method.addr),
		concrete_type = util.rz_str_ndup(raw_data(concrete_type), len(concrete_type)),
	}
	util.rz_vector_push(&objects.any, &entry)
}

// Whether the slot of the table for the method has its address.
@(private = "file")
is_method_in_slot :: proc "contextless" (core: ^Core, vtable: u64, method: ^arch.Analysis_Method) -> bool {
	word_size := u64(arch.rz_analysis_get_bits(core.analysis)) / 8
	offset := u64(method.vtable_offset)
	if method.vtable_offset < 0 || offset % word_size != 0 || offset > max(u64) - vtable {
		return false
	}
	data: [8]u8
	if u64(io.rz_io_nread_at(core.io, vtable + offset, raw_data(&data), c.size_t(word_size))) != word_size {
		return false
	}
	value: u64
	big_endian := bool(arch.rz_analysis_is_big_endian_set(core.analysis))
	for i in 0 ..< word_size {
		value = value << 8 | u64(data[i if big_endian else word_size - 1 - i])
	}
	return value == method.addr
}

@(private = "file")
collect_implementation :: proc "contextless" (objects: ^Trait_Objects, class: cstring) {
	type, trait, ok := split_implementation(class)
	if !ok {
		return
	}
	core := objects.core
	is_any := is_any_trait(trait)
	method_vector := arch.rz_analysis_class_method_get_all(core.analysis, class)
	defer util.rz_vector_free(method_vector)
	vtable_vector := arch.rz_analysis_class_vtable_get_all(core.analysis, class)
	defer util.rz_vector_free(vtable_vector)
	methods := vector_elements(method_vector, arch.Analysis_Method)
	vtables := vector_elements(vtable_vector, arch.Class_Vtable)

	if is_any && len(vtables) == 0 {
		for &method in methods {
			if returns_type_id(&method) {
				add_any_vtable(objects, type, nil, &method)
				break
			}
		}
	}
	for &vtable in vtables {
		known := known_vtable_make(vtable.addr)
		for &method in methods {
			if !is_method_in_slot(core, vtable.addr, &method) {
				continue
			}
			is_type_id := returns_type_id(&method)
			if is_any && is_type_id {
				add_any_vtable(objects, type, &vtable, &method)
			}
			add_known_method(&known, &method, u64(method.vtable_offset), is_type_id)
		}
		util.rz_vector_push(&objects.vtables.list, &known)
	}
}

@(private = "file")
collect_implementations :: proc "contextless" (objects: ^Trait_Objects) -> bool {
	core := objects.core
	switch arch.rz_analysis_get_bits(core.analysis) {
	case 8, 16, 32, 64:
	case:
		return false
	}
	classes := arch.rz_analysis_class_get_all(core.analysis, false)
	if classes == nil {
		return false
	}
	for element in util.pointers(classes) {
		collect_implementation(objects, (^util.SdbKv)(element).key)
	}
	util.rz_pvector_free(classes)
	index_known_vtables(&objects.vtables)
	return true
}

@(private = "file")
any_vtable_at :: proc "contextless" (objects: ^Trait_Objects, addr: u64) -> ^Any_Vtable {
	if addr == 0 || addr == max(u64) {
		return nil
	}
	for &entry in vector_elements(&objects.any, Any_Vtable) {
		if entry.addr == addr {
			return &entry
		}
	}
	return nil
}

// Whether the memory at the address has the id. If only one value of the id is known,
// it can be either half.
@(private = "file")
has_type_id_at :: proc "contextless" (core: ^Core, addr: u64, id: ^Type_Id) -> bool {
	values, ok := read_type_id(core, addr)
	if !ok {
		return false
	}
	if id.count == 2 {
		return values == id.values
	}
	return values[0] == id.values[0] || values[1] == id.values[0]
}

@(private = "file")
has_immediate :: proc "contextless" (op: ^arch.Analysis_Op, value: u64) -> bool {
	if op.val != max(u64) && op.val == value {
		return true
	}
	for operand in op.analysis_vals {
		if operand.imm != max(i64) && u64(operand.imm) == value {
			return true
		}
	}
	return false
}

@(private = "file")
uses_type_id :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op, id: ^Type_Id) -> bool {
	in_operand :: proc "contextless" (
		core: ^Core,
		op: ^arch.Analysis_Op,
		value: ^arch.Analysis_Value,
		id: ^Type_Id,
	) -> bool {
		if value == nil || value.memref < TYPE_ID_SIZE {
			return false
		}
		addr, ok := value_address(core, op, value)
		return ok && has_type_id_at(core, addr, id)
	}
	if op.refptr >= TYPE_ID_SIZE && has_type_id_at(core, u64(op.ptr), id) {
		return true
	}
	for source in op.src {
		if in_operand(core, op, source, id) {
			return true
		}
	}
	return(
		in_operand(core, op, op.dst, id) ||
		has_immediate(op, id.values[0]) ||
		id.count == 2 && has_immediate(op, id.values[1]) \
	)
}

// Annotates a comparison with the id of a type. The pending one, whose type_id was
// called before, comes first. Returns whether the instruction is a comparison.
@(private = "file")
annotate_comparison :: proc "contextless" (
	objects: ^Trait_Objects,
	op: ^arch.Analysis_Op,
	pending: ^Any_Vtable,
) -> bool {
	core := objects.core
	type := op.type & arch.OP_TYPE_MASK
	if type != arch.OP_TYPE_CMP && type != arch.OP_TYPE_ACMP {
		return false
	}
	COMMENT :: "Any downcast: "
	if pending != nil && pending.type_id.count != 0 && uses_type_id(core, op, &pending.type_id) {
		add_named_comment(core, COMMENT, pending.concrete_type, op.addr)
		return true
	}
	for &entry in vector_elements(&objects.any, Any_Vtable) {
		if entry.type_id.count != 0 && uses_type_id(core, op, &entry.type_id) {
			add_named_comment(core, COMMENT, entry.concrete_type, op.addr)
			break
		}
	}
	return true
}

// The virtual table and method of an indirect call. A call of a register is only
// resolved with the virtual tables of the seed, which can be nil.
@(private = "file")
called_method :: proc "contextless" (
	objects: ^Trait_Objects,
	op: ^arch.Analysis_Op,
	seed: ^Call_Seed,
) -> (
	vtable: ^Known_Vtable,
	method: ^Known_Method,
) {
	core := objects.core
	if is_slot_dispatch(core, op) {
		vtable = vtable_at(&objects.vtables, optional_register_value(core.analysis, op.reg))
		if vtable == nil {
			return
		}
		slot := vtable.addr + op.disp
		if slot < vtable.addr {
			return
		}
		if is_register(core, op.ireg) {
			index := optional_register_value(core.analysis, op.ireg)
			indexed := slot + index * (op.scale if op.scale != 0 else 1)
			if index == max(u64) || indexed < slot {
				return
			}
			slot = indexed
		}
		return vtable, method_in_slot(vtable, slot - vtable.addr)
	}
	if seed == nil || !is_register_dispatch(core, op) {
		return
	}
	target := optional_register_value(core.analysis, op.reg)
	if target == 0 || target == max(u64) {
		return
	}
	for i in 0 ..< seed.count {
		if !seed.has_value[i] {
			continue
		}
		candidate := vtable_at(&objects.vtables, seed.values[i])
		if candidate == nil {
			continue
		}
		for &known in vector_elements(&candidate.methods, Known_Method) {
			if known.addr == target {
				return candidate, &known
			}
		}
	}
	return
}

// Records the method which the instruction calls, if it is known. Returns the
// implementation of Any if this is a call of its type_id.
@(private = "file")
find_virtual_call :: proc "contextless" (
	objects: ^Trait_Objects,
	op: ^arch.Analysis_Op,
	seed: ^Call_Seed,
) -> ^Any_Vtable {
	core := objects.core
	vtable, method := called_method(objects, op, seed)
	if method == nil ||
	   method.addr == 0 ||
	   method.addr == max(u64) ||
	   !is_executable_address(core, method.addr) {
		return nil
	}
	if method.is_type_id {
		if entry := any_vtable_at(objects, vtable.addr); entry != nil {
			add_named_comment(core, "Any::type_id: ", entry.concrete_type, op.addr)
			add_virtual_xrefs_with_flags(core, method.name, method.addr, op.addr)
			return entry
		}
	}
	add_known_call(core, objects.calls, op.addr, method)
	return nil
}

@(private = "file")
devirtualize_function :: proc "contextless" (
	objects: ^Trait_Objects,
	function: ^arch.Analysis_Function,
	seed: ^Call_Seed,
) {
	core := objects.core
	end := arch.rz_analysis_function_max_addr(function)
	window: Code_Window = ---
	if !is_executable_address(core, function.addr) || !code_window_init(&window, core) {
		return
	}
	defer code_window_fini(&window)
	op := window.op

	original_offset := core.offset
	core.offset = function.addr
	replay_init(core)
	if seed != nil {
		for i in 0 ..< seed.count {
			if seed.has_value[i] {
				arch.rz_analysis_il_vm_set_unsigned(core.analysis, seed.regs[i], seed.values[i])
			}
		}
	}
	pending: ^Any_Vtable
	for addr := function.addr; addr < end; {
		result := decode_op(&window, addr, end)
		if result == .Unreadable {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot read at offset 0x%08llx\n", addr)
		}
		if result != .Ok {
			break
		}
		if entry := find_virtual_call(objects, op, seed); entry != nil {
			pending = entry
		}
		if annotate_comparison(objects, op, pending) {
			pending = nil
		}
		next := addr + u64(op.size)
		if ends_block_or_calls(op) {
			set_replay_pc(core, next)
		} else if !replay_op(core, op, next, true) {
			break
		}
		addr = next
		core.offset = addr
		arch.rz_analysis_op_fini(op)
	}
	core.offset = original_offset
	replay_fini(core)
}

// Replays the caller up to the call. Returns false if this address was not reached.
@(private = "file")
replay_caller :: proc "contextless" (core: ^Core, window: ^Code_Window, start, call, end: u64) -> bool {
	op := window.op
	addr := start
	for addr < end {
		if decode_op(window, addr, end) != .Ok {
			return false
		}
		next := addr + u64(op.size)
		if arch.rz_analysis_op_is_call(op) {
			result := arch.rz_analysis_cc_ret(core.analysis, arch.rz_analysis_cc_default(core.analysis))
			if is_register(core, result) {
				arch.rz_analysis_il_vm_set_unsigned(core.analysis, result, 0)
			}
			set_replay_pc(core, next)
		} else if arch.rz_analysis_op_is_eob(op) {
			set_replay_pc(core, next)
		} else if !replay_op(core, op, next, true) {
			return false
		}
		addr = next
		core.offset = addr
		arch.rz_analysis_op_fini(op)
	}
	return addr == call
}

// Adds the values of the arguments of a call to the seeds if there is a virtual table.
@(private = "file")
collect_seed :: proc "contextless" (
	objects: ^Trait_Objects,
	call: u64,
	arguments: Call_Seed,
	seeds: ^util.Vector,
) {
	core := objects.core
	caller := arch.rz_analysis_get_fcn_in(core.analysis, call, arch.FCN_TYPE_NULL)
	if caller == nil || !is_executable_address(core, caller.addr) {
		return
	}
	window: Code_Window = ---
	if !code_window_init(&window, core) {
		return
	}
	defer code_window_fini(&window)

	original_offset := core.offset
	core.offset = caller.addr
	replay_init(core)
	end := min(call, arch.rz_analysis_function_max_addr(caller))
	if replay_caller(core, &window, caller.addr, call, end) {
		seed := arguments
		found := false
		for i in 0 ..< seed.count {
			value := optional_register_value(core.analysis, seed.regs[i])
			if value == 0 || value == max(u64) {
				continue
			}
			seed.values[i] = value
			seed.has_value[i] = true
			found ||= vtable_at(&objects.vtables, value) != nil
		}
		if found {
			push_unique_seed(seeds, &seed)
		}
	}
	core.offset = original_offset
	replay_fini(core)
}

// Annotates the calls of trait objects in the function at the current offset, and adds
// virtual references to their methods.
@(export)
rz_core_analysis_devirtualize_rust_methods :: proc "c" (core: ^Core) {
	free_any :: proc "c" (element, _: rawptr) {
		util.free(rawptr((^Any_Vtable)(element).concrete_type))
	}
	if core == nil {
		return
	}
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL)
	if function == nil {
		report_missing_function(core.offset)
		return
	}
	objects := Trait_Objects {
		core = core,
	}
	known_vtables_init(&objects.vtables)
	util.rz_vector_init(&objects.any, size_of(Any_Vtable), free_any, nil)
	if collect_implementations(&objects) {
		seeds: util.Vector
		util.rz_vector_init(&seeds, size_of(Call_Seed), nil, nil)
		if arguments := argument_registers(core); arguments.count != 0 {
			xrefs := arch.rz_analysis_xrefs_get_to(core.analysis, function.addr)
			for node := first_node(xrefs); node != nil; node = node.next {
				if xref := (^arch.Xref)(node.val); xref.type == .Call || xref.type == .Code {
					collect_seed(&objects, xref.from, arguments, &seeds)
				}
			}
			util.rz_list_free(xrefs)
		}

		objects.calls = virtual_calls_new()
		devirtualize_function(&objects, function, nil)
		for &seed in vector_elements(&seeds, Call_Seed) {
			devirtualize_function(&objects, function, &seed)
		}
		comment_virtual_calls(core, objects.calls, "Rust Virtual Call: ")
		util.ht_up_free(objects.calls)
		util.rz_vector_fini(&seeds)
	}
	util.rz_vector_fini(&objects.any)
	known_vtables_fini(&objects.vtables)
}
