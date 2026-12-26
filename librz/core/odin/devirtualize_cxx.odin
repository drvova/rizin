// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Devirtualization of C++ in three steps:
//
// 1. Find the variables of the function which store new objects, and the classes of these.
//    A call of an allocator marks its result, the constructor which is called next
//    gives the class, and the next write to a variable stores the object.
// 2. Store simulated objects, which only consist of the pointers to their virtual
//    tables, in memory.
// 3. Replay the function once for each object, with the variables pointing to
//    the simulated objects. Calls of registers then have the address of a virtual function.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import il "rz:il/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// A write to a variable in the stack.
@(private = "file")
Variable_Write :: struct {
	// Copied, because setting the type of a variable can remove others
	name:       cstring,
	// Address of the instruction
	addr:       u64,
	// Address of the variable in the RzIL VM, known when it stores an object
	stack_addr: u64,
	// Of cstring, the last one first. There are many if they depend on conditions
	classes:    util.Vector,
	// Of u64, addresses of the simulated objects, the last one first
	objects:    util.Vector,
}

@(private = "file")
Variable_Book :: struct {
	function: ^arch.Analysis_Function,
	// Of Variable_Write
	writes:   util.Vector,
	// Of ^Variable_Write, those with objects in the order in which they were found
	marked:   util.Vector,
}

@(private = "file")
Marking_Phase :: enum {
	// Before a call of an allocator
	Allocator,
	// The object exists, but not its class
	Constructor,
	// The variable for the object is not known
	Variable,
}

@(private = "file")
Marking_State :: struct {
	core:            ^Core,
	book:            ^Variable_Book,
	op:              ^arch.Analysis_Op,
	addr:            u64,
	phase:           Marking_Phase,
	class:           cstring,
	// Addresses of the calls of allocators
	allocator_calls: ^util.Integer_Set,
	// Name of a method => name of its class
	method_classes:  ^util.HtSP,
}

// An unaligned value which is easily recognized.
@(private = "file")
NEW_OBJECT_VALUE :: 0x1a2b3d

@(private = "file")
OBJECT_SPACE :: 0x3000
@(private = "file")
OBJECT_SPACE_SIZE :: 0x1000
@(private = "file")
OBJECT_SPACE_NAME :: "simulated object space"
@(private = "file")
POINTER_SIZE :: 8

@(private = "file")
free_string_element :: proc "c" (element, _: rawptr) {
	util.free((^rawptr)(element)^)
}

@(private = "file")
free_write :: proc "c" (element, _: rawptr) {
	write := (^Variable_Write)(element)
	util.free(rawptr(write.name))
	util.rz_vector_fini(&write.classes)
	util.rz_vector_fini(&write.objects)
}

@(private = "file")
collect_writes :: proc "contextless" (function: ^arch.Analysis_Function, writes: ^util.Vector) {
	util.rz_vector_init(writes, size_of(Variable_Write), free_write, nil)
	for element in util.pointers(&function.vars) {
		variable := (^arch.Analysis_Var)(element)
		for access in vector_elements(&variable.accesses, arch.Analysis_Var_Access) {
			if access.type & arch.VAR_ACCESS_TYPE_WRITE == 0 {
				continue
			}
			write := Variable_Write {
				name = util.rz_str_dup(variable.name),
				addr = function.addr + u64(access.offset),
			}
			util.rz_vector_init(&write.classes, size_of(cstring), free_string_element, nil)
			util.rz_vector_init(&write.objects, size_of(u64), nil, nil)
			util.rz_vector_push(writes, &write)
		}
	}
}

@(private = "file")
allocator_calls :: proc "contextless" (analysis: ^arch.Analysis) -> ^util.Integer_Set {
	calls := util.rz_set_u_new()
	for node := first_node(arch.rz_analysis_function_list(analysis)); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		if libc.strstr(function.name, "sym.imp.operator_new") == nil {
			continue
		}
		xrefs := arch.rz_analysis_xrefs_get_to(analysis, function.addr)
		for xref := first_node(xrefs); xref != nil; xref = xref.next {
			util.rz_set_u_add(calls, (^arch.Xref)(xref.val).from)
		}
		util.rz_list_free(xrefs)
	}
	return calls
}

// The first class which has a method wins.
@(private = "file")
classes_by_method :: proc "contextless" (analysis: ^arch.Analysis) -> ^util.HtSP {
	names := util.ht_sp_new(.Duplicate, nil, util.free)
	classes := arch.rz_analysis_class_get_all(analysis, false)
	defer util.rz_pvector_free(classes)
	for element in vector_pointers(classes) {
		class := (^util.SdbKv)(element).key
		methods := arch.rz_analysis_class_method_get_all(analysis, class)
		for method in vector_elements(methods, arch.Analysis_Method) {
			function := function_at_or_around(analysis, method.addr)
			if function == nil {
				continue
			}
			found: c.bool
			util.ht_sp_find(names, function.name, &found)
			if !found {
				util.ht_sp_insert(names, function.name, rawptr(util.rz_str_dup(class)))
			}
		}
		util.rz_vector_free(methods)
	}
	return names
}

// The class whose method is called at the address, or nil. The caller owns the name.
@(private = "file")
called_class :: proc "contextless" (state: ^Marking_State) -> cstring {
	analysis := state.core.analysis
	xrefs := arch.rz_analysis_xrefs_get_from(analysis, state.addr)
	defer util.rz_list_free(xrefs)
	for node := first_node(xrefs); node != nil; node = node.next {
		function := function_at_or_around(analysis, (^arch.Xref)(node.val).to)
		if function == nil {
			continue
		}
		if class := cstring(util.ht_sp_find(state.method_classes, function.name, nil)); class != nil {
			return util.rz_str_dup(class)
		}
	}
	return nil
}

@(private = "file")
is_branch :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	switch op.type {
	case arch.OP_TYPE_CALL, arch.OP_TYPE_RCALL, arch.OP_TYPE_JMP:
		return true
	}
	return false
}

// Executes the next instruction. Returns the address of its first write to the
// memory, or 0.
@(private = "file")
step_to_write :: proc "contextless" (core: ^Core) -> u64 {
	vm := arch.rz_analysis_get_il_vm(core.analysis)
	if vm == nil || !rz_core_il_step(core, 1) {
		return 0
	}
	for element in vector_pointers(vm.vm.events) {
		event := (^il.Event)(element)
		if event.type == .Mem_Write {
			return util.rz_bv_to_ut64(event.data.mem_write.address)
		}
	}
	return 0
}

// The variable which is written by the current instruction, or nil for example for a push.
@(private = "file")
marked_write :: proc "contextless" (state: ^Marking_State, stack_addr: u64) -> ^Variable_Write {
	for write in vector_elements(&state.book.marked, ^Variable_Write) {
		if write.stack_addr == stack_addr {
			return write
		}
	}
	for &write in vector_elements(&state.book.writes, Variable_Write) {
		if write.addr == state.addr {
			write.stack_addr = stack_addr
			marked := &write
			util.rz_vector_push(&state.book.marked, &marked)
			return marked
		}
	}
	return nil
}

@(private = "file")
add_class :: proc "contextless" (write: ^Variable_Write, class: cstring) {
	for known in vector_elements(&write.classes, cstring) {
		if known == class {
			return
		}
	}
	name := util.rz_str_dup(class)
	util.rz_vector_push_front(&write.classes, &name)
}

@(private = "file")
save_named_type :: proc "contextless" (
	typedb: ^types.Type_DB,
	kind: types.Base_Type_Kind,
	name: cstring,
) -> ^types.Base_Type {
	type := types.rz_type_base_type_new(kind)
	type.name = util.rz_str_dup(name)
	types.rz_type_db_save_base_type(typedb, type)
	return type
}

// The union for a variable with objects of many classes, with a pointer to each.
@(private = "file")
hybrid_type :: proc "contextless" (typedb: ^types.Type_DB, write: ^Variable_Write) -> ^types.Base_Type {
	name := util.rz_str_newf("RZ_%s_HYBRID", write.name)
	defer util.free(rawptr(name))
	hybrid := types.rz_type_db_get_union(typedb, name)
	if hybrid == nil {
		hybrid = save_named_type(typedb, .Union, name)
	}
	next_class: for class in vector_elements(&write.classes, cstring) {
		for member in vector_elements(&hybrid.members, types.Member) {
			if util.rz_str_cmp(class, member.type.pointer.type.identifier.name, -1) == 0 {
				continue next_class
			}
		}
		member := types.Member {
			name = util.rz_str_dup(write.name),
			type = types.rz_type_pointer_of_base_type(typedb, types.rz_type_db_get_struct(typedb, class), false),
		}
		util.rz_vector_push(&hybrid.members, &member)
	}
	return hybrid
}

// Gives the variable a type for all classes of its objects, which are created if needed.
@(private = "file")
set_variable_type :: proc "contextless" (state: ^Marking_State, write: ^Variable_Write) {
	typedb := arch.rz_analysis_get_type_db(state.core.analysis)
	classes := vector_elements(&write.classes, cstring)
	for class in classes {
		if types.rz_type_db_get_struct(typedb, class) == nil {
			save_named_type(typedb, .Struct, class)
		}
	}
	type: ^types.Type
	if len(classes) == 1 {
		type = types.rz_type_pointer_of_base_type(typedb, types.rz_type_db_get_struct(typedb, classes[0]), false)
	} else {
		type = types.rz_type_identifier_of_base_type(typedb, hybrid_type(typedb, write), false)
	}
	arch.rz_analysis_var_set_type(
		arch.rz_analysis_function_get_var_byname(state.book.function, write.name),
		type,
		true,
	)
}

// Returns true if the instruction was skipped, so that the VM has to start again.
@(private = "file")
mark_step :: proc "contextless" (state: ^Marking_State) -> bool {
	core := state.core
	branches := is_branch(state.op)
	switch state.phase {
	case .Allocator:
		if util.rz_set_u_contains(state.allocator_calls, state.addr) {
			state.phase = .Constructor
			if arch.rz_asm_is_arch(core.rasm, "x86") {
				arch.rz_analysis_il_vm_set_unsigned(core.analysis, "rax", NEW_OBJECT_VALUE)
			} else if arch.rz_asm_is_arch(core.rasm, "arm") {
				arch.rz_analysis_il_vm_set_unsigned(core.analysis, "x0", NEW_OBJECT_VALUE)
			}
			return true
		}
	case .Constructor:
		if branches {
			if class := called_class(state); class != nil {
				util.free(rawptr(state.class))
				state.class = class
				state.phase = .Variable
			}
		}
	case .Variable:
		if branches {
			break
		}
		stack_addr := step_to_write(core)
		if stack_addr == 0 {
			return false
		}
		if write := marked_write(state, stack_addr); write != nil {
			add_class(write, state.class)
			set_variable_type(state, write)
			state.phase = .Allocator
		}
		return false
	}
	if !branches && arch.rz_analysis_get_il_vm(core.analysis) != nil {
		rz_core_il_step(core, 1)
	}
	return branches
}

// Decodes the instruction at the address. Returns false if it is invalid.
@(private = "file")
decode :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op, code: [^]u8, start, addr, end: u64) -> bool {
	arch.rz_analysis_op(core.analysis, op, addr, code[addr - start:], end - addr, arch.OP_MASK_ALL)
	return op.size >= 1
}

@(private = "file")
mark_variables :: proc "contextless" (state: ^Marking_State) -> bool {
	core := state.core
	book := state.book
	start := book.function.addr
	end := arch.rz_analysis_function_max_addr(book.function)
	core.offset = start
	code := read_function_code(core, start, end, start)
	if code == nil {
		return false
	}
	defer util.free(code)
	small_replay_init(core)
	state.method_classes = classes_by_method(core.analysis)
	state.allocator_calls = allocator_calls(core.analysis)

	restart := false
	for state.addr = start; state.addr < end; {
		if !decode(core, state.op, code, start, state.addr, end) {
			break
		}
		if restart {
			rz_core_analysis_il_reinit(core)
		}
		restart = mark_step(state)
		state.addr += u64(state.op.size)
		core.offset = state.addr
		arch.rz_analysis_op_fini(state.op)
	}
	core.offset = start
	rz_core_analysis_il_reinit(core)
	return true
}

@(private = "file")
write_pointer :: proc "contextless" (core: ^Core, addr, value: u64) {
	data := transmute([POINTER_SIZE]u8)u64le(value)
	text := util.rz_hex_bin2strdup(raw_data(&data), len(data))
	rz_core_write_hexpair(core, addr, cstring(text))
	util.free(text)
}

// Creates an object for each virtual table of the classes of each variable.
@(private = "file")
store_objects :: proc "contextless" (core: ^Core, book: ^Variable_Book) {
	addr: u64 = OBJECT_SPACE
	#reverse for write in vector_elements(&book.marked, ^Variable_Write) {
		for class in vector_elements(&write.classes, cstring) {
			vtables := arch.rz_analysis_class_vtable_get_all(core.analysis, class)
			for vtable in vector_elements(vtables, arch.Class_Vtable) {
				write_pointer(core, addr, vtable.addr)
				util.rz_vector_push_front(&write.objects, &addr)
				addr += POINTER_SIZE
			}
			util.rz_vector_free(vtables)
		}
	}
}

// Lets each variable point to one of its objects, and the selected one to the given object.
@(private = "file")
store_variables :: proc "contextless" (core: ^Core, book: ^Variable_Book, selected: ^Variable_Write, object: u64) {
	#reverse for write in vector_elements(&book.marked, ^Variable_Write) {
		for other in vector_elements(&write.objects, u64) {
			write_pointer(core, write.stack_addr, other)
		}
	}
	write_pointer(core, selected.stack_addr, object)
}

// Adds the function whose address is in the register of the call, which is cleared.
@(private = "file")
add_register_call :: proc "contextless" (core: ^Core, calls: ^util.HtUP, op: ^arch.Analysis_Op, addr: u64) {
	target := il_register_value(core.analysis, op.reg)
	arch.rz_analysis_il_vm_set_unsigned(core.analysis, op.reg, 0)
	if function := function_at_or_around(core.analysis, target); function != nil {
		add_virtual_call(calls, addr, function.name)
	}
}

@(private = "file")
replay_with_object :: proc "contextless" (
	core: ^Core,
	book: ^Variable_Book,
	selected: ^Variable_Write,
	object: u64,
	calls: ^util.HtUP,
) {
	function := function_at_or_around(core.analysis, core.offset)
	if function == nil {
		report_missing_function(core.offset)
		return
	}
	start := function.addr
	end := arch.rz_analysis_function_max_addr(function)
	op := arch.rz_analysis_op_new()
	defer arch.rz_analysis_op_free(op)
	code := read_function_code(core, start, end, start)
	if code == nil {
		return
	}
	defer util.free(code)
	small_replay_init(core)
	store_variables(core, book, selected, object)

	restart := false
	for addr := start; addr < end; {
		if !decode(core, op, code, start, addr, end) {
			break
		}
		if restart {
			rz_core_analysis_il_reinit(core)
		}
		restart = is_branch(op)
		rz_core_il_step(core, 1)
		store_variables(core, book, selected, object)
		if op.type == arch.OP_TYPE_RCALL {
			add_register_call(core, calls, op, addr)
		}
		addr += u64(op.size)
		core.offset = addr
		arch.rz_analysis_op_fini(op)
	}
	core.offset = start
	rz_core_analysis_il_reinit(core)
}

@(private = "file")
Xref_Collector :: struct {
	analysis: ^arch.Analysis,
	call:     u64,
}

@(private = "file")
add_xrefs_of_calls :: proc "contextless" (analysis: ^arch.Analysis, calls: ^util.HtUP) {
	add_name :: proc "c" (user: rawptr, name: cstring, _: rawptr) -> c.bool {
		collector := (^Xref_Collector)(user)
		add_virtual_xref(collector.analysis, name, collector.call)
		return true
	}
	add_call :: proc "c" (user: rawptr, addr: u64, names: rawptr) -> c.bool {
		collector := (^Xref_Collector)(user)
		collector.call = addr
		util.ht_sp_foreach((^util.HtSP)(names), add_name, collector)
		return true
	}
	collector := Xref_Collector{analysis, 0}
	util.ht_up_foreach(calls, add_call, &collector)
}

@(private = "file")
devirtualize_book :: proc "contextless" (core: ^Core, book: ^Variable_Book) {
	rz_core_analysis_esil_init_mem(core, OBJECT_SPACE_NAME, OBJECT_SPACE, OBJECT_SPACE_SIZE)
	store_objects(core, book)
	calls := virtual_calls_new()
	#reverse for write in vector_elements(&book.marked, ^Variable_Write) {
		for object in vector_elements(&write.objects, u64) {
			replay_with_object(core, book, write, object, calls)
		}
	}
	add_xrefs_of_calls(core.analysis, calls)
	comment_virtual_calls(core, calls, "Virtual Call : ")
	util.ht_up_free(calls)
	rz_core_analysis_esil_init_mem_del(core, OBJECT_SPACE_NAME, OBJECT_SPACE, OBJECT_SPACE_SIZE)
}

// Annotates the virtual calls of the function at the current offset, and adds virtual
// references to their targets. The variables with objects get the types of their classes.
@(export)
rz_core_analysis_devirtualize_cxx_methods :: proc "c" (core: ^Core) {
	if core == nil {
		return
	}
	function := function_at_or_around(core.analysis, core.offset)
	if function == nil {
		report_missing_function(core.offset)
		return
	}
	book := Variable_Book {
		function = function,
	}
	collect_writes(function, &book.writes)
	util.rz_vector_init(&book.marked, size_of(^Variable_Write), nil, nil)
	state := Marking_State {
		core = core,
		book = &book,
		op   = arch.rz_analysis_op_new(),
	}
	if mark_variables(&state) {
		devirtualize_book(core, &book)
	}
	util.free(rawptr(state.class))
	util.rz_set_u_free(state.allocator_calls)
	util.ht_sp_free(state.method_classes)
	arch.rz_analysis_op_free(state.op)
	util.rz_vector_fini(&book.marked)
	util.rz_vector_fini(&book.writes)
}

// The addresses of the virtual references to the function, or nil after a message.
@(private = "file")
virtual_xrefs_to :: proc "contextless" (core: ^Core, function: cstring) -> ^util.Integer_Set {
	found: c.bool
	xrefs := (^util.Integer_Set)(
		util.ht_sp_find(arch.rz_analysis_get_virtual_xrefs(core.analysis), function, &found),
	)
	if !found {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find virtual xrefs to function %s\n", function)
	}
	return xrefs
}

// Prints the disassembly of the calls of a virtual function, at which the
// offset is changed. Returns false if there are none.
@(export)
rz_core_analysis_virtual_xrefs_print :: proc "c" (core: ^Core, vfunc: cstring) -> c.bool {
	print_call :: proc "c" (user: rawptr, addr: u64, _: rawptr) -> c.bool {
		core := (^Core)(user)
		cons.rz_cons_printf(core.cons, "C 0x%08llx ", addr)
		rz_core_seek(core, addr, true)
		opcodes: c.int = 1
		bytes: c.int
		start := rz_core_backward_offset(core, core.offset, &opcodes, &bytes)
		rz_core_print_disasm_instructions_with_buf(core, start, nil, bytes, opcodes)
		return true
	}
	if !util.precondition(core != nil && vfunc != nil) {
		return false
	}
	xrefs := virtual_xrefs_to(core, vfunc)
	if xrefs == nil {
		return false
	}
	cons.rz_cons_printf(core.cons, "Virtual xrefs to %s\n", vfunc)
	util.ht_up_foreach(xrefs, print_call, core)
	return true
}

// Adds a row for each call of a virtual function. Returns false if there are none.
@(export)
rz_core_analysis_virtual_xrefs_print_table :: proc "c" (core: ^Core, vfunc: cstring, table: ^util.Table) -> c.bool {
	add_row :: proc "c" (user: rawptr, addr: u64, _: rawptr) -> c.bool {
		util.rz_table_add_rowf((^util.Table)(user), "X", addr)
		return true
	}
	if !util.precondition(core != nil && vfunc != nil && table != nil) {
		return false
	}
	xrefs := virtual_xrefs_to(core, vfunc)
	if xrefs == nil {
		return false
	}
	util.ht_up_foreach(xrefs, add_row, table)
	return true
}

// Adds an array of the calls of a virtual function. Returns false if there are none.
@(export)
rz_core_analysis_virtual_xrefs_print_json :: proc "c" (core: ^Core, vfunc: cstring, pj: ^util.Pj) -> c.bool {
	add_object :: proc "c" (user: rawptr, addr: u64, _: rawptr) -> c.bool {
		pj := (^util.Pj)(user)
		util.pj_o(pj)
		util.pj_kn(pj, "from", addr)
		util.pj_end(pj)
		return true
	}
	if !util.precondition(core != nil && vfunc != nil && pj != nil) {
		return false
	}
	xrefs := virtual_xrefs_to(core, vfunc)
	if xrefs == nil {
		return false
	}
	util.pj_a(pj)
	util.ht_up_foreach(xrefs, add_object, pj)
	util.pj_end(pj)
	return true
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	// disasm.c
	rz_core_backward_offset :: proc(core: ^Core, current: u64, opcodes, bytes: ^c.int) -> u64 ---
	rz_core_print_disasm_instructions_with_buf :: proc(core: ^Core, addr: u64, data: [^]u8, bytes, opcodes: c.int) -> c.int ---
}
