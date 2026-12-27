// SPDX-FileCopyrightText: 2026 historicattle <sirigere.naren@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Resolves the virtual calls of classes and interfaces of D.
//
// The callers of the function are replayed up to the call to find the virtual tables of
// the objects in the argument registers. Then the function is replayed without
// arguments and with each distinct set of such objects. A call of _d_newclass is
// replaced by a copy of the initializer in the ClassInfo.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
Replay_Context :: struct {
	core:            ^Core,
	vtables:         Known_Vtables,
	// Addresses of the calls of _d_newclass
	allocator_calls: ^util.Integer_Set,
	// Address of a call of _d_newclass => address of the ClassInfo, if the callee
	// is a copy for only one class
	known_classes:   ^util.HtUU,
	// Address of a call => names of its methods
	calls:           ^util.HtUP,
	pointer_size:    u64,
}

// The members of ClassInfo which are used.
@(private = "file")
Class_Info :: struct {
	init_size, init_addr, vtable_count, vtable_addr: u64,
}

@(private = "file")
read_pointer :: proc "contextless" (r: ^Replay_Context, addr: u64) -> (value: u64, ok: bool) {
	core := r.core
	ok = bool(
		io.rz_io_read_i(
			core.io,
			addr,
			&value,
			c.int(r.pointer_size),
			arch.rz_asm_is_big_endian_set(core.rasm),
		),
	)
	return
}

@(private = "file")
is_readable_range :: proc "contextless" (core: ^Core, addr, count, element_size: u64) -> bool {
	if count == 0 || count > max(u64) / element_size {
		return false
	}
	section := loaded_section_at(core, addr)
	if section == nil || section.perm & io.PERM_R == 0 {
		return false
	}
	start := binary.rz_bin_object_addr_with_base(binary.rz_bin_cur_object(core.bin), section.vaddr)
	if start > addr {
		return false
	}
	offset := addr - start
	return offset <= section.vsize && count * element_size <= section.vsize - offset
}

@(private = "file")
read_class_info :: proc "contextless" (r: ^Replay_Context, addr: u64) -> (info: Class_Info, ok: bool) {
	if addr == 0 {
		return
	}
	info.init_size = read_pointer(r, addr + 2 * r.pointer_size) or_return
	info.init_addr = read_pointer(r, addr + 3 * r.pointer_size) or_return
	info.vtable_count = read_pointer(r, addr + 6 * r.pointer_size) or_return
	info.vtable_addr = read_pointer(r, addr + 7 * r.pointer_size) or_return
	if info.vtable_addr == 0 || !is_readable_range(r.core, info.vtable_addr, info.vtable_count, r.pointer_size) {
		return
	}
	// The first element of the table points back to the ClassInfo
	back := read_pointer(r, info.vtable_addr) or_return
	return info, back == addr
}

@(private = "file")
collect_vtables :: proc "contextless" (r: ^Replay_Context, classes: ^util.Pointer_Vector) {
	analysis := r.core.analysis
	for element in util.pointers(classes) {
		class := (^util.SdbKv)(element).key
		methods := arch.rz_analysis_class_method_get_all(analysis, class)
		vtables := arch.rz_analysis_class_vtable_get_all(analysis, class)
		for vtable in vector_elements(vtables, arch.Class_Vtable) {
			known := known_vtable_make(vtable.addr)
			for offset := r.pointer_size; offset < vtable.size; offset += r.pointer_size {
				addr, ok := read_pointer(r, vtable.addr + offset)
				if !ok || addr == 0 || !is_executable_address(r.core, addr) {
					continue
				}
				for &method in vector_elements(methods, arch.Analysis_Method) {
					if method.addr == addr {
						add_known_method(&known, &method, offset)
						break
					}
				}
			}
			util.rz_vector_push(&r.vtables.list, &known)
		}
		util.rz_vector_free(vtables)
		util.rz_vector_free(methods)
	}
	index_known_vtables(&r.vtables)
}

// The only ClassInfo which the function refers to, or 0.
@(private = "file")
only_class_info :: proc "contextless" (r: ^Replay_Context, function: ^arch.Analysis_Function) -> (found: u64) {
	xrefs := arch.rz_analysis_function_get_xrefs_from(function)
	defer util.rz_list_free(xrefs)
	for node := first_node(xrefs); node != nil; node = node.next {
		target := (^arch.Xref)(node.val).to
		if _, ok := read_class_info(r, target); !ok {
			continue
		}
		if found != 0 && found != target {
			return 0
		}
		found = target
	}
	return
}

// Whether the function only is a jump to the target.
@(private = "file")
is_thunk_to :: proc "contextless" (core: ^Core, function: ^arch.Analysis_Function, target: u64) -> bool {
	if function == nil || function.addr == target {
		return false
	}
	op := rz_core_analysis_op(core, function.addr, arch.OP_MASK_BASIC)
	defer arch.rz_analysis_op_free(op)
	return(
		op != nil &&
		op.type & arch.OP_TYPE_MASK == arch.OP_TYPE_JMP &&
		op.jump == target &&
		arch.rz_analysis_function_max_addr(function) == function.addr + u64(op.size) \
	)
}

@(private = "file")
is_code_xref :: proc "contextless" (xref: ^arch.Xref) -> bool {
	return xref.type == .Call || xref.type == .Code
}

// The addresses of calls and jumps to the target, also through a thunk.
@(private = "file")
call_sites_to :: proc "contextless" (core: ^Core, target: u64) -> ^util.Vector {
	sites := util.rz_vector_new(size_of(u64), nil, nil)
	xrefs := arch.rz_analysis_xrefs_get_to(core.analysis, target)
	defer util.rz_list_free(xrefs)
	for node := first_node(xrefs); node != nil; node = node.next {
		xref := (^arch.Xref)(node.val)
		if !is_code_xref(xref) {
			continue
		}
		function := arch.rz_analysis_get_fcn_in(core.analysis, xref.from, arch.FCN_TYPE_NULL)
		if !is_thunk_to(core, function, target) {
			util.rz_vector_push(sites, &xref.from)
			continue
		}
		thunk_xrefs := arch.rz_analysis_xrefs_get_to(core.analysis, function.addr)
		for inner := first_node(thunk_xrefs); inner != nil; inner = inner.next {
			if thunk_xref := (^arch.Xref)(inner.val); is_code_xref(thunk_xref) {
				util.rz_vector_push(sites, &thunk_xref.from)
			}
		}
		util.rz_list_free(thunk_xrefs)
	}
	return sites
}

@(private = "file")
find_allocator_calls :: proc "contextless" (r: ^Replay_Context) {
	for node := first_node(arch.rz_analysis_function_list(r.core.analysis)); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		if function.name == nil || libc.strstr(function.name, "_d_newclass") == nil {
			continue
		}
		class := only_class_info(r, function)
		sites := call_sites_to(r.core, function.addr)
		for site in vector_elements(sites, u64) {
			util.rz_set_u_add(r.allocator_calls, site)
			if class != 0 {
				util.ht_uu_insert(r.known_classes, site, class)
			}
		}
		util.rz_vector_free(sites)
	}
}

// Copies the initializer of the class to the address. Returns the size of the object, or 0.
@(private = "file")
create_object :: proc "contextless" (r: ^Replay_Context, class, addr: u64) -> u64 {
	info, ok := read_class_info(r, class)
	if !ok ||
	   info.init_addr == 0 ||
	   !is_readable_range(r.core, info.init_addr, info.init_size, 1) ||
	   addr >= REPLAY_MEMORY_END ||
	   info.init_size > REPLAY_MEMORY_END - addr {
		return 0
	}
	size := c.size_t(info.init_size)
	data := ([^]u8)(util.malloc(size))
	if data == nil {
		return 0
	}
	defer util.free(data)
	if !io.rz_io_read_at_mapped(r.core.io, info.init_addr, data, size) ||
	   !io.rz_io_write_at(r.core.io, addr, data, size) {
		return 0
	}
	return info.init_size
}

// Puts an object with each virtual table of the seed into its register.
@(private = "file")
store_arguments :: proc "contextless" (r: ^Replay_Context, seed: ^Call_Seed) {
	core := r.core
	for i in 0 ..< seed.count {
		if !seed.has_value[i] {
			continue
		}
		addr := REPLAY_OBJECTS + u64(i) * 2 * r.pointer_size
		arch.rz_analysis_il_vm_set_unsigned(core.analysis, seed.regs[i], addr)
		vtable := seed.values[i]
		io.rz_io_write_i(
			core.io,
			addr,
			&vtable,
			c.int(r.pointer_size),
			arch.rz_asm_is_big_endian_set(core.rasm),
		)
	}
}

@(private = "file")
find_virtual_call :: proc "contextless" (r: ^Replay_Context, op: ^arch.Analysis_Op, seed: ^Call_Seed) {
	core := r.core
	size := r.pointer_size
	if op.disp >= size && op.disp % size == 0 && is_slot_dispatch(core, op) {
		vtable := vtable_at(&r.vtables, optional_register_value(core.analysis, op.reg))
		if vtable == nil {
			return
		}
		offset := op.disp
		if is_register(core, op.ireg) {
			index := optional_register_value(core.analysis, op.ireg)
			if index == max(u64) {
				return
			}
			offset += index * (op.scale if op.scale != 0 else 1)
		}
		if method := method_in_slot(vtable, offset); method != nil {
			add_known_call(core, r.calls, op.addr, method)
		}
		return
	}
	if !is_register_dispatch(core, op) {
		return
	}
	target := optional_register_value(core.analysis, op.reg)
	if target == 0 || !is_executable_address(core, target) {
		return
	}
	for &vtable in vector_elements(&r.vtables.list, Known_Vtable) {
		if seed != nil && !has_seed_value(seed, vtable.addr) {
			continue
		}
		for &method in vector_elements(&vtable.methods, Known_Method) {
			if method.addr == target {
				add_known_call(core, r.calls, op.addr, &method)
			}
		}
	}
}

@(private = "file")
has_seed_value :: proc "contextless" (seed: ^Call_Seed, value: u64) -> bool {
	for i in 0 ..< seed.count {
		if seed.has_value[i] && seed.values[i] == value {
			return true
		}
	}
	return false
}

// Replays a call of _d_newclass. Returns the size of the new object, or 0.
@(private = "file")
replay_allocator :: proc "contextless" (r: ^Replay_Context, op: ^arch.Analysis_Op, object: u64) -> u64 {
	analysis := r.core.analysis
	convention := arch.rz_analysis_cc_default(analysis)
	known: c.bool
	class := util.ht_uu_find(r.known_classes, op.addr, &known)
	if !known {
		class = optional_register_value(analysis, arch.rz_analysis_cc_arg(analysis, convention, 0))
	}
	size := create_object(r, class, object)
	if result := arch.rz_analysis_cc_ret(analysis, convention); is_register(r.core, result) {
		arch.rz_analysis_il_vm_set_unsigned(analysis, result, object if size != 0 else 0)
	}
	set_replay_pc(r.core, op.addr + u64(op.size))
	return size
}

// Replays the function up to the end. If this returns true, the VM has the final state
// until the caller uses replay_fini().
@(private = "file")
replay_function :: proc "contextless" (
	r: ^Replay_Context,
	function: ^arch.Analysis_Function,
	end: u64,
	seed: ^Call_Seed,
	find_calls: bool,
) -> bool {
	core := r.core
	start := function.addr
	if !is_executable_address(core, start) || end <= start {
		return false
	}
	code := ([^]u8)(util.malloc(c.size_t(end - start)))
	if code == nil {
		return false
	}
	defer util.free(code)
	if !io.rz_io_read_at_mapped(core.io, start, code, c.size_t(end - start)) {
		return false
	}
	op := arch.rz_analysis_op_new()
	if op == nil {
		return false
	}
	defer arch.rz_analysis_op_free(op)

	original_offset := core.offset
	core.offset = start
	replay_init(core)
	if seed != nil {
		store_arguments(r, seed)
	}
	next_object := REPLAY_OBJECTS + REPLAY_MAX_ARGUMENTS * 2 * r.pointer_size
	for addr := start; addr < end; {
		if arch.rz_analysis_op(core.analysis, op, addr, code[addr - start:], end - addr, arch.OP_MASK_ALL) <= 0 ||
		   op.size < 1 {
			break
		}
		if find_calls {
			find_virtual_call(r, op, seed)
		}
		next := addr + u64(op.size)
		if util.rz_set_u_contains(r.allocator_calls, op.addr) {
			size := replay_allocator(r, op, next_object)
			next_object += (size + r.pointer_size - 1) / r.pointer_size * r.pointer_size
		} else if op.type & arch.OP_TYPE_MASK == arch.OP_TYPE_JMP && op.jump > next && op.jump <= end {
			next = op.jump
			set_replay_pc(core, next)
		} else if ends_block_or_calls(op) {
			set_replay_pc(core, next)
		} else if !replay_op(core, op, next, false) {
			set_replay_pc(core, next)
		}
		addr = next
		core.offset = addr
		arch.rz_analysis_op_fini(op)
	}
	core.offset = original_offset
	return true
}

// Adds the virtual tables of the arguments of a call to the seeds.
@(private = "file")
collect_seed :: proc "contextless" (r: ^Replay_Context, call: u64, arguments: Call_Seed, seeds: ^util.Vector) {
	core := r.core
	caller := arch.rz_analysis_get_fcn_in(core.analysis, call, arch.FCN_TYPE_NULL)
	if caller == nil || call <= caller.addr {
		return
	}
	end := min(call, arch.rz_analysis_function_max_addr(caller))
	if !replay_function(r, caller, end, nil, false) {
		return
	}
	seed := arguments
	found := false
	for i in 0 ..< seed.count {
		object := optional_register_value(core.analysis, seed.regs[i])
		if object == 0 {
			continue
		}
		if vtable, ok := read_pointer(r, object); ok && vtable_at(&r.vtables, vtable) != nil {
			seed.values[i] = vtable
			seed.has_value[i] = true
			found = true
		}
	}
	if found {
		push_unique_seed(seeds, &seed)
	}
	replay_fini(core)
}

// Annotates the calls of methods of D classes and interfaces in the function at the
// current offset, and adds virtual references to these methods.
@(export)
rz_core_analysis_devirtualize_dlang_methods :: proc "c" (core: ^Core) {
	if core == nil {
		return
	}
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL)
	if function == nil {
		report_missing_function(core.offset)
		return
	}
	classes := arch.rz_analysis_class_get_all(core.analysis, false)
	if classes == nil {
		return
	}
	r := Replay_Context {
		core            = core,
		allocator_calls = util.rz_set_u_new(),
		known_classes   = util.ht_uu_new(),
		calls           = virtual_calls_new(),
		pointer_size    = 8 if arch.rz_asm_get_bits(core.rasm) == 64 else 4,
	}
	known_vtables_init(&r.vtables)
	collect_vtables(&r, classes)
	util.rz_pvector_free(classes)
	find_allocator_calls(&r)

	seeds: util.Vector
	util.rz_vector_init(&seeds, size_of(Call_Seed), nil, nil)
	if arguments := argument_registers(core); arguments.count != 0 {
		sites := call_sites_to(core, function.addr)
		for site in vector_elements(sites, u64) {
			collect_seed(&r, site, arguments, &seeds)
		}
		util.rz_vector_free(sites)
	}

	end := arch.rz_analysis_function_max_addr(function)
	if replay_function(&r, function, end, nil, true) {
		replay_fini(core)
	}
	for &seed in vector_elements(&seeds, Call_Seed) {
		if replay_function(&r, function, end, &seed, true) {
			replay_fini(core)
		}
	}
	comment_virtual_calls(core, r.calls, "Virtual call: ")

	util.rz_vector_fini(&seeds)
	util.ht_up_free(r.calls)
	util.rz_set_u_free(r.allocator_calls)
	util.ht_uu_free(r.known_classes)
	known_vtables_fini(&r.vtables)
}
