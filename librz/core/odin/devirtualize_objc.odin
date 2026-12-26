// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-FileCopyrightText: 2026 historicattle <sirigere.naren@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import il "rz:il/odin"
import util "rz:util/odin"

// The function which a message is sent with.
@(private = "file")
Message_Kind :: enum {
	Object,
	Super,
}

@(private = "file", rodata)
message_functions := [Message_Kind]string {
	.Object = "objc_msgSend",
	.Super  = "objc_msgSendSuper2",
}

// After these the VM starts again, so that values of the callee are not used.
@(private = "file")
leaves_function :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	switch op.type {
	case arch.OP_TYPE_JMP,
	     arch.OP_TYPE_RET,
	     arch.OP_TYPE_CALL,
	     arch.OP_TYPE_UCALL,
	     arch.OP_TYPE_RCALL,
	     arch.OP_TYPE_ICALL,
	     arch.OP_TYPE_IRCALL,
	     arch.OP_TYPE_CCALL,
	     arch.OP_TYPE_UCCALL:
		return true
	}
	return false
}

@(private = "file")
il_pointer_at :: proc "contextless" (analysis: ^arch.Analysis, addr: u64, size: u64) -> u64 {
	vm := arch.rz_analysis_get_il_vm(analysis)
	if vm == nil || vm.vm == nil {
		return max(u64)
	}
	key := util.rz_bv_new_from_ut64(u32(arch.rz_analysis_get_bits(analysis)), addr)
	if key == nil {
		return max(u64)
	}
	value := il.rz_il_vm_mem_loadw(vm.vm, 0, key, u32(size) * 8)
	util.rz_bv_free(key)
	return take_bit_vector(value)
}

// The name of the class in the symbol at its address, for example _OBJC_CLASS_$_NSObject.
@(private = "file")
class_name_at :: proc "contextless" (object: ^binary.Bin_Object, addr: u64) -> cstring {
	PREFIX :: "CLASS_$_"
	for element in vector_pointers(binary.rz_bin_object_get_symbols(object)) {
		symbol := (^binary.Bin_Symbol)(element)
		if symbol.vaddr != addr || symbol.name == nil {
			continue
		}
		if prefix := libc.strstr(symbol.name, PREFIX); prefix != nil {
			return cstring(prefix[len(PREFIX):])
		}
	}
	return nil
}

@(private = "file")
string_at :: proc "contextless" (object: ^binary.Bin_Object, addr: u64) -> cstring {
	for element in vector_pointers(binary.rz_bin_object_get_strings(object)) {
		text := (^binary.Bin_String)(element)
		if text.vaddr == addr {
			return text.string
		}
	}
	return nil
}

// The name of the method of the analyzed class for a message, or nil. The caller owns it.
@(private = "file")
message_method :: proc "contextless" (core: ^Core, class_addr, selector_addr: u64) -> cstring {
	object := binary.rz_bin_cur(core.bin).o
	selector := string_at(object, selector_addr)
	class := class_name_at(object, class_addr)
	if selector == nil || class == nil {
		return nil
	}
	name := util.rz_str_newf("method_%s_%s", class, selector)
	methods := arch.rz_analysis_class_method_get_all(core.analysis, class)
	defer util.rz_vector_free(methods)
	for method in vector_elements(methods, arch.Analysis_Method) {
		if util.rz_str_cmp(method.name, name, -1) == 0 {
			return name
		}
	}
	util.free(rawptr(name))
	return nil
}

// The addresses of all references to objc_alloc_init.
@(private = "file")
allocator_calls :: proc "contextless" (analysis: ^arch.Analysis) -> ^util.Integer_Set {
	calls := util.rz_set_u_new()
	for node := first_node(arch.rz_analysis_function_list(analysis)); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		if libc.strstr(function.name, "sym.imp.objc_alloc_init") != nil {
			add_xrefs_to(calls, analysis, function.addr)
		}
	}
	return calls
}

@(private = "file")
add_xrefs_to :: proc "contextless" (set: ^util.Integer_Set, analysis: ^arch.Analysis, addr: u64) {
	xrefs := arch.rz_analysis_xrefs_get_to(analysis, addr)
	for node := first_node(xrefs); node != nil; node = node.next {
		util.rz_set_u_add(set, (^arch.Xref)(node.val).from)
	}
	util.rz_list_free(xrefs)
}

// The class which gets the message. objc_msgSendSuper2 gets a pointer to a structure with
// the object and its class, whose second pointer is the superclass.
@(private = "file")
receiver_class :: proc "contextless" (analysis: ^arch.Analysis, kind: Message_Kind, receiver: u64) -> u64 {
	if kind == .Object || receiver == max(u64) {
		return receiver
	}
	size := u64(arch.rz_analysis_get_bits(analysis) / 8)
	class := il_pointer_at(analysis, receiver + size, size)
	return il_pointer_at(analysis, class + size, size) if class != max(u64) else class
}

// Replays the function at the current offset and annotates the calls which send messages.
@(private = "file")
devirtualize_messages :: proc "contextless" (core: ^Core, kind: Message_Kind, calls: ^util.Integer_Set) {
	analysis := core.analysis
	function := function_at_or_around(analysis, core.offset)
	if function == nil {
		report_missing_function(core.offset)
		return
	}
	receiver_reg := arch.rz_analysis_cc_arg(analysis, function.cc, 0)
	selector_reg := arch.rz_analysis_cc_arg(analysis, function.cc, 1)
	return_reg := arch.rz_analysis_cc_ret(analysis, function.cc)
	allocators := allocator_calls(analysis)
	defer util.rz_set_u_free(allocators)
	op := arch.rz_analysis_op_new()
	if op == nil {
		return
	}
	defer arch.rz_analysis_op_free(op)

	small_replay_init(core)
	start := function.addr
	end := arch.rz_analysis_function_max_addr(function)
	code := read_function_code(core, start, end, start)
	if code == nil {
		return
	}
	defer util.free(code)

	restart := false
	for addr := start; addr < end; {
		length := arch.rz_analysis_op(analysis, op, addr, code[addr - start:], end - addr, arch.OP_MASK_ALL)
		if op.size < 1 || kind == .Super && length < 1 {
			break
		}
		if restart {
			rz_core_analysis_il_reinit(core)
		}
		restart = leaves_function(op)
		rz_core_il_step(core, 1)
		if util.rz_set_u_contains(allocators, addr) {
			// The allocator returns an object of the class in its argument
			arch.rz_analysis_il_vm_set_unsigned(analysis, return_reg, il_register_value(analysis, receiver_reg))
		}
		if util.rz_set_u_contains(calls, op.addr) {
			class := receiver_class(analysis, kind, il_register_value(analysis, receiver_reg))
			selector := il_register_value(analysis, selector_reg)
			if kind == .Object || class != max(u64) {
				annotate_message(core, kind, addr, message_method(core, class, selector))
			}
		}
		addr += u64(op.size)
		core.offset = addr
		arch.rz_analysis_op_fini(op)
	}
}

// Takes the ownership of the name of the method, which can be nil.
@(private = "file")
annotate_message :: proc "contextless" (core: ^Core, kind: Message_Kind, addr: u64, method: cstring) {
	if method == nil {
		return
	}
	prefix: cstring = "Message dispatch to " if kind == .Object else "Super message dispatch to "
	add_named_comment(core, prefix, method, addr)
	add_virtual_xref(core.analysis, method, addr)
	util.free(rawptr(method))
}

// Whether the relocation is for the function. The name of a relocation starts with
// the name of its library, if there is one.
@(private = "file")
is_reloc_of :: proc "contextless" (reloc: ^binary.Bin_Reloc, demangle: bool, function: string) -> bool {
	library, name: cstring
	if reloc.import_ != nil && reloc.import_.libname != nil {
		library = reloc.import_.libname
	} else if reloc.symbol != nil {
		library = reloc.symbol.libname
	}
	if reloc.import_ != nil {
		if demangle {
			name = reloc.import_.dname
		}
		if util.str_is_empty(name) {
			name = reloc.import_.name
		}
	}
	if reloc.symbol != nil && util.str_is_empty(name) {
		if demangle {
			name = reloc.symbol.dname
		}
		if util.str_is_empty(name) {
			name = reloc.symbol.name
		}
	}
	rest := function
	if library != nil {
		prefix := string(library)
		if len(rest) <= len(prefix) || rest[:len(prefix)] != prefix || rest[len(prefix)] != '_' {
			return false
		}
		rest = rest[len(prefix) + 1:]
	}
	return string(name) == rest
}

// Annotates the messages which the function at the current offset sends to objects of
// known classes, and adds virtual references to their methods.
@(export)
rz_core_analysis_devirtualize_objc_methods :: proc "c" (core: ^Core) {
	if core == nil {
		return
	}
	file := binary.rz_bin_cur(core.bin)
	object := binary.rz_bin_cur_object(core.bin)
	if file == nil || object == nil {
		return
	}
	original_offset := core.offset
	calls := [Message_Kind]^util.Integer_Set{.Object = util.rz_set_u_new(), .Super = util.rz_set_u_new()}
	defer {
		util.rz_set_u_free(calls[.Object])
		util.rz_set_u_free(calls[.Super])
	}
	if calls[.Object] == nil || calls[.Super] == nil {
		return
	}
	used: bit_set[Message_Kind]

	for element in vector_pointers(binary.rz_bin_object_get_symbols(file.o)) {
		symbol := (^binary.Bin_Symbol)(element)
		for name, kind in message_functions {
			if string(symbol.name) == name {
				used += {kind}
				add_xrefs_to(calls[kind], core.analysis, symbol.vaddr)
			}
		}
	}
	if relocs := binary.rz_bin_object_patch_relocs(file, object); relocs != nil {
		demangle := bool(config.rz_config_get_b(core.config, "bin.demangle"))
		for reloc in relocs.relocs[:relocs.relocs_count] {
			for name, kind in message_functions {
				if is_reloc_of(reloc, demangle, name) {
					used += {kind}
					add_xrefs_to(calls[kind], core.analysis, reloc.vaddr)
				}
			}
		}
	}

	for kind in Message_Kind {
		if kind in used {
			devirtualize_messages(core, kind, calls[kind])
		}
		core.offset = original_offset
	}
}
