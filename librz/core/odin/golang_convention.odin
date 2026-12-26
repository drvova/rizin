// SPDX-FileCopyrightText: 2022-2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Go has two calling conventions: ABIInternal passes arguments in registers since 1.17 and
// 1.18, ABI0 in the stack.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
PROLOGUE_SIZE :: 24
@(private = "file")
FUNCTIONS :: "sym.go.*"
@(private = "file")
REGISTER_CONVENTION :: "golang"
@(private = "file")
STACK_CONVENTION :: "golang_abi0"

@(private = "file")
Vote :: enum {
	None,
	Register,
	Stack,
}

// Which convention the functions use, by their first instructions.
@(private = "file")
Poll :: struct {
	core:     ^Core,
	is_arm64: bool,
	samples:  int,
	votes:    [Vote]u32,
}

// Functions which the compiler adds can have another convention than the others.
@(private = "file")
is_wrapper :: proc "contextless" (flag_name: cstring) -> bool {
	PREFIX :: "sym.go."
	if util.str_is_empty(flag_name) {
		return true
	}
	name := flag_name
	if util.rz_str_startswith(name, PREFIX) {
		name = cstring(([^]u8)(name)[len(PREFIX):])
	}
	return(
		libc.strstr(name, ".abi0") != nil ||
		libc.strstr(name, ".abiinternal") != nil ||
		libc.strstr(name, ".deferwrap") != nil ||
		libc.strstr(name, "..inittask") != nil ||
		bool(util.rz_str_startswith(name, "type:")) ||
		bool(util.rz_str_startswith(name, "go:")) \
	)
}

@(private = "file")
vote_x86 :: proc "contextless" (core: ^Core, addr: u64) -> Vote {
	data: [PROLOGUE_SIZE + 8]u8
	if io.rz_io_nread_at(core.io, addr, raw_data(&data), len(data)) < 0 {
		return .None
	}
	for i in 0 ..= PROLOGUE_SIZE {
		code := data[i:][:5]
		// cmp rsp, [r14 + 0x10] or cmp r12, [r14 + 0x10]: r14 has g
		if (code[0] == 0x49 || code[0] == 0x4d) && code[1] == 0x3b && code[2] == 0x66 && code[3] == 0x10 {
			return .Register
		}
		// mov reg, fs:[address] or mov reg, gs:[address]: g is in the thread local storage
		if (code[0] == 0x64 || code[0] == 0x65) &&
		   (code[1] == 0x48 || code[1] == 0x4c) &&
		   code[2] == 0x8b &&
		   code[3] & 0xc7 == 0x04 &&
		   code[4] == 0x25 {
			return .Stack
		}
	}
	return .None
}

// Looks for ldr reg, [x28 + 0x10], which loads the limit of the stack from g. ABIInternal
// uses x16 for this, because x0 to x15 have arguments.
@(private = "file")
vote_arm64 :: proc "contextless" (core: ^Core, addr: u64) -> Vote {
	data: [PROLOGUE_SIZE]u8
	if io.rz_io_nread_at(core.io, addr, raw_data(&data), len(data)) < 0 {
		return .None
	}
	for i := 0; i < len(data); i += 4 {
		op := read_u32_le(raw_data(data[i:]))
		if op & 0xffffffe0 != 0xf9400b80 {
			continue
		}
		switch op & 0x1f {
		case 16:
			return .Register
		case 1 ..= 15:
			return .Stack
		}
	}
	return .None
}

@(private = "file")
add_vote :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	MAX_SAMPLES :: 512
	poll := (^Poll)(user)
	if is_wrapper(item.name) {
		return true
	}
	if poll.samples >= MAX_SAMPLES {
		return false
	}
	poll.samples += 1
	vote := vote_arm64(poll.core, item.offset) if poll.is_arm64 else vote_x86(poll.core, item.offset)
	poll.votes[vote] += 1
	return true
}

@(private = "file")
detect_convention :: proc "contextless" (core: ^Core, symbols: ^util.Space) -> cstring {
	MIN_VOTES :: 8
	name := config.rz_config_get(core.config, "asm.arch")
	if name == nil || config.rz_config_get_i(core.config, "asm.bits") != 64 || (name != "arm" && name != "x86") {
		return REGISTER_CONVENTION
	}
	poll := Poll {
		core     = core,
		is_arm64 = name == "arm",
	}
	flag.rz_flag_foreach_space_glob(core.flags, FUNCTIONS, symbols, add_vote, &poll)
	in_registers, in_stack := poll.votes[.Register], poll.votes[.Stack]
	total := in_registers + in_stack
	if total < MIN_VOTES {
		return REGISTER_CONVENTION
	}
	// One of ten can be wrong
	if in_stack * 10 >= total * 9 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Golang ABI prologue vote: Stack ABI (votes: %u reg, %u stack)\n",
			in_registers,
			in_stack,
		)
		return STACK_CONVENTION
	}
	if in_registers * 10 >= total * 9 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Golang ABI prologue vote: Register ABI (votes: %u reg, %u stack)\n",
			in_registers,
			in_stack,
		)
	}
	return REGISTER_CONVENTION
}

// Interned names of calling conventions, or nil.
@(private = "file")
Conventions :: struct {
	core:       ^Core,
	// For all functions
	usual:      cstring,
	// For functions with a name which ends with .abi0
	of_symbols: cstring,
}

@(private = "file")
analyze_function :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	conventions := (^Conventions)(user)
	core := conventions.core
	rz_core_analysis_fcn(core, item.offset, max(u64), c.int(arch.Xref_Type.Null), 1)
	convention := conventions.usual
	if conventions.of_symbols != nil && rz_core_analysis_is_golang_abi0_addr(core, item.offset) {
		convention = conventions.of_symbols
	}
	if convention != nil {
		if function := arch.rz_analysis_get_function_at(core.analysis, item.offset); function != nil {
			function.cc = convention
		}
	}
	return true
}

// Selects the calling convention of the binary and analyzes the functions which were recovered.
analyze_golang_functions :: proc "contextless" (core: ^Core) {
	TEXT :: "Analyze all flags starting with sym.go. (aF @@f:sym.go.*)"
	symbols := util.rz_spaces_get(&core.flags.spaces, "symbols")
	if symbols == nil {
		return
	}
	convention := detect_convention(core, symbols)
	if arch.rz_analysis_cc_exist(core.analysis, convention) {
		config.rz_config_set(core.config, "analysis.cc", convention)
	} else {
		convention = nil
	}
	if !config.rz_config_get_b(core.config, "analysis.golang.fcns") {
		return
	}
	rz_core_notify_begin(core, TEXT)
	conventions := Conventions {
		core = core,
	}
	if pool := arch.rz_analysis_get_const_pool(core.analysis); pool != nil && convention != nil {
		conventions.usual = util.rz_str_constpool_get(pool, convention)
		if convention != STACK_CONVENTION && arch.rz_analysis_cc_exist(core.analysis, STACK_CONVENTION) {
			conventions.of_symbols = util.rz_str_constpool_get(pool, STACK_CONVENTION)
		}
	}
	has_next := config.rz_config_get_b(core.config, "analysis.hasnext")
	config.rz_config_set_b(core.config, "analysis.hasnext", false)
	flag.rz_flag_foreach_space_glob(core.flags, FUNCTIONS, symbols, analyze_function, &conventions)
	config.rz_config_set_b(core.config, "analysis.hasnext", has_next)
	rz_core_notify_done(core, TEXT)
}

// Whether a flag at the address ends with .abi0. The names in the pclntab have no such suffix,
// but those of the symbols.
@(export)
rz_core_analysis_is_golang_abi0_addr :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	for node := first_node(flag.rz_flag_get_list(core.flags, addr)); node != nil; node = node.next {
		if util.rz_str_endswith((^flag.Flag_Item)(node.val).name, ".abi0") {
			return true
		}
	}
	return false
}
