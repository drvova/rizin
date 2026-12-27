// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Iterators like `cmd @@F`, which run a command at several addresses.
//
// The command can remove what is iterated, for example functions or files, so the addresses are
// collected before the first one runs.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
Target :: struct {
	addr: u64,
	size: u64,
}

@(private = "file")
Target_Options :: bit_set[enum {
	// Set the block size to that of the target.
	Resize,
	Newline,
	// Stop if the user interrupts the command.
	Interruptible,
	// Let other tasks run.
	Yield,
}]

@(private = "file")
Targets :: struct {
	using list: util.Vector,
}

@(private = "file")
init_targets :: proc "contextless" (targets: ^Targets) {
	util.rz_vector_init(targets, size_of(Target), nil, nil)
}

@(private = "file")
add_target :: proc "contextless" (targets: ^Targets, addr: u64, size: u64 = 0) {
	target := Target{addr, size}
	util.rz_vector_push(targets, &target)
}

@(private = "file")
seek_to_target :: proc "contextless" (core: ^Core, addr, size: u64) {
	rz_core_block_size(core, u32(size))
	rz_core_seek(core, addr, true)
}

// Runs the command of an iterator at all targets until it fails, frees them and seeks back.
@(private = "file")
run_at_targets :: proc "contextless" (
	state: ^Shell_State,
	node: TS_Node,
	targets: ^Targets,
	options: Target_Options = {},
) -> (
	status: Command_Status,
) {
	core := state.core
	command := types.ts_node_named_child(node, 0)
	offset, block_size := core.offset, core.blocksize
	for target in elements_of(targets, Target) {
		if .Interruptible in options && util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		if .Resize in options {
			rz_core_block_size(core, u32(target.size))
		}
		rz_core_seek(core, target.addr, true)
		status = run_statement_elsewhere(state, command)
		if .Newline in options {
			cons.rz_cons_newline(core.cons)
		}
		if .Yield in options {
			rz_core_task_yield(&core.tasks)
		}
		if status != .Ok {
			break
		}
	}
	util.rz_vector_fini(targets)
	if .Resize in options {
		rz_core_block_size(core, block_size)
	}
	rz_core_seek(core, offset, true)
	return
}

@(private = "file")
Flag_Filter :: struct {
	pattern: cstring,
	targets: Targets,
}

@(private = "file")
collect_flag :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	filter := (^Flag_Filter)(user)
	if filter.pattern == nil || util.rz_str_glob(item.name, filter.pattern) {
		add_target(&filter.targets, item.offset)
	}
	return true
}

// `@@f` or `@@f:glob`: the flags of the selected flag space
@(private)
for_flags :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	filter: Flag_Filter
	defer util.free(rawptr(filter.pattern))
	argument := types.ts_node_named_child(node, 1)
	if !types.ts_node_is_null(argument) {
		filter.pattern = parse_text_argument(state, node, 1, argument)
		if filter.pattern == nil {
			return .Invalid
		}
	}
	init_targets(&filter.targets)
	flag.rz_flag_foreach_space(core.flags, core.flags.spaces.current, collect_flag, &filter)
	return run_at_targets(state, node, &filter.targets, {.Interruptible, .Yield})
}

@(private = "file")
Frame_Address :: enum {
	Program_Counter,
	Base_Pointer,
	Stack_Pointer,
}

@(private = "file")
for_frames :: proc "contextless" (state: ^Shell_State, node: TS_Node, address: Frame_Address) -> Command_Status {
	targets: Targets
	init_targets(&targets)
	frames := debug.rz_debug_frames(state.core.dbg, max(u64))
	if frames != nil {
		next := frames.head
		for frame in next_list_value(&next, ^debug.Debug_Frame) {
			switch address {
			case .Program_Counter:
				add_target(&targets, frame.addr)
			case .Base_Pointer:
				add_target(&targets, frame.bp)
			case .Stack_Pointer:
				add_target(&targets, frame.sp)
			}
		}
		util.rz_list_free(frames)
	}
	return run_at_targets(state, node, &targets, {.Newline})
}

// `@@dbt`
@(private)
for_frame_addresses :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_frames(state, node, .Program_Counter)
}

// `@@dbtb`
@(private)
for_frame_base_pointers :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_frames(state, node, .Base_Pointer)
}

// `@@dbts`
@(private)
for_frame_stack_pointers :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_frames(state, node, .Stack_Pointer)
}

// `@@.path`: the expressions in the lines of a file. Each one can use the results of the command.
@(private)
for_lines_of_file :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	path := parse_text_argument(state, node, 1, types.ts_node_named_child(node, 1))
	if path == nil {
		return .Invalid
	}
	defer util.free(rawptr(path))
	file := util.rz_sys_fopen(path, "r")
	if file == nil {
		return .Invalid
	}
	defer libc.fclose(file)
	command := types.ts_node_named_child(node, 0)
	offset := core.offset
	defer rz_core_seek(core, offset, true)
	line: [1024]u8
	for libc.fgets(raw_data(&line), len(line), file) != nil {
		addr := util.rz_num_math_ut64(core.num, cstring(raw_data(&line)))
		rz_core_seek(core, addr, true)
		run_statement_elsewhere(state, command) or_return
	}
	return .Ok
}

// Each expression is evaluated at the address of the one before it.
@(private = "file")
run_at_expressions :: proc "contextless" (
	state: ^Shell_State,
	command: TS_Node,
	expressions: []cstring,
	has_sizes: bool,
) -> Command_Status {
	core := state.core
	offset, block_size := core.offset, core.blocksize
	defer {
		if has_sizes {
			rz_core_block_size(core, block_size)
		}
		rz_core_seek(core, offset, true)
	}
	step := 2 if has_sizes else 1
	for i := 0; i < len(expressions); i += step {
		addr := util.rz_num_math_ut64(core.num, expressions[i])
		if has_sizes {
			seek_to_target(core, addr, util.rz_num_math_ut64(core.num, expressions[i + 1]))
		} else {
			rz_core_seek(core, addr, true)
		}
		status := run_statement_elsewhere(state, command)
		cons.rz_cons_flush(core.cons)
		if status != .Ok {
			return status
		}
	}
	return .Ok
}

@(private = "file")
for_expressions :: proc "contextless" (state: ^Shell_State, node: TS_Node, has_sizes: bool) -> Command_Status {
	if types.ts_node_named_child_count(node) < 2 {
		return .Ok
	}
	args := parse_arguments(state, node, 1, types.ts_node_named_child(node, 1), {unwraps = true})
	defer rz_cmd_parsed_args_free(args)
	if args == nil || has_sizes && args.argc % 2 == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot parse args\n")
		return .Invalid
	}
	command := types.ts_node_named_child(node, 0)
	return run_at_expressions(state, command, args.argv[1:args.argc], has_sizes)
}

// `@@=addr addr`
@(private)
for_offsets :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_expressions(state, node, false)
}

// `@@@=addr size addr size`
@(private)
for_offsets_with_sizes :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_expressions(state, node, true)
}

// Replaces a command by its output and runs the statement with another operator.
@(private = "file")
for_output :: proc "contextless" (state: ^Shell_State, node: TS_Node, operator: cstring) -> Command_Status {
	command := types.ts_node_named_child(node, 1)
	output := output_as_arguments(state, command)
	if output == nil {
		return .Invalid
	}
	edits: Text_Edits
	init_edits(&edits, node)
	defer free_edits(&edits)
	add_edit(&edits, ts_node_child(node, 1), util.rz_str_dup(operator))
	add_edit(&edits, command, rz_cmd_escape_arg(output, .Multi_Arg))
	util.free(rawptr(output))
	saved, statement, ok := begin_edited_statement(state, &edits)
	if !ok {
		return .Invalid
	}
	defer end_edited_statement(state, saved)
	return run_statement(state, statement)
}

// `@@c:command`
@(private)
for_offsets_of_command :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_output(state, node, "@@=")
}

// `@@@c:command`
@(private)
for_offsets_with_sizes_of_command :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_output(state, node, "@@@=")
}

// `@@i`: the instructions of the basic block
@(private)
for_instructions :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	blocks := arch.rz_analysis_get_blocks_in(core.analysis, core.offset)
	if blocks == nil || blocks.length == 0 {
		util.rz_list_free(blocks)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: No basic block contains current address\n",
		)
		return .Invalid
	}
	block := (^arch.Analysis_Block)(blocks.tail.val)
	arch.rz_analysis_block_ref(block)
	defer arch.rz_analysis_block_unref(block)
	util.rz_list_free(blocks)

	command := types.ts_node_named_child(node, 0)
	offset, block_size := core.offset, core.blocksize
	defer seek_to_target(core, offset, u64(block_size))
	for i := 0; i < int(block.ninstr); i += 1 {
		index := c.size_t(i)
		size := arch.rz_analysis_block_get_op_size(block, index)
		seek_to_target(core, arch.rz_analysis_block_get_op_addr(block, index), size)
		run_statement_elsewhere(state, command) or_return
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
	}
	return .Ok
}

// `@@s:from to step`
@(private)
for_steps :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	args := parse_arguments(state, node, 1, types.ts_node_named_child(node, 1), {unwraps = true})
	defer rz_cmd_parsed_args_free(args)
	if args == nil || args.argc != 4 {
		return .Invalid
	}
	from := util.rz_num_math_ut64(core.num, args.argv[1])
	to := util.rz_num_math_ut64(core.num, args.argv[2])
	step := util.rz_num_math_ut64(core.num, args.argv[3])
	if step == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: The step of @@s: must not be 0\n")
		return .Invalid
	}
	command := types.ts_node_named_child(node, 0)
	offset, block_size := core.offset, core.blocksize
	defer seek_to_target(core, offset, u64(block_size))
	for addr := from; addr < to; addr += step {
		seek_to_target(core, addr, step)
		run_statement_elsewhere(state, command) or_return
		// The next address could wrap.
		if util.rz_interrupt_is_breaked(core.intr) || to - addr <= step {
			break
		}
	}
	return .Ok
}

// `@@/search`: the search runs the command for each hit.
@(private)
for_search_hits :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	command := types.node_text(types.ts_node_named_child(node, 0), state.input)
	defer util.free(rawptr(command))
	old_command := util.rz_str_dup(config.rz_config_get(core.config, "cmd.hit"))
	defer util.free(rawptr(old_command))
	config.rz_config_set(core.config, "cmd.hit", command)
	defer config.rz_config_set(core.config, "cmd.hit", old_command)
	return run_statement(state, types.ts_node_named_child(node, 1))
}

@(private = "file")
compare_blocks :: proc "c" (a, b: rawptr, user: rawptr) -> c.int {
	x, y := (^arch.Analysis_Block)(a).addr, (^arch.Analysis_Block)(b).addr
	return c.int(x > y) - c.int(x < y)
}

// `@@b`: the basic blocks of the function, which it sorts
@(private)
for_blocks :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	function := arch.rz_analysis_get_fcn_in(state.core.analysis, state.core.offset, 0)
	if function == nil {
		return .Invalid
	}
	util.rz_pvector_sort(function.bbs, compare_blocks, nil)
	targets: Targets
	init_targets(&targets)
	for block in pointers_of(function.bbs, ^arch.Analysis_Block) {
		add_target(&targets, block.addr, block.size)
	}
	return run_at_targets(state, node, &targets, {.Resize})
}

// `@@C` or `@@C:glob`: the comments
@(private)
for_comments :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	pattern: cstring
	if argument := types.ts_node_named_child(node, 1); !types.ts_node_is_null(argument) {
		pattern = types.node_text(argument, state.input)
	}
	defer util.free(rawptr(pattern))
	targets: Targets
	init_targets(&targets)
	comments := arch.rz_analysis_get_meta(state.core.analysis)
	iterator := util.rz_rbtree_first(comments.root)
	for iterator.length > 0 {
		element := (^util.Interval_Node)(iterator.path[iterator.length - 1])
		comment := (^arch.Analysis_Meta_Item)(element.data)
		util.rz_rbtree_iter_next(&iterator)
		if comment.type != .Comment {
			continue
		}
		if pattern == nil || comment.str != nil && util.rz_str_glob(comment.str, pattern) {
			add_target(&targets, element.start)
		}
	}
	return run_at_targets(state, node, &targets)
}

@(private = "file")
symbols_of_file :: proc "contextless" (core: ^Core) -> []rawptr {
	object := binary.rz_bin_cur_object(core.bin)
	return vector_pointers(binary.rz_bin_object_get_symbols(object)) if object != nil else nil
}

// `@@ii`: the imports with an address
@(private)
for_imports :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	targets: Targets
	init_targets(&targets)
	for item in symbols_of_file(state.core) {
		symbol := (^binary.Bin_Symbol)(item)
		if symbol.is_imported && symbol.vaddr != max(u64) {
			add_target(&targets, symbol.vaddr)
		}
	}
	return run_at_targets(state, node, &targets)
}

// `@@is`
@(private)
for_symbols :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	targets: Targets
	init_targets(&targets)
	for item in symbols_of_file(core) {
		symbol := (^binary.Bin_Symbol)(item)
		add_target(&targets, symbol.vaddr, u64(symbol.size))
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	return run_at_targets(state, node, &targets, {.Resize, .Interruptible})
}

// `@@iz`
@(private)
for_strings :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	object := binary.rz_bin_cur_object(state.core.bin)
	if object == nil {
		return .Ok
	}
	targets: Targets
	init_targets(&targets)
	for item in vector_pointers(binary.rz_bin_object_get_strings(object)) {
		text := (^binary.Bin_String)(item)
		add_target(&targets, text.vaddr, u64(text.size))
	}
	return run_at_targets(state, node, &targets, {.Resize})
}

@(private = "file")
for_mapped_parts :: proc "contextless" (state: ^Shell_State, node: TS_Node, is_segment: bool) -> Command_Status {
	object := binary.rz_bin_cur_object(state.core.bin)
	if object == nil {
		return .Ok
	}
	targets: Targets
	init_targets(&targets)
	for item in vector_pointers(object.sections) {
		section := (^binary.Bin_Section)(item)
		if bool(section.is_segment) == is_segment && section.vaddr != max(u64) {
			add_target(&targets, section.vaddr, section.vsize)
		}
	}
	return run_at_targets(state, node, &targets, {.Resize})
}

// `@@iS`
@(private)
for_sections :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_mapped_parts(state, node, false)
}

// `@@iSS`
@(private)
for_segments :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	return for_mapped_parts(state, node, true)
}

// `@@om`: the maps of the current file
@(private)
for_io_maps :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	targets: Targets
	init_targets(&targets)
	maps := io.rz_io_map_get_for_fd(core.io, io.rz_io_fd_get_current(core.io))
	if maps != nil {
		next := maps.head
		for io_map in next_list_value(&next, ^io.Map) {
			add_target(&targets, io_map.interval.addr, io_map.interval.size)
		}
		util.rz_list_free(maps)
	}
	return run_at_targets(state, node, &targets, {.Resize})
}

// `@@dm`: the maps of the process
@(private)
for_debug_maps :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	dbg := state.core.dbg
	if dbg == nil || dbg.cur == nil || dbg.maps == nil {
		return .Ok
	}
	targets: Targets
	init_targets(&targets)
	next := dbg.maps.head
	for debug_map in next_list_value(&next, ^debug.Debug_Map) {
		add_target(&targets, debug_map.addr)
	}
	return run_at_targets(state, node, &targets)
}

// `@@F` or `@@F:glob`: the functions, except those which the command removes
@(private)
for_functions :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	pattern: cstring
	if argument := types.ts_node_named_child(node, 1); !types.ts_node_is_null(argument) {
		pattern = types.node_text(argument, state.input)
	}
	defer util.free(rawptr(pattern))
	targets: Targets
	init_targets(&targets)
	defer util.rz_vector_fini(&targets)
	next := arch.rz_analysis_function_list(core.analysis).head
	for function in next_list_value(&next, ^arch.Analysis_Function) {
		add_target(&targets, function.addr)
	}

	command := types.ts_node_named_child(node, 0)
	offset, block_size := core.offset, core.blocksize
	defer seek_to_target(core, offset, u64(block_size))
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for target in elements_of(&targets, Target) {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		function := arch.rz_analysis_get_function_at(core.analysis, target.addr)
		if function == nil || pattern != nil && !util.rz_str_glob(function.name, pattern) {
			continue
		}
		seek_to_target(core, function.addr, arch.rz_analysis_function_linear_size(function))
		run_statement_elsewhere(state, command) or_return
	}
	return .Ok
}

@(private = "file")
free_name :: proc "c" (name: rawptr) {
	util.free(name)
}

// The names of the registers of a type which have the size of the architecture
@(private = "file")
register_names :: proc "contextless" (core: ^Core, registers: ^util.List, type: regs.Register_Type) -> ^util.List {
	names := util.rz_list_newf(free_name)
	next := registers.head
	for register in next_list_value(&next, ^regs.Item) {
		if register.type == type && arch.rz_asm_is_bits(core.rasm, register.size) {
			util.rz_list_append(names, rawptr(util.rz_str_dup(register.name)))
		}
	}
	return names
}

// `@@r`: the values of the registers. An error only ends the registers of the same type.
@(private)
for_registers :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> (result: Command_Status) {
	core := state.core
	command := types.ts_node_named_child(node, 0)
	offset := core.offset
	defer rz_core_seek(core, offset, true)
	registers := rz_core_reg_default(core)
	for type in 0 ..< regs.TYPE_COUNT {
		list := regs.rz_reg_get_list(registers, c.int(type))
		if list == nil {
			continue
		}
		names := register_names(core, list, regs.Register_Type(type))
		defer util.rz_list_free(names)
		next := names.head
		for name in next_list_value(&next, cstring) {
			rz_core_seek(core, regs.rz_reg_getv(registers, name), true)
			cons.rz_cons_printf(core.cons, "%s: ", name)
			status := run_statement_elsewhere(state, command)
			if status != .Ok {
				result = status
				break
			}
		}
	}
	return
}

// `@@t`: the threads of the process, at their program counters
@(private)
for_threads :: proc "contextless" (state: ^Shell_State, node: TS_Node) -> Command_Status {
	core := state.core
	dbg := core.dbg
	if dbg == nil || dbg.cur == nil || dbg.cur.threads == nil {
		return .Ok
	}
	threads := dbg.cur.threads(dbg, dbg.pid)
	if threads == nil {
		return .Invalid
	}
	defer util.rz_list_free(threads)
	command := types.ts_node_named_child(node, 0)
	selected, offset := dbg.tid, core.offset
	defer {
		debug.rz_debug_select(dbg, dbg.pid, selected)
		rz_core_seek(core, offset, true)
	}
	next := threads.head
	for thread in next_list_value(&next, ^debug.Debug_Process) {
		debug.rz_debug_select(dbg, dbg.pid, thread.pid)
		// It only sets the offset to the program counter.
		rz_core_seek(core, core.offset, true)
		cons.rz_cons_printf(core.cons, "PID %d\n", thread.pid)
		run_statement(state, command) or_return
	}
	return .Ok
}
