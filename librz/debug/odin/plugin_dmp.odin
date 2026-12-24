// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Shows the processes, threads and registers in a crash dump of the kernel of
// Windows. The io plugin of the same name opens the file.
package rz_debug

import "core:c"
import io "rz:io/odin"
import reg "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_bin_file_find_by_id :: proc(bin: ^Bin, id: u32) -> ^Bin_File ---
}

@(private = "file")
State :: struct {
	// The file of the dump.
	fd:             c.int,
	// Belongs to the file, only use it through get_dump().
	dump:           ^Dump_Context,
	binary_file_id: u32,
}

// The limit of Windows.
@(private = "file")
MAX_PROCESSORS :: 2048

// Where the ETHREAD of a triage dump is mapped until its address is known.
@(private = "file")
TEMPORARY_THREAD_ADDR :: 0x1000

@(private = "file")
file_data :: proc "contextless" (descriptor: ^io.Descriptor) -> ^Dump_Context {
	if descriptor == nil ||
	   descriptor.plugin == nil ||
	   descriptor.plugin.name == nil ||
	   util.strcmp(descriptor.plugin.name, "dmp") != 0 {
		return nil
	}
	return (^Dump_Context)(descriptor.data)
}

// Returns the dump, or nil if its file was closed.
@(private = "file")
get_dump :: proc "contextless" (debug: ^Debug) -> ^Dump_Context {
	state := (^State)(debug.plugin_data)
	if state == nil || state.dump == nil {
		return nil
	}
	if file_data(debug.iob.desc_get(debug.iob.io, state.fd)) != state.dump {
		state.dump = nil
	}
	return state.dump
}

@(private = "file")
pointer_size :: proc "contextless" (windows: ^Windows_Context) -> u64 {
	return 8 if windows.is_64bit else 4
}

// Returns the address of the thread that runs on the processor.
@(private = "file")
current_thread_of :: proc "contextless" (windows: ^Windows_Context, processor_block: u64) -> u64 {
	return read_windows_pointer(windows, processor_block + pointer_size(windows))
}

@(private = "file")
name_map :: proc "contextless" (m: ^io.Map, name: cstring) {
	util.free(rawptr(m.name))
	m.name = util.rz_str_dup(name)
}

// Maps the process, the thread and the stack, which a triage dump has at any
// offset, to their addresses.
@(private = "file")
map_triage_target :: proc "contextless" (
	files: ^io.Io,
	fd: c.int,
	dump: ^Dump_Context,
	triage: ^Dump_Triage,
) -> bool {
	windows := &dump.windows
	if triage.process_offset > triage.thread_offset ||
	   triage.thread_offset >= triage.call_stack_offset ||
	   u64(triage.call_stack_offset) > io.rz_io_desc_size(dump.backend) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Invalid offsets of the process, the thread and the stack in the dump\n",
		)
		return false
	}
	io.rz_io_map_new(
		files,
		fd,
		io.PERM_R,
		u64(triage.call_stack_offset),
		triage.top_of_stack,
		u64(triage.call_stack_size),
	)

	thread_map := io.rz_io_map_new(
		files,
		fd,
		io.PERM_R,
		u64(triage.thread_offset),
		TEMPORARY_THREAD_ADDR,
		u64(triage.call_stack_offset - triage.thread_offset),
	)
	if thread_map == nil {
		return false
	}
	name_map(thread_map, "kernel.target.ethread")
	target_thread := winkd_get_thread_at(windows, TEMPORARY_THREAD_ADDR)
	if target_thread == nil {
		return false
	}
	defer util.free(target_thread)

	windows.target_thread.ethread = TEMPORARY_THREAD_ADDR
	for processor_block in processor_blocks_of(dump) {
		thread := winkd_get_thread_at(windows, current_thread_of(windows, processor_block))
		defer util.free(thread)
		if thread == nil || thread.id != target_thread.id {
			continue
		}
		process_addr := read_windows_pointer(windows, thread.ethread + u64(dump.thread_process_offset))
		process_map := io.rz_io_map_new(
			files,
			fd,
			io.PERM_R,
			u64(triage.process_offset),
			process_addr,
			u64(triage.thread_offset - triage.process_offset),
		)
		if process_map != nil {
			name_map(process_map, "kernel.target.eprocess")
		}
		if process := winkd_get_process_at(windows, process_addr); process != nil {
			windows.target = process^
			util.free(process)
		}
		windows.target_thread = thread^
		break
	}
	io.rz_io_map_remap(files, thread_map.id, windows.target_thread.ethread)
	return true
}

// Sets the registers that the binary file has. What an earlier use of the
// plugin left in the file is dropped.
@(private = "file")
load_thread_context :: proc "contextless" (dump: ^Dump_Context, digits: cstring) -> bool {
	util.free(dump.thread_context)
	dump.thread_context = nil
	util.free(dump.windows.profile)
	dump.windows.profile = nil
	util.rz_vector_clear(&dump.processor_blocks)
	if digits == nil {
		return false
	}
	dump.thread_context = ([^]u8)(util.malloc(util.strlen(digits) / 2 + 1))
	if dump.thread_context == nil {
		return false
	}
	size := util.rz_hex_str2bin(([^]u8)(digits), dump.thread_context)
	// It is negative if there is half of a byte.
	dump.thread_context_size = c.size_t(abs(size))
	return true
}

@(private = "file")
set_architecture :: proc "contextless" (windows: ^Windows_Context, machine: u32) -> bool {
	switch machine {
	case MACHINE_ARM64:
		windows.is_arm = true
		windows.is_64bit = true
	case MACHINE_ARMNT:
		windows.is_arm = true
	case MACHINE_AMD64:
		windows.is_64bit = true
	case:
		return false
	}
	windows.is_pae = true
	return true
}

@(private = "file")
is_kernel :: proc "contextless" (path: cstring) -> bool {
	return path != nil && bool(util.rz_str_endswith(path, "\\ntoskrnl.exe"))
}

// Downloads and loads the debug information of the kernel, and sets the profile
// if there is none. Returns the owned name of the file, or nil.
@(private = "file")
load_kernel_symbols :: proc "contextless" (
	debug: ^Debug,
	dump: ^Dump_Context,
	module: ^Windows_Module,
	build, service_pack: u32,
) -> cstring {
	core := &debug.corebind
	windows := &dump.windows
	dump.binary_file.o.opts.baseaddr = module.addr
	executable, pdb, _ := winkd_download_module_and_pdb(
		module,
		core.config_get_string(core.core, "pdb.server"),
		core.config_get_string(core.core, "pdb.symstore"),
	)
	util.free(rawptr(executable))
	if pdb == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Failed to download ntoskrnl.pdb, many things won't work.\n")
		return nil
	}
	core.cmdf(core.core, "idp \"%s\"", pdb)
	name := util.rz_str_dup(util.rz_file_basename(pdb))
	util.free(rawptr(pdb))
	if windows.profile == nil {
		winkd_build_profile(windows, rz_analysis_get_type_db(debug.analysis))
		if windows.profile != nil {
			windows.profile.build = c.int(build)
			windows.profile.service_pack = c.int(service_pack)
		}
	}
	return name
}

@(private = "file")
find_and_load_kernel :: proc "contextless" (
	debug: ^Debug,
	dump: ^Dump_Context,
	drivers: ^util.List,
	build, service_pack: u32,
) -> cstring {
	if dump.type == DUMP_TYPE_TRIAGE {
		node := first_node(drivers)
		for driver in next_value(&node, ^Dump_Driver) {
			if is_kernel(driver.file) {
				module := Windows_Module {
					name      = driver.file,
					addr      = driver.addr,
					size      = driver.size,
					timestamp = driver.timestamp,
				}
				return load_kernel_symbols(debug, dump, &module, build, service_pack)
			}
		}
		return nil
	}
	windows := &dump.windows
	windows.target = {
		directory_table = dump.kernel_directory_table,
		id              = 4,
	}
	modules := winkd_list_modules(windows)
	defer util.rz_list_free(modules)
	windows.target.id = 0
	node := first_node(modules)
	for module in next_value(&node, ^Windows_Module) {
		if is_kernel(module.name) {
			return load_kernel_symbols(debug, dump, module, build, service_pack)
		}
	}
	return nil
}

// Sets the offsets which are not in the profile, and the list of the processors.
@(private = "file")
load_processors :: proc "contextless" (debug: ^Debug, dump: ^Dump_Context, pdb: cstring, count: u32) {
	offset_of_member :: proc "contextless" (typedb: ^types.Type_DB, type, member: cstring) -> u32 {
		return u32(types.rz_type_db_struct_member_offset(typedb, type, member))
	}
	typedb := rz_analysis_get_type_db(debug.analysis)
	windows := &dump.windows
	dump.thread_process_offset = offset_of_member(typedb, "_KTHREAD", "Process")
	dump.context_offset = offset_of_member(typedb, "_KPRCB", "Context")
	if windows.is_arm {
		dump.switch_frame_offset =
			offset_of_member(typedb, "_KTHREAD", "SwitchFrame") + offset_of_member(typedb, "_KSWITCH_FRAME", "Fp")
	}

	expression: cstring
	if pdb != nil {
		name := util.rz_str_replace(([^]u8)(util.rz_str_dup(pdb)), ".pdb", "", 0)
		expression = util.rz_str_newf("pdb.%s.KiProcessorBlock", cstring(name))
		util.free(name)
	} else {
		expression = util.rz_str_dup("0")
	}
	table := debug.corebind.numGet(debug.corebind.core, expression)
	util.free(rawptr(expression))

	if count > MAX_PROCESSORS {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Invalid number of processors %u in the dump\n", count)
	}
	for i in 0 ..< u64(min(count, MAX_PROCESSORS)) {
		processor_block := read_windows_pointer(windows, table + i * pointer_size(windows))
		util.rz_vector_push(&dump.processor_blocks, &processor_block)
	}
}

@(private = "file")
init :: proc "c" (debug: ^Debug, user: ^rawptr) -> c.bool {
	core := (^Core)(debug.corebind.core)
	bind := &debug.corebind
	descriptor := core.io.descriptor
	if descriptor == nil {
		return false
	}
	dump := file_data(descriptor)
	if dump == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Open a file with dmp:// to use the 'dmp' debug plugin\n")
		return false
	}
	file := rz_bin_cur(core.bin)
	information := file.o.info if file != nil && file.o != nil else nil
	if information == nil || information.rclass == nil || util.strcmp(information.rclass, "dmp64") != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Open a Windows kernel dump file with dmp:// to use the 'dmp' debug plugin\n",
		)
		return false
	}

	state := (^State)(util.calloc(1, size_of(State)))
	if state == nil {
		return false
	}
	state^ = {
		fd             = descriptor.fd,
		dump           = dump,
		binary_file_id = file.id,
	}
	user^ = state
	dump.binary_file = file
	if !load_thread_context(dump, file.o.regstate) {
		return false
	}

	windows := &dump.windows
	object := (^Dump_Object)(file.o.bin_obj)
	header := object.header
	dump.type = header.dump_type
	dump.target = DUMP_TARGET_BACKEND
	dump.kernel_directory_table = header.directory_table_base
	windows.ps_active_process_head = header.ps_active_process_head
	windows.ps_loaded_module_list = header.ps_loaded_module_list
	windows.kd_debugger_data_block = header.kd_debugger_data_block
	service_pack := object.triage.service_pack_build if object.triage != nil else 0

	bind.cfgSetI(core, "io.va", 0)
	if m := io.rz_io_map_get(core.io, 0); m != nil {
		// The map of the file, whose offsets are not addresses
		io.rz_io_map_del(core.io, m.id)
	}
	if dump.type == DUMP_TYPE_TRIAGE {
		bind.cfgSetI(core, "io.va", 1)
		dump.kernel_directory_table = 0
	} else {
		dump.target = DUMP_TARGET_KERNEL
		service_pack = u32(winkd_get_sp(windows))
	}
	if !set_architecture(windows, header.machine_type) {
		return false
	}
	// The output of some commands depends on it.
	debug.bits = BITS_64 if windows.is_64bit else BITS_32

	bits := c.int(64 if windows.is_64bit else 32)
	build := header.minor_version
	windows.profile = winkd_get_profile(bits, c.int(build), c.int(service_pack))
	pdb := find_and_load_kernel(debug, dump, object.drivers, build, service_pack)
	defer util.free(rawptr(pdb))
	if windows.profile == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not find a profile for this Windows: %s %d-bit %u SP %u\n",
			cstring("ARM") if windows.is_arm else cstring("x86"),
			bits,
			build,
			service_pack,
		)
		return false
	}
	load_processors(debug, dump, pdb, header.number_processors)
	return(
		dump.type != DUMP_TYPE_TRIAGE ||
		object.triage != nil && map_triage_target(core.io, descriptor.fd, dump, object.triage) \
	)
}

@(private = "file")
fini :: proc "c" (debug: ^Debug, user: rawptr) {
	util.free(user)
}

// Selects the process of the last processor that is not idle.
@(private = "file")
select_running_process :: proc "contextless" (dump: ^Dump_Context) {
	windows := &dump.windows
	#reverse for processor_block in processor_blocks_of(dump) {
		thread := winkd_get_thread_at(windows, current_thread_of(windows, processor_block))
		if thread == nil {
			continue
		}
		defer util.free(thread)
		process_addr := read_windows_pointer(windows, thread.ethread + u64(dump.thread_process_offset))
		process := winkd_get_process_at(windows, process_addr)
		if process == nil {
			continue
		}
		defer util.free(process)
		if process.id == 0 && util.strcmp(cstring(raw_data(&process.name)), "Idle") == 0 {
			continue
		}
		windows.target = process^
		windows.target_thread = thread^
		return
	}
}

@(private = "file")
attach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	dump := get_dump(debug)
	if dump == nil {
		return 0
	}
	if dump.type != DUMP_TYPE_TRIAGE {
		select_running_process(dump)
	}
	debug.pid = c.int(dump.windows.target.id)
	debug.tid = c.int(dump.windows.target_thread.id)
	return debug.pid
}

@(private = "file")
pids :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	dump := get_dump(debug)
	if dump == nil {
		return nil
	}
	windows := &dump.windows
	running: util.Vector
	util.rz_vector_init(&running, size_of(u64), nil, nil)
	defer util.rz_vector_fini(&running)
	#reverse for processor_block in processor_blocks_of(dump) {
		thread_addr := current_thread_of(windows, processor_block)
		process_addr := read_windows_pointer(windows, thread_addr + u64(dump.thread_process_offset))
		util.rz_vector_push(&running, &process_addr)
	}
	processes := winkd_list_process(windows)
	defer util.rz_list_free(processes)
	return debug_processes_of(processes, ([^]u64)(running.a)[:running.len])
}

@(private = "file")
threads :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	dump := get_dump(debug)
	if dump == nil {
		return nil
	}
	list := winkd_list_threads(&dump.windows)
	defer util.rz_list_free(list)
	return debug_threads_of(list)
}

@(private = "file")
select :: proc "c" (debug: ^Debug, pid, tid: c.int) -> c.int {
	dump := get_dump(debug)
	if dump == nil {
		return 0
	}
	windows := &dump.windows
	if dump.type != DUMP_TYPE_TRIAGE {
		found := winkd_set_target(windows, u32(pid), u32(tid))
		dump.target = DUMP_TARGET_VIRTUAL if found else DUMP_TARGET_PHYSICAL
	} else if u32(pid) != windows.target.id || u32(tid) != windows.target_thread.id {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot select other targets on a triage dump\n")
	}
	debug.pid = c.int(windows.target.id)
	debug.tid = c.int(windows.target_thread.id)
	return debug.tid
}

// Sets the registers of a thread that runs on a processor. found is false if
// there is no such processor.
@(private = "file")
load_running_thread :: proc "contextless" (dump: ^Dump_Context, registers: ^reg.Reg) -> (found, ok: bool) {
	windows := &dump.windows
	for processor_block in processor_blocks_of(dump) {
		if current_thread_of(windows, processor_block) != windows.target_thread.ethread {
			continue
		}
		pointer_addr := processor_block + u64(dump.context_offset)
		context_addr := read_windows_pointer(windows, pointer_addr)
		if context_addr == 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"debug: dmp: KPRCB context pointer is zero at 0x%llx\n",
				pointer_addr,
			)
			continue
		}
		// What is missing in the dump is zero.
		buffer: [max(size_of(Context_Amd64), size_of(Context_Arm64), size_of(Context_Arm), size_of(Context_I386))]u8
		data := buffer[:windows_context_size(windows)]
		if windows.read_kernel_virtual(windows.user, context_addr, raw_data(data), c.int(len(data))) == 0 {
			return true, false
		}
		set_windows_registers(windows, registers, data)
		return true, true
	}
	return
}

// Sets the few registers that the kernel has saved for a waiting thread.
@(private = "file")
load_waiting_thread :: proc "contextless" (dump: ^Dump_Context, registers: ^reg.Reg) {
	windows := &dump.windows
	thread := windows.target_thread.ethread
	switch_frame := thread + u64(dump.switch_frame_offset)
	stack := read_windows_pointer(windows, thread + (0x58 if windows.is_64bit else 0x48))
	if !windows.is_arm {
		set_windows_register(registers, "rsp" if windows.is_64bit else "esp", stack)
		return
	}
	if windows.is_64bit {
		set_windows_register(registers, "fp", read_windows_pointer(windows, switch_frame))
	}
	set_windows_register(registers, "sp", stack)
	set_windows_register(registers, "pc", read_windows_pointer(windows, switch_frame + pointer_size(windows)))
}

@(private = "file")
sync_registers :: proc "c" (debug: ^Debug, registers: ^reg.Reg, to_debugger: c.bool) -> c.bool {
	if to_debugger {
		// A dump cannot be changed.
		return false
	}
	dump := get_dump(debug)
	if dump == nil {
		return false
	}
	windows := &dump.windows
	first_pointer: [8]u8
	if windows.read_kernel_virtual(
		   windows.user,
		   windows.target_thread.ethread,
		   raw_data(&first_pointer),
		   c.int(pointer_size(windows)),
	   ) ==
	   0 {
		return false
	}
	if found, ok := load_running_thread(dump, registers); found {
		return c.bool(ok)
	}
	if dump.type != DUMP_TYPE_TRIAGE && windows.target_thread.id != 0 {
		load_waiting_thread(dump, registers)
		return true
	}
	if int(dump.thread_context_size) < windows_context_size(windows) {
		return false
	}
	set_windows_registers(windows, registers, dump.thread_context[:dump.thread_context_size])
	return true
}

@(private = "file")
reg_profile :: proc "c" (debug: ^Debug) -> cstring {
	dump := get_dump(debug)
	profile := WINDOWS_PROFILE_X64
	if dump != nil && dump.windows.is_arm {
		profile = WINDOWS_PROFILE_ARM64 if dump.windows.is_64bit else WINDOWS_PROFILE_ARM
	} else if dump != nil && !dump.windows.is_64bit {
		profile = WINDOWS_PROFILE_X86
	}
	return util.rz_str_dup(profile)
}

// Returns an owned list of ^Windows_Module, or nil.
@(private = "file")
list_modules :: proc "contextless" (debug: ^Debug, dump: ^Dump_Context) -> ^util.List {
	if dump.type != DUMP_TYPE_TRIAGE {
		return winkd_list_modules(&dump.windows)
	}
	core := (^Core)(debug.corebind.core)
	file := rz_bin_file_find_by_id(core.bin, (^State)(debug.plugin_data).binary_file_id)
	if file == nil || file.o == nil {
		return nil
	}
	list := util.rz_list_newf(winkd_windmodule_free)
	if list == nil {
		return nil
	}
	node := first_node((^Dump_Object)(file.o.bin_obj).drivers)
	for driver in next_value(&node, ^Dump_Driver) {
		module := (^Windows_Module)(util.calloc(1, size_of(Windows_Module)))
		if module == nil {
			util.rz_list_free(list)
			return nil
		}
		module^ = {
			name      = util.rz_str_dup(driver.file),
			addr      = driver.addr,
			size      = driver.size,
			timestamp = driver.timestamp,
		}
		util.rz_list_append(list, module)
	}
	return list
}

@(private = "file")
modules_get :: proc "c" (debug: ^Debug) -> ^util.List {
	dump := get_dump(debug)
	if dump == nil {
		return nil
	}
	modules := list_modules(debug, dump)
	defer util.rz_list_free(modules)
	return debug_modules_of(modules, with_names = true)
}

@(private = "file")
map_get :: proc "c" (debug: ^Debug) -> ^util.List {
	dump := get_dump(debug)
	if dump == nil {
		return nil
	}
	maps := winkd_list_maps(&dump.windows)
	defer util.rz_list_free(maps)
	return debug_maps_of(maps)
}

@(private = "file")
kill :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.bool {
	return true
}

// Loads the executable of the module and its debug information, because a dump
// often has no headers of the modules.
@(private = "file")
load_module :: proc "contextless" (debug: ^Debug, module: ^Windows_Module) -> bool {
	core := (^Core)(debug.corebind.core)
	bind := &debug.corebind
	executable, pdb, ok := winkd_download_module_and_pdb(
		module,
		bind.config_get_string(core, "pdb.server"),
		bind.config_get_string(core, "pdb.symstore"),
	)
	defer util.free(rawptr(executable))
	defer util.free(rawptr(pdb))
	if !ok {
		return false
	}
	options: Bin_Options
	options.obj_opts.baseaddr = module.addr
	file := rz_bin_open(core.bin, executable, &options)
	if file == nil {
		return false
	}
	bind.applyBinInfo(core, file, CORE_BIN_MAPS | CORE_BIN_SYMBOLS)
	if pdb != nil {
		bind.cmdf(core, "idp %s", pdb)
	}
	bind.cmdf(core, "ompb %d", (^State)(debug.plugin_data).binary_file_id)
	return true
}

@(private = "file")
frames :: proc "c" (debug: ^Debug, at: u64) -> ^util.List {
	dump := get_dump(debug)
	if dump == nil {
		return nil
	}
	if dump.windows.is_arm || !dump.windows.is_64bit {
		return backtrace_generic(debug)
	}
	list: ^util.List
	state: Unwind_Context
	modules: ^util.List
	defer util.rz_list_free(modules)
	last_stack: u64
	for !backtrace_windows_x64(debug, &list, &state) {
		stack := unwound_stack_pointer(&state)
		if stack == last_stack {
			break
		}
		last_stack = stack
		if modules == nil {
			modules = list_modules(debug, dump)
		}
		module: ^Windows_Module
		node := first_node(modules)
		for candidate in next_value(&node, ^Windows_Module) {
			if state.rip >= candidate.addr && state.rip < candidate.addr + u64(candidate.size) {
				module = candidate
				break
			}
		}
		if module == nil || !load_module(debug, module) {
			break
		}
	}
	return list
}

@(export)
rz_debug_plugin_dmp: Debug_Plugin = {
	name           = "dmp",
	license        = "LGPL3",
	arch           = "x86,arm",
	bits           = BITS_32 | BITS_64,
	init           = init,
	fini           = fini,
	attach         = attach,
	pids           = pids,
	select         = select,
	sync_registers = sync_registers,
	reg_profile    = reg_profile,
	threads        = threads,
	modules_get    = modules_get,
	map_get        = map_get,
	kill           = kill,
	frames         = frames,
}
