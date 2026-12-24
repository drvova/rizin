// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Backtraces for the debug plugins of Windows. On x64 the unwind information of
// the modules describes how each function changes the stack.
package rz_debug

import "core:c"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_debug_modules_list :: proc(debug: ^Debug) -> ^util.List ---
}

// More unwind information than this for one function can only be a cycle.
@(private = "file")
MAX_CHAINED_UNWIND_INFO :: 32
// A longer stack can only be a cycle.
@(private = "file")
MAX_FRAMES :: 65536

// Mirrors UWOP_*, the operations of a prologue. The operations up to
// SAVE_XMM128_FAR which have an operand are followed by one or two slots.
@(private = "file")
Unwind_Operation :: enum u8 {
	Push_Nonvolatile,
	Alloc_Large,
	Alloc_Small,
	Set_Frame_Register,
	Save_Nonvolatile,
	Save_Nonvolatile_Far,
	Unknown_1_Slot,
	Unknown_2_Slots,
	Save_Xmm128,
	Save_Xmm128_Far,
	Push_Machine_Frame,
}

@(private = "file")
UNWIND_CHAINED :: 4

@(private = "file")
Unwind_Code :: struct {
	// The offset of the end of the instruction in the function.
	code_offset: u8,
	operation:   Unwind_Operation,
	info:        u8,
}

@(private = "file")
Unwind_Info :: struct {
	version:        u8,
	flags:          u8,
	prologue_size:  u8,
	// The number of a register, or 0 if the stack pointer is the base.
	frame_register: u8,
	frame_offset:   u64,
	count:          int,
	// The position of the codes in the memory of the target.
	codes_addr:     u64,
	codes:          [255]Unwind_Code,
}

// Mirrors PE64_RUNTIME_FUNCTION. The members are relative to the module.
@(private = "file")
Runtime_Function :: struct {
	begin, end:  u32,
	unwind_info: u32,
}

#assert(size_of(Runtime_Function) == 12)

// Offsets of the members of the PE headers.
@(private = "file")
LFANEW_OFFSET :: 0x3c
@(private = "file")
EXCEPTION_DIRECTORY_OFFSET :: 0xa0

// The registers of x64 in the order of their numbers.
@(private = "file")
REGISTER_COUNT :: 16
@(rodata, private = "file")
register_names := [REGISTER_COUNT]cstring {
	"rax",
	"rcx",
	"rdx",
	"rbx",
	"rsp",
	"rbp",
	"rsi",
	"rdi",
	"r8",
	"r9",
	"r10",
	"r11",
	"r12",
	"r13",
	"r14",
	"r15",
}
@(private = "file")
RSP :: 4

// The state of the unwinding. It starts with the registers of the debugger if
// the stack pointer is 0.
Unwind_Context :: struct {
	registers: [REGISTER_COUNT]u64,
	rip:       u64,
}

unwound_stack_pointer :: proc "contextless" (state: ^Unwind_Context) -> u64 {
	return state.registers[RSP]
}

@(private = "file")
read_value :: proc "contextless" (debug: ^Debug, addr: u64, $T: typeid) -> (value: T, ok: bool) {
	data: T
	if !debug.iob.read_at(debug.iob.io, addr, ([^]u8)(&data), size_of(T)) {
		return
	}
	return data, true
}

// Memory that is not readable is 0.
@(private = "file")
read_register :: proc "contextless" (debug: ^Debug, addr: u64) -> u64 {
	value, _ := read_value(debug, addr, u64)
	return value
}

@(private = "file")
read_unwind_info :: proc "contextless" (debug: ^Debug, addr: u64, info: ^Unwind_Info) -> bool {
	header := read_value(debug, addr, [4]u8) or_return
	info.version = header[0] & 7
	info.flags = header[0] >> 3
	info.prologue_size = header[1]
	info.count = int(header[2])
	info.frame_register = header[3] & 0xf
	info.frame_offset = u64(header[3] >> 4) * 16
	info.codes_addr = addr + size_of([4]u8)
	slots: [len(info.codes)][2]u8 = ---
	size := c.size_t(info.count * size_of(slots[0]))
	if size > 0 && !debug.iob.read_at(debug.iob.io, info.codes_addr, ([^]u8)(&slots), size) {
		return false
	}
	for &code, i in info.codes[:info.count] {
		slot := slots[i]
		code = {
			code_offset = slot[0],
			operation   = Unwind_Operation(slot[1] & 0xf),
			info        = slot[1] >> 4,
		}
	}
	return true
}

// Returns how many slots after an operation belong to it.
@(private = "file")
operand_slots :: proc "contextless" (code: Unwind_Code) -> int {
	#partial switch code.operation {
	case .Alloc_Large:
		return 2 if code.info != 0 else 1
	case .Save_Xmm128, .Save_Nonvolatile, .Unknown_1_Slot:
		return 1
	case .Save_Xmm128_Far, .Save_Nonvolatile_Far, .Unknown_2_Slots:
		return 2
	}
	return 0
}

// Returns the operand in the slots after the code at index, 0 if they are not
// complete.
@(private = "file")
read_operand :: proc "contextless" (debug: ^Debug, info: ^Unwind_Info, index: int) -> u64 {
	slots := operand_slots(info.codes[index])
	if index + 1 + slots > info.count {
		return 0
	}
	addr := info.codes_addr + u64(index + 1) * 2
	if slots == 2 {
		value, _ := read_value(debug, addr, u32)
		return u64(value)
	}
	value, _ := read_value(debug, addr, u16)
	return u64(value) * 8
}

// Returns the address which the stack accesses of the function are relative to.
@(private = "file")
frame_base :: proc "contextless" (info: ^Unwind_Info, state: ^Unwind_Context, function_addr: u64) -> u64 {
	if info.frame_register == 0 {
		return state.registers[RSP]
	}
	offset := state.rip - function_addr
	is_set := offset >= u64(info.prologue_size) || info.flags & UNWIND_CHAINED != 0
	if !is_set {
		for code in info.codes[:info.count] {
			if code.operation == .Set_Frame_Register {
				is_set = offset >= u64(code.code_offset)
				break
			}
		}
	}
	return state.registers[info.frame_register] - info.frame_offset if is_set else state.registers[RSP]
}

// Undoes the operations of the prologue which were executed already. is_chained
// is whether all of them were. Sets machine_frame_end if there is such a frame.
@(private = "file")
undo_operations :: proc "contextless" (
	debug: ^Debug,
	frame: ^Debug_Frame,
	info: ^Unwind_Info,
	state: ^Unwind_Context,
	function_addr: u64,
	is_chained: bool,
	machine_frame_end: ^Maybe(u64),
) {
	base := frame_base(info, state, function_addr)
	registers := &state.registers
	for i := 0; i < info.count; {
		index := i
		code := info.codes[index]
		i += 1 + operand_slots(code)
		if !is_chained && state.rip < function_addr + u64(code.code_offset) {
			continue
		}
		#partial switch code.operation {
		case .Push_Nonvolatile:
			registers[code.info] = read_register(debug, registers[RSP])
			registers[RSP] += 8
		case .Alloc_Large:
			registers[RSP] += read_operand(debug, info, index)
		case .Alloc_Small:
			registers[RSP] += u64(code.info) * 8 + 8
		case .Set_Frame_Register:
			frame.bp = registers[info.frame_register]
			registers[RSP] = frame.bp - info.frame_offset
		case .Save_Nonvolatile, .Save_Nonvolatile_Far:
			registers[code.info] = read_register(debug, base + read_operand(debug, info, index))
		case .Push_Machine_Frame:
			if code.info != 0 {
				// The error code
				registers[RSP] += 8
			}
			machine_frame_end^ = registers[RSP] + 40
			state.rip = read_register(debug, registers[RSP])
			registers[RSP] = read_register(debug, registers[RSP] + 24)
		}
	}
}

// Changes the state to that of the caller.
@(private = "file")
unwind_function :: proc "contextless" (
	debug: ^Debug,
	frame: ^Debug_Frame,
	function: Runtime_Function,
	state: ^Unwind_Context,
	module_addr: u64,
) -> bool {
	function_addr := module_addr + u64(function.begin)
	info_addr := module_addr + u64(function.unwind_info)
	machine_frame_end: Maybe(u64)
	info: Unwind_Info = ---
	for chained := 0; true; {
		read_unwind_info(debug, info_addr, &info) or_return
		// Version 1 is for user space, version 2 for the kernel.
		if info.version != 1 && info.version != 2 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Unwind info version (%d) for function 0x%llx is not recognized\n",
				u32(info.version),
				function_addr,
			)
			return false
		}
		undo_operations(debug, frame, &info, state, function_addr, chained > 0, &machine_frame_end)
		if info.flags & UNWIND_CHAINED == 0 {
			break
		}
		chained += 1
		if chained > MAX_CHAINED_UNWIND_INFO {
			return false
		}
		// The next function is after an even number of codes.
		next_addr := info.codes_addr + u64((info.count + 1) &~ 1) * 2
		next := read_value(debug, next_addr, Runtime_Function) or_return
		info_addr = module_addr + u64(next.unwind_info)
	}

	stack_pointer := &state.registers[RSP]
	if end, is_machine_frame := machine_frame_end.?; is_machine_frame {
		frame.size = c.int(end - frame.sp)
	} else {
		frame.size = c.int(stack_pointer^ - frame.sp)
		state.rip = read_register(debug, stack_pointer^)
		stack_pointer^ += 8
	}
	return true
}

// The functions of a module, owned by the caller.
@(private = "file")
Function_Table :: struct {
	functions: [^]Runtime_Function,
	count:     int,
}

@(private = "file")
read_function_table :: proc "contextless" (debug: ^Debug, module: ^Debug_Map) -> (table: Function_Table, ok: bool) {
	lfanew := read_value(debug, module.addr + LFANEW_OFFSET, u32) or_return
	directory := read_value(debug, module.addr + u64(lfanew) + EXCEPTION_DIRECTORY_OFFSET, [2]u32) or_return
	size := directory[1]
	if size < size_of(Runtime_Function) || u64(size) > module.addr_end - module.addr {
		return
	}
	data := ([^]Runtime_Function)(util.malloc(c.size_t(size)))
	if data == nil {
		return
	}
	if !debug.iob.read_at(debug.iob.io, module.addr + u64(directory[0]), ([^]u8)(data), c.size_t(size)) {
		util.free(data)
		return
	}
	table.functions = data
	for table.count < int(size) / size_of(Runtime_Function) && data[table.count].begin != 0 {
		table.count += 1
	}
	return table, true
}

// Returns the last function that starts before the offset, of those up to the
// first one that ends after it. No function is found if the offset is after all
// of them, then it is in a function without unwind information. ok is false if
// all functions start after it.
@(private = "file")
find_function :: proc "contextless" (table: Function_Table, offset: u64) -> (function: Runtime_Function, found, ok: bool) {
	low, high := 0, table.count
	for low < high {
		middle := low + (high - low) / 2
		if i64(offset - u64(table.functions[middle].end)) < 0 {
			high = middle
		} else {
			low = middle + 1
		}
	}
	if low == table.count {
		return {}, false, true
	}
	#reverse for candidate in table.functions[:low + 1] {
		if u64(candidate.begin) <= offset {
			return candidate, true, true
		}
	}
	return
}

@(private = "file")
load_registers :: proc "contextless" (debug: ^Debug, state: ^Unwind_Context) {
	value :: proc "contextless" (debug: ^Debug, name: cstring) -> u64 {
		item := reg.rz_reg_get(debug.reg, name, c.int(reg.Register_Type.Any))
		if item == nil {
			util.warn_if_reached()
			return 0
		}
		return reg.rz_reg_get_value(debug.reg, item)
	}
	for name, i in register_names {
		state.registers[i] = value(debug, name)
	}
	state.rip = value(debug, "rip")
}

@(private = "file")
find_module :: proc "contextless" (modules: ^util.List, addr: u64) -> ^Debug_Map {
	node := first_node(modules)
	for module in next_value(&node, ^Debug_Map) {
		if addr >= module.addr && addr < module.addr_end {
			return module
		}
	}
	return nil
}

// Appends the frames to the list, which is created if it is nil. Returns false if
// the headers of a module cannot be read, then the state is that of its first
// frame, which is not in the list.
backtrace_windows_x64 :: proc "contextless" (debug: ^Debug, frames: ^^util.List, state: ^Unwind_Context) -> bool {
	if frames^ == nil {
		frames^ = util.rz_list_newf(util.free)
		if frames^ == nil {
			return true
		}
	}
	modules := rz_debug_modules_list(debug)
	if modules == nil {
		return true
	}
	defer util.rz_list_free(modules)
	if state.registers[RSP] == 0 {
		load_registers(debug, state)
	}

	last_module: ^Debug_Map
	table: Function_Table
	defer util.free(table.functions)
	for frames^.length < MAX_FRAMES {
		frame := (^Debug_Frame)(util.calloc(1, size_of(Debug_Frame)))
		if frame == nil {
			break
		}
		frame.addr = state.rip
		frame.sp = state.registers[RSP]
		util.rz_list_append(frames^, frame)

		module := find_module(modules, state.rip)
		if module == nil {
			// The stack is broken or the list of the modules is not available.
			break
		}
		if module != last_module {
			util.free(table.functions)
			readable: bool
			table, readable = read_function_table(debug, module)
			if !readable {
				util.free(util.rz_list_pop(frames^))
				return false
			}
			last_module = module
		}
		function, found, ok := find_function(table, state.rip - module.addr)
		if !ok {
			util.free(util.rz_list_pop(frames^))
			return false
		}
		if !found {
			// A leaf function does not change the stack.
			state.rip = read_register(debug, state.registers[RSP])
			state.registers[RSP] += 8
		} else if !unwind_function(debug, frame, function, state, module.addr) {
			break
		}
	}
	return true
}

// Follows the chain of frame pointers.
backtrace_generic :: proc "contextless" (debug: ^Debug) -> ^util.List {
	// Returns the maximum if the pointer is not readable.
	read_pointer :: proc "contextless" (debug: ^Debug, addr: u64) -> u64 {
		data: [8]u8
		size := c.size_t(debug.bits)
		if size > len(data) || !debug.iob.read_at(debug.iob.io, addr, raw_data(&data), size) {
			return max(u64)
		}
		is_big_endian := bool(rz_analysis_is_big_endian_set(debug.analysis))
		value: u64
		for i in 0 ..< int(size) {
			value |= u64(data[i]) << (8 * uint(int(size) - 1 - i if is_big_endian else i))
		}
		return value
	}
	append_frame :: proc "contextless" (frames: ^util.List, frame: Debug_Frame) -> bool {
		copy := (^Debug_Frame)(util.calloc(1, size_of(Debug_Frame)))
		if copy == nil {
			return false
		}
		copy^ = frame
		util.rz_list_push(frames, copy)
		return true
	}

	frames := util.rz_list_newf(util.free)
	if frames == nil {
		return nil
	}
	pointer_size := u64(debug.bits)
	lr := reg.rz_reg_getv_by_role_or_name(debug.reg, "LR")
	sp := reg.rz_reg_getv_by_role_or_name(debug.reg, "SP")
	bp := reg.rz_reg_getv_by_role_or_name(debug.reg, "BP")
	pc := reg.rz_reg_getv_by_role_or_name(debug.reg, "PC")
	if !append_frame(frames, {addr = pc, bp = bp, sp = sp, size = c.int(bp - sp)}) {
		return frames
	}
	sp = bp
	bp = read_pointer(debug, sp)
	sp += pointer_size
	if lr == 0 || lr == max(u64) {
		pc = read_pointer(debug, sp)
		sp += pointer_size
	} else {
		pc = lr
	}

	for {
		if !append_frame(frames, {addr = pc, bp = bp, sp = sp, size = c.int(bp - sp) if bp != 0 else 0}) {
			break
		}
		sp = bp
		if sp != 0 {
			bp = read_pointer(debug, sp)
			sp += pointer_size
			pc = read_pointer(debug, sp)
			sp += pointer_size
		}
		if sp == 0 || pc == 0 || pc == max(u64) || frames.length >= MAX_FRAMES {
			break
		}
	}
	return frames
}
