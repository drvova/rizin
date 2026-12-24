// SPDX-FileCopyrightText: 2022 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Debugs the PC emulator Bochs, https://bochs.sourceforge.io/, with the commands
// of its debugger. The io plugin of the same name starts the process. The start
// of p/debug_bochs.c has examples of the output of all commands.
package rz_debug

import "core:c"
import "core:c/libc"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_debug_map_free :: proc(m: ^Debug_Map) ---
}

@(private = "file")
TIMEOUT_MILLISECONDS :: 5
@(private = "file")
PROMPT :: "<bochs:"
// Of a command with its terminator.
@(private = "file")
COMMAND_SIZE :: 256
// Enough for any formatted address.
@(private = "file")
ADDRESS_SIZE :: 32

// Reads one line, or a part of it after a timeout. Returns nil if the process has
// closed its output. The buffer belongs to the process.
@(private = "file")
read_line :: proc "contextless" (process: ^util.Subprocess) -> ^util.String_Buffer {
	start := util.rz_time_now_mono()
	line := util.rz_subprocess_stdout_readline(process, TIMEOUT_MILLISECONDS)
	// There is also no output after a timeout, but that takes longer.
	if line != nil && util.rz_strbuf_is_empty(line) && util.rz_time_now_mono() - start < TIMEOUT_MILLISECONDS * 1000 {
		return nil
	}
	return line
}

// Sends a command and waits until the next one is expected. Returns all lines
// before the prompt, which the caller frees, or nil if the process has ended.
@(private = "file")
send_command :: proc "contextless" (process: ^util.Subprocess, command: cstring) -> [^]u8 {
	if util.rz_subprocess_stdin_write(process, ([^]u8)(command), util.strlen(command)) < 0 {
		return nil
	}
	output := util.rz_strbuf_new("")
	if output == nil {
		return nil
	}
	line_start: c.size_t
	for part := read_line(process); part != nil; part = read_line(process) {
		if util.rz_strbuf_is_empty(part) {
			continue
		}
		util.rz_strbuf_append_n(output, util.rz_strbuf_get(part), util.rz_strbuf_length(part))
		// The prompt can arrive in several parts.
		if util.strstr(cstring(util.rz_strbuf_get(output)[line_start:]), PROMPT) != nil {
			util.rz_strbuf_slice(output, 0, line_start)
			return util.rz_strbuf_drain(output)
		}
		length := util.rz_strbuf_length(output)
		if util.rz_strbuf_get(output)[length - 1] == '\n' {
			line_start = length
		}
	}
	util.rz_strbuf_free(output)
	return nil
}

// Sends a command whose output does not matter. Returns false if the process has
// ended.
@(private = "file")
run_command :: proc "contextless" (process: ^util.Subprocess, command: cstring) -> bool {
	output := send_command(process, command)
	util.free(output)
	return output != nil
}

// Returns the next line without its end, or nil after the last one. It
// terminates the line and moves text to the next one.
@(private = "file")
next_line :: proc "contextless" (text: ^[^]u8) -> [^]u8 {
	line := text^
	if line[0] == 0 {
		return nil
	}
	if end := libc.strchr(cstring(line), '\n'); end != nil {
		end[0] = 0
		text^ = end[1:]
	} else {
		text^ = line[util.strlen(cstring(line)):]
	}
	return line
}

// Parses a number like 0x1234 or 00000000_00001234.
@(private = "file")
parse_hex :: proc "contextless" (text: [^]u8) -> (value: u64, ok: bool) {
	text := text
	for text[0] == ' ' {
		text = text[1:]
	}
	if text[0] == '0' && text[1] == 'x' {
		text = text[2:]
	}
	digits := 0
	for ; digits < 16; text = text[1:] {
		digit: u8
		switch character := text[0]; character {
		case '0' ..= '9':
			digit = character - '0'
		case 'a' ..= 'f':
			digit = character - 'a' + 10
		case 'A' ..= 'F':
			digit = character - 'A' + 10
		case '_':
			if digits > 0 {
				continue
			}
			return
		case:
			return value, digits > 0
		}
		value = value << 4 | u64(digit)
		digits += 1
	}
	return value, true
}

// Returns the process of the io plugin, or nil if another one is used.
@(private = "file")
get_process :: proc "contextless" (debug: ^Debug) -> ^util.Subprocess {
	descriptor := debug.iob.io.descriptor if debug.iob.io != nil else nil
	if descriptor == nil ||
	   descriptor.plugin == nil ||
	   descriptor.plugin.name == nil ||
	   util.strcmp(descriptor.plugin.name, "bochs") != 0 {
		return nil
	}
	return (^util.Subprocess)(descriptor.data)
}

@(private = "file")
find_breakpoint :: proc "contextless" (process: ^util.Subprocess, addr: u64) -> (number: c.int, ok: bool) {
	output := send_command(process, "info break\n")
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to get breakpoints.\n")
		return
	}
	defer util.free(output)
	digits: [ADDRESS_SIZE]u8
	util.snprintf(raw_data(&digits), size_of(digits), "0x%012llx", addr)
	text := output
	for line := next_line(&text); line != nil; line = next_line(&text) {
		if util.strstr(cstring(line), cstring(raw_data(&digits))) != nil {
			number = libc.atoi(cstring(line))
			if number >= 0 {
				return number, true
			}
		}
	}
	return
}

@(private = "file")
breakpoint :: proc "c" (bp: ^Breakpoint, item: ^Breakpoint_Item, set: c.bool) -> c.int {
	debug := (^Debug)(bp.user)
	process := get_process(debug) if debug != nil && item != nil else nil
	if process == nil {
		return 0
	}
	command: [COMMAND_SIZE]u8
	if set {
		util.snprintf(raw_data(&command), size_of(command), "break 0x%llx\n", item.addr)
		run_command(process, cstring(raw_data(&command)))
		_, found := find_breakpoint(process, item.addr)
		return c.int(found)
	}
	number, found := find_breakpoint(process, item.addr)
	if !found {
		return 0
	}
	util.snprintf(raw_data(&command), size_of(command), "delete %d\n", number)
	run_command(process, cstring(raw_data(&command)))
	return 1
}

// Returns false if there is no register with this name.
@(private = "file")
set_register :: proc "contextless" (registers: ^reg.Reg, name: cstring, value: u64) -> bool {
	item := reg.rz_reg_get(registers, name, c.int(reg.Register_Type.Any))
	if item == nil {
		return false
	}
	reg.rz_reg_set_value(registers, item, value)
	return true
}

// Lines are like "rax: 00000000_00000000", "r8 : 00000000_00000000" and
// "eflags 0x00000002: id vip". Returns rip.
@(private = "file")
load_general_registers :: proc "contextless" (
	process: ^util.Subprocess,
	registers: ^reg.Reg,
) -> (
	instruction_pointer: u64,
	ok: bool,
) {
	HEADER :: "CPU0:"
	output := send_command(process, "regs\n")
	defer util.free(output)
	text := ([^]u8)(rawptr(util.strstr(cstring(output), HEADER))) if output != nil else nil
	if text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to get registers.\n")
		return
	}
	text = text[len(HEADER):]
	for line := next_line(&text); line != nil; line = next_line(&text) {
		if util.strlen(cstring(line)) > 4 && line[3] == ':' {
			value := parse_hex(line[4:]) or_continue
			line[2 if line[2] == ' ' else 3] = 0
			name := cstring(line)
			if util.strcmp(name, "rip") == 0 {
				// It is always the offset in cs, and not a real rip.
				instruction_pointer = value & 0xffff
			} else if !set_register(registers, name, value) {
				util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to find register %s.\n", name)
			}
		} else if util.rz_str_startswith(cstring(line), "eflags ") {
			if value, is_number := parse_hex(line[len("eflags "):]); is_number {
				set_register(registers, "eflags", value)
			}
		}
	}
	return instruction_pointer, true
}

// Lines are like "cs:0xf000, dh=0xff0093ff, dl=0x0000ffff, valid=7". Returns the
// address of the code segment.
@(private = "file")
load_segment_registers :: proc "contextless" (
	process: ^util.Subprocess,
	registers: ^reg.Reg,
) -> (
	code_segment: u64,
	ok: bool,
) {
	output := send_command(process, "sreg\n")
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to get SEG registers.\n")
		return
	}
	defer util.free(output)
	text := output
	for line := next_line(&text); line != nil; line = next_line(&text) {
		if util.strlen(cstring(line)) <= 9 || line[2] != ':' || line[9] != ',' {
			continue
		}
		value := parse_hex(line[3:]) or_continue
		line[2] = 0
		name := cstring(line)
		if set_register(registers, name, value) && util.strcmp(name, "cs") == 0 {
			code_segment += value << 4
		}
	}
	return code_segment, true
}

// Lines are like "DR6=0xffff0ff0: bt bs bd".
@(private = "file")
load_debug_registers :: proc "contextless" (process: ^util.Subprocess, registers: ^reg.Reg) -> bool {
	output := send_command(process, "dreg\n")
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to get DRX registers.\n")
		return false
	}
	defer util.free(output)
	text := output
	for line := next_line(&text); line != nil; line = next_line(&text) {
		if util.strlen(cstring(line)) <= 4 || line[0] != 'D' || line[1] != 'R' || line[3] != '=' {
			continue
		}
		value := parse_hex(line[4:]) or_continue
		name := [4]u8{'d', 'r', line[2], 0}
		set_register(registers, cstring(raw_data(&name)), value)
	}
	return true
}

@(private = "file")
load_registers :: proc "contextless" (process: ^util.Subprocess, registers: ^reg.Reg) -> bool {
	instruction_pointer := load_general_registers(process, registers) or_return
	code_segment := load_segment_registers(process, registers) or_return
	program_counter := reg.rz_reg_get(registers, "rip", c.int(reg.Register_Type.Any))
	reg.rz_reg_set_value(registers, program_counter, instruction_pointer + code_segment)
	return load_debug_registers(process, registers)
}

@(rodata, private = "file")
updatable_registers := [?]cstring {
	"es", "cs", "ss", "ds", "fs", "gs",
	"dr0", "dr1", "dr2", "dr3", "dr6", "dr7",
	"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
	"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d", "eip",
}

@(private = "file")
store_registers :: proc "contextless" (process: ^util.Subprocess, registers: ^reg.Reg) -> bool {
	for name in updatable_registers {
		item := reg.rz_reg_get(registers, name, c.int(reg.Register_Type.Any))
		if item == nil {
			continue
		}
		command: [COMMAND_SIZE]u8
		value := reg.rz_reg_get_value(registers, item)
		util.snprintf(raw_data(&command), size_of(command), "set %s = 0x%llx\n", name, value)
		if !run_command(process, cstring(raw_data(&command))) {
			return false
		}
	}
	// Drops what is left of the output.
	util.free(util.rz_subprocess_out(process, nil))
	return true
}

@(private = "file")
sync_registers :: proc "c" (debug: ^Debug, registers: ^reg.Reg, to_debugger: c.bool) -> c.bool {
	if !util.precondition(debug != nil && registers != nil) {
		return false
	}
	process := get_process(debug)
	if process == nil {
		return false
	}
	return c.bool(store_registers(process, registers) if to_debugger else load_registers(process, registers))
}

@(private = "file")
append_map :: proc "contextless" (list: ^util.List, number: u32, start, end: u64) -> bool {
	m := (^Debug_Map)(util.calloc(1, size_of(Debug_Map)))
	if m == nil {
		return false
	}
	m^ = {
		name     = util.rz_str_newf("page_%u", number),
		addr     = start,
		addr_end = end,
		size     = end - start,
		perm     = io.PERM_RWX,
	}
	if util.rz_list_append(list, m) == nil {
		rz_debug_map_free(m)
		return false
	}
	return true
}

@(private = "file")
free_map :: proc "c" (m: rawptr) {
	rz_debug_map_free((^Debug_Map)(m))
}

// Only the virtual addresses of the pages are used. Lines are like
// "0x00000000c0000000-0x00000000c1ffffff -> 0x000000000000-0x000001ffffff".
@(private = "file")
map_get :: proc "c" (debug: ^Debug) -> ^util.List {
	process := get_process(debug)
	if process == nil {
		return nil
	}
	list := util.rz_list_newf(free_map)
	if list == nil {
		return nil
	}
	output := send_command(process, "info tab\n")
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io: bochs: Failed to get pages.\n")
		util.rz_list_free(list)
		return nil
	}
	defer util.free(output)
	if util.rz_str_startswith(cstring(output), "paging off") {
		append_map(list, 0, 0, u64(max(u32)))
		return list
	}
	count: u32
	text := output
	for line := next_line(&text); line != nil; line = next_line(&text) {
		if !util.rz_str_startswith(cstring(line), "0x") {
			continue
		}
		dash := libc.strchr(cstring(line), '-')
		if dash == nil {
			continue
		}
		start := parse_hex(line) or_continue
		last := parse_hex(dash[1:]) or_continue
		if last < start {
			continue
		}
		if !append_map(list, count, start, last if last == max(u64) else last + 1) {
			break
		}
		count += 1
	}
	return list
}

@(private = "file")
resume :: proc "contextless" (debug: ^Debug, command: cstring) -> bool {
	process := get_process(debug)
	if process == nil {
		util.warn_if_reached()
		return false
	}
	return run_command(process, command)
}

@(private = "file")
step :: proc "c" (debug: ^Debug) -> c.bool {
	return c.bool(resume(debug, "step\n"))
}

@(private = "file")
cont :: proc "c" (debug: ^Debug, pid, tid, signal: c.int) -> c.int {
	return c.int(resume(debug, "continue\n"))
}

@(private = "file")
wait :: proc "c" (debug: ^Debug, pid: c.int) -> Reason_Type {
	return .None if get_process(debug) != nil else .Error
}

@(private = "file")
stop :: proc "c" (debug: ^Debug) -> c.int {
	return 1
}

@(private = "file")
attach :: proc "c" (debug: ^Debug, pid: c.int) -> c.int {
	debug.swstep = true
	return 1
}

@(private = "file")
PROFILE: cstring : ("=PC	rip\n" +
	"=SP	rsp\n" +
	"=BP	rbp\n" +
	"=A0	rax\n" +
	"=A1	rbx\n" +
	"=A2	rcx\n" +
	"=A3	rdi\n" +
	"seg	es	2	0x038	0	\n" +
	"seg	cs	2	0x03A	0	\n" +
	"seg	ss	2	0x03C	0	\n" +
	"seg	ds	2	0x03E	0	\n" +
	"seg	fs	2	0x040	0	\n" +
	"seg	gs	2	0x042	0	\n" +
	"gpr	eflags	4	0x044	0	\n" +
	"drx	dr0	8	0x048	0	\n" +
	"drx	dr1	8	0x050	0	\n" +
	"drx	dr2	8	0x058	0	\n" +
	"drx	dr3	8	0x060	0	\n" +
	"drx	dr6	8	0x068	0	\n" +
	"drx	dr7	8	0x070	0	\n" +
	"gpr	rax	8	0x078	0	\n" +
	"gpr	eax	4	0x078	0	\n" +
	"gpr	ax	2	0x078	0	\n" +
	"gpr	al	1	0x078	0	\n" +
	"gpr	rcx	8	0x080	0	\n" +
	"gpr	ecx	4	0x080	0	\n" +
	"gpr	cx	2	0x080	0	\n" +
	"gpr	cl	1	0x080	0	\n" +
	"gpr	rdx	8	0x088	0	\n" +
	"gpr	edx	4	0x088	0	\n" +
	"gpr	dx	2	0x088	0	\n" +
	"gpr	dl	1	0x088	0	\n" +
	"gpr	rbx	8	0x090	0	\n" +
	"gpr	ebx	4	0x090	0	\n" +
	"gpr	bx	2	0x090	0	\n" +
	"gpr	bl	1	0x090	0	\n" +
	"gpr	rsp	8	0x098	0	\n" +
	"gpr	esp	4	0x098	0	\n" +
	"gpr	sp	2	0x098	0	\n" +
	"gpr	spl	1	0x098	0	\n" +
	"gpr	rbp	8	0x0A0	0	\n" +
	"gpr	ebp	4	0x0A0	0	\n" +
	"gpr	bp	2	0x0A0	0	\n" +
	"gpr	bpl	1	0x0A0	0	\n" +
	"gpr	rsi	8	0x0A8	0	\n" +
	"gpr	esi	4	0x0A8	0	\n" +
	"gpr	si	2	0x0A8	0	\n" +
	"gpr	sil	1	0x0A8	0	\n" +
	"gpr	rdi	8	0x0B0	0	\n" +
	"gpr	edi	4	0x0B0	0	\n" +
	"gpr	di	2	0x0B0	0	\n" +
	"gpr	dil	1	0x0B0	0	\n" +
	"gpr	r8	8	0x0B8	0	\n" +
	"gpr	r8d	4	0x0B8	0	\n" +
	"gpr	r8w	2	0x0B8	0	\n" +
	"gpr	r8b	1	0x0B8	0	\n" +
	"gpr	r9	8	0x0C0	0	\n" +
	"gpr	r9d	4	0x0C0	0	\n" +
	"gpr	r9w	2	0x0C0	0	\n" +
	"gpr	r9b	1	0x0C0	0	\n" +
	"gpr	r10	8	0x0C8	0	\n" +
	"gpr	r10d	4	0x0C8	0	\n" +
	"gpr	r10w	2	0x0C8	0	\n" +
	"gpr	r10b	1	0x0C8	0	\n" +
	"gpr	r11	8	0x0D0	0	\n" +
	"gpr	r11d	4	0x0D0	0	\n" +
	"gpr	r11w	2	0x0D0	0	\n" +
	"gpr	r11b	1	0x0D0	0	\n" +
	"gpr	r12	8	0x0D8	0	\n" +
	"gpr	r12d	4	0x0D8	0	\n" +
	"gpr	r12w	2	0x0D8	0	\n" +
	"gpr	r12b	1	0x0D8	0	\n" +
	"gpr	r13	8	0x0E0	0	\n" +
	"gpr	r13d	4	0x0E0	0	\n" +
	"gpr	r13w	2	0x0E0	0	\n" +
	"gpr	r13b	1	0x0E0	0	\n" +
	"gpr	r14	8	0x0E8	0	\n" +
	"gpr	r14d	4	0x0E8	0	\n" +
	"gpr	r14w	2	0x0E8	0	\n" +
	"gpr	r14b	1	0x0E8	0	\n" +
	"gpr	r15	8	0x0F0	0	\n" +
	"gpr	r15d	4	0x0F0	0	\n" +
	"gpr	r15w	2	0x0F0	0	\n" +
	"gpr	r15b	1	0x0F0	0	\n" +
	"gpr	rip	8	0x0F8	0	\n" +
	"gpr	eip	4	0x0F8	0	\n")

@(private = "file")
reg_profile :: proc "c" (debug: ^Debug) -> cstring {
	return util.rz_str_dup(PROFILE)
}

@(export)
rz_debug_plugin_bochs: Debug_Plugin = {
	name           = "bochs",
	license        = "LGPL3",
	arch           = "x86",
	bits           = BITS_16 | BITS_32 | BITS_64,
	step           = step,
	cont           = cont,
	attach         = attach,
	detach         = attach,
	canstep        = 1,
	stop           = stop,
	wait           = wait,
	map_get        = map_get,
	breakpoint     = breakpoint,
	sync_registers = sync_registers,
	reg_profile    = reg_profile,
}
