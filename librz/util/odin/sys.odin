// SPDX-FileCopyrightText: 2023-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"

when ODIN_OS != .Linux {
	#panic("the Odin version of sys.c supports only Linux, build sys.c")
}

// Meson passes the configured values.
@(private = "file")
RZ_VERSION :: #config(RZ_VERSION, "")
@(private = "file")
HAVE_BACKTRACE :: #config(HAVE_BACKTRACE, true)

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_file_slurp :: proc(path: cstring, size: ^c.size_t) -> [^]u8 ---

	backtrace :: proc(frames: [^]rawptr, count: c.int) -> c.int ---
	backtrace_symbols_fd :: proc(frames: [^]rawptr, count, fd: c.int) ---
	clock_nanosleep :: proc(clock, flags: c.int, request, remaining: ^posix.timespec) -> c.int ---
	dlopen :: proc(path: cstring, flags: c.int) -> rawptr ---
	dlsym :: proc(library: rawptr, name: cstring) -> rawptr ---
	dlclose :: proc(library: rawptr) -> c.int ---
	dlerror :: proc() -> cstring ---
	perror :: proc(prefix: cstring) ---
	personality :: proc(persona: c.ulong) -> c.int ---
	close :: proc(fd: c.int) -> c.int ---
	write :: proc(fd: c.int, data: rawptr, length: c.size_t) -> int ---
}

Signal_Handler :: proc "c" (signal: c.int)

// Mirrors RSysInfo in rz_sys.h.
System_Info :: struct {
	sysname:  cstring,
	nodename: cstring,
	release:  cstring,
	version:  cstring,
	machine:  cstring,
}

// test_sys_info_layout checks the C side of the same layout.
#assert(offset_of(System_Info, machine) == 4 * size_of(rawptr))
#assert(size_of(System_Info) == 5 * size_of(rawptr))

// Mirrors the values of RzSysArch in rz_types.h which have a name.
@(private = "file")
Arch :: enum c.int {
	x86     = 1,
	arm     = 2,
	ppc     = 3,
	m68k    = 4,
	java    = 5,
	mips    = 6,
	sparc   = 7,
	xap     = 8,
	msil    = 9,
	objd    = 10,
	bf      = 11,
	sh      = 12,
	avr     = 13,
	dalvik  = 14,
	z80     = 15,
	arc     = 16,
	i8080   = 17,
	rar     = 18,
	tms320  = 20,
	v850    = 24,
	lm32    = 32,
	tricore = 34,
}

@(private = "file", rodata)
arch_names := #partial #sparse [Arch]cstring {
	.x86     = "x86",
	.arm     = "arm",
	.ppc     = "ppc",
	.m68k    = "m68k",
	.java    = "java",
	.mips    = "mips",
	.sparc   = "sparc",
	.xap     = "xap",
	.msil    = "msil",
	.objd    = "objd",
	.bf      = "bf",
	.sh      = "sh",
	.avr     = "avr",
	.dalvik  = "dalvik",
	.z80     = "z80",
	.arc     = "arc",
	.i8080   = "i8080",
	.rar     = "rar",
	.tms320  = "tms320",
	.v850    = "v850",
	.lm32    = "lm32",
	.tricore = "tricore",
}

@(export)
rz_util_version :: proc "c" () -> cstring {
	return RZ_VERSION
}

// Install handler for all signals of the array, which ends with 0. They are
// blocked while the handler runs. Returns 0 on success.
@(export)
rz_sys_sigaction :: proc "c" (signals: [^]c.int, handler: Signal_Handler) -> c.int {
	if signals == nil {
		return -c.int(posix.EINVAL)
	}
	action: posix.sigaction_t
	action.sa_handler = (proc "c" (_: posix.Signal))(handler)
	posix.sigemptyset(&action.sa_mask)
	for i := 0; signals[i] != 0; i += 1 {
		posix.sigaddset(&action.sa_mask, posix.Signal(signals[i]))
	}
	for i := 0; signals[i] != 0; i += 1 {
		result := c.int(posix.sigaction(posix.Signal(signals[i]), &action, nil))
		if result != 0 {
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to set signal handler for signal '%d': %s\n",
				signals[i],
				cstring(libc.strerror(libc.errno()^)),
			)
			return result
		}
	}
	return 0
}

@(export)
rz_sys_signal :: proc "c" (signal: c.int, handler: Signal_Handler) -> c.int {
	signals := [2]c.int{signal, 0}
	return rz_sys_sigaction(raw_data(&signals), handler)
}

// Print the backtrace of the caller to stderr.
@(export)
rz_sys_backtrace :: proc "c" () {
	when HAVE_BACKTRACE {
		frames: [10]rawptr
		count := backtrace(raw_data(&frames), len(frames))
		libc.fprintf(libc.stderr, "Backtrace %d stack frames.\n", count)
		backtrace_symbols_fd(raw_data(&frames), count, 2)
	}
}

// Returns 0 or the number of the error, for example EINTR.
@(private = "file")
sleep_for :: proc "contextless" (seconds, nanoseconds: c.int) -> c.int {
	CLOCK_MONOTONIC :: 1
	request: posix.timespec
	request.tv_sec = posix.time_t(seconds)
	request.tv_nsec = c.long(nanoseconds)
	return clock_nanosleep(CLOCK_MONOTONIC, 0, &request, nil)
}

@(export)
rz_sys_sleep :: proc "c" (seconds: c.int) -> c.int {
	return sleep_for(seconds, 0) if seconds > 0 else 0
}

@(export)
rz_sys_usleep :: proc "c" (microseconds: c.int) -> c.int {
	if microseconds < 1 {
		return 0
	}
	return sleep_for(microseconds / 1_000_000, microseconds % 1_000_000 * 1000)
}

// Disable ASLR for the calling process and its children, or enable it for the
// whole system if it is disabled there, which needs privileges.
@(export)
rz_sys_aslr :: proc "c" (enable: c.bool) -> c.bool {
	ADDR_NO_RANDOMIZE :: 0x0040000
	SETTING :: "/proc/sys/kernel/randomize_va_space"

	if !enable {
		if personality(ADDR_NO_RANDOMIZE) < 0 {
			rz_log(#procedure, #file, #line, .Error, nil, "Cannot set personality as ADDR_NO_RANDOMIZE\n")
			return false
		}
		return true
	}
	current := rz_file_slurp(SETTING, nil)
	is_enabled := current != nil && (current[0] == '1' || current[0] == '2')
	free(current)
	if is_enabled {
		return true
	}
	fd := rz_sys_open(SETTING, posix.O_WRONLY, 0o644)
	if fd == -1 {
		rz_log(#procedure, #file, #line, .Error, nil, "Cannot open " + SETTING + "\n")
		return false
	}
	value := [2]u8{'2', '\n'}
	written := write(fd, &value, len(value))
	close(fd)
	if written != len(value) {
		rz_log(#procedure, #file, #line, .Error, nil, "Cannot write 2\n to " + SETTING + "\n")
		return false
	}
	return true
}

@(export)
rz_sys_perror_str :: proc "c" (prefix: cstring) {
	perror(prefix)
}

// Returns 0 if the name is unknown.
@(export)
rz_sys_arch_id :: proc "c" (name: cstring) -> c.int {
	for known, arch in arch_names {
		if known != nil && strcmp(name, known) == 0 {
			return c.int(arch)
		}
	}
	return 0
}

@(export)
rz_sys_arch_str :: proc "c" (arch: c.int) -> cstring {
	if arch >= c.int(min(Arch)) && arch <= c.int(max(Arch)) && arch_names[Arch(arch)] != nil {
		return arch_names[Arch(arch)]
	}
	return "none"
}

// Copy the machine code to executable memory and call it. Returns its result,
// or 0 if there is nothing to run.
@(export)
rz_sys_run :: proc "c" (code: [^]u8, length: c.int) -> c.int {
	PAGE_SIZE :: 4096

	if code == nil || length < 1 {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_sys_run: Cannot run empty buffer\n")
		return 0
	}
	buffer: [^]u8
	if length <= max(c.int) - PAGE_SIZE {
		buffer = ([^]u8)(malloc(c.size_t(length) + 2 * PAGE_SIZE))
	}
	if buffer == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_sys_run: Cannot allocate buffer\n")
		return 0
	}
	pages := buffer[PAGE_SIZE - uintptr(buffer) % PAGE_SIZE:]
	size := (length + PAGE_SIZE - 1) &~ (PAGE_SIZE - 1)
	intrinsics.mem_copy_non_overlapping(pages, code, int(length))
	rz_mem_protect(pages, size, "rx")
	result := (proc "c" () -> c.int)(rawptr(pages))()
	// The allocator reuses these pages.
	rz_mem_protect(pages, size, "rw")
	free(buffer)
	return result
}

when ODIN_ARCH == .amd64 {
	@(private = "file")
	return_into :: asm(chain: rawptr) -> ! [chain = %rax, #volatile, #align_stack] {
		mov %rsp, chain
		ret
	}
}

// Use a copy of the chain as the stack and return to its first address. The
// chain has to end the process, because the old stack is lost.
@(export)
rz_sys_run_rop :: proc "c" (chain: [^]u8, length: c.int) -> c.int {
	buffer := malloc(c.size_t(length))
	if buffer == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_sys_run_rop: Cannot allocate buffer\n")
		return 0
	}
	if chain == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_sys_run_rop: Cannot execute empty rop chain\n")
		free(buffer)
		return 0
	}
	intrinsics.mem_copy_non_overlapping(buffer, chain, int(length))
	when ODIN_ARCH == .amd64 {
		return_into(buffer)
	} else {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_sys_run_rop: Unsupported architecture\n")
		free(buffer)
		return 0
	}
}

// Only compares the address with a constant. Nothing uses it.
@(export)
rz_is_heap :: proc "c" (address: rawptr) -> c.bool {
	return u64(uintptr(address)) == 0xffffffff_ffff0000
}

// The caller releases the result with rz_sys_info_free().
@(export)
rz_sys_info :: proc "c" () -> ^System_Info {
	names: posix.utsname
	if posix.uname(&names) == -1 {
		return nil
	}
	info := (^System_Info)(calloc(1, size_of(System_Info)))
	if info != nil {
		info.sysname = rz_str_dup(cstring(raw_data(&names.sysname)))
		info.nodename = rz_str_dup(cstring(raw_data(&names.nodename)))
		info.release = rz_str_dup(cstring(raw_data(&names.release)))
		info.version = rz_str_dup(cstring(raw_data(&names.version)))
		info.machine = rz_str_dup(cstring(raw_data(&names.machine)))
	}
	return info
}

@(export)
rz_sys_info_free :: proc "c" (info: ^System_Info) {
	if info == nil {
		return
	}
	free(rawptr(info.sysname))
	free(rawptr(info.nodename))
	free(rawptr(info.release))
	free(rawptr(info.version))
	free(rawptr(info.machine))
	free(info)
}

// Open a dynamic library, or the program itself if path is nil.
@(export)
rz_sys_dlopen :: proc "c" (path: cstring) -> rawptr {
	RTLD_LAZY :: 0x1
	RTLD_NOW :: 0x2
	RTLD_GLOBAL :: 0x100

	library := dlopen(path, RTLD_GLOBAL | RTLD_LAZY if path != nil else RTLD_NOW)
	if library == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_sys_dlopen: error: %s (%s)\n", path, dlerror())
	}
	return library
}

@(export)
rz_sys_dlsym :: proc "c" (library: rawptr, name: cstring) -> rawptr {
	return dlsym(library, name)
}

@(export)
rz_sys_dlclose :: proc "c" (library: rawptr) -> c.int {
	return dlclose(library)
}
