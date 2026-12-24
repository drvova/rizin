#+build linux amd64
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Information about processes and their descriptors.
package rz_debug

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_debug_desc_free :: proc(descriptor: ^Debug_Descriptor) ---
	rz_debug_desc_new :: proc(fd: c.int, path: cstring, perm, type, offset: c.int) -> ^Debug_Descriptor ---
	rz_debug_pid_free :: proc(process: ^Debug_Process) -> ^Debug_Process ---
	rz_debug_pid_new :: proc(path: cstring, pid, uid: c.int, status: i8, pc: u64) -> ^Debug_Process ---
}

@(private = "file")
process_state :: proc "contextless" (status: string) -> i8 {
	state, found := status_field(status, "State:")
	if !found {
		return 0
	}
	if len(state) > 0 {
		switch state[0] {
		case 'R':
			return PROCESS_RUN
		case 'T', 't':
			return PROCESS_STOP
		case 'Z':
			return PROCESS_ZOMBIE
		case 'X':
			return PROCESS_DEAD
		}
	}
	return PROCESS_SLEEP
}

// Creates an entry from the content of /proc/<tid>/status.
new_native_process :: proc "contextless" (status: string, path: cstring, tid: c.int) -> ^Debug_Process {
	process := rz_debug_pid_new(path, tid, status_number(status, "Uid:"), process_state(status), 0)
	if process != nil {
		process.ppid = status_number(status, "PPid:")
		process.gid = status_number(status, "Gid:")
	}
	return process
}

free_native_process :: proc "c" (process: rawptr) {
	rz_debug_pid_free((^Debug_Process)(process))
}

native_entry_id :: proc "contextless" (entry: ^posix.dirent) -> c.int {
	name := string(cstring(raw_data(&entry.d_name)))
	id, _ := take_procfs_number(&name, 10)
	return c.int(id)
}

// Implements Debug_Plugin.pids: the process with its children, or all of them if
// pid is 0.
native_processes :: proc "c" (debug: ^Debug, pid: c.int) -> ^util.List {
	directory := posix.opendir("/proc")
	if directory == nil {
		util.rz_sys_perror_str("opendir /proc")
		return nil
	}
	defer posix.closedir(directory)
	processes := util.rz_list_newf(free_native_process)
	if processes == nil {
		return nil
	}
	for entry := posix.readdir(directory); entry != nil; entry = posix.readdir(directory) {
		id := native_entry_id(entry)
		if id <= 0 {
			continue
		}
		status_buffer: [PROCESS_FILE_SIZE]u8 = ---
		status, has_status := read_process_file(id, "status", status_buffer[:])
		if pid != 0 && id != pid && (!has_status || status_number(status, "PPid:") != pid) {
			continue
		}
		// The arguments are separated by NULs, so this is the first one.
		path_buffer: [PROCESS_FILE_SIZE]u8 = ---
		path, _ := read_process_file(id, "cmdline", path_buffer[:])
		path_buffer[len(path)] = 0
		process: ^Debug_Process
		if has_status {
			process = new_native_process(status, cstring(raw_data(&path_buffer)), id)
		} else {
			process = rz_debug_pid_new(cstring(raw_data(&path_buffer)), id, 0, PROCESS_STOP, 0)
		}
		if process != nil {
			util.rz_list_append(processes, process)
		}
	}
	return processes
}

@(private = "file")
read_process_link :: proc "contextless" (pid: c.int, name: cstring) -> cstring {
	path: [64]u8
	libc.snprintf(raw_data(&path), len(path), "/proc/%d/%s", pid, name)
	target: [1024]u8
	if posix.readlink(cstring(raw_data(&path)), raw_data(&target), len(target) - 1) <= 0 {
		return nil
	}
	return util.rz_str_dup(cstring(raw_data(&target)))
}

// Implements Debug_Plugin.info.
native_info :: proc "c" (debug: ^Debug, argument: cstring) -> ^Debug_Info {
	info := (^Debug_Info)(util.calloc(1, size_of(Debug_Info)))
	if info == nil {
		return nil
	}
	threads := debug.threads
	if threads == nil {
		threads = rz_debug_native_threads(debug, debug.pid)
	}
	defer if threads != debug.threads {
		util.rz_list_free(threads)
	}
	info.pid = debug.pid
	info.tid = debug.tid
	info.uid = -1
	info.gid = -1
	info.status = PROCESS_STOP
	if node := find_native_thread(threads, debug.pid); node != nil {
		process := (^Debug_Process)(node.val)
		info.uid = process.uid
		info.gid = process.gid
		info.status = c.int(process.status)
	}
	info.cwd = read_process_link(info.pid, "cwd")
	info.exe = read_process_link(info.pid, "exe")
	info.cmdline = cstring(raw_data(slurp_process_file(info.pid, "cmdline")))
	info.kernel_stack = cstring(raw_data(slurp_process_file(info.pid, "stack")))
	return info
}

@(private = "file")
free_descriptor :: proc "c" (descriptor: rawptr) {
	rz_debug_desc_free((^Debug_Descriptor)(descriptor))
}

@(private = "file")
descriptor_type :: proc "contextless" (path: cstring) -> c.int {
	info: posix.stat_t
	if posix.stat(path, &info) == .FAIL {
		return 0
	}
	switch {
	case posix.S_ISFIFO(info.st_mode):
		return 'P'
	case posix.S_ISSOCK(info.st_mode):
		return 'S'
	case posix.S_ISCHR(info.st_mode):
		return 'C'
	}
	return '-'
}

// The permissions of the link are the mode in which the process opened the file.
@(private = "file")
descriptor_permissions :: proc "contextless" (path: cstring) -> (perm: c.int) {
	info: posix.stat_t
	if posix.lstat(path, &info) == .FAIL {
		return
	}
	if .IRUSR in info.st_mode {
		perm |= io.PERM_R
	}
	if .IWUSR in info.st_mode {
		perm |= io.PERM_W
	}
	return
}

// Implements Debug_Descriptor_Plugin.list.
native_descriptors :: proc "c" (pid: c.int) -> ^util.List {
	directory_path: [64]u8
	libc.snprintf(raw_data(&directory_path), len(directory_path), "/proc/%d/fd", pid)
	directory := posix.opendir(cstring(raw_data(&directory_path)))
	if directory == nil {
		util.rz_sys_perror_str("opendir /proc/x/fd")
		return nil
	}
	defer posix.closedir(directory)
	descriptors := util.rz_list_newf(free_descriptor)
	if descriptors == nil {
		return nil
	}
	for entry := posix.readdir(directory); entry != nil; entry = posix.readdir(directory) {
		if entry.d_name[0] == '.' {
			continue
		}
		fd := native_entry_id(entry)
		path: [64]u8
		libc.snprintf(raw_data(&path), len(path), "/proc/%d/fd/%d", pid, fd)
		target: [512]u8
		if posix.readlink(cstring(raw_data(&path)), raw_data(&target), len(target) - 1) == -1 {
			// The process has closed it after readdir().
			continue
		}
		descriptor := rz_debug_desc_new(
			fd,
			cstring(raw_data(&target)),
			descriptor_permissions(cstring(raw_data(&path))),
			descriptor_type(cstring(raw_data(&path))),
			0,
		)
		if descriptor == nil {
			break
		}
		util.rz_list_append(descriptors, descriptor)
	}
	return descriptors
}
