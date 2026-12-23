// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_cons

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

// Opaque in C, mirrors RzConsPipe.
Pipe :: struct {
	// The redirected file descriptor and a copy of the original one.
	original, copy: posix.FD,
	file:           posix.FD,
}

@(private = "file")
log_duplicate_error :: #force_no_inline proc "contextless" (
	procedure: cstring,
	from, to: posix.FD,
	location := #caller_location,
) {
	util.rz_log(
		procedure,
		#file,
		u32(location.line),
		.Error,
		nil,
		"cpipe: Cannot duplicate %d to %d\n",
		c.int(from),
		c.int(to),
	)
}

// Redirect everything that is written to descriptor into a file, until
// rz_cons_pipe_close().
@(export)
rz_cons_pipe_open :: proc "c" (path: cstring, descriptor: c.int, append: c.bool) -> ^Pipe {
	if !util.precondition(len(path) > 0) {
		return nil
	}
	if descriptor < 1 {
		util.rz_log(
			"rz_cons_pipe_open",
			#file,
			#line,
			.Error,
			nil,
			"cpipe: invalid file descriptor '%d'\n",
			descriptor,
		)
		return nil
	}
	pipe := (^Pipe)(util.calloc(1, size_of(Pipe)))
	if pipe == nil {
		util.rz_log("rz_cons_pipe_open", #file, #line, .Error, nil, "cpipe: cannot allocate RzConsPipe\n")
		return nil
	}
	flags := posix.O_Flags{.RDWR, .CREAT} + (posix.O_Flags{.APPEND} if append else posix.O_Flags{.TRUNC})
	file := posix.FD(util.rz_sys_open(path, transmute(c.int)flags, 0o644))
	if file < 0 {
		util.rz_log("rz_cons_pipe_open", #file, #line, .Error, nil, "cpipe: Cannot open file '%s'\n", path)
		util.free(pipe)
		return nil
	}
	copy := posix.dup(posix.FD(descriptor))
	if copy < 0 {
		util.rz_log("rz_cons_pipe_open", #file, #line, .Error, nil, "cpipe: Cannot duplicate %d\n", descriptor)
		posix.close(file)
		util.free(pipe)
		return nil
	}
	if posix.dup2(file, posix.FD(descriptor)) != posix.FD(descriptor) {
		log_duplicate_error("rz_cons_pipe_open", file, posix.FD(descriptor))
		posix.close(copy)
		posix.close(file)
		util.free(pipe)
		return nil
	}
	pipe^ = {
		original = posix.FD(descriptor),
		copy     = copy,
		file     = file,
	}
	return pipe
}

// End the redirection and free pipe, which can be nil.
@(export)
rz_cons_pipe_close :: proc "c" (pipe: ^Pipe) {
	if pipe == nil {
		return
	}
	if posix.dup2(pipe.copy, pipe.original) != pipe.original {
		log_duplicate_error("rz_cons_pipe_close", pipe.copy, pipe.original)
	}
	posix.close(pipe.copy)
	posix.close(pipe.file)
	util.free(pipe)
}
