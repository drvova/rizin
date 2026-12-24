// SPDX-FileCopyrightText: 2022 GustavoLCR
// SPDX-License-Identifier: LGPL-3.0-only

// Exceptions of a debugged Windows. The native debugger for Windows has the same
// functions in common_windows.c.
package rz_debug

import util "rz:util/odin"

@(private = "file")
EXCEPTION_ACCESS_VIOLATION :: 0xc0000005
@(private = "file")
EXCEPTION_DATATYPE_MISALIGNMENT :: 0x80000002
@(private = "file")
EXCEPTION_BREAKPOINT :: 0x80000003
@(private = "file")
EXCEPTION_SINGLE_STEP :: 0x80000004
@(private = "file")
EXCEPTION_ARRAY_BOUNDS_EXCEEDED :: 0xc000008c
@(private = "file")
EXCEPTION_FLT_DENORMAL_OPERAND :: 0xc000008d
@(private = "file")
EXCEPTION_FLT_DIVIDE_BY_ZERO :: 0xc000008e
@(private = "file")
EXCEPTION_FLT_INEXACT_RESULT :: 0xc000008f
@(private = "file")
EXCEPTION_FLT_INVALID_OPERATION :: 0xc0000090
@(private = "file")
EXCEPTION_FLT_OVERFLOW :: 0xc0000091
@(private = "file")
EXCEPTION_FLT_STACK_CHECK :: 0xc0000092
@(private = "file")
EXCEPTION_FLT_UNDERFLOW :: 0xc0000093
@(private = "file")
EXCEPTION_INT_DIVIDE_BY_ZERO :: 0xc0000094
@(private = "file")
EXCEPTION_INT_OVERFLOW :: 0xc0000095
@(private = "file")
EXCEPTION_PRIV_INSTRUCTION :: 0xc0000096
@(private = "file")
EXCEPTION_IN_PAGE_ERROR :: 0xc0000006
@(private = "file")
EXCEPTION_ILLEGAL_INSTRUCTION :: 0xc000001d
@(private = "file")
EXCEPTION_NONCONTINUABLE_EXCEPTION :: 0xc0000025
@(private = "file")
EXCEPTION_STACK_OVERFLOW :: 0xc00000fd
@(private = "file")
EXCEPTION_INVALID_DISPOSITION :: 0xc0000026
@(private = "file")
EXCEPTION_GUARD_PAGE :: 0x80000001
@(private = "file")
EXCEPTION_INVALID_HANDLE :: 0xc0000008
@(private = "file")
EXCEPTION_POSSIBLE_DEADLOCK :: 0xc0000194
@(private = "file")
CONTROL_C_EXIT :: 0x40010005
@(private = "file")
DBG_CONTROL_BREAK :: 0x40010008
@(private = "file")
STATUS_UNWIND_CONSOLIDATE :: 0x80000029

windows_exception_to_reason :: proc "contextless" (code: u32) -> Reason_Type {
	switch code {
	case EXCEPTION_ACCESS_VIOLATION, EXCEPTION_GUARD_PAGE:
		return .Segfault
	case EXCEPTION_BREAKPOINT:
		return .Breakpoint
	case EXCEPTION_FLT_DENORMAL_OPERAND ..= EXCEPTION_FLT_UNDERFLOW:
		return .Fpu
	case EXCEPTION_ILLEGAL_INSTRUCTION:
		return .Illegal
	case EXCEPTION_INT_DIVIDE_BY_ZERO:
		return .Div_By_Zero
	case EXCEPTION_SINGLE_STEP:
		return .Step
	}
	return .Trap
}

@(private = "file")
exception_name :: proc "contextless" (code: u32) -> cstring {
	switch code {
	case EXCEPTION_ACCESS_VIOLATION:
		return "EXCEPTION_ACCESS_VIOLATION"
	case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
		return "EXCEPTION_ARRAY_BOUNDS_EXCEEDED"
	case EXCEPTION_BREAKPOINT:
		return "EXCEPTION_BREAKPOINT"
	case EXCEPTION_DATATYPE_MISALIGNMENT:
		return "EXCEPTION_DATATYPE_MISALIGNMENT"
	case EXCEPTION_FLT_DENORMAL_OPERAND:
		return "EXCEPTION_FLT_DENORMAL_OPERAND"
	case EXCEPTION_FLT_DIVIDE_BY_ZERO:
		return "EXCEPTION_FLT_DIVIDE_BY_ZERO"
	case EXCEPTION_FLT_INEXACT_RESULT:
		return "EXCEPTION_FLT_INEXACT_RESULT"
	case EXCEPTION_FLT_INVALID_OPERATION:
		return "EXCEPTION_FLT_INVALID_OPERATION"
	case EXCEPTION_FLT_OVERFLOW:
		return "EXCEPTION_FLT_OVERFLOW"
	case EXCEPTION_FLT_STACK_CHECK:
		return "EXCEPTION_FLT_STACK_CHECK"
	case EXCEPTION_FLT_UNDERFLOW:
		return "EXCEPTION_FLT_UNDERFLOW"
	case EXCEPTION_GUARD_PAGE:
		return "EXCEPTION_GUARD_PAGE"
	case EXCEPTION_ILLEGAL_INSTRUCTION:
		return "EXCEPTION_ILLEGAL_INSTRUCTION"
	case EXCEPTION_IN_PAGE_ERROR:
		return "EXCEPTION_IN_PAGE_ERROR"
	case EXCEPTION_INT_DIVIDE_BY_ZERO:
		return "EXCEPTION_INT_DIVIDE_BY_ZERO"
	case EXCEPTION_INT_OVERFLOW:
		return "EXCEPTION_INT_OVERFLOW"
	case EXCEPTION_INVALID_DISPOSITION:
		return "EXCEPTION_INVALID_DISPOSITION"
	case EXCEPTION_INVALID_HANDLE:
		return "EXCEPTION_INVALID_HANDLE"
	case EXCEPTION_NONCONTINUABLE_EXCEPTION:
		return "EXCEPTION_NONCONTINUABLE_EXCEPTION"
	case EXCEPTION_PRIV_INSTRUCTION:
		return "EXCEPTION_PRIV_INSTRUCTION"
	case EXCEPTION_SINGLE_STEP:
		return "EXCEPTION_SINGLE_STEP"
	case EXCEPTION_STACK_OVERFLOW:
		return "EXCEPTION_STACK_OVERFLOW"
	case STATUS_UNWIND_CONSOLIDATE:
		return "STATUS_UNWIND_CONSOLIDATE"
	case EXCEPTION_POSSIBLE_DEADLOCK:
		return "EXCEPTION_POSSIBLE_DEADLOCK"
	case DBG_CONTROL_BREAK:
		return "DBG_CONTROL_BREAK"
	case CONTROL_C_EXIT:
		return "CONTROL_C_EXIT"
	case 0x6ba:
		return "FILE_DIALOG_EXCEPTION"
	case 0x406d1388:
		return "MS_VC_EXCEPTION"
	}
	return "Unknown"
}

@(private = "file")
is_fatal :: proc "contextless" (code: u32) -> bool {
	switch code {
	case EXCEPTION_ACCESS_VIOLATION,
	     EXCEPTION_ARRAY_BOUNDS_EXCEEDED,
	     EXCEPTION_ILLEGAL_INSTRUCTION,
	     EXCEPTION_INT_DIVIDE_BY_ZERO,
	     EXCEPTION_STACK_OVERFLOW,
	     EXCEPTION_GUARD_PAGE,
	     EXCEPTION_PRIV_INSTRUCTION,
	     EXCEPTION_NONCONTINUABLE_EXCEPTION,
	     EXCEPTION_FLT_STACK_CHECK,
	     EXCEPTION_IN_PAGE_ERROR:
		return true
	}
	return false
}

windows_print_exception_event :: proc "contextless" (pid, tid, code: u32, second_chance: bool) {
	fatal := is_fatal(code)
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Info,
		nil,
		"(%u) %s Exception %04X (%s) in thread %u\n",
		pid,
		cstring("Fatal") if fatal else cstring("Non-fatal"),
		code,
		exception_name(code),
		tid,
	)
	if second_chance {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "A second-chance exception has ocurred!\n")
	}
	if fatal {
		util.rz_log(#procedure, #file, #line, .Info, nil, "Use 'dce' continue into exception handler\n")
	}
}
