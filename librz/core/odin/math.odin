// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Evaluates expressions of rz_util with the context of the core: its flags and variables,
// typed reads of memory like `0x1000:le32`, and functions which hash or measure memory.
package rz_core

import "core:c"
import hash "rz:hash/odin"
import il "rz:il/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// A typo in an expression must not read gigabytes.
@(private = "file")
MAX_READ_SIZE :: 0x10000

@(private = "file")
Host_Function :: struct {
	name:      cstring,
	// The number of arguments, or -1 for any
	arity:     c.int,
	call:      util.Num_Function,
	// Of rz_hash, for the functions which calculate a digest
	algorithm: cstring,
}

// The functions take an address and a size.
@(rodata, private = "file")
HOST_FUNCTIONS := [?]Host_Function {
	{"md5", 2, call_digest, "md5"},
	{"sha1", 2, call_digest, "sha1"},
	{"sha256", 2, call_digest, "sha256"},
	{"sha384", 2, call_digest, "sha384"},
	{"sha512", 2, call_digest, "sha512"},
	{"adler32", 2, call_digest, "adler32"},
	{"xxhash", 2, call_digest, "xxhash32"},
	{"hash", 2, call_digest, "sha256"},
	// The optional third argument is the width of the checksum in bits
	{"crc", -1, call_crc, "crc32"},
	{"crc8", 2, call_digest, "crc8smbus"},
	{"crc16", 2, call_digest, "crc16"},
	{"crc32", 2, call_digest, "crc32"},
	{"crc64", 2, call_digest, "crc64"},
	{"entropy", 2, call_entropy, ""},
	{"temperature", 2, call_temperature, ""},
}

// The user data of a registered function, valid during one evaluation.
@(private = "file")
Host_Call :: struct {
	core:      ^Core,
	algorithm: cstring,
}

@(private = "file")
Host_Calls :: [len(HOST_FUNCTIONS)]Host_Call

@(private = "file")
read_for_evaluator :: proc "c" (user: rawptr, addr: u64, data: [^]u8, size: c.size_t) -> u64 {
	core := (^Core)(user)
	if core == nil || core.io == nil || size == 0 {
		return 0
	}
	return u64(max(io.rz_io_nread_at(core.io, addr, data, size), 0))
}

// Returns the memory of the first two arguments, or nil. The caller owns it.
@(private = "file")
read_arguments :: proc "contextless" (core: ^Core, arguments: [^]util.Num_Value) -> []u8 {
	addr := util.num_value_to_u64(&arguments[0])
	size := util.num_value_to_u64(&arguments[1])
	if core.io == nil || size == 0 {
		return nil
	}
	if size > MAX_READ_SIZE {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"rz_core_math: refusing a %llu-byte read at 0x%08llx (limit is 0x10000)\n",
			size,
			addr,
		)
		return nil
	}
	data := ([^]u8)(util.calloc(1, c.size_t(size)))
	if data == nil {
		return nil
	}
	count := io.rz_io_nread_at(core.io, addr, data, c.size_t(size))
	if count < 1 {
		util.free(data)
		return nil
	}
	if u64(count) != size {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"rz_core_math: short read at 0x%08llx: got %d of %llu bytes (rest zero-filled)\n",
			addr,
			count,
			size,
		)
	}
	return data[:size]
}

// The result is nil without memory.
@(private = "file")
big_from_bytes :: proc "contextless" (digest: []u8) -> util.Num_Big_Pointer {
	value, product, factor, digit := util.rz_big_new(), util.rz_big_new(), util.rz_big_new(), util.rz_big_new()
	defer {
		util.rz_big_free(product)
		util.rz_big_free(factor)
		util.rz_big_free(digit)
	}
	if value == nil || product == nil || factor == nil || digit == nil {
		util.rz_big_free(value)
		return nil
	}
	util.rz_big_from_int(value, 0)
	util.rz_big_from_int(factor, 1 << 8)
	for part in digest {
		util.rz_big_mul(product, value, factor)
		util.rz_big_from_int(digit, i64(part))
		util.rz_big_add(value, product, digit)
	}
	return value
}

// Reads the digest as a big-endian number.
@(private = "file")
set_digest :: proc "contextless" (result: ^util.Num_Callback_Result, digest: []u8) {
	if len(digest) > size_of(u64) {
		result.val.big = big_from_bytes(digest)
		result.kind = .Big
		result.ok = result.val.big != nil
		return
	}
	number: u64
	for part in digest {
		number = number << 8 | u64(part)
	}
	result.val.n = number
	result.kind = .Ut64
	result.ok = true
}

@(private = "file")
calculate_digest :: proc "contextless" (
	core: ^Core,
	algorithm: cstring,
	arguments: [^]util.Num_Value,
	result: ^util.Num_Callback_Result,
) {
	if core.hash == nil {
		return
	}
	data := read_arguments(core, arguments)
	if data == nil {
		return
	}
	defer util.free(raw_data(data))
	size: u32
	digest := hash.rz_hash_cfg_calculate_small_block(core.hash, algorithm, raw_data(data), u64(len(data)), &size)
	defer util.free(digest)
	if digest != nil && size != 0 {
		set_digest(result, digest[:size])
	}
}

@(private = "file")
call_digest :: proc "c" (
	user: rawptr,
	arguments: [^]util.Num_Value,
	count: c.int,
	result: ^util.Num_Callback_Result,
) {
	result.ok = false
	if count == 2 {
		request := (^Host_Call)(user)
		calculate_digest(request.core, request.algorithm, arguments, result)
	}
}

@(private = "file")
call_crc :: proc "c" (user: rawptr, arguments: [^]util.Num_Value, count: c.int, result: ^util.Num_Callback_Result) {
	result.ok = false
	if count != 2 && count != 3 {
		return
	}
	request := (^Host_Call)(user)
	algorithm := request.algorithm
	if count == 3 {
		switch util.num_value_to_u64(&arguments[2]) {
		case 8:
			algorithm = "crc8smbus"
		case 16:
			algorithm = "crc16"
		case 32:
			algorithm = "crc32"
		case 64:
			algorithm = "crc64"
		case:
			return
		}
	}
	calculate_digest(request.core, algorithm, arguments, result)
}

@(private = "file")
measure :: proc "contextless" (
	user: rawptr,
	arguments: [^]util.Num_Value,
	count: c.int,
	result: ^util.Num_Callback_Result,
	calculate: proc "c" (data: [^]u8, length: u64) -> f64,
) {
	result.ok = false
	if count != 2 {
		return
	}
	data := read_arguments((^Host_Call)(user).core, arguments)
	if data == nil {
		return
	}
	defer util.free(raw_data(data))
	result.val.d = calculate(raw_data(data), u64(len(data)))
	result.kind = .Float
	result.ok = true
}

@(private = "file")
call_entropy :: proc "c" (
	user: rawptr,
	arguments: [^]util.Num_Value,
	count: c.int,
	result: ^util.Num_Callback_Result,
) {
	measure(user, arguments, count, result, hash.rz_hash_entropy)
}

@(private = "file")
call_temperature :: proc "c" (
	user: rawptr,
	arguments: [^]util.Num_Value,
	count: c.int,
	result: ^util.Num_Callback_Result,
) {
	measure(user, arguments, count, result, hash.rz_hash_temperature)
}

// The registry points to calls. An evaluation without the functions is not an error,
// therefore the result can be nil.
@(private = "file")
register_functions :: proc "contextless" (core: ^Core, calls: ^Host_Calls) -> ^util.Num_Function_Registry {
	registry := util.rz_num_func_registry_new()
	if registry == nil {
		return nil
	}
	for &function, index in HOST_FUNCTIONS {
		calls[index] = {core, function.algorithm}
		util.rz_num_func_registry_add(registry, function.name, function.arity, function.call, &calls[index])
	}
	return registry
}

// Evaluates the expression. The variables which it assigns belong to core.num. On failure
// value.err has the kind of the error, and error its message, which the caller owns.
// value has to be released with rz_num_value_fini().
@(export)
rz_core_math :: proc "c" (
	core: ^Core,
	expression: cstring,
	options: ^Math_Options,
	value: ^util.Num_Value,
	error: ^cstring,
) -> c.bool {
	if !util.precondition(core != nil && expression != nil && value != nil) {
		return false
	}
	calls: Host_Calls
	registry := register_functions(core, &calls)
	defer util.rz_num_func_registry_free(registry)
	num := core.num
	if num != nil && num.expr_vars == nil {
		num.expr_vars = util.rz_num_value_store_new()
	}
	evaluator_options := util.Num_Math_Options {
		timeout_ms   = options.timeout_ms if options != nil else 0,
		functions    = registry,
		io_read      = read_for_evaluator,
		io_read_user = core,
		variables    = num.expr_vars if num != nil else nil,
	}
	ok := util.rz_num_math_value_ex(num, expression, &evaluator_options, value, error)
	if num != nil {
		// Some users still read the result from here
		num.value = util.num_value_to_u64(value) if ok else 0
		num.fvalue = util.num_value_to_f64(value) if ok else 0
	}
	return ok
}

// Returns 0 on errors, which are only logged. New code should use rz_core_math().
@(export)
rz_core_math_ut64 :: proc "c" (core: ^Core, expression: cstring) -> u64 {
	if !util.precondition(core != nil && expression != nil) {
		return 0
	}
	value: util.Num_Value
	error: cstring
	defer util.num_value_fini(&value)
	defer util.free(rawptr(error))
	if !rz_core_math(core, expression, nil, &value, &error) {
		reason := error if error != nil else "evaluation failed"
		util.rz_log(#procedure, #file, #line, .Warn, nil, "cannot evaluate '%s': %s\n", expression, reason)
		return 0
	}
	return util.num_value_to_u64(&value)
}

// Lifts the expression to RzIL. Functions, reads of memory and variables become constants.
// The caller owns the result and the message of an error.
@(export)
rz_core_il_lift :: proc "c" (core: ^Core, expression: cstring, error: ^cstring) -> ^il.Pure {
	if !util.precondition(core != nil && expression != nil) {
		return nil
	}
	calls: Host_Calls
	registry := register_functions(core, &calls)
	defer util.rz_num_func_registry_free(registry)
	options := util.Num_Math_Options {
		functions    = registry,
		io_read      = read_for_evaluator,
		io_read_user = core,
	}
	return il.rz_il_lift_num(core.num, expression, &options, error)
}
