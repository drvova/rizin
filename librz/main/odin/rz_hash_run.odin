// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The operations of rz-hash on its inputs.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import crypto "rz:crypto/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
Hash_Run :: struct {
	using options: ^Hash_Options,
	hashes:        ^hash.Hash,
	ciphers:       ^crypto.Crypto,
	// The writer for the output as JSON, else nil.
	writer:        ^util.Pj,
	io:            ^io.Io,
}

// Unescapes text, or reads it from stdin if it is "-". The caller frees the bytes.
@(private = "file")
read_text :: proc "contextless" (option, text: cstring) -> (bytes: []u8, ok: bool) {
	length: c.int
	buffer: [^]u8
	if text == "-" {
		buffer = util.rz_stdin_slurp(&length)
	} else {
		buffer = ([^]u8)(util.rz_str_dup(text))
		length = c.int(len(text))
	}
	if buffer == nil || length < 1 {
		log_tool_error("rz-hash: error, option %s is empty.\n", option)
		util.free(buffer)
		return
	}
	return buffer[:util.rz_str_unescape(buffer)], true
}

// Decodes hexadecimal digits, or reads them from stdin if digits is "-". The caller
// frees the bytes.
@(private = "file")
read_hexadecimal :: proc "contextless" (option, digits: cstring) -> (bytes: []u8, ok: bool) {
	digits := digits
	length := c.int(len(digits))
	input: [^]u8
	if digits == "-" {
		input = util.rz_stdin_slurp(&length)
		digits = cstring(input)
	}
	defer util.free(input)
	switch {
	case digits == nil || length < 1:
		log_tool_error("rz-hash: error, option %s is empty.\n", option)
		return
	case length % 2 != 0:
		log_tool_error(
			"rz-hash: error, option %s is not a valid hexadecimal (len is not pair: %d).\n",
			option,
			length,
		)
		return
	}
	buffer := ([^]u8)(util.malloc(c.size_t(length) / 2))
	if buffer == nil {
		return
	}
	size := util.rz_hex_str2bin(([^]u8)(digits), buffer)
	if size < 1 {
		log_tool_error("rz-hash: error, option %s is not a valid hexadecimal.\n", option)
		util.free(buffer)
		return
	}
	return buffer[:size], true
}

@(private = "file")
RAW_PREFIX :: "s:"

@(private = "file")
read_text_or_hexadecimal :: proc "contextless" (option, operand: cstring) -> ([]u8, bool) {
	if util.rz_str_startswith(operand, RAW_PREFIX) {
		return read_text(option, cstring(([^]u8)(operand)[len(RAW_PREFIX):]))
	}
	return read_hexadecimal(option, operand)
}

// Reads the seed or key, which can come from stdin with "-" or from a file with "@".
// The caller frees the bytes.
hash_read_operand :: proc "contextless" (option, operand: cstring) -> (bytes: []u8, ok: bool) {
	if util.str_is_empty(operand) {
		log_tool_error("rz-hash: error, option %s is empty.\n", option)
		return
	}
	buffer: [^]u8
	size: c.size_t
	switch {
	case operand == "-":
		length: c.int
		buffer = util.rz_stdin_slurp(&length)
		size = c.size_t(length)
	case ([^]u8)(operand)[0] == '@':
		buffer = util.rz_file_slurp(cstring(([^]u8)(operand)[1:]), &size)
	case:
		return read_text_or_hexadecimal(option, operand)
	}
	if buffer == nil {
		log_tool_error("rz-hash: error, failed to allocate buffer memory for %s option.\n", option)
		return
	}
	return buffer[:size], true
}

@(private = "file")
open_bytes :: proc "contextless" (target: ^io.Io, bytes: []u8) -> ^io.Descriptor {
	uri := util.rz_str_newf("malloc://%zu", c.size_t(len(bytes)))
	if uri == nil {
		return nil
	}
	defer util.free(rawptr(uri))
	descriptor := io.rz_io_open_nomap(target, uri, io.PERM_R, 0)
	if descriptor == nil {
		log_tool_error("rz-hash: error, cannot open %s\n", uri)
		return nil
	}
	if io.rz_io_pwrite_at(target, 0, raw_data(bytes), len(bytes)) != c.int(len(bytes)) {
		log_tool_error("rz-hash: error, cannot write into %s buffer\n", uri)
		io.rz_io_desc_close(descriptor)
		return nil
	}
	return descriptor
}

@(private = "file")
open_stdin :: proc "contextless" (target: ^io.Io) -> ^io.Descriptor {
	size: c.int
	buffer := util.rz_stdin_slurp(&size)
	defer util.free(buffer)
	if buffer == nil || size < 1 {
		return nil
	}
	return open_bytes(target, buffer[:size])
}

@(private = "file")
open_input :: proc "contextless" (target: ^io.Io, input: Hash_Input) -> ^io.Descriptor {
	bytes: []u8
	ok: bool
	if input.is_text {
		bytes, ok = read_text("-s", input.text)
	} else {
		bytes, ok = read_hexadecimal("-x", input.text)
	}
	defer util.free(raw_data(bytes))
	if !ok || len(bytes) == 0 {
		return nil
	}
	return open_bytes(target, bytes)
}

// Runs the operation on the open input.
@(private = "file")
run_on_input :: proc "contextless" (run: ^Hash_Run, name: cstring) -> (ok: bool) {
	if run.writer != nil {
		util.pj_ka(run.writer, name)
	}
	#partial switch run.operation {
	case .Luhn:
		ok = calculate_luhn(run, name)
	case .Hash:
		ok = calculate_hashes(run, name)
	case .Encrypt, .Decrypt:
		ok = convert_with_cipher(run)
	}
	if run.writer != nil {
		util.pj_end(run.writer)
	}
	return
}

@(private = "file")
run_on_files :: proc "contextless" (run: ^Hash_Run) -> bool {
	for name in run.files {
		if util.rz_file_is_directory(name) {
			libc.fprintf(libc.stderr, "rz-hash: %s: Is a directory\n", name)
			continue
		}
		descriptor := io.rz_io_open_nomap(run.io, name, io.PERM_R, 0)
		if descriptor == nil {
			log_tool_error("rz-hash: error, cannot open file '%s'\n", name)
			return false
		}
		defer io.rz_io_desc_close(descriptor)
		run_on_input(run, name) or_return
	}
	return true
}

@(private = "file")
run_on_all_inputs :: proc "contextless" (run: ^Hash_Run) -> bool {
	switch {
	case run.use_stdin:
		descriptor := open_stdin(run.io)
		if descriptor == nil {
			log_tool_error("rz-hash: error, cannot read stdin\n")
			return false
		}
		defer io.rz_io_desc_close(descriptor)
		return run_on_input(run, "stdin")
	case run.input.text != nil:
		descriptor: ^io.Descriptor
		// An empty input is valid, but cannot be opened.
		if run.input.is_text || !util.str_is_empty(run.input.text) {
			descriptor = open_input(run.io, run.input)
			if descriptor == nil {
				log_tool_error("rz-hash: error, cannot read string\n")
				return false
			}
		}
		defer io.rz_io_desc_close(descriptor)
		return run_on_input(run, "string" if run.input.is_text else "hexadecimal")
	}
	return run_on_files(run)
}

// Runs the operation of the options on all inputs. JSON is only printed if all of them
// are valid. Returns false after an error, which was printed.
hash_run :: proc "contextless" (options: ^Hash_Options, hashes: ^hash.Hash, ciphers: ^crypto.Crypto) -> bool {
	run := Hash_Run {
		options = options,
		hashes  = hashes,
		ciphers = ciphers,
		io      = io.rz_io_new(),
	}
	if run.io == nil {
		return false
	}
	defer io.rz_io_free(run.io)
	if options.output == .Json {
		run.writer = util.pj_new()
		if run.writer == nil {
			log_tool_error("rz-hash: error, failed to allocate JSON memory.\n")
			return false
		}
		util.pj_o(run.writer)
	}
	defer util.pj_free(run.writer)
	run_on_all_inputs(&run) or_return
	if run.writer != nil {
		util.pj_end(run.writer)
		libc.printf("%s\n", util.pj_string(run.writer))
	}
	return true
}

// The range of the input in the options. to is behind the end of the input if the user
// wants so.
@(private = "file")
input_range :: proc "contextless" (run: ^Hash_Run) -> (from, to, input_size: u64) {
	input_size = io.rz_io_desc_size(run.io.descriptor)
	return run.from, run.to if run.to != 0 else input_size, input_size
}

// Reads the block at offset, which can be shorter at the end of the range.
@(private = "file")
read_block :: proc "contextless" (run: ^Hash_Run, buffer: []u8, offset, end: u64) -> []u8 {
	length := io.rz_io_pread_at(run.io, offset, raw_data(buffer), c.size_t(min(end - offset, u64(len(buffer)))))
	return buffer[:max(length, 0)]
}

@(private = "file")
allocate_block :: proc "contextless" (size: u64) -> (block: []u8, ok: bool) {
	buffer := ([^]u8)(util.malloc(c.size_t(size)))
	if buffer == nil {
		log_tool_error("rz-hash: error, cannot allocate block memory\n")
		return
	}
	return buffer[:size], true
}

// The elements are cstring. The caller frees the list.
@(private = "file")
selected_algorithms :: proc "contextless" (run: ^Hash_Run) -> ^util.List {
	if run.algorithm != "all" {
		return util.rz_str_split_duplist(run.algorithm, ",", true)
	}
	names := util.rz_list_new()
	if names == nil {
		return nil
	}
	plugins := sorted_hash_plugins(run.hashes)
	defer util.rz_list_free(plugins)
	if plugins != nil {
		for node := plugins.head; node != nil; node = node.next {
			util.rz_list_append(names, rawptr((^hash.Hash_Plugin)(node.val).name))
		}
	}
	return names
}

// Hashes the range with the seed.
@(private = "file")
hash_range :: proc "contextless" (run: ^Hash_Run, cfg: ^hash.Hash_Cfg, block: []u8, from, to: u64) -> bool {
	add_seed :: proc "contextless" (run: ^Hash_Run, cfg: ^hash.Hash_Cfg) -> bool {
		return raw_data(run.seed) == nil || bool(hash.rz_hash_cfg_update(cfg, raw_data(run.seed), u64(len(run.seed))))
	}
	hash.rz_hash_cfg_init(cfg) or_return
	if run.is_seed_prefix {
		add_seed(run, cfg) or_return
	}
	for offset := from; offset < to; offset += u64(len(block)) {
		bytes := read_block(run, block, offset, to)
		hash.rz_hash_cfg_update(cfg, raw_data(bytes), u64(len(bytes))) or_return
	}
	if !run.is_seed_prefix {
		add_seed(run, cfg) or_return
	}
	return bool(hash.rz_hash_cfg_final(cfg)) && bool(hash.rz_hash_cfg_iterate(cfg, c.size_t(run.iterations)))
}

@(private = "file")
print_digests :: proc "contextless" (
	run: ^Hash_Run,
	cfg: ^hash.Hash_Cfg,
	algorithms: ^util.List,
	name: cstring,
	from, to: u64,
) {
	for node := algorithms.head; node != nil; node = node.next {
		if run.writer != nil {
			util.pj_o(run.writer)
		}
		print_digest(run, cfg, cstring(node.val), name, from, to)
		if run.writer != nil {
			util.pj_end(run.writer)
		}
	}
}

// Hashes each block on its own, without the seed.
@(private = "file")
hash_blocks :: proc "contextless" (
	run: ^Hash_Run,
	cfg: ^hash.Hash_Cfg,
	algorithms: ^util.List,
	name: cstring,
	block: []u8,
	from, to: u64,
) -> bool {
	block_size := u64(len(block))
	for offset := from; offset < to; offset += block_size {
		bytes := read_block(run, block, offset, to)
		hash.rz_hash_cfg_init(cfg) or_return
		hash.rz_hash_cfg_update(cfg, raw_data(bytes), u64(len(bytes))) or_return
		hash.rz_hash_cfg_final(cfg) or_return
		hash.rz_hash_cfg_iterate(cfg, c.size_t(run.iterations)) or_return
		print_digests(run, cfg, algorithms, name, offset, offset + block_size)
	}
	return true
}

@(private = "file")
compare_digests :: proc "contextless" (
	run: ^Hash_Run,
	cfg: ^hash.Hash_Cfg,
	algorithms: ^util.List,
	name: cstring,
	expected: []u8,
	from, to: u64,
) {
	for node := algorithms.head; node != nil; node = node.next {
		algorithm := cstring(node.val)
		size: u32
		digest := hash.rz_hash_cfg_get_result(cfg, algorithm, &size)
		is_equal := string(expected) == string(digest[:size])
		print_comparison(run, is_equal, algorithm, name, from, to)
	}
}

@(private = "file")
calculate_hashes :: proc "contextless" (run: ^Hash_Run, name: cstring) -> bool {
	algorithms := selected_algorithms(run)
	defer util.rz_list_free(algorithms)
	if algorithms == nil || algorithms.length < 1 {
		log_tool_error("rz-hash: error, empty list of hash algorithms\n")
		return false
	}
	cfg := hash.rz_hash_cfg_new(run.hashes)
	if cfg == nil {
		log_tool_error("rz-hash: error, cannot allocate hash context memory\n")
		return false
	}
	defer hash.rz_hash_cfg_free(cfg)
	from, to, input_size := input_range(run)
	if to > input_size {
		log_tool_error("rz-hash: error, -t value is greater than file size\n")
		return false
	}
	if from > input_size {
		log_tool_error("rz-hash: error, -f value is greater than file size\n")
		return false
	}
	block := allocate_block(run.block_size) or_return
	defer util.free(raw_data(block))
	for node := algorithms.head; node != nil; node = node.next {
		hash.rz_hash_cfg_configure(cfg, cstring(node.val)) or_return
	}
	if len(run.key) > 0 {
		hash.rz_hash_cfg_hmac(cfg, raw_data(run.key), u64(len(run.key))) or_return
	}
	if run.compare == nil && run.show_blocks {
		return hash_blocks(run, cfg, algorithms, name, block, from, to)
	}
	expected: []u8
	if run.compare != nil {
		expected = read_hexadecimal("-c", run.compare) or_return
	}
	defer util.free(raw_data(expected))
	hash_range(run, cfg, block, from, to) or_return
	if run.compare != nil {
		compare_digests(run, cfg, algorithms, name, expected, from, to)
	} else {
		print_digests(run, cfg, algorithms, name, from, to)
	}
	return true
}

@(private = "file")
hmac_prefix :: proc "contextless" (run: ^Hash_Run) -> cstring {
	return "hmac-" if len(run.key) > 0 else ""
}

// Writes the keys of an object which the caller opened.
@(private = "file")
print_digest :: proc "contextless" (
	run: ^Hash_Run,
	cfg: ^hash.Hash_Cfg,
	algorithm, name: cstring,
	from, to: u64,
) {
	size: u32
	digest := hash.rz_hash_cfg_get_result(cfg, algorithm, &size)
	text := hash.rz_hash_cfg_get_result_string(cfg, algorithm, nil, run.is_little_endian)
	defer util.free(rawptr(text))
	if text == nil || digest == nil {
		return
	}
	has_seed := len(run.seed) > 0
	switch run.output {
	case .Json:
		util.pj_kb(run.writer, "seed", has_seed)
		util.pj_kb(run.writer, "hmac", len(run.key) > 0)
		print_range_as_json(run.writer, algorithm, text, from, to)
	case .Standard:
		libc.printf(
			"%s: 0x%08llx-0x%08llx %s%s: %s%s\n",
			name,
			from,
			to,
			hmac_prefix(run),
			algorithm,
			text,
			cstring(" with seed" if has_seed else ""),
		)
	case .Random_Art:
		art := hash.rz_hash_cfg_randomart(digest, size, from)
		libc.printf("%s%s\n%s\n", hmac_prefix(run), algorithm, art)
		util.free(art)
	case .Quiet:
		libc.printf("%s: %s%s: %s\n", name, hmac_prefix(run), algorithm, text)
	case .Very_Quiet:
		libc.puts(text)
	}
}

@(private = "file")
print_range_as_json :: proc "contextless" (writer: ^util.Pj, algorithm, value: cstring, from, to: u64) {
	util.pj_kn(writer, "from", from)
	util.pj_kn(writer, "to", to)
	util.pj_ks(writer, "name", algorithm)
	if value != nil {
		util.pj_ks(writer, "value", value)
	}
}

@(private = "file")
print_comparison :: proc "contextless" (
	run: ^Hash_Run,
	is_equal: bool,
	algorithm, name: cstring,
	from, to: u64,
) {
	result: cstring = "matches" if is_equal else "doesn't match"
	switch run.output {
	case .Json:
		util.pj_o(run.writer)
		util.pj_kb(run.writer, "seed", len(run.seed) > 0)
		util.pj_kb(run.writer, "hmac", len(run.key) > 0)
		util.pj_kb(run.writer, "compare", is_equal)
		print_range_as_json(run.writer, algorithm, nil, from, to)
		util.pj_end(run.writer)
	case .Standard, .Random_Art:
		libc.printf(
			"%s: 0x%08llx-0x%08llx %s%s: computed hash %s the expected one\n",
			name,
			from,
			to,
			hmac_prefix(run),
			algorithm,
			result,
		)
	case .Quiet:
		libc.printf("%s: %s%s: computed hash %s the expected one\n", name, hmac_prefix(run), algorithm, result)
	case .Very_Quiet:
		libc.printf("%s", cstring("true" if is_equal else "false"))
	}
}

// The plugins of encodings convert each block on its own, and pad it. The result is
// only valid if they get all of the input as one block.
@(private = "file")
cipher_block_size :: proc "contextless" (run: ^Hash_Run, from, end: u64) -> u64 {
	if !is_encoding(run.algorithm) || from >= end || end - from > u64(max(i32)) {
		return run.block_size
	}
	return end - from
}

@(private = "file")
convert_with_cipher :: proc "contextless" (run: ^Hash_Run) -> bool {
	is_encryption := run.operation == .Encrypt
	if is_encryption && !is_encoding(run.algorithm) && len(run.key) == 0 {
		log_tool_error("rz-hash: error, cannot encrypt without a key\n")
		return false
	}
	iv: []u8
	if run.iv != nil {
		iv = read_text_or_hexadecimal("-I", run.iv) or_return
	}
	defer util.free(raw_data(iv))
	crypto.rz_crypto_reset(run.ciphers)
	if !crypto.rz_crypto_use(run.ciphers, run.algorithm) {
		log_tool_error("rz-hash: error, unknown encryption algorithm '%s'\n", run.algorithm)
		return false
	}
	direction: c.int = crypto.DIRECTION_ENCRYPT if is_encryption else crypto.DIRECTION_DECRYPT
	if !crypto.rz_crypto_set_key(run.ciphers, raw_data(run.key), c.int(len(run.key)), 0, direction) {
		log_tool_error("rz-hash: error, invalid key\n")
		return false
	}
	if raw_data(iv) != nil && !crypto.rz_crypto_set_iv(run.ciphers, raw_data(iv), c.int(len(iv))) {
		log_tool_error("rz-hash: error, invalid IV.\n")
		return false
	}
	from, to, input_size := input_range(run)
	if input_size < 1 {
		log_tool_error("rz-hash: error, file size is less than 1\n")
		return false
	}
	// A block which is not completely in the file cannot be read.
	end := min(to, input_size)
	block := allocate_block(cipher_block_size(run, from, end)) or_return
	defer util.free(raw_data(block))
	for offset := from; offset < end; offset += u64(len(block)) {
		bytes := read_block(run, block, offset, end)
		crypto.rz_crypto_update(run.ciphers, raw_data(bytes), c.int(len(bytes)))
	}
	crypto.rz_crypto_final(run.ciphers, nil, 0)
	size: c.int
	output := crypto.rz_crypto_get_output(run.ciphers, &size)
	print_cipher_output(run, output[:size], from, to)
	return true
}

@(private = "file")
write_raw :: proc "contextless" (bytes: []u8) {
	if posix.write(posix.STDOUT_FILENO, raw_data(bytes), len(bytes)) != len(bytes) {
		log_tool_error("rz-hash: error, cannot write on stdout\n")
	}
}

@(private = "file")
print_cipher_output :: proc "contextless" (run: ^Hash_Run, output: []u8, from, to: u64) {
	switch run.output {
	case .Json:
		// Encrypted data is no text.
		value: cstring
		if run.operation == .Encrypt {
			value = cstring(util.rz_hex_bin2strdup(raw_data(output), c.int(len(output))))
		} else {
			value = util.rz_str_ndup(raw_data(output), len(output))
		}
		util.pj_o(run.writer)
		print_range_as_json(run.writer, run.algorithm, value if value != nil else "", from, to)
		util.pj_end(run.writer)
		util.free(rawptr(value))
	case .Standard, .Random_Art, .Quiet:
		if run.output == .Quiet {
			libc.printf("%s: ", run.algorithm)
		} else {
			libc.printf("0x%08llx-0x%08llx %s: ", from, to, run.algorithm)
		}
		libc.fflush(libc.stdout)
		write_raw(output)
		libc.printf("\n")
	case .Very_Quiet:
		write_raw(output)
	}
}

// Calculates the check digit of the number in the option -s.
@(private = "file")
calculate_luhn :: proc "contextless" (run: ^Hash_Run, name: cstring) -> bool {
	digits := run.input.text
	from, to := run.from, run.to if run.to != 0 else u64(len(digits))
	result: u64
	if !util.rz_calculate_luhn_value(digits, &result) {
		log_tool_error("rz-hash: error, input string is not a number\n")
		return false
	}
	switch run.output {
	case .Json:
		text := util.rz_str_newf("%llu", result)
		util.pj_o(run.writer)
		util.pj_kb(run.writer, "seed", false)
		util.pj_kb(run.writer, "hmac", false)
		print_range_as_json(run.writer, run.algorithm, text, from, to)
		util.pj_end(run.writer)
		util.free(rawptr(text))
	case .Standard:
		libc.printf("%s: 0x%08llx-0x%08llx %s: %llu\n", name, from, to, run.algorithm, result)
	case .Random_Art, .Quiet:
		libc.printf("%s: %s: %llu\n", name, run.algorithm, result)
	case .Very_Quiet:
		libc.printf("%llu\n", result)
	}
	return true
}
