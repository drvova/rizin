// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-hash: the options and their combinations.
package rz_main

import "core:c"
import "core:c/libc"
import crypto "rz:crypto/odin"
import hash "rz:hash/odin"
import util "rz:util/odin"

@(private = "file")
DEFAULT_ALGORITHM :: "sha256"
@(private = "file")
DEFAULT_BLOCK_SIZE :: 0x1000

Hash_Output :: enum {
	Standard,
	Json,
	Random_Art,
	Quiet,
	Very_Quiet,
}

Hash_Operation :: enum {
	// No operation, or options which exclude each other. Prints the help.
	Unknown,
	// After an error, which was printed.
	Error,
	Help,
	Usage,
	Version,
	List,
	Hash,
	Decrypt,
	Encrypt,
	Luhn,
}

// The text belongs to the command line. It is nil without an input.
Hash_Input :: struct {
	text:   cstring,
	// Else it consists of hexadecimal digits.
	is_text: bool,
}

Hash_Options :: struct {
	operation:        Hash_Operation,
	output:           Hash_Output,
	is_little_endian: bool,
	show_blocks:      bool,
	use_stdin:        bool,
	// The seed comes before the input instead of behind it.
	is_seed_prefix:   bool,
	// These texts belong to the command line, and can be nil.
	algorithm:        cstring,
	compare:          cstring,
	iv:               cstring,
	input:            Hash_Input,
	files:            []cstring,
	// Allocated
	seed, key:        []u8,
	from, to:         u64,
	block_size:       u64,
	iterations:       u64,
}

// The encodings are plugins of rz_crypto, but have no key.
is_encoding :: proc "contextless" (algorithm: cstring) -> bool {
	return util.rz_str_startswith(algorithm, "base") || algorithm == "punycode"
}

// The errors below describe the C names of the values, which are part of the output.
@(private = "file")
log_combination :: proc "contextless" (letter: c.int, expected: cstring) {
	log_tool_error(
		"rz-hash: error, invalid combination of arguments for '-%c' (expected %s but found something else)\n",
		letter,
		expected,
	)
}

@(private = "file")
set_text :: proc "contextless" (option: ^cstring, letter: c.int, value: cstring) -> bool {
	if option^ != nil {
		log_combination(letter, "NULL")
		return false
	}
	option^ = value
	return true
}

@(private = "file")
set_output :: proc "contextless" (options: ^Hash_Options, letter: c.int, output: Hash_Output) -> bool {
	if options.output != .Standard {
		log_combination(letter, "RZ_HASH_MODE_STANDARD")
		return false
	}
	options.output = output
	return true
}

@(private = "file")
set_operation :: proc "contextless" (
	options: ^Hash_Options,
	letter: c.int,
	operation: Hash_Operation,
) -> bool {
	if options.operation != .Unknown {
		log_combination(letter, "RZ_HASH_OP_UNKNOWN")
		return false
	}
	options.operation = operation
	return true
}

@(private = "file")
set_quieter :: proc "contextless" (options: ^Hash_Options) -> bool {
	switch options.output {
	case .Standard:
		options.output = .Quiet
	case .Quiet, .Very_Quiet:
		options.output = .Very_Quiet
	case .Json:
		log_tool_error("rz-hash: error, can't be quiet when json mode is selected\n")
		return false
	case .Random_Art:
		log_tool_error("rz-hash: error, can't be quiet when openssh mode is selected\n")
		return false
	}
	return true
}

@(private = "file")
set_endian :: proc "contextless" (options: ^Hash_Options, name: cstring) -> bool {
	switch name {
	case "little":
		options.is_little_endian = true
	case "big":
		options.is_little_endian = false
	case:
		log_tool_error("rz-hash: error, expected '%s' or '%s' but got '%s'\n", cstring("little"), cstring("big"), name)
		return false
	}
	return true
}

@(private = "file")
set_number :: proc "contextless" (option: ^u64, number: u64, is_valid: bool) -> bool {
	if !is_valid {
		log_tool_error("rz-hash: error, argument must be > 0\n")
		return false
	}
	option^ = number
	return true
}

@(private = "file")
set_input :: proc "contextless" (options: ^Hash_Options, letter: c.int, text: cstring) -> bool {
	RAW_PREFIX :: "s:"
	if options.input.text != nil {
		log_tool_error("rz-hash: error, invalid combination of arguments for '-%c'\n", letter)
		return false
	}
	switch {
	case util.str_is_empty(text):
		// Counts as hexadecimal for -s as well, which the output shows.
		options.input = {text = text}
	case letter == 's':
		options.input = {text, true}
	case bool(util.rz_str_startswith(text, RAW_PREFIX)):
		options.input = {cstring(([^]u8)(text)[len(RAW_PREFIX):]), true}
	case:
		options.input = {text, false}
	}
	return true
}

// Handles one option. Returns false after an error, which was printed.
@(private = "file")
set_option :: proc "contextless" (
	options: ^Hash_Options,
	seed, key: ^cstring,
	letter: c.int,
	argument: cstring,
) -> bool {
	switch letter {
	case 'q':
		return set_quieter(options)
	case 'i':
		iterations := parse_i64(argument)
		return set_number(&options.iterations, u64(iterations), iterations > 0)
	case 'j':
		return set_output(options, letter, .Json)
	case 'S':
		return set_text(seed, letter, argument)
	case 'K':
		return set_text(key, letter, argument)
	case 'I':
		return set_text(&options.iv, letter, argument)
	case 'D':
		return set_text(&options.algorithm, letter, argument) && set_operation(options, letter, .Decrypt)
	case 'E':
		return set_text(&options.algorithm, letter, argument) && set_operation(options, letter, .Encrypt)
	case 'a':
		return set_text(&options.algorithm, letter, argument) && set_operation(options, letter, .Hash)
	case 'L':
		return set_operation(options, letter, .List)
	case 'e':
		return set_endian(options, argument)
	case 'k':
		return set_output(options, letter, .Random_Art)
	case 'B':
		options.show_blocks = true
	case 'b':
		number := parse_u64(argument)
		return set_number(&options.block_size, number, number > 0)
	case 'f':
		number := parse_u64(argument)
		return set_number(&options.from, number, number > 0)
	case 't':
		number := parse_u64(argument)
		return set_number(&options.to, number, number > 0)
	case 'v':
		options.operation = .Version
	case 'h':
		options.operation = .Help
	case 's', 'x':
		return set_input(options, letter, argument)
	case 'c':
		return set_text(&options.compare, letter, argument)
	}
	return true
}

// Takes the files or stdin from the arguments behind the options.
@(private = "file")
set_files :: proc "contextless" (options: ^Hash_Options, arguments: []cstring) -> bool {
	if options.input.text == nil && arguments[len(arguments) - 1] == "-" {
		options.use_stdin = true
		return true
	}
	for name in arguments {
		if util.str_is_empty(name) {
			log_tool_error("rz-hash: error, cannot open a file without a name.\n")
			return false
		}
	}
	options.files = arguments
	return true
}

@(private = "file")
Hash_Conflict :: struct {
	is_present: bool,
	message:    cstring,
}

// Prints the first conflict which is present. Returns whether there is none.
@(private = "file")
has_no_conflict :: proc "contextless" (conflicts: []Hash_Conflict) -> bool {
	for conflict in conflicts {
		if conflict.is_present {
			log_tool_error("rz-hash: error, %s\n", conflict.message)
			return false
		}
	}
	return true
}

@(private = "file")
check_combinations :: proc "contextless" (options: ^Hash_Options, seed, key: cstring) -> bool {
	is_list := libc.strchr(options.algorithm, ',') != nil
	has_compare := options.compare != nil
	is_art := options.output == .Random_Art
	if libc.strstr(options.algorithm, "luhn") != nil {
		conflicts := [?]Hash_Conflict {
			{is_list, "algorithm 'luhn' is incompatible with multiple algorithms."},
			{!options.input.is_text, "algorithm 'luhn' requires -s option."},
			{is_art, "algorithm 'luhn' is incompatible with -k option."},
			{options.show_blocks, "algorithm 'luhn' is incompatible with -B option."},
			{has_compare, "algorithm 'luhn' is incompatible with -c option."},
			{seed != nil, "algorithm 'luhn' is incompatible with -S option."},
			{key != nil, "algorithm 'luhn' is incompatible with -K option."},
		}
		// Only matters for the check of the range.
		options.block_size = max(options.block_size, u64(len(options.algorithm) - 2))
		options.operation = .Luhn
		return has_no_conflict(conflicts[:])
	}
	if options.operation == .Encrypt || options.operation == .Decrypt {
		if key == nil && !is_encoding(options.algorithm) {
			log_tool_error(
				"rz-hash: error, option -K is required for algorithm '%s'.\n",
				options.algorithm,
			)
			return false
		}
		conflicts := [?]Hash_Conflict {
			{
				has_compare && bool(util.rz_str_startswith(options.algorithm, "base")),
				"option -c is incompatible with -E or -D with algorithm base64 or base91.",
			},
			{has_compare && is_list, "option -c incompatible with multiple algorithms."},
			{has_compare, "option -c is incompatible with -E/-D."},
			{options.show_blocks, "option -B is incompatible with -E/-D."},
			{is_art, "option -k is incompatible with -E/-D."},
		}
		return has_no_conflict(conflicts[:])
	}
	conflicts := [?]Hash_Conflict {
		{
			options.iv != nil,
			"option -I is incompatible with -a; use -S to define a seed or -K to define an hmac key.",
		},
		{options.show_blocks && has_compare, "option -B is incompatible with -c option."},
		{is_art && has_compare, "option -c is incompatible with -k option."},
		{is_art && is_list, "option -a with multiple algorithms is incompatible with -k option."},
	}
	return has_no_conflict(conflicts[:])
}

@(private = "file")
check_range :: proc "contextless" (options: ^Hash_Options) -> bool {
	from, to := options.from, options.to
	if from == 0 || to == 0 {
		return true
	}
	if from >= to {
		log_tool_error(
			"rz-hash: error, option -f value (%llu) is greater or equal to -t value (%llu).\n",
			from,
			to,
		)
		return false
	}
	if options.block_size != 0 && (to - from) % options.block_size != 0 {
		log_tool_error(
			"rz-hash: error, range between %llu and %llu is not a multiple of %llu.\n",
			from,
			to,
			options.block_size,
		)
		return false
	}
	return true
}

// Reads the options into options. An error is reported by the operation. The caller
// frees the seed and the key.
@(private = "file")
parse_hash_options :: proc "contextless" (options: ^Hash_Options, argc: c.int, argv: [^]cstring) {
	seed, key: cstring
	state: util.Getopt
	util.rz_getopt_init(&state, argc, argv, raw_data(string("jD:e:vE:a:i:I:S:K:s:x:b:nBhf:t:kLqc:")))
	for {
		letter := util.rz_getopt_next(&state)
		if letter == -1 {
			break
		}
		if letter == '?' || letter == ':' || letter == 'n' {
			log_tool_error("rz-hash: error, unknown flag '%c'\n", letter)
			options.operation = .Error
			return
		}
		if !set_option(options, &seed, &key, letter, state.arg) {
			options.operation = .Unknown
			return
		}
	}
	#partial switch options.operation {
	case .Help, .Version, .List:
		return
	}
	if state.ind >= argc && options.input.text == nil {
		options.operation = .Usage
		return
	}
	if options.algorithm == nil {
		options.algorithm = DEFAULT_ALGORITHM
		options.operation = .Hash
	}
	ok :=
		set_files(options, argv[state.ind:max(argc, state.ind)]) &&
		check_combinations(options, seed, key) &&
		check_range(options)
	if ok && seed != nil {
		if options.is_seed_prefix = ([^]u8)(seed)[0] == '^'; options.is_seed_prefix {
			seed = cstring(([^]u8)(seed)[1:])
		}
		options.seed, ok = hash_read_operand("-S", seed)
	}
	if ok && key != nil {
		options.key, ok = hash_read_operand("-K", key)
	}
	if !ok {
		options.operation = .Error
	}
	if options.block_size == 0 {
		options.block_size = DEFAULT_BLOCK_SIZE
	}
}

@(private = "file")
load_hash_plugins :: proc "contextless" (hashes: ^hash.Hash, ciphers: ^crypto.Crypto) {
	add_hash :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return hash.rz_hash_plugin_add((^hash.Hash)(user), (^hash.Hash_Plugin)(data))
	}
	add_cipher :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return crypto.rz_crypto_plugin_add((^crypto.Crypto)(user), (^crypto.Crypto_Plugin)(data))
	}
	if disabled := util.rz_sys_getenv("RZ_NOPLUGINS"); disabled != nil {
		util.free(disabled)
		return
	}
	lib := util.rz_lib_new(nil, nil)
	defer util.rz_lib_free(lib)
	util.rz_lib_add_handler(lib, LIB_HASH, "hash plugins", add_hash, nil, hashes)
	util.rz_lib_add_handler(lib, LIB_CRYPTO, "crypto plugins", add_cipher, nil, ciphers)
	if sys_path := util.rz_path_new(); sys_path != nil {
		open_plugin_directories(lib, sys_path)
		util.rz_path_free(sys_path)
	}
}

@(export)
rz_main_rz_hash :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	hashes := hash.rz_hash_new()
	defer hash.rz_hash_free(hashes)
	ciphers := crypto.rz_crypto_new()
	defer crypto.rz_crypto_free(ciphers)
	load_hash_plugins(hashes, ciphers)

	options: Hash_Options
	parse_hash_options(&options, argc, argv)
	defer util.free(raw_data(options.seed))
	defer util.free(raw_data(options.key))

	switch options.operation {
	case .Unknown:
		print_hash_help()
		return 1
	case .Error:
		return 1
	case .Usage:
		print_hash_usage()
		return 1
	case .Help:
		print_hash_help()
	case .Version:
		return print_tool_version("rz-hash")
	case .List:
		print_hash_algorithms(hashes, ciphers)
	case .Hash, .Decrypt, .Encrypt, .Luhn:
		return 0 if hash_run(&options, hashes, ciphers) else 1
	}
	return 0
}
