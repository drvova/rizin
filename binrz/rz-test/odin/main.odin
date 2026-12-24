// SPDX-FileCopyrightText: 2020-2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_test

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
WORKERS_DEFAULT :: 8
@(private = "file")
WORKERS_DEFAULT_TEXT :: "8"
@(private = "file")
TIMEOUT_DEFAULT :: 960
@(private = "file")
TIMEOUT_DEFAULT_TEXT :: "960"
@(private = "file")
JSON_TEST_FILE_DEFAULT :: "bins/elf/crackme0x00b"

@(private = "file", default_calling_convention = "c")
foreign _ {
	chdir :: proc(path: cstring) -> c.int ---
	rz_version_str :: proc(sys_path: ^util.Path, program: cstring) -> cstring ---
}

// The results of the tests of a file, only for the log mode.
File_Progress :: struct {
	tests_left: u64,
	counts:     [Verdict]u64,
	// In microseconds.
	elapsed:    u64,
}

State :: struct {
	config:          Run_Config,
	verbose:         bool,
	no_diffing:      bool,
	log_mode:        bool,
	database:        Database,
	// nil if no JSON output was requested.
	json:            ^util.Pj,

	// Signaled by the workers after each test.
	changed:         ^util.Thread_Condition,
	// Protects everything below.
	lock:            ^util.Thread_Lock,
	// Number of tests which no worker has taken yet. The last one is taken first.
	waiting:         int,
	// In the order of completion. Those from completed on are not valid.
	results:         []Result,
	completed:       int,
	counts:          [Verdict]u64,
	// Address of the path of a file to owned ^File_Progress, nil without the log
	// mode.
	files:           ^util.HtSP,
	// Paths of the files whose tests are done, in this order.
	completed_files: util.Pointer_Vector,
}

@(private = "file")
Options :: struct {
	workers:           int,
	verbose:           bool,
	no_diffing:        bool,
	load_only:         bool,
	log_mode:          bool,
	interactive:       bool,
	accept:            bool,
	// These are owned.
	bin_path:          cstring,
	json_test_file:    cstring,
	output_file:       cstring,
	fuzz_path:         cstring,
	excluded:          util.Pointer_Vector,
	// An argument of the program.
	test_directory:    cstring,
	timeout_seconds:   u64,
	// Negative if they are not checked.
	expected_ok:       i64,
	expected_failures: i64,
	// The tests given by the user.
	paths:             []cstring,
}

@(rodata, private = "file")
OPTION_HELP := [?]cstring {
	"-h", "", "Show this help",
	"-v", "", "Show version information",
	"-q", "", "Quiet mode",
	"-V", "", "Be verbose",
	"-N", "", "Disable diffing unless the test fails.",
	"-i", "", "Interactive mode",
	"-y", "", "Accept all interactive changes",
	"-n", "", "Do nothing (don't run any test, just load/parse them)",
	"-L", "", "Log mode (better printing for CI, logfiles, etc.)",
	"-F", "dir", "Run fuzz tests (open and default analysis) on all files in the given dir",
	"-j", "threads", "How many threads to use for running tests concurrently (default is " + WORKERS_DEFAULT_TEXT + ")",
	"-r", "bindir", "Path to rizin bin folder (default is $PATH)",
	"-f", "file", "File to use for JSON tests (default is " + JSON_TEST_FILE_DEFAULT + ")",
	"-C", "dir", "Chdir before running rz-test (default follows test pathname/cwd)",
	"-t", "seconds", "Timeout per test (default is " + TIMEOUT_DEFAULT_TEXT + " seconds)",
	"-o", "file", "Output test run information in JSON format to file",
	"-e", "dir", "Exclude a particular directory while testing (this option can appear many times)",
	"-s", "num", "Number of expected successful tests",
	"-x", "num", "Number of expected failed tests",
}

@(private = "file")
print_help :: proc "contextless" (verbose: bool) {
	libc.printf(CYAN + "Usage: " + RESET)
	libc.printf("rz-test [-qvVnL] [-j threads] [test file/dir | @test-type]\n")
	if verbose {
		util.rz_print_colored_help(raw_data(&OPTION_HELP), len(OPTION_HELP), false)
		libc.printf(
			"Supported test types: @json @unit @fuzz @dasm @cmds\n" +
			"OS/Arch for archos tests: " + TEST_ARCH_OS + "\n",
		)
	}
}

@(private = "file")
print_version :: proc "contextless" (quiet: bool) {
	if quiet {
		libc.printf("%s\n", cstring(util.RZ_VERSION))
		return
	}
	paths := util.rz_path_new()
	if paths == nil {
		return
	}
	version := rz_version_str(paths, "rz-test")
	libc.printf("%s\n", version)
	util.free(rawptr(version))
	util.rz_path_free(paths)
}

// Replace an owned string.
@(private = "file")
assign :: proc "contextless" (target: ^cstring, value: cstring) {
	util.free(rawptr(target^))
	target^ = value
}

@(private = "file")
parse_count :: proc "contextless" (text, name: cstring) -> (count: i64, ok: bool) {
	count = i64(util.rz_num_math_ut64(nil, text))
	if util.rz_num_is_valid_input(nil, text) == 0 || count < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Number of expected %s tests is invalid\n", name)
		return count, false
	}
	return count, true
}

// Returns false if the program must exit with the status.
@(private = "file")
parse_options :: proc "contextless" (
	options: ^Options,
	argc: c.int,
	argv: [^]cstring,
) -> (
	status: c.int,
	ok: bool,
) {
	options.workers = WORKERS_DEFAULT
	options.timeout_seconds = TIMEOUT_DEFAULT
	options.expected_ok = -1
	options.expected_failures = -1
	quiet := false

	parser: util.Getopt
	util.rz_getopt_init(&parser, argc, argv, raw_data(string("hqvj:r:m:f:C:LnVNt:F:io:e:s:x:y")))
	for {
		option := util.rz_getopt_next(&parser)
		if option == -1 {
			break
		}
		switch option {
		case 'h':
			print_help(true)
			return 1, false
		case 'v':
			print_version(quiet)
			return 0, false
		case 'q':
			quiet = true
		case 'V':
			options.verbose = true
		case 'N':
			options.no_diffing = true
		case 'i':
			options.interactive = true
		case 'y':
			options.accept = true
		case 'L':
			options.log_mode = true
		case 'n':
			options.load_only = true
		case 'F':
			assign(&options.fuzz_path, util.rz_str_dup(parser.arg))
		case 'f':
			assign(&options.json_test_file, util.rz_str_dup(parser.arg))
		case 'o':
			assign(&options.output_file, util.rz_str_dup(parser.arg))
		case 'r':
			assign(&options.bin_path, cstring(util.rz_file_abspath(parser.arg)))
		case 'e':
			push_text(&options.excluded, util.rz_str_dup(parser.arg))
		case 'C':
			options.test_directory = parser.arg
		case 'j':
			options.workers = int(libc.atoi(parser.arg))
			if options.workers <= 0 {
				libc.fprintf(libc.stderr, "Invalid thread count\n")
				print_help(false)
				return 1, false
			}
		case 't':
			options.timeout_seconds = u64(libc.strtoull(parser.arg, nil, 0))
			if options.timeout_seconds == 0 {
				options.timeout_seconds = max(u64)
			}
		case 's':
			options.expected_ok, ok = parse_count(parser.arg, "successful")
			if !ok {
				return -1, false
			}
		case 'x':
			options.expected_failures, ok = parse_count(parser.arg, "failed")
			if !ok {
				return -1, false
			}
		case:
			print_help(false)
			return 1, false
		}
	}
	if parser.ind < argc {
		options.paths = argv[parser.ind:argc]
	}
	return 0, true
}

// Go to the directory with db/ and bins/, which is the directory of the path, one
// of its parents, or the directory test in one of them. The current directory is
// used in place of the path if that is nil or a category like @json.
@(private = "file")
enter_test_directory :: proc "contextless" (test_path: cstring) -> bool {
	test_path := test_path
	if test_path == nil || has_prefix(string(test_path), "@") {
		test_path = ""
	}
	path := util.rz_file_abspath(test_path)
	defer util.free(path)
	if !util.rz_file_is_directory(cstring(path)) {
		for i := int(util.strlen(cstring(path))) - 1; i >= 0; i -= 1 {
			if path[i] == '/' {
				path[i] = 0
				break
			}
		}
	}
	if chdir(cstring(path)) == -1 {
		return false
	}
	previous: [^]u8
	defer util.free(previous)
	for {
		current := util.rz_sys_getdir()
		if previous != nil && string(cstring(previous)) == string(cstring(current)) {
			util.free(current)
			return false
		}
		found := false
		if util.rz_file_is_directory("test") {
			util.rz_sys_chdir("test")
			found = bool(util.rz_file_is_directory("db"))
			if !found {
				util.rz_sys_chdir("..")
			}
		}
		if found || util.rz_file_is_directory("db") {
			libc.fprintf(libc.stderr, "Running from %s\n", current)
			util.free(current)
			return true
		}
		util.free(previous)
		previous = current
		if chdir("..") == -1 {
			return false
		}
	}
}

@(private = "file")
are_tools_available :: proc "contextless" (bin_path: cstring) -> bool {
	for tool in VALID_TOOLS {
		file := find_executable(tool, bin_path)
		defer util.free(rawptr(file))
		if is_empty(file) {
			libc.fprintf(
				libc.stderr,
				"Cannot find %s in bin path: %s\n",
				tool,
				bin_path if bin_path != nil else "$PATH",
			)
			return false
		}
		if !is_tool_available(file) {
			libc.fprintf(
				libc.stderr,
				"On trying to run '%s -v' a non zero code was returned. rz-test assumes it is broken.\n",
				file,
			)
			return false
		}
	}
	return true
}

@(private = "file")
load_all_fuzz_tests :: proc "contextless" (database: ^Database, path: cstring) -> bool {
	if load_fuzz_tests(database, path) {
		return true
	}
	libc.fprintf(libc.stderr, "Failed to load fuzz tests from \"%s\"\n", path)
	return false
}

// Load the tests of a path, which is relative to the directory, or of a category
// like @json, which is searched in the test directory.
@(private = "file")
load_argument :: proc "contextless" (database: ^Database, options: ^Options, directory, argument: cstring) -> bool {
	path: cstring
	if !has_prefix(string(argument), "@") {
		path = cstring(util.rz_file_abspath_rel(directory, argument))
	} else {
		category := cstring(([^]u8)(argument)[1:])
		libc.fprintf(libc.stderr, "Category: %s\n", category)
		switch string(category) {
		case "unit":
			return libc.system("make -C unit all run") == 0
		case "fuzz":
			if options.fuzz_path == nil {
				libc.fprintf(libc.stderr, "No fuzz dir given. Use -F [dir]\n")
				return false
			}
			return load_all_fuzz_tests(database, options.fuzz_path)
		case "json":
			path = cstring(util.rz_file_abspath("db/json"))
		case "dasm":
			path = cstring(util.rz_file_abspath("db/asm"))
		case "cmds":
			path = cstring(util.rz_file_abspath("db"))
		case:
			relative := util.rz_str_newf("db/%s", category)
			path = cstring(util.rz_file_abspath(relative))
			util.free(rawptr(relative))
		}
	}
	defer util.free(rawptr(path))
	if path == nil || !load_tests(database, path) {
		libc.fprintf(libc.stderr, "Failed to load tests from \"%s\"\n", path if path != nil else argument)
		return false
	}
	return true
}

@(private = "file")
load_all :: proc "contextless" (database: ^Database, options: ^Options, directory: cstring) -> bool {
	if len(options.paths) == 0 {
		if !load_tests(database, "db") {
			libc.fprintf(libc.stderr, "Failed to load tests from ./db\n")
			return false
		}
		return options.fuzz_path == nil || load_all_fuzz_tests(database, options.fuzz_path)
	}
	for argument in options.paths {
		load_argument(database, options, directory, argument) or_return
	}
	return true
}

// Remove the tests whose path starts with the excluded one.
@(private = "file")
exclude_tests :: proc "contextless" (database: ^Database, directory, excluded: cstring, verbose: bool) {
	prefix := util.rz_file_abspath_rel(directory, excluded)
	defer util.free(prefix)
	if verbose {
		libc.printf("Removing tests in dir: %s\n", prefix)
	}
	for i := 0; i < int(database.tests.v.len); {
		test := elements(^Test, &database.tests)[i]
		absolute: [^]u8
		if !util.rz_file_is_abspath(test.path) {
			absolute = util.rz_file_abspath_rel(directory, test.path)
		}
		defer util.free(absolute)
		path := cstring(absolute) if absolute != nil else test.path
		if !has_prefix(string(path), string(cstring(prefix))) {
			i += 1
			continue
		}
		if verbose {
			name := test_name(test)
			libc.printf("Removed test %s: %s\n", test.path, name)
			util.free(rawptr(name))
		}
		util.rz_pvector_remove_at(&database.tests, c.size_t(i))
		destroy_test(test)
	}
}

@(private = "file")
count_tests_of_files :: proc "contextless" (state: ^State) -> bool {
	state.files = util.ht_sp_new(.Duplicate, nil, util.free)
	if state.files == nil {
		return false
	}
	for test in elements(^Test, &state.database.tests) {
		progress := (^File_Progress)(util.ht_sp_find(state.files, test.path, nil))
		if progress == nil {
			progress = (^File_Progress)(util.calloc(1, size_of(File_Progress)))
			if progress == nil {
				return false
			}
			util.ht_sp_insert(state.files, test.path, progress)
		}
		progress.tests_left += 1
	}
	return true
}

// The caller holds the lock.
@(private = "file")
add_result :: proc "contextless" (state: ^State, result: Result) {
	state.results[state.completed] = result
	state.completed += 1
	if !state.log_mode {
		state.counts[result.verdict] += 1
		return
	}
	// The counts are added when all tests of the file are done.
	progress := (^File_Progress)(util.ht_sp_find(state.files, result.test.path, nil))
	if progress == nil {
		return
	}
	progress.counts[result.verdict] += 1
	progress.elapsed += result.elapsed
	progress.tests_left -= 1
	if progress.tests_left == 0 {
		push_text(&state.completed_files, result.test.path)
	}
}

@(private = "file")
work :: proc "c" (user: rawptr) -> rawptr {
	state := (^State)(user)
	util.rz_th_lock_enter(state.lock)
	defer util.rz_th_lock_leave(state.lock)
	tests := elements(^Test, &state.database.tests)
	for state.waiting > 0 {
		state.waiting -= 1
		test := tests[state.waiting]
		util.rz_th_lock_leave(state.lock)
		result := run_test(&state.config, test)
		util.rz_th_lock_enter(state.lock)
		add_result(state, result)
		util.rz_th_cond_signal(state.changed)
	}
	return nil
}

// Run all tests and print the results while they arrive.
@(private = "file")
run_all :: proc "contextless" (state: ^State, workers_count: int) {
	workers: util.Pointer_Vector
	util.rz_pvector_init(&workers, nil)
	defer util.rz_pvector_clear(&workers)

	util.rz_th_lock_enter(state.lock)
	for _ in 0 ..< workers_count {
		worker := util.rz_th_new(work, state)
		if worker == nil {
			libc.fprintf(libc.stderr, "Failed to start thread.\n")
			util.rz_th_lock_leave(state.lock)
			libc.exit(-1)
		}
		push(&workers, worker)
	}
	printed, printed_files := 0, 0
	is_first := true
	for {
		if state.log_mode {
			print_log(state, printed, printed_files)
		} else if is_first || state.completed != printed {
			print_state(state, printed)
		}
		is_first = false
		printed = state.completed
		printed_files = int(state.completed_files.v.len)
		if printed == len(state.results) {
			break
		}
		util.rz_th_cond_wait(state.changed, state.lock)
	}
	util.rz_th_lock_leave(state.lock)
	libc.printf("\n")
	for worker in elements(^util.Thread, &workers) {
		util.rz_th_wait(worker)
		util.rz_th_free(worker)
	}
}

@(private = "file")
print_duration :: proc "contextless" (seconds: u64) {
	libc.printf("Finished in")
	if seconds >= 60 {
		libc.printf(" %llu minutes and", seconds / 60)
	}
	libc.printf(" %llu seconds.\n", seconds % 60)
}

@(private = "file")
exit_status :: proc "contextless" (options: ^Options, counts: ^[Verdict]u64) -> c.int {
	if options.expected_ok < 0 && options.expected_failures < 0 {
		return 1 if counts[.Failed] > 0 else 0
	}
	is_unexpected :: proc "contextless" (expected: i64, count: u64) -> bool {
		return expected >= 0 && u64(expected) != count
	}
	if is_unexpected(options.expected_ok, counts[.Ok]) || is_unexpected(options.expected_failures, counts[.Failed]) {
		return 1
	}
	return 0
}

@(private = "file")
run :: proc "contextless" (options: ^Options) -> c.int {
	// Paths of the user are relative to it.
	directory := cstring(util.rz_sys_getdir())
	defer util.free(rawptr(directory))
	if options.test_directory == nil {
		if !enter_test_directory(options.paths[0] if len(options.paths) > 0 else nil) {
			libc.fprintf(
				libc.stderr,
				"Cannot find db/ directory related to the given tests. Assuming '-C .'.\n",
			)
			options.test_directory = directory
		}
	}
	if options.test_directory != nil && chdir(options.test_directory) == -1 {
		libc.fprintf(libc.stderr, "Cannot find %s directory.\n", options.test_directory)
		return -1
	}
	if options.fuzz_path != nil {
		assign(&options.fuzz_path, cstring(util.rz_file_abspath_rel(directory, options.fuzz_path)))
	}

	if !util.rz_subprocess_init() {
		libc.fprintf(libc.stderr, "Subprocess init failed\n")
		return -1
	}
	libc.atexit(util.rz_subprocess_fini)
	if !are_tools_available(options.bin_path) {
		return -1
	}
	util.rz_sys_setenv("TZ", "UTC")
	start := util.rz_time_now_mono()

	state := State {
		config = {
			bin_path = options.bin_path,
			json_test_file = options.json_test_file if options.json_test_file != nil else JSON_TEST_FILE_DEFAULT,
			timeout = max(u64) if options.timeout_seconds > max(u64) / 1000 else options.timeout_seconds * 1000,
		},
		verbose = options.verbose,
		no_diffing = options.no_diffing,
		log_mode = options.log_mode,
	}
	init_database(&state.database)
	defer destroy_database(&state.database)
	util.rz_pvector_init(&state.completed_files, nil)
	defer util.rz_pvector_clear(&state.completed_files)
	if options.output_file != nil {
		state.json = util.pj_new()
		util.pj_a(state.json)
	}
	defer util.pj_free(state.json)
	state.lock = util.rz_th_lock_new(false)
	defer util.rz_th_lock_free(state.lock)
	state.changed = util.rz_th_cond_new()
	defer util.rz_th_cond_free(state.changed)
	if state.lock == nil || state.changed == nil {
		return -1
	}

	if !load_all(&state.database, options, directory) {
		return -1
	}
	for excluded in elements(cstring, &options.excluded) {
		exclude_tests(&state.database, directory, excluded, options.verbose || options.log_mode)
	}
	count := int(state.database.tests.v.len)
	libc.printf("Loaded %u tests.\n", u32(count))
	if options.load_only {
		return 0
	}
	if count == 0 {
		libc.fprintf(libc.stderr, "No tests discovered\n")
	}

	defer util.ht_sp_free(state.files)
	if state.log_mode && !count_tests_of_files(&state) {
		return -1
	}
	results := ([^]Result)(util.calloc(c.size_t(max(count, 1)), size_of(Result)))
	if results == nil {
		return -1
	}
	defer util.free(results)
	state.results = results[:count]
	state.waiting = count
	defer for &result in state.results {
		destroy_result(&result)
	}

	run_all(&state, options.workers)
	print_duration((util.rz_time_now_mono() - start) / 1_000_000)
	if options.output_file != nil {
		util.pj_end(state.json)
		text := util.pj_drain(state.json)
		state.json = nil
		util.rz_file_dump(options.output_file, text, c.int(util.strlen(cstring(text))), false)
		util.free(text)
	}
	if options.interactive {
		interact(&state)
	}
	if options.accept {
		accept_all(&state)
	}
	return exit_status(options, &state.counts)
}

@(export, link_name = "main")
program_main :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	libc.fprintf(libc.stderr, "Running rz-test on %s\n", cstring(TEST_ARCH_OS))
	options: Options
	util.rz_pvector_init(&options.excluded, util.free)
	status, ok := parse_options(&options, argc, argv)
	if ok {
		status = run(&options)
	}
	util.free(rawptr(options.bin_path))
	util.free(rawptr(options.json_test_file))
	util.free(rawptr(options.output_file))
	util.free(rawptr(options.fuzz_path))
	util.rz_pvector_clear(&options.excluded)
	return status
}
