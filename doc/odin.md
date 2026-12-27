# Porting Rizin to Odin

Rizin is being ported from C to [Odin](https://odin-lang.org) one module at a
time. Ported modules keep their C ABI, so the public headers, the C callers,
the plugins and the bindings do not change, and Rizin works at every step.

## Building

The port is opt-in while it covers only part of the code base. It needs the
Odin compiler in `PATH` and is limited to native Linux builds for now.

```sh
meson setup build-odin -Duse_odin=true
ninja -C build-odin
meson test -C build-odin --suite unit
```

Without `use_odin`, the C versions are built and Odin is not needed.

The `linux-odin-gcc-tests` job in `.github/workflows/ci.yml` runs the unit and
regression tests with the port enabled. It builds Odin from a pinned commit,
currently `633dfb5` (dev-2026-12) with LLVM 18.

## Status

| Library | Odin package | Ported C files |
| --- | --- | --- |
| `rz_util` | [librz/util/odin](../librz/util/odin) | all except the files below, with `sdb` |
| `rz_arch` | [librz/arch/odin](../librz/arch/odin), [librz/arch/odin_gnu](../librz/arch/odin_gnu) | all except `il/analysis_il_long_double.c`, see below |
| `rz_bin` | [librz/bin/odin](../librz/bin/odin) | all; `libmspack`, `lz4`, `yxml` and `zstd` come from `subprojects` |
| `rz_config` | [librz/config/odin](../librz/config/odin) | all |
| `rz_cons` | [librz/cons/odin](../librz/cons/odin) | all |
| `rz_core` | [librz/core/odin](../librz/core/odin) | the files below the commands, see below |
| `rz_crypto` | [librz/crypto/odin](../librz/crypto/odin) | all; AES comes from nettle |
| `rz_debug` | [librz/debug/odin](../librz/debug/odin) | all except the files below |
| `rz_demangler` | [librz/demangler/odin](../librz/demangler/odin) | all |
| `rz_diff` | [librz/diff/odin](../librz/diff/odin) | all |
| `rz_egg` | [librz/egg/odin](../librz/egg/odin) | all |
| `rz_flag` | [librz/flag/odin](../librz/flag/odin) | all |
| `rz_hash` | [librz/hash/odin](../librz/hash/odin) | all; xxhash and BLAKE come from `subprojects` |
| `rz_il` | [librz/il/odin](../librz/il/odin) | all except `il_opcodes_long_double.c` |
| `rz_inquiry` | [librz/inquiry/odin](../librz/inquiry/odin) | all |
| `rz_io` | [librz/io/odin](../librz/io/odin) | all except the plugins for Windows: `io_w32.c`, `io_w32dbg.c`, `io_windbg.c` |
| `rz_lang` | [librz/lang/odin](../librz/lang/odin) | all |
| `rz_magic` | [librz/magic/odin](../librz/magic/odin) | all |
| `rz_main` | [librz/main/odin](../librz/main/odin) | all |
| `rz_mark` | [librz/mark/odin](../librz/mark/odin) | all |
| `rz_reg` | [librz/reg/odin](../librz/reg/odin) | all |
| `rz_search` | [librz/search/odin](../librz/search/odin) | all |
| `rz_sign` | [librz/sign/odin](../librz/sign/odin) | all |
| `rz_socket` | [librz/socket/odin](../librz/socket/odin) | all, but only used without OpenSSL |
| `rz_syscall` | [librz/syscall/odin](../librz/syscall/odin) | all |
| `rz_type` | [librz/type/odin](../librz/type/odin) | all; tree-sitter and the grammar come from `subprojects` |

The program `rz-test` is ported as well, in
[binrz/rz-test/odin](../binrz/rz-test/odin). The other programs in `binrz` only
call `rz_main`.

The analysis, binaries, files, projects, debugger, emulation, heaps and searches
of `rz_core` are ported. The commands in `cmd` with their descriptions in
`cmd_descs`, the printers `agraph.c`, `cprint.c` and `disasm.c`, `cautocmpl.c`,
`cconfig.c`, `rtr.c`, `rtr_http.c`, `rtr_shell.c` and the user interface in
`tui` have not been started.

About 88% of the lines in the C files of `librz` and `binrz` which a build for
Linux compiles are ported. The files `<library>_plugins.c` with the table of the
configured plugins belong to the Odin build. `il_opcodes_long_double.c` has the
only function of `rz_il` which takes a `long double`. These files of `rz_util`
stay in C:

* Tables, which both versions use: `asn1_oids.c`, `axml_resources.c`,
  `ebcdic_tables.c`, `unicode_blocks.c`, `unicode_tables.c`
* Values of the build configuration: `path_config.c`, `version.c`
* Functions which pass a `long double`, for which Odin has no type:
  `float/float_long_double.c`
* Alternatives to `big.c`: `big-gmp.c`, `big-ssl.c`
* Code for Windows: `w32-sys.c`
* Code for tools of the build machine: `num/native_shim.c`, `sdb/src/main.c`

`il/analysis_il_long_double.c` has the only function of `rz_arch` which takes a
`long double`. The architectures ARC, CRIS, Lanai and Z80 are under the GPL. They
have their own package in `odin_gnu`, which is only compiled with `-Duse_gpl=true`,
so that a build without it has no code of them.

These files of `rz_debug` stay in C:

* The native debugger for other CPUs than x86-64 and other systems than Linux,
  in `p/native`. Other CPUs use its C files together with the Odin version.
* The register profiles `p/native/reg/linux-x64.h` and `linux-x64-32.h`, which
  both versions use
* Code for Windows: `p/debug_windbg.c`

The files `format/pe/pemixed.c` and `p/bin_xtr_pemixed.c` of `rz_bin` are left out,
because their plugin is disabled.

The C version of a ported module stays until `use_odin` can become the default
on every supported platform. Until then, fix bugs in both versions.

## Generated code

Most of the C code of Hexagon is generated by
[rz-hexagon](https://github.com/rizinorg/rz-hexagon). Do not edit the Odin files
which name a script in their header. After new C files were generated, run

1. `sys/hexagon_il_fixes.py`, which corrects faults of the generated C lifter,
2. `sys/odin_hexagon.py`, which converts the tables of the disassembler,
3. `sys/odin_hexagon_il.py`, which converts the lifter.

The scripts stop with an error at code which they do not know. Port such a change by
hand and adapt the script.

## Rules for ported code

* **ABI:** export a function with `@(export)` and `proc "c"` under its C name.
  Use `core:c` types where the header uses `int` or `size_t`, and `i8` for a
  `char` passed by value, because C callers sign-extend it. The declaration in
  `librz/include/` remains the contract.
* **Inside the ABI:** convert pointers and lengths to slices at the boundary, so
  that bounds checks cover the rest of the code. Keep pointer arithmetic for
  functions whose contract does not provide a length.
* **Memory:** anything a C caller releases with `free()` must be allocated with
  the `malloc()` or `calloc()` declared in `abi.odin`, never with an Odin
  allocator.
* **Context:** exported procedures have no Odin `context`. Use `"contextless"`
  helpers, or set up a context explicitly if a `core` package needs one.
* **Globals:** only use constant initializers. The library has no Odin entry
  point, so code that initializes globals at startup never runs. A constant
  structure or array that contains the address of a variable, or an array of
  `cstring` that contains `nil`, is initialized at startup as well: the values
  are zero in the library, without a message.
* **Preconditions:** use `precondition()` in place of `rz_return_val_if_fail()`.
  It honours `checks_level`.
* **Zero values:** `cstring{}` and `T{}` with `T` being `cstring` are an empty
  string, not `nil`. Use `nil` or a variable without an initializer for `NULL`.
* **Variadic functions:** use `#c_vararg` for `...` and `Va_List_Argument` for a
  `va_list` parameter, whose type depends on the platform.
* **Foreign declarations:** never declare a function as foreign which another
  file of the package exports, not even with `link_name`. This compiles, but
  Odin may silently drop the definition, and the C version is called or the
  symbol is missing. When you port a module, delete the foreign declarations of
  its functions and compare the exports of the object with the C version.
* **Other libraries:** each library has its own package in `librz/<name>/odin`.
  Use the types and functions of `rz_util` through its bindings, with
  `import util "rz:util/odin"`. Never import the package by its path, because
  that compiles a second instance of its functions and state into the library.
  `sys/odin_bindings.py` generates the bindings from the ported code during the
  build. They have no internal variables, and no helpers which use them.
  A helper of `rz_util` that another library needs must not be private to its
  file.
* **Plugins and hidden symbols:** Odin exports a symbol or keeps it local, but
  cannot hide it. The linker hides an exported one if a C file of the library
  declares it with hidden visibility. `RZ_IPI` does that for functions, so the
  headers need it for every internal function which C calls and Odin defines.
  `<name>_plugins.c` does it for plugins, and has the configured list of them
  for the Odin version.
* **Architectures:** export the parts `rz_asm_plugin_x`, `rz_analysis_plugin_x`
  and `rz_parse_plugin_x_pseudo`, and put them together in
  `librz/arch/arch_plugins.c`. A plugin must not read more than the bytes it was
  given; `test/unit/test_arch_truncated.c` checks that. Build RzIL with
  `il_builder.odin`.
* **Exported variables:** write the type, `name: Type = value`, because the
  bindings need it.
* **Constant tables:** give a table which a loop visits its own variable with
  `@(rodata, private = "file")`. Odin exports a hidden copy of a constant array
  (`ggv$...`) for `for x in TABLE`, and of a constant slice (`csba$...`) in a
  global table.
* **Undefined behaviour in C:** do not reproduce it. Fix the C version and add a
  test that covers both.

## Porting a module

1. Pick a module whose dependencies are already ported or can be called through
   the C ABI. Work from the leaves up: `rz_util`, then the libraries that only
   depend on it.
2. Add unit tests for behaviour that is not covered yet, and run them against
   the C version first.
3. Add the Odin file, list it in the `meson.build` next to it, and move the C
   file to the list of ported sources in the library's `meson.build`.
4. Compare both versions on random and malformed input, not only on the unit
   tests. Investigate every difference.
5. Run the unit tests with `use_odin` on and off.

Generic containers such as `RzVector` and `RzList` are used by macros that
access their fields directly, and the hash tables have public structures. Port
them only with a layout that is identical to the C structure, checked with
`#assert(size_of(...))` and `offset_of`.

The order of iteration of a hash table is visible in the output of commands, so
the hash functions and the probe sequence must be identical as well.

Third-party code under `subprojects/` stays in C and is called through foreign
imports. Import Capstone as `rz:arch/odin/capstone`. `sys/odin_c_bindings.py`
generates this package from the headers which the build uses, because the layout
and the numbers depend on the version. `use_odin` needs the features of
`-Duse_capstone_version=next`, which is the default. `capstone.odin` in `rz_arch`
has what the plugins share. Zydis is `rz:arch/odin/zydis`, generated in the same
way.
