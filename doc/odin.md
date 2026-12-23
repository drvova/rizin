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
| `rz_util` | [librz/util/odin](../librz/util/odin) | `annotated_code.c`, `ascii_table.c`, `asn1.c`, `asn1_str.c`, `axml.c`, `base16.c`, `base32.c`, `base36.c`, `base64.c`, `base85.c`, `base91.c`, `bits.c`, `bitvector.c`, `buf*.c`, `debruijn.c`, `ebcdic.c`, `event.c`, `graph_algorithm.c`, `graph_drawable.c`, `graph_impl.c`, `hex.c`, `ht/ht_*.c`, `idpool.c`, `intervaltree.c`, `iterator.c`, `itv.c`, `json_indent.c`, `json_parser.c`, `lang_byte_array.c`, `list.c`, `luhn.c`, `math.c`, `mem.c`, `mutual_info.c`, `name.c`, `pj.c`, `pkcs7.c`, `pkcs8.c`, `protobuf.c`, `punycode.c`, `rbtree.c`, `serialize_spaces.c`, `set.c`, `skiplist.c`, `skyline.c`, `spaces.c`, `stack.c`, `str.c`, `str_constpool.c`, `str_search.c`, `str_trim.c`, `strbuf.c`, `strpool.c`, `structured_data*.c`, `tree.c`, `trie.c`, `uleb128.c`, `unicode.c`, `unum.c`, `utf16.c`, `utf32.c`, `utf8.c` (without the Windows-only functions), `vector.c`, `x509.c` |

This is about half of the C code in `rz_util`, and about 4% of the code in
`librz` and `binrz`. No other library has been started. Large tables stay in C
files which both versions use.

The C version of a ported module stays until `use_odin` can become the default
on every supported platform. Until then, fix bugs in both versions.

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
  point, so code that initializes globals at startup never runs.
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
* **Undefined behaviour in C:** do not reproduce it. Fix the C version and add a
  test that covers both.

## Porting a module

1. Pick a module whose dependencies are already ported or can be called through
   the C ABI. Work from the leaves up: `rz_util`, then the libraries that only
   depend on it.
2. Add unit tests for behaviour that is not covered yet, and run them against
   the C version first.
3. Add the Odin file, list it in the `rz_util_odin` target, and move the C file
   to `rz_util_ported_sources` in the library's `meson.build`.
4. Compare both versions on random and malformed input, not only on the unit
   tests. Investigate every difference.
5. Run the unit tests with `use_odin` on and off.

Generic containers such as `RzVector` and `RzList` are used by macros that
access their fields directly, and the hash tables have public structures. Port
them only with a layout that is identical to the C structure, checked with
`#assert(size_of(...))` and `offset_of`.

The order of iteration of a hash table is visible in the output of commands, so
the hash functions and the probe sequence must be identical as well.

Third-party code under `subprojects/`, such as Capstone, stays in C and is
called through foreign imports.
