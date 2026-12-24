rz_search_odin_files = [
  'abi.odin',
  'bytes_search.odin',
  'collection.odin',
  'cryptographic_aes.odin',
  'cryptographic_asn1.odin',
  'cryptographic_constants.odin',
  'cryptographic_constants_data.odin',
  'cryptographic_search.odin',
  'cryptographic_sm4.odin',
  'entropy_search.odin',
  'find.odin',
  'hash_search.odin',
  'hit.odin',
  'keyword.odin',
  'magic_search.odin',
  'options.odin',
  'pattern.odin',
  'regexp.odin',
  'search.odin',
  'string_search.odin',
  'threaded_search.odin',
  'value_search.odin',
]

rz_search_odin = custom_target('rz_search_odin',
  input: files(rz_search_odin_files),
  output: 'rz_search_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: [
    rz_crypto_odin_bindings,
    rz_hash_odin_bindings,
    rz_magic_odin_bindings,
    rz_util_odin_bindings,
  ],
)

# The Odin code of other libraries imports this package as `rz:search/odin`.
rz_search_odin_bindings = custom_target('rz_search_odin_bindings',
  input: files(rz_search_odin_files),
  output: rz_search_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
