rz_crypto_odin_files = [
  'abi.odin',
  'aes.odin',
  'blowfish.odin',
  'blowfish_tables.odin',
  'cipher.odin',
  'codecs.odin',
  'cps2.odin',
  'cps2_tables.odin',
  'crypto.odin',
  'des.odin',
  'padding.odin',
  'rc2.odin',
  'rc4.odin',
  'rc6.odin',
  'rot.odin',
  'rotate.odin',
  'serpent.odin',
  'sm4.odin',
  'xor.odin',
]

rz_crypto_odin = custom_target('rz_crypto_odin',
  input: files(rz_crypto_odin_files),
  output: 'rz_crypto_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)

# The Odin code of other libraries imports this package as `rz:crypto/odin`.
rz_crypto_odin_bindings = custom_target('rz_crypto_odin_bindings',
  input: files(rz_crypto_odin_files),
  output: rz_crypto_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
