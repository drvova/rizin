rz_sign_odin_files = [
  'abi.odin',
  'create.odin',
  'flirt.odin',
  'flirt_apply.odin',
  'flirt_sig.odin',
  'flirt_sig_read.odin',
  'flirt_sig_write.odin',
  'pat.odin',
  'sigdb.odin',
]

rz_sign_odin = custom_target('rz_sign_odin',
  input: files(rz_sign_odin_files),
  output: 'rz_sign_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: [
    rz_flag_odin_bindings,
    rz_util_odin_bindings,
  ],
)

# The Odin code of other libraries imports this package as `rz:sign/odin`.
rz_sign_odin_bindings = custom_target('rz_sign_odin_bindings',
  input: files(rz_sign_odin_files),
  output: rz_sign_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
