rz_reg_odin_files = [
  'abi.odin',
  'arena.odin',
  'condition.odin',
  'gdb_profile.odin',
  'profile.odin',
  'reg.odin',
  'value.odin',
]

rz_reg_odin = custom_target('rz_reg_odin',
  input: files(rz_reg_odin_files),
  output: 'rz_reg_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)

# The Odin code of other libraries imports this package as `rz:reg/odin`.
rz_reg_odin_bindings = custom_target('rz_reg_odin_bindings',
  input: files(rz_reg_odin_files),
  output: rz_reg_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
