rz_config_odin_files = [
  'abi.odin',
  'config.odin',
  'hold.odin',
  'node.odin',
  'serialize_config.odin',
  'variable.odin',
]

rz_config_odin = custom_target('rz_config_odin',
  input: files(rz_config_odin_files),
  output: 'rz_config_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)

# The Odin code of other libraries imports this package as `rz:config/odin`.
rz_config_odin_bindings = custom_target('rz_config_odin_bindings',
  input: files(rz_config_odin_files),
  output: rz_config_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
