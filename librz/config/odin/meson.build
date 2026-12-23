rz_config_odin = custom_target('rz_config_odin',
  input: files(
    'abi.odin',
    'config.odin',
    'hold.odin',
    'node.odin',
    'serialize_config.odin',
    'variable.odin',
  ),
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
