rz_inquiry_odin_files = [
  'abi.odin',
  'block.odin',
  'driver.odin',
  'evaluate.odin',
  'il_cache.odin',
  'interpreter.odin',
  'result.odin',
  'state.odin',
  'types.odin',
  'value_domain_constant.odin',
]

rz_inquiry_odin = custom_target('rz_inquiry_odin',
  input: files(rz_inquiry_odin_files),
  output: 'rz_inquiry_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: [
    rz_il_odin_bindings,
    rz_io_odin_bindings,
    rz_reg_odin_bindings,
    rz_socket_odin_bindings,
    rz_util_odin_bindings,
  ],
)

# The Odin code of other libraries imports this package as `rz:inquiry/odin`.
rz_inquiry_odin_bindings = custom_target('rz_inquiry_odin_bindings',
  input: files(rz_inquiry_odin_files),
  output: rz_inquiry_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
