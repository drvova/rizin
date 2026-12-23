rz_magic_odin_files = [
  'load.odin',
  'magic.odin',
  'match.odin',
  'number.odin',
  'types.odin',
]

rz_magic_odin = custom_target('rz_magic_odin',
  input: files(rz_magic_odin_files),
  output: 'rz_magic_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)

# The Odin code of other libraries imports this package as `rz:magic/odin`.
rz_magic_odin_bindings = custom_target('rz_magic_odin_bindings',
  input: files(rz_magic_odin_files),
  output: rz_magic_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
