rz_mark_odin_files = [
  'mark.odin',
  'serialize_mark.odin',
]

rz_mark_odin = custom_target('rz_mark_odin',
  input: files(rz_mark_odin_files),
  output: 'rz_mark_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)

# The Odin code of other libraries imports this package as `rz:mark/odin`.
rz_mark_odin_bindings = custom_target('rz_mark_odin_bindings',
  input: files(rz_mark_odin_files),
  output: rz_mark_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
