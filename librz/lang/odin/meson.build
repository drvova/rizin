rz_lang_odin_files = [
  'c.odin',
  'c_source.odin',
  'cpipe.odin',
  'lang.odin',
  'lib.odin',
  'pipe.odin',
]

rz_lang_odin = custom_target('rz_lang_odin',
  input: files(rz_lang_odin_files),
  output: 'rz_lang_odin.o',
  command: [
    odin_exe, 'build', meson.current_source_dir(),
    odin_args,
    odin_import_args,
    odin_config,
    '-out:@OUTPUT@',
  ],
  depends: rz_util_odin_bindings,
)

# The Odin code of other libraries imports this package as `rz:lang/odin`.
rz_lang_odin_bindings = custom_target('rz_lang_odin_bindings',
  input: files(rz_lang_odin_files),
  output: rz_lang_odin_files,
  command: [py3_exe, odin_bindings_py, '@OUTDIR@', '@INPUT@'],
)
