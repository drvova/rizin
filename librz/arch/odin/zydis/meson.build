# The declarations of Zydis for the Odin code, imported as `rz:arch/odin/zydis`.
# They are generated, because they depend on its version.
if zydis_dep.type_name() == 'internal'
  zydis_odin_args = ['--header', 'Zydis.h', '--']
  zydis_odin_cflags = [
    '-DZYDIS_STATIC_BUILD',
    '-I' + meson.project_source_root() / 'subprojects' / 'zydis' / 'amalgamated-dist',
  ]
else
  zydis_odin_args = ['--header', 'Zydis/Zydis.h', '--']
  zydis_odin_cflags = []
  if zydis_dep.type_name() in ['pkgconfig', 'cmake']
    zydis_odin_cflags += '-I' + zydis_dep.get_variable(pkgconfig: 'includedir', cmake: 'Zydis_INCLUDE_DIR', default_value: '/usr/include')
  endif
endif

zydis_odin_bindings = custom_target('zydis_odin_bindings',
  output: 'zydis.odin',
  depfile: 'zydis.odin.d',
  command: [
    py3_exe, files('../../../../sys/odin_c_bindings.py'),
    '--package', 'zydis',
    '--prefix', '/Zy',
    '--depfile', '@DEPFILE@',
    '@OUTPUT@',
    zydis_odin_args,
    cc.cmd_array(),
    zydis_odin_cflags,
  ],
)
