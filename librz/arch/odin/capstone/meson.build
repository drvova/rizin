# The declarations of Capstone for the Odin code, imported as
# `rz:arch/odin/capstone`. They are generated, because they depend on its version.
if not cc.compiles('''
#include <capstone/capstone.h>
int main(void) {
	m68k_op_mem mem = { 0 };
	return mem.pc_offset + M68K_OP_FP_PACKED + HPPA_INS_MFDIAG + CS_MODE_M680X_RS08;
}
''',
  dependencies: capstone_headers,
  include_directories: capstone_check_includes,
  name: 'Capstone is new enough for `use_odin`'
)
  error('`use_odin` needs a newer Capstone, use the default `-Duse_capstone_version=next`.')
endif

if use_system_capstone
  capstone_include_path = capstone_dep.get_variable(pkgconfig: 'includedir', cmake: 'capstone_INCLUDE_DIR')
else
  capstone_include_path = meson.project_source_root() / 'subprojects' / 'capstone-next' / 'include'
endif

capstone_odin_bindings = custom_target('capstone_odin_bindings',
  output: 'capstone.odin',
  depfile: 'capstone.odin.d',
  command: [
    py3_exe, files('../../../../sys/odin_c_bindings.py'),
    '--package', 'capstone',
    '--header', 'capstone/capstone.h',
    '--prefix', '/capstone/',
    '--depfile', '@DEPFILE@',
    '@OUTPUT@',
    '--',
    cc.cmd_array(),
    '-I' + capstone_include_path,
  ],
)
