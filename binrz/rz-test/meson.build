
if get_option('enable_rz_test')
  rz_test_sources = ['rz-test.c', 'load.c', 'run.c']
  if use_odin
    subdir('odin')
    rz_test_sources = [rz_test_odin]
  endif

  executable('rz-test', rz_test_sources,
    include_directories: [platform_inc],
    dependencies: [
      rz_util_dep,
      rz_diff_dep,
      lrt,
    ],
    link_language: 'c',
    install: true,
    install_rpath: rpath_exe,
    implicit_include_directories: false,
  )
endif
