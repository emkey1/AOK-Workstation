# The host platform layer, last in libish (see `src` in the top-level
# meson.build): the common POSIX part, then the host's own file.
platform_src = files(
    'standalone.c',

    'posix.c',
    host_machine.system() + '.c',
)
