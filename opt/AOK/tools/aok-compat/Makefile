CC = gcc
CFLAGS ?= -O2 -std=gnu11 -Wall -Wextra -Werror

all: lib/libaokcompat.so lib/aok-overlayfs

lib/libaokcompat.so: lib/compat_shim.c lib/overlay_opts.c lib/overlay_opts.h
	$(CC) $(CFLAGS) -fPIC -shared -o $@ lib/compat_shim.c lib/overlay_opts.c -ldl

lib/aok-overlayfs: lib/aok-overlayfs.c lib/overlay_opts.c lib/overlay_opts.h
	$(CC) $(CFLAGS) -o $@ lib/aok-overlayfs.c lib/overlay_opts.c

test: all
	$(CC) $(CFLAGS) -o /tmp/test_overlay_opts tests/test_overlay_opts.c lib/overlay_opts.c
	/tmp/test_overlay_opts
	sh tests/test_install.sh

clean:
	rm -f lib/libaokcompat.so lib/aok-overlayfs /tmp/test_overlay_opts

.PHONY: all test clean
