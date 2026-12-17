#!/bin/sh
set -eu

src_dir=${ISH_AOK_TEST_SRC:-/AOK/tests}
work_dir=${ISH_AOK_REGRESS_DIR:-}
run_after=0
install_deps=0
run_args=
only_tests=

if [ -z "$work_dir" ]; then
    if [ -n "${TMPDIR:-}" ]; then
        work_dir=$TMPDIR/ish-aok-regressions
    elif [ -d /tmp ] && [ -w /tmp ]; then
        work_dir=/tmp/ish-aok-regressions
    else
        work_dir=./ish-aok-regressions
    fi
fi

usage() {
    cat <<EOF
Usage: $0 [--install-deps] [--run] [--src DIR] [--work DIR] [--only NAME[,NAME...]] [-v]

Stage, build, and optionally run the focused AOK-Workstation guest regression suite.

Options:
  --install-deps  Install a minimal C toolchain if 'cc' is missing.
  --run           Run the compiled regression binaries after building them.
  -v, --verbose   Pass verbose output through to the regression binaries.
  --only LIST     Build only the comma-separated test names in LIST.
  --src DIR       Source directory containing the regression test sources.
                  Default: /AOK/tests
  --work DIR      Output directory for binaries and the generated runner.
                  Default: /tmp/ish-aok-regressions
  -h, --help      Show this help text.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --install-deps)
            install_deps=1
            ;;
        --run)
            run_after=1
            ;;
        --only)
            shift
            only_tests=$1
            ;;
        -v|--verbose)
            run_args="$run_args --verbose"
            ;;
        --src)
            shift
            src_dir=$1
            ;;
        --work)
            shift
            work_dir=$1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

install_toolchain() {
    if command -v apk >/dev/null 2>&1; then
        apk add --no-cache build-base
        return
    fi
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential
        return
    fi
    echo "unsupported package manager; install a working C toolchain manually" >&2
    exit 1
}

if ! command -v cc >/dev/null 2>&1; then
    if [ "$install_deps" -eq 1 ]; then
        install_toolchain
    else
        echo "'cc' not found; rerun with --install-deps or install a C toolchain first" >&2
        exit 1
    fi
fi

# The guest's family, as the manifest's run=ARCHES names it. Anything unknown
# gets only the tests marked plain `run`.
guest_arch=$(uname -m 2>/dev/null || echo unknown)
is_x86_guest=0
case "$guest_arch" in
    x86_64|amd64) guest_family=amd64; is_x86_guest=1 ;;
    i?86) guest_family=i386; is_x86_guest=1 ;;
    aarch64|arm64) guest_family=arm64 ;;
    riscv64) guest_family=riscv64 ;;
    ppc64le|ppc64) guest_family=ppc64 ;;
    *) guest_family=other ;;
esac

# The list of tests is fs/aok-tests.manifest, served beside this script. The
# fallback is the source tree's copy, for --src tests/manual in a checkout.
manifest=$src_dir/aok-tests.manifest
if [ ! -r "$manifest" ] && [ -r "$src_dir/../../fs/aok-tests.manifest" ]; then
    manifest=$src_dir/../../fs/aok-tests.manifest
fi
if [ ! -r "$manifest" ]; then
    echo "missing the list of tests: $src_dir/aok-tests.manifest" >&2
    exit 1
fi

runs_here() {
    # $1 is run='s comma-separated list of guests.
    _ifs=$IFS
    IFS=,
    set -- $1
    IFS=$_ifs
    for _a in "$@"; do
        case "$_a" in
            "$guest_family") return 0 ;;
            x86) [ "$is_x86_guest" -eq 0 ] || return 0 ;;
        esac
    done
    return 1
}

# Every file the manifest names must be here, or the run would stop at its
# first compile with no test run; say which one instead. all_tests is the run
# order, test_paths maps a name to its source, and needs_root_tests is checked
# with *" $name "* so it carries a space at each end.
all_tests=
test_paths=" "
needs_root_tests=" "
while read -r file words; do
    case "$file" in
        ''|\#*) continue ;;
    esac
    if [ ! -r "$src_dir/$file" ]; then
        echo "missing required test source: $src_dir/$file" >&2
        exit 1
    fi
    run=
    root=0
    for word in $words; do
        case "$word" in
            run) run=all ;;
            run=*) run=${word#run=} ;;
            root) root=1 ;;
        esac
    done
    [ -n "$run" ] || continue
    if [ "$run" != all ] && ! runs_here "$run"; then
        continue
    fi
    name=${file##*/}
    name=${name%.c}
    all_tests="$all_tests $name"
    test_paths="$test_paths$name=$file "
    if [ "$root" -eq 1 ]; then
        needs_root_tests="$needs_root_tests$name "
    fi
done <"$manifest"

if ! mkdir -p "$work_dir/bin"; then
    echo "failed to create work directory: $work_dir" >&2
    exit 1
fi

# The imm/reg encoding workaround probes an x86 mnemonic; on any other
# guest arch the probe fails for the wrong reason and would route builds
# through the (x86-specific) awk rewriter. x86 only.
gas_imm_reg_workaround=0
gas_probe=$work_dir/gas-imm-reg-probe.s
cat >"$gas_probe" <<'EOF'
.text
gas_imm_reg_probe:
    andl $1, %eax
    ret
EOF
if [ "$is_x86_guest" -eq 1 ] && ! as -o "$work_dir/gas-imm-reg-probe.o" "$gas_probe" >/dev/null 2>&1; then
    gas_imm_reg_workaround=1
fi

write_gas_imm_reg_rewriter() {
    cat >"$work_dir/rewrite-gas-imm-reg.awk" <<'EOF'
function reg_number(reg, base) {
    sub(/^%/, "", reg)
    if (reg ~ /^r(1[0-5]|[8-9])[bwd]?$/) {
        sub(/^r/, "", reg)
        sub(/[bwd]$/, "", reg)
        return reg + 0
    }
    if (reg ~ /^r(1[0-5]|[8-9])$/) {
        sub(/^r/, "", reg)
        return reg + 0
    }
    if (reg == "al" || reg == "ax" || reg == "eax" || reg == "rax") return 0
    if (reg == "cl" || reg == "cx" || reg == "ecx" || reg == "rcx") return 1
    if (reg == "dl" || reg == "dx" || reg == "edx" || reg == "rdx") return 2
    if (reg == "bl" || reg == "bx" || reg == "ebx" || reg == "rbx") return 3
    if (reg == "ah" || reg == "sp" || reg == "esp" || reg == "rsp" || reg == "spl") return 4
    if (reg == "ch" || reg == "bp" || reg == "ebp" || reg == "rbp" || reg == "bpl") return 5
    if (reg == "dh" || reg == "si" || reg == "esi" || reg == "rsi" || reg == "sil") return 6
    if (reg == "bh" || reg == "di" || reg == "edi" || reg == "rdi" || reg == "dil") return 7
    return -1
}

function reg_needs_rex8(reg) {
    sub(/^%/, "", reg)
    return reg ~ /^(spl|bpl|sil|dil|r(1[0-5]|[8-9])b)$/
}

function byte_value(value) {
    value %= 256
    if (value < 0)
        value += 256
    return value
}

function emit_byte(value,    byte) {
    byte = byte_value(value)
    printf "%s0x%02x", sep, byte
    sep = ", "
}

function emit_imm(value, size,    limit, i) {
    limit = 1
    for (i = 0; i < size * 8; i++)
        limit *= 2
    if (value < 0)
        value += limit
    for (i = 0; i < size; i++) {
        emit_byte(value)
        value = int(value / 256)
    }
}

function group_for_op(op) {
    sub(/[bwlq]$/, "", op)
    if (op == "add") return 0
    if (op == "or") return 1
    if (op == "adc") return 2
    if (op == "sbb") return 3
    if (op == "and") return 4
    if (op == "sub") return 5
    if (op == "xor") return 6
    if (op == "cmp") return 7
    return -1
}

function rewrite_imm_reg(line,    tmp, parts, op, imm, reg, suffix, size, group, regnum, rex, opcode, imm_size, modrm) {
    tmp = line
    sub(/^[ \t]+/, "", tmp)
    split(tmp, parts, /[ \t,]+/)
    op = parts[1]
    imm = parts[2]
    reg = parts[3]
    if (op !~ /^(add|or|adc|sbb|and|sub|xor|cmp)[bwlq]$/ || imm !~ /^\$/ || reg !~ /^%/)
        return 0
    suffix = substr(op, length(op), 1)
    size = suffix == "b" ? 8 : (suffix == "w" ? 16 : (suffix == "l" ? 32 : 64))
    sub(/^\$/, "", imm)
    imm += 0
    group = group_for_op(op)
    regnum = reg_number(reg)
    if (group < 0 || regnum < 0)
        return 0

    rex = 0
    if (size == 64)
        rex += 8
    if (regnum >= 8)
        rex += 1
    if (size == 8 && reg_needs_rex8(reg))
        rex += 0

    if (size == 8) {
        opcode = 0x80
        imm_size = 1
    } else if (imm >= -128 && imm <= 127) {
        opcode = 0x83
        imm_size = 1
    } else {
        opcode = 0x81
        imm_size = size == 16 ? 2 : 4
    }
    modrm = 0xc0 + group * 8 + (regnum % 8)

    printf "\t.byte "
    sep = ""
    if (size == 16)
        emit_byte(0x66)
    if (rex != 0 || (size == 8 && reg_needs_rex8(reg)))
        emit_byte(0x40 + rex)
    emit_byte(opcode)
    emit_byte(modrm)
    emit_imm(imm, imm_size)
    printf "\n"
    return 1
}

function rewrite_mov_imm_reg(line,    tmp, parts, op, imm, reg, regnum, rex) {
    tmp = line
    sub(/^[ \t]+/, "", tmp)
    split(tmp, parts, /[ \t,]+/)
    op = parts[1]
    imm = parts[2]
    reg = parts[3]
    if (op != "movl" || imm !~ /^\$/ || reg !~ /^%/)
        return 0
    sub(/^\$/, "", imm)
    imm += 0
    regnum = reg_number(reg)
    if (regnum < 0)
        return 0

    rex = regnum >= 8 ? 1 : 0
    printf "\t.byte "
    sep = ""
    if (rex != 0)
        emit_byte(0x40 + rex)
    emit_byte(0xb8 + (regnum % 8))
    emit_imm(imm, 4)
    printf "\n"
    return 1
}

function rewrite_push_imm(line,    tmp, parts, op, imm) {
    tmp = line
    sub(/^[ \t]+/, "", tmp)
    split(tmp, parts, /[ \t,]+/)
    op = parts[1]
    imm = parts[2]
    if (op != "pushq" || imm !~ /^\$/)
        return 0
    sub(/^\$/, "", imm)
    imm += 0

    printf "\t.byte "
    sep = ""
    if (imm >= -128 && imm <= 127) {
        emit_byte(0x6a)
        emit_imm(imm, 1)
    } else {
        emit_byte(0x68)
        emit_imm(imm, 4)
    }
    printf "\n"
    return 1
}

{
    if (!rewrite_imm_reg($0) && !rewrite_mov_imm_reg($0) && !rewrite_push_imm($0))
        print
}
EOF
}

if [ "$gas_imm_reg_workaround" -eq 1 ]; then
    write_gas_imm_reg_rewriter
fi

src_for() {
    # A run test's source is the path its manifest line gives.
    case "$test_paths" in
        *" $1="*)
            _path=${test_paths#*" $1="}
            echo "$src_dir/${_path%% *}"
            return
            ;;
    esac
    # Anything else (the vfork_exec_stale_jit peer) is looked for at the top
    # level, then in each arch subdirectory.
    for candidate in "$src_dir/$1.c" "$src_dir/x86/$1.c" "$src_dir/arm64/$1.c" "$src_dir/riscv64/$1.c"; do
        if [ -f "$candidate" ]; then
            echo "$candidate"
            return
        fi
    done
    echo "$src_dir/$1.c"
}

# ---- compiled-test cache -----------------------------------------------------
#
# Compiling ~190 tests under emulation is most of a gate run -- 30-40 minutes a
# leg on the Mac, and considerably worse on a device, repeated for every one of
# the five architectures and again for every release. Almost none of it is new
# work: between two releases the great majority of test sources are byte-for-byte
# identical and so is the compiler.
#
# So key each binary on what can actually change its contents -- the source, the
# shared headers, the compiler identity, and the machine -- and reuse it when the
# key matches. A test that was edited, a rebuilt app whose embedded sources
# changed, a different arch or a different toolchain all miss the cache and
# recompile, which is the only correctness property that matters here.
#
# Default location is /AOK/fakefs, which is writable, survives app updates and
# root switches, and keeps the exec bit (unlike /AOK/persist, which is
# host-backed and flattens Linux metadata -- a cached binary there would come
# back non-executable). Where that is not writable -- the CLI harness serves
# /AOK/fakefs read-only -- fall back to a directory beside the work dir, which
# still helps across repeated local runs. ISH_AOK_REGRESS_CACHE overrides it,
# and ISH_AOK_REGRESS_NOCACHE=1 turns the whole thing off.
cache_dir=
# A second cache directory that we may only be able to READ. The shared cache
# under /AOK/fakefs is created by whichever run gets there first, and a root run
# leaves it 0755 root-owned -- after which an unprivileged run (every device run
# over ssh, since sshd logs you in as a user) could not write a probe file into
# it, disqualified the whole directory, and fell back to one beside the work
# dir. That fallback lives under /tmp, which the app clears on restart, so the
# effect on a device was: 229 perfectly good cached binaries sitting right there
# unusable, every test recompiled from scratch, and the new cache written
# somewhere that would not survive the next launch. Reading a hit needs no write
# permission at all, so the unwritable directory stays on as a read source.
cache_ro_dir=
cache_key_base=

cache_init() {
    [ "${ISH_AOK_REGRESS_NOCACHE:-0}" = "1" ] && return
    command -v sha256sum >/dev/null 2>&1 || return   # no hash, no cache
    if [ -n "${ISH_AOK_REGRESS_CACHE:-}" ]; then
        cache_dir=$ISH_AOK_REGRESS_CACHE
    elif [ -d /AOK/fakefs ] && (: >/AOK/fakefs/.regress-cache-probe) 2>/dev/null; then
        rm -f /AOK/fakefs/.regress-cache-probe
        cache_dir=/AOK/fakefs/regress-cache
    else
        cache_dir=$work_dir/../ish-aok-regress-cache
    fi
    if ! mkdir -p "$cache_dir" 2>/dev/null; then
        cache_dir=
        return
    fi
    # Probe the CACHE DIRECTORY, not its parent. /AOK/fakefs is 1777 while
    # regress-cache inside it is whatever the run that created it left behind
    # -- root-owned 0755 after any root run -- so the parent probe above says
    # "writable" and every store then fails for an unprivileged run. Falling
    # back costs a rebuild; not falling back meant an unwritable cache, and
    # before the unlink fix it meant the whole suite dying at the first miss.
    if ! (: >"$cache_dir/.probe") 2>/dev/null; then
        # Try to make it shared before giving up on writing to it: 1777, so any
        # uid can add an entry and the sticky bit still stops one run deleting
        # another's. This succeeds for the owner (and for root), which means the
        # next unprivileged run finds it usable rather than repeating this.
        # `|| true` is load-bearing: this chmod fails for anyone who does not
        # own the directory, it is the last command in this if-block, so the
        # block's status becomes 1 and `set -e` kills the run -- before a single
        # line of output. Which is every unprivileged run, i.e. every device
        # run, i.e. exactly the case this whole branch exists to serve.
        chmod 1777 "$cache_dir" 2>/dev/null || true
    fi
    if ! (: >"$cache_dir/.probe") 2>/dev/null; then
        # Still not ours to write. Keep it as a READ source -- serving a hit is
        # a copy out of it and needs no write permission -- and put new entries
        # beside the work dir.
        cache_ro_dir=$cache_dir
        cache_dir=$work_dir/../ish-aok-regress-cache
        if ! mkdir -p "$cache_dir" 2>/dev/null ||
                ! (: >"$cache_dir/.probe") 2>/dev/null; then
            cache_dir=
        fi
    fi
    if [ -z "$cache_dir" ] && [ -z "$cache_ro_dir" ]; then
        return
    fi
    if [ -n "$cache_dir" ]; then
        rm -f "$cache_dir/.probe" 2>/dev/null || true
    fi
    # A cache that MOVED still counts. 555's device runs inside mount-root.sh
    # chroots kept each root's cache beside the work dir, and 556's found
    # /AOK/fakefs writable and looked only there. So the i386 leg rebuilt all
    # 289 tests (two hours on the device) while 268 of them sat in the root's
    # /tmp. When nothing else is the read source, read the old place too;
    # cache_try copies a hit from it into the new one, so the move heals.
    _legacy_cache=$work_dir/../ish-aok-regress-cache
    if [ -z "$cache_ro_dir" ] && [ "$_legacy_cache" != "$cache_dir" ] &&
            [ -d "$_legacy_cache" ]; then
        cache_ro_dir=$_legacy_cache
    fi
    # Everything shared by every test: the headers they all include, the
    # compiler, and the machine. Folded in once so the per-test key is one hash.
    cache_key_base=$(
        {
            cc --version 2>&1 | head -1
            uname -m
            cat "$src_dir"/test_common.h "$src_dir"/x86/atomic_common.h 2>/dev/null
        } | sha256sum | cut -c1-32
    )
    echo "test cache: ${cache_dir:-<read-only>} (key $cache_key_base)"
    # `if`, not `[ ... ] && echo`. This file runs under `set -eu`, and a
    # `test && cmd` whose test is false yields 1 -- as the last statement of a
    # function that makes cache_init RETURN 1, and the whole run dies right
    # after printing the cache line, with no test built and no error. Which is
    # exactly what it did on all five roots.
    if [ -n "$cache_ro_dir" ]; then
        echo "test cache: reading hits from $cache_ro_dir (not writable by uid $(id -u))"
    fi
}

# Files outside the test's own source that a test #includes and so must key
# its binary: without them, an edit to the included file is served the
# binary built from the old one -- which is how pixman_shim.c, compiling the
# guest's copy of the accelerator shim into itself, first came out stale.
extra_key_files_for() {
    case "$1" in
        pixman_shim)
            _pix="$src_dir/../tools/pixman"
            echo "$_pix/ish_pixman_shim.c $_pix/pixman.h $_pix/pixman-version.h"
            ;;
        simd_three_same)
            echo "$src_dir/arm64/simd_three_same.golden"
            ;;
        alu_ospec)
            echo "$src_dir/arm64/alu_ospec.golden"
            ;;
        ldst_lspec)
            echo "$src_dir/arm64/ldst_lspec.golden"
            ;;
    esac
}

# Echo the cache path for a test, or nothing when caching is off.
cache_path_for() {
    # return 0, not a bare return: the caller runs this as `cached=$(...)`,
    # and under set -e an assignment takes the substitution's status. A bare
    # return passed on the failed test's 1 and ended the whole run, silently,
    # right after "+ build <first test>" -- which is every unprivileged run
    # after a root one, since the cache a root run creates is not theirs to
    # write.
    [ -n "$cache_dir" ] || [ -n "$cache_ro_dir" ] || return 0
    _h=$(cat "$2" $(extra_key_files_for "$1") 2>/dev/null | sha256sum | cut -c1-32)
    # The WRITE path. cache_try also looks the same basename up in
    # $cache_ro_dir, and cache_store is a no-op when there is nowhere to write.
    echo "${cache_dir:-$cache_ro_dir}/$1.$cache_key_base.$_h"
}

# Serve $1 from the cache entry at $2 if there is one. Returns 0 on a hit (the
# binary is in place and nothing needs compiling), 1 on a miss. Split out of
# build_one so the vfork_exec_stale_jit_peer sweep below, which cannot use
# build_one, still gets the cache.
cache_try() {
    _name=$1
    [ -n "$2" ] || return 1
    _entry=$2
    # A hit in the shared cache we may not be able to write to still counts:
    # serving it is a copy OUT, which needs no write permission.
    if [ ! -x "$_entry" ] && [ -n "$cache_ro_dir" ]; then
        _entry=$cache_ro_dir/${2##*/}
    fi
    [ -x "$_entry" ] || return 1
    cp "$_entry" "$work_dir/bin/$_name" 2>/dev/null || return 1
    chmod +x "$work_dir/bin/$_name" 2>/dev/null
    # A hit from the read-only source goes into the writable cache as well,
    # so the next run finds it there. cache_store never fails the run.
    if [ "$_entry" != "$2" ]; then
        cache_store "$2" "$_entry"
    fi
    echo "  (cached)"
    return 0
}

build_one() {
    name=$1
    echo "+ build $name"
    src_file=$(src_for "$name")

    cached=$(cache_path_for "$name" "$src_file")
    cache_try "$name" "$cached" && return
    # avx32_smoke is freestanding on purpose: it makes raw int $0x80 syscalls so
    # it can run on an i386 root with no libc, and defines its own _start, which
    # collides with the crt startup object under the ordinary link. It needs
    # -mavx2 to emit VEX at all, and none of the libc flags apply.
    if [ "$name" = avx32_smoke ]; then
        cc -O1 -mavx2 -nostdlib -static -o "$work_dir/bin/$name" "$src_file" || return
        cache_store "$cached" "$work_dir/bin/$name"
        return
    fi
    # The generated AVX-512 tests are thousands of tiny asm functions: gcc's
    # -O2 takes ~10x as long as -O1 on them (68s against 6s natively for
    # avx512_float; an hour in the guest). -O1 is what their answers were made
    # with anyway.
    opt=-O2
    case $name in
        *_avx512_*) opt=-O1 ;;
    esac
    if [ "$gas_imm_reg_workaround" -eq 0 ]; then
        cc $opt -pthread -I"$src_dir" -o "$work_dir/bin/$name" "$src_file" -lm -ldl || return
        cache_store "$cached" "$work_dir/bin/$name"
        return
    fi

    asm=$work_dir/$name.s
    fixed_asm=$work_dir/$name.gas-workaround.s
    cc $opt -pthread -I"$src_dir" -S -o "$asm" "$src_file"
    awk -f "$work_dir/rewrite-gas-imm-reg.awk" "$asm" >"$fixed_asm"
    cc -pthread -o "$work_dir/bin/$name" "$fixed_asm" -lm -ldl || return
    cache_store "$cached" "$work_dir/bin/$name"
}

# Publish a freshly built binary into the cache. Written to a temporary name in
# the same directory and renamed, so a concurrent run (two architectures at
# once is routine) never sees a half-copied binary and treats it as a hit.
cache_store() {
    [ -n "$1" ] || return 0
    [ -n "$cache_dir" ] || return 0   # read-only cache: nothing to publish into
    _tmp=$1.tmp.$$
    if cp "$2" "$_tmp" 2>/dev/null; then
        chmod +x "$_tmp" 2>/dev/null
        mv -f "$_tmp" "$1" 2>/dev/null || rm -f "$_tmp"
    else
        rm -f "$_tmp" 2>/dev/null
    fi
    return 0
}

test_selected() {
    name=$1
    if [ -z "$only_tests" ]; then
        return 0
    fi
    case ",$only_tests," in
        *,"$name",*) return 0 ;;
        *) return 1 ;;
    esac
}

cache_init

selected_tests=
for test in $all_tests; do
    if test_selected "$test"; then
        build_one "$test"
        selected_tests="$selected_tests $test"
        # vfork_exec_stale_jit needs second images to exec into, and they only
        # serve their purpose if one of them lands on the SAME addresses it
        # does -- iSH places an image by its total mapped page span, so that is
        # a size match, and a single peer would be a coin flip re-tossed by any
        # edit to the test (measured: exactly one of pad 0..8 collides). So
        # build a sweep of padded sizes; the test execs each in turn. Built
        # here rather than listed as tests because they are not tests -- each
        # just returns 7 -- and must not appear in the run list.
        if [ "$test" = vfork_exec_stale_jit ]; then
            # Deliberately not build_one: these need a per-peer -D, and they
            # skip its gas_imm_reg_workaround path. Safe only because the peer
            # source is trivial; keep it that way.
            #
            # Cached like everything else, though. Skipping build_one used to
            # mean skipping the cache with it, so these twelve were the only
            # things a fully-warm run still compiled. Measured on
            # alpine-arm64-test: 4s for the twelve, against a ~4.5min suite --
            # worth removing because "a warm run compiles nothing" is a rule
            # worth being able to state, not because it was ever the slow part.
            # (avx32_smoke had the same gap: it looked its entry up and never
            # stored one.) The pad is part of the cache NAME, so the twelve
            # entries stay distinct, and the key is the peer source's hash, so they
            # rebuild when that source (or the compiler, or the arch) changes
            # and not otherwise. An edit to vfork_exec_stale_jit.c itself moves
            # which peer collides with it, not what the peers are -- that is
            # the whole reason a sweep is built rather than one.
            peer_src=$(src_for vfork_exec_stale_jit_peer)
            pad=0
            while [ "$pad" -lt 12 ]; do
                peer_name=vfork_exec_stale_jit_peer$pad
                echo "+ build $peer_name"
                peer_cached=$(cache_path_for "$peer_name" "$peer_src")
                if ! cache_try "$peer_name" "$peer_cached"; then
                    if cc -O2 -pthread -DSTALE_JIT_PAD_PAGES="$pad" \
                            -o "$work_dir/bin/$peer_name" "$peer_src"; then
                        cache_store "$peer_cached" "$work_dir/bin/$peer_name"
                    fi
                fi
                pad=$((pad + 1))
            done
        fi
    fi
done

if [ -z "$selected_tests" ]; then
    echo "no regression tests selected" >&2
    exit 1
fi

# Tests that genuinely need uid 0 -- they exercise chown, capabilities, audit
# netlink, mount/chroot containment, or the root-bypasses-permissions paths.
#
# Each of these already skips itself when unprivileged, and that is the wrong
# outcome on a device: a session with "Open Everything as Default User" on runs
# as uid 1000, so the suite quietly retires this whole group and still reports
# a clean run. Re-invoke them under passwordless sudo instead. Where sudo is
# absent or wants a password we fall through to the plain invocation and the
# test's own guard skips it, which is exactly the old behaviour.
# needs_root_tests comes from the manifest's root column, read above.

cat >"$work_dir/run-regressions.sh" <<EOF
#!/bin/sh
set -eu

needs_root_tests="$needs_root_tests"
sudo_prefix=""
if [ "\$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
        sudo_prefix="sudo -n"
        echo "note: running as uid \$(id -u); privileged tests go through sudo -n" >&2
    else
        echo "note: running as uid \$(id -u) with no passwordless sudo;" >&2
        echo "      privileged tests will skip themselves:\$needs_root_tests" >&2
    fi
fi

status=0
for test in$selected_tests; do
    echo "==> \$test"
    output="$work_dir/\$test.out"
    as_root=""
    case "\$needs_root_tests" in
        *" \$test "*) as_root="\$sudo_prefix" ;;
    esac
    if \$as_root "$work_dir/bin/\$test" "\$@" >"\$output" 2>&1; then
        rc=0
    else
        rc=\$?
    fi
    cat "\$output"
    if [ "\$rc" -ne 0 ]; then
        status=\$rc
        # A nonzero rc normally comes with the test's own verdict line
        # ("NAME: FAIL failures=N"). A test that DIED -- SIGSYS on a syscall
        # the emulator doesn't know, SIGSEGV, the alarm() watchdog -- prints
        # no marker at all, so without this the whole run exits nonzero with
        # zero failures recorded and nothing naming the test that did it.
        if grep -q "^\$test: \(PASS\|FAIL\|SKIP\)\(\$\|[^A-Za-z]\)" "\$output"; then
            :
        elif [ "\$rc" -gt 128 ]; then
            echo "\$test: FAIL no PASS/FAIL/SKIP marker, killed by signal \$((\$rc - 128)) (rc=\$rc)" >&2
        else
            echo "\$test: FAIL no PASS/FAIL/SKIP marker, exited rc=\$rc" >&2
        fi
        continue
    fi
    if grep -q "^\$test: PASS\(\$\|[^A-Za-z]\)" "\$output"; then
        : # PASS, optionally followed by descriptive text (e.g. "PASS (200 rounds)")
    elif grep -q "^\$test: SKIP\(\$\|[^A-Za-z]\)" "\$output"; then
        echo "\$test: SKIP (not counted as a failure)" >&2
    else
        echo "\$test: FAIL missing PASS marker" >&2
        status=1
    fi
done
exit \$status
EOF
chmod +x "$work_dir/run-regressions.sh"

echo "Regression binaries are in $work_dir/bin"
echo "Runner is $work_dir/run-regressions.sh"

if [ "$run_after" -eq 1 ]; then
    exec "$work_dir/run-regressions.sh" $run_args
fi
