#!/usr/bin/env python3
"""What a distribution's root cannot do under AOK-Workstation and can on Linux.

Runs tests/distro/distro-check.sh in the same root archive twice, on this Mac
under the command-line AOK and on real Linux in Docker, and compares the two.
docs/distro_gap_plan.md has the reasons and the labels to give what it finds.

    tools/distro-gap.py all --tar debian.tar.xz --out build/distro/debian --host camd
    tools/distro-gap.py aok --tar T --out DIR            one side only
    tools/distro-gap.py linux --tar T --out DIR --host camd
    tools/distro-gap.py compare --out DIR                write DIR/report.md again

--host is an ssh name whose user may run Docker there; without it, Docker on
this Mac (colima, for an arm64 root). The machine's processor must be the
root's. The container is not --privileged: it gets the capabilities an init
needs and no hold on the host's sysctls or devices. Both sides delete what they
made, except the results in DIR and the image on the Linux machine. --keep-root
keeps the roots the checks ran in, as DIR/root-tree, -base and -boot.

A root archive is somebody else's data: it is unpacked by fakefsify and by
Docker, never by this script.
"""
import argparse
import concurrent.futures
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(TOP, 'tests/distro/distro-check.sh')
PARTS = ('tree', 'base', 'boot')

# Files either side's own set-up writes, so no difference in them is a gap.
OURS = re.compile(r'^/(\.dockerenv|etc/(hosts|hostname|resolv\.conf|mtab|fstab|localtime|timezone)'
                  r'|root/distro-check.*|etc/profile\.d/\d\d-aok-.*|AOK.*|proc|sys|dev|run|tmp)$')

# The boot script: the checks beside the init, which must be process 1. They
# are in a session of their own because a getty hangs up the console's.
BOOT = ('for i in /sbin/init /lib/systemd/systemd /usr/lib/systemd/systemd; do [ -x $i ] && break; done; '
        '[ -x $i ] || { echo "no init" >&2; exit 97; }; '
        'setsid sh -c "sh /root/distro-check.sh boot > /root/distro-check.boot.part 2>/root/distro-check.err; '
        'mv /root/distro-check.boot.part /root/distro-check.boot; sync; sleep 1; poweroff" '
        '</dev/null >/dev/null 2>&1 & exec $i')


def say(side, text):
    print('%-5s %s' % (side, text), flush=True)


def write(path, text):
    # File names in the results are whatever bytes the root has.
    with open(path, 'w', errors='surrogateescape') as f:
        f.write(text)


def at_once(jobs):
    """Runs them all at the same time; the first exception, if any, is raised."""
    with concurrent.futures.ThreadPoolExecutor(len(jobs)) as pool:
        for job in [pool.submit(f) for f in jobs]:
            job.result()


def run_aok(args):
    root = args.root or os.path.join(args.out, 'root')
    if not args.root:
        if os.path.exists(root):
            sys.exit('distro-gap: %s exists already; use another --out, or pass it as --root' % root)
        subprocess.run([args.fakefsify, args.tar, root], check=True)
        say('aok', 'imported')
    # This network's resolver, as Docker gives its side: what the archive
    # brings is its build machine's. And an archive exported from a container
    # says that it is one still, which systemd believes.
    with open('/etc/resolv.conf') as f:
        servers = [line.split()[1] for line in f if line.startswith('nameserver')]
    with open(CHECK, 'rb') as script:
        subprocess.run([args.ish, '-f', root, '/bin/sh', '-c',
                        'mkdir -p /root; rm -f /etc/resolv.conf /.dockerenv; '
                        'for s in %s; do echo nameserver $s; done > /etc/resolv.conf; '
                        'cat > /root/distro-check.sh' % ' '.join(map(shlex.quote, servers))],
                       stdin=script, stderr=subprocess.DEVNULL, check=True)
    # Each part gets a copy of the root (a clone, which costs no space), so
    # that they can run at once and none sees what another did.
    copies = {part: '%s-%s' % (os.path.join(args.out, 'root'), part) for part in args.parts}
    for copy in copies.values():
        if os.path.exists(copy):
            sys.exit('distro-gap: %s exists already; use another --out' % copy)
        subprocess.run(['cp', '-cR', root, copy], check=True)
    at_once([lambda part=part: aok_part(args, part, copies[part]) for part in args.parts])
    if not args.keep_root:
        for path in list(copies.values()) + ([] if args.root else [root]):
            shutil.rmtree(path)


def aok_part(args, part, root):
    ish = [args.ish, '-f', root]
    missing = 'cat /proc/ish/missing > /root/distro-check.missing-' + part
    start = time.time()
    end = ''
    if part == 'boot':
        script = BOOT.replace('; sync;', '; ' + missing + '; sync;')
        # A guest's ports are this Mac's, which may have an sshd on 22.
        script = 'd=/etc/ssh/sshd_config.d; [ ! -d $d ] || echo Port 20022 > $d/distro-gap.conf; ' + script
    else:
        script = 'sh /root/distro-check.sh %s > /root/distro-check.%s 2>/root/distro-check.err; ' % (part, part) + missing
    with open(os.path.join(args.out, 'aok.%s.log' % part), 'wb') as log:
        # A silent input that stays open: at its end AOK hangs the console up.
        proc = subprocess.Popen(ish + ['/bin/sh', '-c', script], stdin=subprocess.PIPE, stdout=log, stderr=log)
        try:
            proc.wait(args.limit)
        except subprocess.TimeoutExpired:
            end = 'still running after %d s' % args.limit
            proc.kill()
            proc.wait()
        proc.stdin.close()
    for name in (part, 'missing-' + part):
        got = subprocess.run(ish + ['/bin/sh', '-c', 'cat /root/distro-check.%s' % name],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
        text = got.decode('utf-8', 'surrogateescape')
        if name == 'boot' and proc.returncode != 97:
            text += power_off_line(end)
        write(os.path.join(args.out, 'aok.' + name), text)
    say('aok', '%s in %d s %s' % (part, time.time() - start, end))


def power_off_line(end):
    return 'boot\tpower-off\t%s\t%s\n' % ('fail' if end else 'pass', end)


def run_linux(args):
    ssh = ['ssh', args.host] if args.host else ['sh', '-c']

    def there(command, **kw):
        kw.setdefault('stdin', subprocess.DEVNULL)
        return subprocess.run(ssh + [command], **kw)

    # The image stays there, named by the archive's contents, so that a second
    # run need not send it again.
    with open(args.tar, 'rb') as tar:
        image = 'aok-distro:' + hashlib.file_digest(tar, 'sha256').hexdigest()[:16]
    if there('docker image inspect %s' % image, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        with open(args.tar, 'rb') as tar:
            there('docker import - %s >/dev/null' % image, stdin=tar, check=True)
        say('linux', 'imported as %s (docker rmi %s removes it)' % (image, image))
    at_once([lambda part=part: linux_part(args, there, image, part) for part in args.parts])


def linux_part(args, there, image, part):
    start = time.time()
    end = ''
    box = 'aok-distro-%s-%s' % (image.partition(':')[2], part)
    script = BOOT if part == 'boot' else \
        'sh /root/distro-check.sh %s > /root/distro-check.%s 2>/root/distro-check.err' % (part, part)
    script = 'mount -o remount,rw /sys/fs/cgroup 2>/dev/null; mount -o remount,ro /proc/sys 2>/dev/null; ' + script
    options = ('--memory 4g --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE --cap-add SYS_BOOT '
               '--cap-add SYS_NICE --cap-add SYSLOG --security-opt seccomp=unconfined --security-opt apparmor=unconfined '
               '--security-opt systempaths=unconfined --cgroupns=private --env container=docker')
    there('docker create --name %s %s %s /bin/sh -c %s >/dev/null' % (box, options, image, shlex.quote(script)),
          check=True)
    try:
        with open(CHECK, 'rb') as f:
            there('T=$(mktemp -d) && cat > $T/distro-check.sh && docker cp -q $T/distro-check.sh %s:/root/; '
                  'rm $T/distro-check.sh; rmdir $T' % box, stdin=f, check=True)
        there('docker start %s >/dev/null' % box, check=True)
        got = there('timeout %d docker wait %s' % (args.limit, box), stdout=subprocess.PIPE)
        if got.returncode != 0:
            end = 'still running after %d s' % args.limit
        text = there('docker cp %s:/root/distro-check.%s - | tar xO' % (box, part),
                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode('utf-8', 'surrogateescape')
        if part == 'boot' and got.stdout.strip() != b'97':
            text += power_off_line(end)
        write(os.path.join(args.out, 'linux.' + part), text)
        with open(os.path.join(args.out, 'linux.%s.log' % part), 'wb') as log:
            there('docker logs %s' % box, stdout=log, stderr=log)
    finally:
        there('docker rm -f %s' % box, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    say('linux', '%s in %d s %s' % (part, time.time() - start, end))


def read(args, name):
    path = os.path.join(args.out, name)
    if not os.path.exists(path):
        return ''
    with open(path, errors='surrogateescape') as f:
        return f.read()


def compared(args, parts):
    """The parts both sides have run."""
    return [p for p in parts if all(os.path.exists(os.path.join(args.out, '%s.%s' % (side, p))) for side in ('aok', 'linux'))]


def results(args, side):
    found = {}
    for part in compared(args, ('base', 'boot')):
        for line in read(args, '%s.%s' % (side, part)).splitlines():
            fields = line.split('\t')
            if len(fields) == 4:
                found[fields[0], fields[1]] = (fields[2], fields[3])
    return found


def tree(args, side):
    files = {}
    for line in read(args, side + '.tree').splitlines():
        if line.startswith('cap '):
            path, _, caps = line[4:].partition(' ')
            files['capabilities of ' + path] = caps
            continue
        path = line.split(' ', 6)[-1] if line[:1] in 'dlf' else line.split(' ', 5)[-1]
        name = path.split(' -> ')[0].strip("'") if line[:1] == 'l' else path
        if not OURS.match(name):
            files[name] = line[:len(line) - len(path)] + (path if line[:1] == 'l' else '')
    return files


def compare(args):
    aok, linux = results(args, 'aok'), results(args, 'linux')
    # Docker mounts these files into a container, and systemd lists the mounts.
    docker = {('unit', 'etc-%s.mount' % name) for name in ('hostname', 'hosts', 'resolv.conf')}
    checks = {k for k in aok.keys() | linux.keys() if k[0] != 'names'} - docker

    def verdict(found, key):
        return found.get(key, ('absent', ''))

    gaps, both, only_linux, unjudged = [], [], [], []
    for key in sorted(checks):
        (a, detail), (l, linux_detail) = verdict(aok, key), verdict(linux, key)
        if key[0] == 'unit' and a != 'fail' and l != 'pass':
            continue
        if l == 'pass' and a != 'pass':
            gaps.append((key, a, detail))
        elif a == 'fail' and l == 'fail':
            both.append((key, detail, linux_detail))
        elif a == 'pass' and l == 'fail':
            only_linux.append((key, linux_detail))
        elif a == 'fail':
            unjudged.append((key, l, detail))
    ta, tl = (tree(args, 'aok'), tree(args, 'linux')) if compared(args, ['tree']) else ({}, {})
    files = [(p, tl.get(p, 'absent'), ta.get(p, 'absent')) for p in sorted(ta.keys() | tl.keys()) if ta.get(p) != tl.get(p)]
    names = sorted(k[1] for k in linux if k[0] == 'names' and k not in aok)
    calls = {}
    for part in PARTS:
        for line in read(args, 'aok.missing-' + part).splitlines():
            fields = line.split(' ', 4)
            if len(fields) == 5:
                calls.setdefault((fields[0], int(fields[1]), fields[2]), {}).setdefault(fields[4], 0)
                calls[fields[0], int(fields[1]), fields[2]][fields[4]] += int(fields[3])

    out = ['# %s: AOK-Workstation beside Linux' % os.path.basename(os.path.abspath(args.out)), '',
           'Compared: %s.' % ', '.join(compared(args, PARTS)), '']

    def section(title, head, rows, note):
        out.extend(['## %s: %d' % (title, len(rows)), '', note, ''])
        if rows:
            out.append('| ' + ' | '.join(head) + ' |')
            out.append('|' + ' --- |' * len(head))
            for row in rows:
                out.append('| ' + ' | '.join(str(c).replace('|', '\\|') for c in row) + ' |')
            out.append('')

    done = sum(1 for k in checks if verdict(aok, k)[0] == 'pass' and verdict(linux, k)[0] == 'pass')
    out += ['%d checks and units pass on both.' % done, '']
    section('Works on Linux, not under AOK', ['check', 'AOK', 'detail'],
            [(' '.join(k), a, d) for k, a, d in gaps], 'The list to label.')
    section('Fails under AOK, never ran on Linux', ['check', 'Linux', 'detail'],
            [(' '.join(k), l, d) for k, l, d in unjudged],
            'Judge by hand: a container skips units that a machine starts.')
    section('Files that differ', ['file', 'Linux', 'AOK'], files[:args.files],
            'Type, mode, owner, group, links and size of the first %d, of %d.' % (args.files, len(files)))
    section('Calls AOK does not have', ['call', 'programs'],
            [('%s %d %s' % k, ', '.join('%s (%d)' % p for p in sorted(v.items()))) for k, v in sorted(calls.items())],
            'From /proc/ish/missing. Most have fallbacks.')
    section('Names in /proc and /sys that only Linux has', ['name'], [(n,) for n in names],
            'The two kernels are not the same version, so many of these are newer than the one AOK reports.')
    section('Fails on both', ['check', 'AOK', 'Linux'], [(' '.join(k), a, l) for k, a, l in both], 'Dropped.')
    section('Fails only on Linux', ['check', 'detail'], [(' '.join(k), d) for k, d in only_linux],
            'The container\'s limits, or a check that is wrong.')
    write(os.path.join(args.out, 'report.md'), '\n'.join(out))
    for key, a, detail in gaps:
        print('GAP   %-34s %s %s' % (' '.join(key), a, detail[:110]))
    print('distro-gap: %d pass on both, %d gaps, %d not judged, %d files differ, %d calls missing: %s' %
          (done, len(gaps), len(unjudged), len(files), len(calls), os.path.join(args.out, 'report.md')))
    # Nothing to compare is not agreement.
    return 0 if done else 1


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('what', choices=['all', 'aok', 'linux', 'compare'])
    p.add_argument('--tar', help='the root archive')
    p.add_argument('--root', help='an unpacked AOK root to use instead, copied first')
    p.add_argument('--out', required=True, help='where the results go')
    p.add_argument('--host', help='ssh name of the Linux machine')
    p.add_argument('--parts', default=','.join(PARTS), help='of ' + ','.join(PARTS))
    p.add_argument('--ish', default=os.path.join(TOP, 'build-o2/ish'))
    p.add_argument('--fakefsify', default=os.path.join(TOP, 'build-o2/tools/fakefsify'))
    p.add_argument('--limit', type=int, default=400, help='seconds for each part')
    p.add_argument('--files', type=int, default=40, help='differing files to list')
    p.add_argument('--keep-root', action='store_true')
    args = p.parse_args()
    args.parts = args.parts.split(',')
    if set(args.parts) - set(PARTS):
        p.error('--parts takes ' + ','.join(PARTS))
    if args.what in ('all', 'linux') and not args.tar or args.what == 'aok' and not (args.tar or args.root):
        p.error('--tar is needed')
    os.makedirs(args.out, exist_ok=True)
    failed = []

    def side(f):
        try:
            f(args)
        except (subprocess.CalledProcessError, OSError, SystemExit) as e:
            failed.append(e)
            print('distro-gap: %s: %s' % (f.__name__, e), file=sys.stderr)
    todo = {'all': [run_aok, run_linux], 'aok': [run_aok], 'linux': [run_linux], 'compare': []}[args.what]
    if todo:
        at_once([lambda f=f: side(f) for f in todo])
    if failed:
        return 1
    return compare(args) if args.what in ('all', 'compare') else 0


if __name__ == '__main__':
    sys.exit(main())
