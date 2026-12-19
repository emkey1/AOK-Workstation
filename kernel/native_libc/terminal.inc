// Part of kernel/native_libc.c, which #includes it here: the terminal, the pty, threads a program makes, and exit.
// Not compiled on its own: every family uses the file's static helpers, and
// nlibc_fail folds a constant errno only where it can see nlibc_host_errno.

// ---------------------------------------------------------------- terminal
//
// Why this is not a pass-through: a native program is host C, so it speaks
// Darwin's struct termios, while AOK's tty speaks Linux's (fs/tty.h). The two
// disagree on layout AND on the flag values -- ICANON is 1<<1 on Linux and
// 0x100 on Darwin, and the c_cc indices differ (VMIN is 6 vs 16). Copying the
// struct across would set the wrong bits, which is worse than not implementing
// it: the terminal would end up in some other mode rather than raw.
//
// Only the flags a program plausibly changes are translated. An untranslated
// bit is dropped rather than passed through, so a mistake shows up as "that
// mode did not take" instead of a terminal in an undefined state.
//
// This is what `q` in `top` needed: without raw mode the applet never sees a
// keystroke, which is why it could not be quit.

// `out` says which way the argument travels: true when the kernel fills it in
// (TCGETS, TIOCGWINSZ), false when the caller supplies it (TCSETS).
static int nlibc_tty_ioctl(int fd_no, dword_t cmd, void *arg, size_t size, bool out) {
    NATIVE_FRAME;
    guest_addr_t guest_arg = out ? native_scratch_alloc(size)
                                 : native_scratch_put(arg, size);
    if (guest_arg == 0)
        return nlibc_fail(arg == NULL ? _EFAULT : _ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_ioctl, fd_no, cmd, guest_arg);
    if (res < 0)
        return nlibc_fail((int) res);
    if (out && native_scratch_get(arg, guest_arg, size) < 0)
        return nlibc_fail(_EFAULT);
    return (int) res;
}

// Enough of the bits to describe a terminal to something else, which is more
// than "enough to drive one locally".
//
// The short map cost a real bug. ssh sends the CLIENT's terminal modes to the
// server in its pty-req, encoded from tcgetattr. ONLCR was not mapped, so the
// modes said "OPOST on, ONLCR off"; the remote pty obeyed, stopped translating
// newline to CRLF, and every remote command came back staircased down the
// screen. `reset` on the remote cured it, which is what pointed at the modes
// rather than at the local terminal.
//
// So anything a caller might reasonably READ and pass on has to survive the
// round trip, not just the handful the shim itself acts upon. These are the
// flags OpenSSH's ttymodes.c actually puts on the wire.
//
// And then everything else Darwin can say too, for stty: `stty -g` saves a
// terminal as all four flag words and every control character, `stty saved`
// puts it back, and a bit this table drops is a setting that silently does
// not survive the round trip. Linux-only bits (IUCLC, OLCUC, XCASE, CMSPAR,
// VSWTC) have no Darwin field to travel in and stay as the guest has them.
static const struct nlibc_flagmap nlibc_lflags[] = {
    { ISIG,   ISIG_ },   { ICANON,  ICANON_ },  { ECHO,   ECHO_ },
    { ECHOE,  ECHOE_ },  { ECHOK,   ECHOK_ },   { NOFLSH, NOFLSH_ },
    { ECHOCTL, ECHOCTL_ }, { ECHOKE, ECHOKE_ }, { IEXTEN, IEXTEN_ },
    { ECHONL, ECHONL_ }, { TOSTOP,  TOSTOP_ },
#ifdef ECHOPRT
    { ECHOPRT, ECHOPRT_ },
#endif
#ifdef FLUSHO
    { FLUSHO, FLUSHO_ },
#endif
#ifdef PENDIN
    { PENDIN, PENDIN_ },
#endif
#ifdef EXTPROC
    { EXTPROC, EXTPROC_ },
#endif
};
static const struct nlibc_flagmap nlibc_iflags[] = {
    { ICRNL,  ICRNL_ },  { IXON,    IXON_ },    { INLCR,  INLCR_ },
    { IGNCR,  IGNCR_ },  { IGNBRK,  IGNBRK_ },  { BRKINT, BRKINT_ },
    { IGNPAR, IGNPAR_ }, { PARMRK,  PARMRK_ },  { INPCK,  INPCK_ },
    { ISTRIP, ISTRIP_ }, { IXANY,   IXANY_ },   { IXOFF,  IXOFF_ },
#ifdef IMAXBEL
    { IMAXBEL, IMAXBEL_ },
#endif
#ifdef IUTF8
    { IUTF8,  IUTF8_ },
#endif
};
// The delay fields' values are single bits on both sides except TABDLY,
// where Darwin's TAB3 is OXTABS (0x4) rather than TAB1|TAB2: that one is
// mapped by value below.
static const struct nlibc_flagmap nlibc_oflags[] = {
    { OPOST,  OPOST_ },  { ONLCR,   ONLCR_ },   { OCRNL,  OCRNL_ },
    { ONOCR,  ONOCR_ },  { ONLRET,  ONLRET_ },
#ifdef OFILL
    { OFILL,  OFILL_ },
#endif
#ifdef OFDEL
    { OFDEL,  OFDEL_ },
#endif
#ifdef NL1
    { NL1,    NL1_ },
#endif
#if defined(CR1) && defined(CR2)
    { CR1,    CR1_ },    { CR2,     CR2_ },
#endif
#ifdef BS1
    { BS1,    BS1_ },
#endif
#ifdef VT1
    { VT1,    VT1_ },
#endif
#ifdef FF1
    { FF1,    FF1_ },
#endif
};
// c_cflag's single bits. CSIZE is a field, not a flag, so it is mapped by
// value below, and so is the speed.
static const struct nlibc_flagmap nlibc_cflags[] = {
    { CSTOPB, CSTOPB_ }, { CREAD,   CREAD_ },   { PARENB, PARENB_ },
    { PARODD, PARODD_ }, { HUPCL,   HUPCL_ },   { CLOCAL, CLOCAL_ },
#ifdef CRTSCTS
    { CRTSCTS, CRTSCTS_ },
#endif
};

#ifdef TABDLY
static unsigned long nlibc_tabdly_to_host(dword_t oflags) {
    switch (oflags & TABDLY_) {
        case TAB1_: return TAB1;
        case TAB2_: return TAB2;
        case TAB3_: return TAB3;
        default:    return TAB0;
    }
}
static dword_t nlibc_tabdly_to_guest(unsigned long oflag) {
    switch (oflag & TABDLY) {
        case TAB1: return TAB1_;
        case TAB2: return TAB2_;
        case TAB3: return TAB3_;
        default:   return 0;
    }
}
#endif

// The control characters, both ways. "No character" is 0 in Linux's c_cc
// and _POSIX_VDISABLE (0xff) in Darwin's; VMIN and VTIME are counts, not
// characters, and are copied as they are.
static const struct { int host; int guest; } nlibc_cc_map[] = {
    { VINTR, VINTR_ },   { VQUIT, VQUIT_ },     { VERASE, VERASE_ },
    { VKILL, VKILL_ },   { VEOF, VEOF_ },       { VEOL, VEOL_ },
    { VEOL2, VEOL2_ },   { VSTART, VSTART_ },   { VSTOP, VSTOP_ },
    { VSUSP, VSUSP_ },   { VREPRINT, VREPRINT_ }, { VDISCARD, VDISCARD_ },
    { VWERASE, VWERASE_ }, { VLNEXT, VLNEXT_ },
};

int nlibc_tcgetattr(int fd_no, struct termios *out) {
    if (out == NULL)
        return nlibc_fail(_EFAULT);
    struct termios_ t = {};
    if (nlibc_tty_ioctl(fd_no, TCGETS_, &t, sizeof(t), true) < 0)
        return -1;
    memset(out, 0, sizeof(*out));
    out->c_lflag = nlibc_flags_to_host(t.lflags, nlibc_lflags, NLIBC_MAP_COUNT(nlibc_lflags));
    out->c_iflag = nlibc_flags_to_host(t.iflags, nlibc_iflags, NLIBC_MAP_COUNT(nlibc_iflags));
    out->c_oflag = nlibc_flags_to_host(t.oflags, nlibc_oflags, NLIBC_MAP_COUNT(nlibc_oflags));
#ifdef TABDLY
    out->c_oflag |= nlibc_tabdly_to_host(t.oflags);
#endif
    out->c_cc[VMIN] = t.cc[VMIN_];
    out->c_cc[VTIME] = t.cc[VTIME_];
    // The rest of the control characters, for the same reason as the flags
    // above: a caller may be DESCRIBING this terminal to something else rather
    // than driving it. Measured over a real ssh session with only the six
    // above mapped, the remote pty came up reporting
    //     erase = <undef>; kill = <undef>; eol = <undef>
    // which is a terminal where backspace does not erase.
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_cc_map); i++) {
        byte_t c = t.cc[nlibc_cc_map[i].guest];
        out->c_cc[nlibc_cc_map[i].host] = c == 0 ? _POSIX_VDISABLE : c;
    }
    // c_cflag, which was not translated at ALL. Measured on a real session,
    // the remote pty came up "speed 0 baud ... cs5" -- five-bit characters on
    // a hung line.
    //
    // The speed is not cosmetic, and fs/tty.h already records why for the
    // emulated path: cfgetospeed() reads c_cflag & CBAUD, B0 means "hang up",
    // and a BSD sshd honours an ospeed of 0 by SIGHUPing the session leader.
    // The native path reintroduced exactly that by leaving c_cflag empty. Read
    // the guest's own speed rather than asserting one, so a tty that really
    // does report B0 still says so -- and so does anything else: the CLI
    // console carries the host terminal's speed and character size.
    out->c_cflag = nlibc_flags_to_host(t.cflags, nlibc_cflags, NLIBC_MAP_COUNT(nlibc_cflags));
    switch (t.cflags & CSIZE_) {
        case CS5_: out->c_cflag |= CS5; break;
        case CS6_: out->c_cflag |= CS6; break;
        case CS7_: out->c_cflag |= CS7; break;
        case CS8_: out->c_cflag |= CS8; break;
    }
    speed_t baud = tty_speed_to_host(t.cflags);
    cfsetispeed(out, baud);
    cfsetospeed(out, baud);
    return 0;
}

int nlibc_tcsetattr(int fd_no, int action, const struct termios *in) {
    (void) action;  // TCSANOW/DRAIN/FLUSH all map to the same guest ioctl here
    if (in == NULL)
        return nlibc_fail(_EFAULT);
    // Read-modify-write: preserve the bits this translation does not cover
    // rather than zeroing them.
    struct termios_ t = {};
    if (nlibc_tty_ioctl(fd_no, TCGETS_, &t, sizeof(t), true) < 0)
        return -1;
    dword_t lmask = 0, imask = 0, omask = 0;
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_lflags); i++) lmask |= nlibc_lflags[i].guest;
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_iflags); i++) imask |= nlibc_iflags[i].guest;
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_oflags); i++) omask |= nlibc_oflags[i].guest;
    dword_t cmask = CSIZE_ | CBAUD_;
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_cflags); i++) cmask |= nlibc_cflags[i].guest;
#ifdef TABDLY
    omask |= TABDLY_;
#endif
    t.lflags = (t.lflags & ~lmask) | nlibc_flags_to_guest(in->c_lflag, nlibc_lflags, NLIBC_MAP_COUNT(nlibc_lflags));
    t.iflags = (t.iflags & ~imask) | nlibc_flags_to_guest(in->c_iflag, nlibc_iflags, NLIBC_MAP_COUNT(nlibc_iflags));
    dword_t oflags = nlibc_flags_to_guest(in->c_oflag, nlibc_oflags, NLIBC_MAP_COUNT(nlibc_oflags));
#ifdef TABDLY
    oflags |= nlibc_tabdly_to_guest(in->c_oflag);
#endif
    t.oflags = (t.oflags & ~omask) | oflags;
    // c_cflag and the control characters were read back by tcgetattr but
    // never written: `stty intr ^X`, `stty cs7` and restoring a `stty -g`
    // string all reported success and changed nothing.
    dword_t cflags = nlibc_flags_to_guest(in->c_cflag, nlibc_cflags, NLIBC_MAP_COUNT(nlibc_cflags));
    switch (in->c_cflag & CSIZE) {
        case CS5: cflags |= CS5_; break;
        case CS6: cflags |= CS6_; break;
        case CS7: cflags |= CS7_; break;
        default:  cflags |= CS8_; break;
    }
    cflags |= tty_speed_from_host(cfgetospeed(in));
    t.cflags = (t.cflags & ~cmask) | cflags;
    t.cc[VMIN_] = in->c_cc[VMIN];
    t.cc[VTIME_] = in->c_cc[VTIME];
    for (size_t i = 0; i < NLIBC_MAP_COUNT(nlibc_cc_map); i++) {
        cc_t c = in->c_cc[nlibc_cc_map[i].host];
        t.cc[nlibc_cc_map[i].guest] = c == _POSIX_VDISABLE ? 0 : c;
    }
    return nlibc_tty_ioctl(fd_no, TCSETS_, &t, sizeof(t), false);
}

int nlibc_isatty(int fd_no) {
    struct termios_ t = {};
    if (nlibc_tty_ioctl(fd_no, TCGETS_, &t, sizeof(t), true) < 0) {
        errno = ENOTTY;
        return 0;
    }
    return 1;
}

// Queue selectors: Darwin numbers them 1/2/3, the guest 0/1/2 (fs/tty.h).
static int nlibc_tcflush_queue(int host_queue) {
    switch (host_queue) {
        case TCIFLUSH:  return TCIFLUSH_;
        case TCOFLUSH:  return TCOFLUSH_;
        case TCIOFLUSH: return TCIOFLUSH_;
        default:        return -1;
    }
}

int nlibc_tcflush(int fd_no, int queue) {
    int guest_queue = nlibc_tcflush_queue(queue);
    if (guest_queue < 0)
        return nlibc_fail(_EINVAL);
    // TCFLSH takes its argument by value rather than by pointer -- AOK's
    // tty_ioctl_size reports 0 bytes for it -- so there is nothing to marshal.
    return (int) nlibc_ret(native_syscall(NATIVE_SYS_ioctl, fd_no, TCFLSH_, guest_queue));
}

// tcdrain waits for queued output to be written. AOK's tty has no output
// queue to drain: fs/tty.c hands a write to the driver before returning, so
// by the time the caller reaches here the data is already gone. Succeeding is
// the accurate answer rather than a convenient one -- and it has no TCSBRK to
// forward to in any case.
int nlibc_tcdrain(int fd_no) {
    (void) fd_no;
    return 0;
}

// Software flow control, and the guest tty has no TCXONC to route it to --
// deliberately, because there is no line to start or stop: TCOOFF/TCOON
// suspend transmission on a serial link, and TCIOFF/TCION send the STOP and
// START characters down one. On a pty both are asking a question the medium
// cannot answer.
//
// Reporting success rather than failing, on the same reasoning as tcdrain
// above: the caller asked for a state the terminal is already in.
int nlibc_tcflow(int fd_no, int action) {
    (void) fd_no; (void) action;
    return 0;
}

// A break is a line condition, and the guest's ttys are not lines. Reporting
// success is right rather than convenient: the contract is "send a break for
// `duration`", and on a pty there is nothing for it to reach -- the same
// reasoning tcdrain above is written with.
int nlibc_tcsendbreak(int fd_no, int duration) {
    (void) fd_no; (void) duration;
    return 0;
}

// The session that owns the terminal, which is not the same question as
// getsid() of the calling process -- a program can hold a descriptor to a
// terminal it is not in the session of.
int nlibc_tcgetsid(int fd_no) {
    dword_t sid = 0;
    if (nlibc_tty_ioctl(fd_no, TIOCGSID_, &sid, sizeof(sid), true) < 0)
        return -1;
    return (int) sid;
}

// The reentrant ttyname. Written over nlibc_ttyname rather than beside it so
// the two cannot come to disagree about what a terminal is called, and it
// reports through its RETURN value -- ttyname_r returns an errno, not -1.
int nlibc_ttyname_r(int fd_no, char *buf, size_t buflen) {
    if (buf == NULL)
        return EINVAL;
    char *name = nlibc_ttyname(fd_no);
    if (name == NULL)
        return errno != 0 ? errno : ENOTTY;
    size_t n = strlen(name) + 1;
    if (n > buflen)
        return ERANGE;
    memcpy(buf, name, n);
    return 0;
}

// ------------------------------------------------------------------ the pty
//
// AOK has the whole mechanism already -- /dev/ptmx, devpts, TIOCGPTN and
// TIOCSPTLCK (fs/pty.c) -- it was just unreachable from host code. This is
// what a native shell needs before it can run a job under a terminal of its
// own, which is exactly the piece exsh is waiting on.

int nlibc_posix_openpt(int flags) {
    return nlibc_open("/dev/ptmx", flags);
}

// Linux's grantpt has nothing to do: devpts creates the slave with the right
// owner and mode when the master is opened. glibc's is a no-op too.
int nlibc_grantpt(int fd_no) {
    (void) fd_no;
    return 0;
}

int nlibc_unlockpt(int fd_no) {
    dword_t unlock = 0;
    return nlibc_tty_ioctl(fd_no, TIOCSPTLCK_, &unlock, sizeof(unlock), false);
}

char *nlibc_ptsname(int fd_no) {
    // ptsname's contract is a pointer into storage the caller does not own,
    // valid until the next call -- this thread's next call: native programs
    // are threads of one process, and one buffer for all of them hands a
    // program another's answer.
    static __thread char name[32];
    dword_t number = 0;
    if (nlibc_tty_ioctl(fd_no, TIOCGPTN_, &number, sizeof(number), true) < 0)
        return NULL;
    snprintf(name, sizeof(name), "/dev/pts/%u", number);
    return name;
}

// The four calls above in the order every BSD does them. OpenSSH's sshpty.c is
// the caller, which today is compiled into libopenssh.a but not pulled into the
// link -- the client's pty comes from deps/smallclue/src/openssh_app.c instead.
// It is implemented rather than left as a hole because the gate looks at the
// ARCHIVE, and because "not called yet" stops being true the day a native sshd
// is built: sshd is the program that allocates ptys, and one taken from the
// host would be a DEVICE pty, on the device's /dev/pts, with host descriptors.
int nlibc_openpty(int *amaster, int *aslave, char *name,
        struct termios *termp, struct winsize *winp) {
    int master = nlibc_posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0)
        return -1;
    if (nlibc_grantpt(master) < 0 || nlibc_unlockpt(master) < 0) {
        nlibc_close(master);
        return -1;
    }
    // ptsname's storage is reused by the next call, and nlibc_open below makes
    // no such call -- but the caller's `name` copy must happen from a stable
    // buffer either way.
    char slave_path[64];
    const char *found = nlibc_ptsname(master);
    if (found == NULL) {
        nlibc_close(master);
        return -1;
    }
    snprintf(slave_path, sizeof(slave_path), "%s", found);
    int slave = nlibc_open(slave_path, O_RDWR | O_NOCTTY);
    if (slave < 0) {
        nlibc_close(master);
        return -1;
    }
    if (termp != NULL)
        nlibc_tcsetattr(slave, TCSAFLUSH, termp);
    if (winp != NULL)
        nlibc_ioctl(slave, TIOCSWINSZ, winp);
    if (name != NULL)
        strcpy(name, slave_path);   // openpty's contract: the caller sizes it
    *amaster = master;
    *aslave = slave;
    return 0;
}

// ---- one process, many programs: libc state that must be per thread --------
// See native_libc.h. The host's versions of these keep their state, or the
// buffer their answer is in, in one place for the process; a native program
// is a thread, so here it is the thread's.
char *nlibc_strtok(char *str, const char *sep) {
    static __thread char *save;
    return strtok_r(str, sep, &save);
}

struct tm *nlibc_gmtime(const time_t *t) {
    static __thread struct tm result;
    return gmtime_r(t, &result);
}

// One stream per program, as each process has its own. rand_r runs the same
// generator as Darwin's rand (checked: 100,000 draws agree), so a seeded
// sequence is the one it always was -- which zsh's relaunch replay of
// $RANDOM (deps/zsh/Src/aok_fork.c) depends on.
static __thread unsigned nlibc_rand_state = 1;

int nlibc_rand(void) {
    return rand_r(&nlibc_rand_state);
}

void nlibc_srand(unsigned seed) {
    nlibc_rand_state = seed;
}

char *nlibc_inet_ntoa(struct in_addr in) {
    static __thread char buf[INET_ADDRSTRLEN];
    return (char *) inet_ntop(AF_INET, &in, buf, sizeof(buf));
}

// The conversion state a NULL mbstate_t stands for, and mbtowc's and
// wctomb's own, each the thread's. mbtowc and wctomb answer as Darwin's
// (FreeBSD's) do: a NULL string resets the state and says the encoding has
// none, and an incomplete character is EILSEQ with its bytes kept.
static __thread mbstate_t nlibc_mbrtowc_state, nlibc_mbrlen_state, nlibc_wcrtomb_state;
static __thread mbstate_t nlibc_mbtowc_state, nlibc_wctomb_state;

size_t nlibc_mbrtowc(wchar_t *pwc, const char *s, size_t n, mbstate_t *ps) {
    return mbrtowc(pwc, s, n, ps != NULL ? ps : &nlibc_mbrtowc_state);
}

size_t nlibc_mbrlen(const char *s, size_t n, mbstate_t *ps) {
    return mbrlen(s, n, ps != NULL ? ps : &nlibc_mbrlen_state);
}

size_t nlibc_wcrtomb(char *s, wchar_t wc, mbstate_t *ps) {
    return wcrtomb(s, wc, ps != NULL ? ps : &nlibc_wcrtomb_state);
}

int nlibc_mbtowc(wchar_t *pwc, const char *s, size_t n) {
    if (s == NULL) {
        memset(&nlibc_mbtowc_state, 0, sizeof(nlibc_mbtowc_state));
        return 0;
    }
    size_t r = mbrtowc(pwc, s, n, &nlibc_mbtowc_state);
    if (r == (size_t) -2) {
        errno = EILSEQ;
        return -1;
    }
    if (r == (size_t) -1)
        return -1;
    return (int) r;
}

int nlibc_wctomb(char *s, wchar_t wc) {
    if (s == NULL) {
        memset(&nlibc_wctomb_state, 0, sizeof(nlibc_wctomb_state));
        return 0;
    }
    size_t r = wcrtomb(s, wc, &nlibc_wctomb_state);
    return r == (size_t) -1 ? -1 : (int) r;
}

static __thread int nlibc_signgam_value;

// Declared here: Darwin's <math.h> has it only under _REENTRANT, glibc's under
// _DEFAULT_SOURCE, and the prototype is the same on both.
double lgamma_r(double x, int *sign);

int *nlibc_signgam_location(void) {
    return &nlibc_signgam_value;
}

double nlibc_lgamma(double x) {
    return lgamma_r(x, &nlibc_signgam_value);
}

// A new image, by exec or a first start on a thread that ran another: the
// per-thread state above starts as a new process's would.
void nlibc_image_start(void) {
    nlibc_rand_state = 1;
    memset(&nlibc_mbrtowc_state, 0, sizeof(nlibc_mbrtowc_state));
    memset(&nlibc_mbrlen_state, 0, sizeof(nlibc_mbrlen_state));
    memset(&nlibc_wcrtomb_state, 0, sizeof(nlibc_wcrtomb_state));
    memset(&nlibc_mbtowc_state, 0, sizeof(nlibc_mbtowc_state));
    memset(&nlibc_wctomb_state, 0, sizeof(nlibc_wctomb_state));
    nlibc_signgam_value = 0;
    nlibc_streams_discard_stale();
}

char *nlibc_asctime(const struct tm *tm) {
    static __thread char buf[64];
    return asctime_r(tm, buf);
}

#ifdef __APPLE__
// POSIX basename and dirname as Darwin's are: the argument is not written to,
// and the answer is in the callee's storage until the next call.
char *nlibc_basename(char *path) {
    static __thread char out[MAX_PATH];
    if (path == NULL || *path == '\0')
        return strcpy(out, ".");
    const char *end = path + strlen(path);
    while (end > path + 1 && end[-1] == '/')
        end--;                              // trailing slashes
    if (end == path + 1 && *path == '/')
        return strcpy(out, "/");
    const char *start = end;
    while (start > path && start[-1] != '/')
        start--;
    size_t len = (size_t) (end - start);
    if (len >= sizeof(out)) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    memcpy(out, start, len);
    out[len] = '\0';
    return out;
}

char *nlibc_dirname(char *path) {
    static __thread char out[MAX_PATH];
    if (path == NULL || *path == '\0')
        return strcpy(out, ".");
    const char *end = path + strlen(path);
    while (end > path + 1 && end[-1] == '/')
        end--;                              // trailing slashes
    while (end > path && end[-1] != '/')
        end--;                              // the last component
    if (end == path)
        return strcpy(out, ".");            // no slash in it
    while (end > path + 1 && end[-1] == '/')
        end--;                              // the slashes before it
    size_t len = (size_t) (end - path);
    if (len >= sizeof(out)) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    memcpy(out, path, len);
    out[len] = '\0';
    return out;
}
#endif

// The guest's own answer, through /proc/self/fd -- AOK's procfs makes each
// descriptor a symlink to what it points at (fs/proc/pid.c), which is how
// ttyname is implemented on Linux too.
char *nlibc_ttyname(int fd_no) {
    static __thread char name[MAX_PATH];
    if (!nlibc_isatty(fd_no)) {
        errno = ENOTTY;
        return NULL;
    }
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd_no);
    ssize_t len = nlibc_readlink(link, name, sizeof(name) - 1);
    if (len < 0)
        return NULL;
    name[len] = '\0';
    return name;
}

// ------------------------------------------------------------- odds and ends

// tmpfile() creates its file in the HOST's /tmp and hands back a host FILE*.
// The guest has its own /tmp, and this is the only sensible place for it.
FILE *nlibc_tmpfile(void) {
    char path[64];
    for (int attempt = 0; attempt < 128; attempt++) {
        snprintf(path, sizeof(path), "/tmp/nlibc-%d-%d", (int) nlibc_getpid(), rand());
        int fd = nlibc_open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd < 0) {
            if (errno == EEXIST)
                continue;
            return NULL;
        }
        // Unlinked immediately, as tmpfile's contract requires: the file lives
        // exactly as long as the descriptor.
        nlibc_unlink(path);
        FILE *f = nlibc_fdopen(fd, "w+");
        if (f == NULL)
            nlibc_close(fd);
        return f;
    }
    errno = EEXIST;
    return NULL;
}

// glob() refuses, so a glob_t never holds anything of ours to release. Freeing
// the host's idea of one would be reading a structure nothing ever filled in.
void nlibc_globfree(void *pglob) {
    (void) pglob;
}

// sysinfo's struct is the other one whose width follows the TASK's ABI
// (kernel/uname.c), so it is read back in whichever shape that guest uses.
// Only the two fields sysconf needs are lifted out.
static int nlibc_guest_sysinfo(uint64_t *totalram, unsigned *procs) {
    NATIVE_FRAME;
    bool wide = guest_abi_is_64bit(current->abi);
    size_t size = wide ? sizeof(struct amd64_sys_info) : sizeof(struct sys_info);
    guest_addr_t guest_info = native_scratch_alloc(size);
    if (guest_info == 0)
        return _ENOMEM;
    sqword_t res = native_syscall(NATIVE_SYS_sysinfo, guest_info);
    if (res < 0)
        return (int) res;
    if (wide) {
        struct amd64_sys_info info;
        if (native_scratch_get(&info, guest_info, sizeof(info)) < 0)
            return _EFAULT;
        *totalram = info.totalram * (info.mem_unit > 0 ? info.mem_unit : 1);
        *procs = info.procs;
    } else {
        struct sys_info info;
        if (native_scratch_get(&info, guest_info, sizeof(info)) < 0)
            return _EFAULT;
        *totalram = (uint64_t) info.totalram * (info.mem_unit > 0 ? info.mem_unit : 1);
        *procs = info.procs;
    }
    return 0;
}

// sysconf answers about the HOST: its page size, its CPU count, its clock
// tick. Only the values a program actually asks for are answered, from the
// guest; anything else fails rather than reporting the Mac's.
long nlibc_sysconf(int name) {
    switch (name) {
        case _SC_PAGESIZE:
            return 4096;   // the guest's page size (emu/mmu.h), not the host's
        case _SC_CLK_TCK:
            return 100;    // what AOK's /proc/<pid>/stat counts in
        case _SC_OPEN_MAX:
            return 1024;
        case _SC_NPROCESSORS_CONF:
        case _SC_NPROCESSORS_ONLN:
            // This used to answer with sysinfo()'s `procs`, which is not the
            // CPU count -- Linux documents that field as "number of current
            // processes". So the answer was however many tasks happened to be
            // running: 1 on an idle guest, and never related to the question.
            //
            // Found because Rust's available_parallelism() reported 1 while
            // nproc in the same guest said 4. nproc goes through
            // sched_getaffinity, which was right all along, so the two ways of
            // asking disagreed. get_cpu_count is what sched_getaffinity uses
            // (kernel/resource.c) and is the one source of truth for how many
            // CPUs AOK is prepared to hand out.
            return get_cpu_count_allowed();
        case _SC_PHYS_PAGES: {
            unsigned procs = 0;
            uint64_t ram = 0;
            if (nlibc_guest_sysinfo(&ram, &procs) < 0) {
                errno = EINVAL;
                return -1;
            }
            return (long) (ram / 4096);
        }
        case _SC_ARG_MAX: {
            // glibc's answer: a quarter of the stack limit, never below the
            // old fixed ARG_MAX (sysdeps/unix/sysv/linux/sysconf.c). The
            // kernel also caps it at 3/4 of _STK_LIM (kernel/exec.c
            // exec_args_limit); glibc does not report that, so nor do we.
            struct rlimit rl;
            if (nlibc_getrlimit(RLIMIT_STACK, &rl) < 0)
                return 131072;
            // Unlimited is the guest's ~0, so glibc's quarter of it.
            uint64_t quarter = rl.rlim_cur == RLIM_INFINITY ?
                    UINT64_MAX / 4 : (uint64_t) rl.rlim_cur / 4;
            return quarter > 131072 ? (long) quarter : 131072;
        }
        default:
            errno = EINVAL;
            return -1;
    }
}

// The guest's rusage layout follows the TASK's ABI -- kernel/resource.c's
// write_guest_rusage_abi picks between the 64-bit and 32-bit shapes -- so
// unlike everything else here, this reads back in whichever shape the guest
// image that exec'd would have used.
int nlibc_getrusage(int who, void *usage) {
    NATIVE_FRAME;
    if (usage == NULL)
        return nlibc_fail(_EFAULT);
    // RUSAGE_SELF is 0 and RUSAGE_CHILDREN is -1 on both sides.
    size_t size = guest_abi_is_64bit(current->abi) ?
            sizeof(struct amd64_rusage_) : sizeof(struct rusage_);
    guest_addr_t guest_usage = native_scratch_alloc(size);
    if (guest_usage == 0)
        return nlibc_fail(_ENOMEM);
    sqword_t res = native_syscall(NATIVE_SYS_getrusage, who, guest_usage);
    if (res < 0)
        return nlibc_fail((int) res);

    struct rusage *out = usage;
    memset(out, 0, sizeof(*out));
    if (guest_abi_is_64bit(current->abi)) {
        struct amd64_rusage_ guest;
        if (native_scratch_get(&guest, guest_usage, sizeof(guest)) < 0)
            return nlibc_fail(_EFAULT);
        out->ru_utime.tv_sec = guest.utime.sec;
        out->ru_utime.tv_usec = guest.utime.usec;
        out->ru_stime.tv_sec = guest.stime.sec;
        out->ru_stime.tv_usec = guest.stime.usec;
        out->ru_maxrss = guest.maxrss;
        out->ru_minflt = guest.minflt;
        out->ru_majflt = guest.majflt;
        out->ru_nvcsw = guest.nvcsw;
        out->ru_nivcsw = guest.nivcsw;
    } else {
        struct rusage_ guest;
        if (native_scratch_get(&guest, guest_usage, sizeof(guest)) < 0)
            return nlibc_fail(_EFAULT);
        out->ru_utime.tv_sec = guest.utime.sec;
        out->ru_utime.tv_usec = guest.utime.usec;
        out->ru_stime.tv_sec = guest.stime.sec;
        out->ru_stime.tv_usec = guest.stime.usec;
        out->ru_maxrss = guest.maxrss;
        out->ru_minflt = guest.minflt;
        out->ru_majflt = guest.majflt;
        out->ru_nvcsw = guest.nvcsw;
        out->ru_nivcsw = guest.nivcsw;
    }
    return 0;
}

// --------------------------------------------------- threads a program makes
//
// A native program may create its own pthreads -- SmallCLUE runs its editor on
// one (nextvi_app.c). Those are raw host threads, so AOK's `current` is NULL on
// them, and the first shim call that touches the fd table dereferenced it and
// took the whole app down with EXC_BAD_ACCESS. That is the worst possible
// outcome: not the applet failing, the process dying.
//
// pthread_create is wrapped so a thread inherits the task of whoever created
// it, which is what the program already assumes -- it expects its threads to
// share the process's descriptors and cwd.
//
// The two host threads then share one struct task. That is right for the
// pattern in use here, where the creator blocks in pthread_join and only one
// runs at a time, and it is what exsh will want for its own threads. Genuinely
// concurrent use of the same task from two threads is not made safe by this;
// it would need the task's own locking to be audited for it.

// The per-invocation token (kernel/native.h). __thread, seeded from a global
// counter at program entry and handed to every thread the program creates
// below, so any thread of the run -- including one a signal handler borrows --
// answers with the same value, and no run ever repeats another's. A u64 off an
// atomic counter does not recycle, which matters: a recycled token would hand
// a new run some earlier run's per-token state, and that state holds fd
// NUMBERS that now mean something else.
static __thread uint64_t nlibc_invocation_token_v;

uint64_t nlibc_invocation_token(void) {
    return nlibc_invocation_token_v;
}

void nlibc_invocation_token_assign(void) {
    static _Atomic uint64_t next_token;
    nlibc_invocation_token_v =
        atomic_fetch_add_explicit(&next_token, 1, memory_order_relaxed) + 1;
}

struct nlibc_thread_start {
    void *(*fn)(void *);
    void *arg;
    struct task *task;
    uint64_t token;
};

static void *nlibc_thread_trampoline(void *opaque) {
    struct nlibc_thread_start *start = opaque;
    // Before the assignment below, which is this thread's first touch of a
    // __thread variable: a wake poke landing mid-instantiation would make the
    // handler re-enter malloc and abort the process. See
    // signal_thread_locals_init() in util/sync.c.
    signal_thread_locals_init();
    current = start->task;   // inherit, so the shim has a task to work against
    nlibc_invocation_token_v = start->token;   // same run, same token
    struct task *task = start->task;
    void *(*fn)(void *) = start->fn;
    void *arg = start->arg;
    free(start);
    void *result = fn(arg);
    // Counted out only here: a thread that leaves by pthread_exit stays
    // counted, which only ever keeps an exec from going in place.
    if (task != NULL)
        __atomic_sub_fetch(&task->native_helper_threads, 1, __ATOMIC_ACQ_REL);
    // This thread's syscall marshalling arena is a megabyte of the guest
    // address space, and the program that created the thread is still running
    // in that space. Left behind, a program that starts and finishes threads
    // grows the address space by a megabyte at a time for as long as it runs.
    // (A thread that leaves through pthread_exit or cancellation misses this;
    // the arena then goes when the address space does, as it always did.)
    native_arena_release();
    return result;
}

int nlibc_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                         void *(*fn)(void *), void *arg) {
    if (fn == NULL)
        return EINVAL;
    struct nlibc_thread_start *start = malloc(sizeof(*start));
    if (start == NULL)
        return EAGAIN;
    start->fn = fn;
    start->arg = arg;
    start->task = current;
    start->token = nlibc_invocation_token_v;
    // A program with threads of its own cannot exec in place: they would run
    // on in native code against a task whose image had been replaced
    // (native_exec_in_place_wanted).
    if (current != NULL)
        __atomic_add_fetch(&current->native_helper_threads, 1, __ATOMIC_ACQ_REL);
    int err = pthread_create(thread, attr, nlibc_thread_trampoline, start);
    if (err != 0) {
        if (current != NULL)
            __atomic_sub_fetch(&current->native_helper_threads, 1, __ATOMIC_ACQ_REL);
        free(start);
    }
    return err;
}

// ------------------------------------------------------------------- exit
//
// The host's exit() ends the PROCESS, and a native program shares the app's
// process -- so a plain exit() in an applet terminated AOK-Workstation itself. That is
// how `env` came to take the whole emulator down after its child finished, and
// SmallCLUE calls exit()/_exit() in nine places besides.
//
// A native program is a guest TASK, so ending it means do_exit_group, exactly
// as returning from its main does (kernel/native.c).
// Is there too little stack left below here to survive another level of
// whatever the caller was about to do?
//
// WHY THIS IS IN THE SHIM. A native program runs on a GUEST TASK'S THREAD, whose
// stack is far smaller than the main thread's, while the shells' own recursion
// limits assume otherwise -- bash's FUNCNEST is unset (unlimited) by default and
// zsh's message invites you to raise it. Running off the end therefore does not
// kill one shell, it kills the WHOLE APP, because a native program is a function
// call inside it. Measured before this existed: `r() { r; }; r` in native bash
// took the ish process down, and the `echo` after it never ran.
//
// Bounds come from pthread, not from arithmetic on a frame address: Darwin's
// pthread_get_stackaddr_np gives the high end and pthread_get_stacksize_np the
// size, so the low end is exact for a guest task thread, the main thread, or any
// future host thread that ends up running a native program. Only "where am I
// now" comes from __builtin_frame_address, which is the one part that must.
//
// A thread's stack never moves, so this is worked out once per thread and what a
// recursing shell pays afterwards is a load and a compare. State is __thread
// because each guest task answers for its own stack -- a re-launched subshell is
// a fresh task on a fresh thread and must work out its own bounds.
//
// The reserve is what still has to fit below the deepest refused call: the rest
// of the caller's frame, the error formatting, and the unwind back out. When the
// platform cannot answer, nothing is refused -- a guess here would break working
// scripts to prevent a crash that might not be coming.
#define NLIBC_STACK_RESERVE (256 * 1024)

static __thread uintptr_t nlibc_stack_floor;
static __thread int nlibc_stack_state;

int nlibc_stack_exhausted(void) {
    if (nlibc_stack_state == 0) {
#if defined(__APPLE__)
        pthread_t self = pthread_self();
        void *high = pthread_get_stackaddr_np(self);
        size_t size = pthread_get_stacksize_np(self);

        if (high != NULL && size > (size_t) (2 * NLIBC_STACK_RESERVE)) {
            nlibc_stack_floor = (uintptr_t) high - size + NLIBC_STACK_RESERVE;
            nlibc_stack_state = 1;
        } else
#endif
            nlibc_stack_state = -1;
    }
    if (nlibc_stack_state != 1)
        return 0;
    return (uintptr_t) __builtin_frame_address(0) <= nlibc_stack_floor;
}

noreturn void nlibc_exit(int status) {
    nlibc_flush_std();
    // A fatal signal deferred while the program was inside host stdio (see
    // nlibc_stdio_defer_fatal) is still pending here. Take it now that the
    // streams are flushed, closed and unlocked, so the task reports
    // died-by-signal -- what ^C on a blocked native reader should look like
    // to its parent -- rather than the error-path exit code the deferral
    // detoured it into.
    native_checkpoint();
    do_exit_group((status & 0xff) << 8);
}

// abort(), the program's and not the app's.
//
// Left to the host it raises SIGABRT in the one process there is, and every
// session goes with the program: build 558's Organizer crash on an iPad was a
// Rust panic in native helix (tokio's reactor met an error it does not
// expect; deps/rust-native is panic=abort), and the abort it ended in was the
// app's. "A crash either way" was the reason for leaving it alone, and it is
// not the same crash.
//
// Linux's abort raises SIGABRT for a handler to see -- one that returns
// changes nothing, and one that never returns (longjmp, exit) is the program's
// business -- and then the process dies of SIGABRT whatever the handler or
// the mask said. So: the signal to this thread's task, a checkpoint to run a
// handler there, and the task group ends with SIGABRT as its wait status,
// which a shell reports as "Aborted" and 134.
//
// A program's own threads (nlibc_pthread_create) are host threads sharing its
// one task, so whichever of them aborts ends the program, there -- as a fatal
// signal taken at one of their checkpoints always has. The others are not
// stopped by that: they run on in the program's code against a task that is
// gone, every call into the shim fails, and a Rust thread that sees its
// runtime fail panics in its turn. That second abort is the case below with
// no task: the thread ends, and only the thread. (Rust's own join() does it
// at once -- it panics when the thread it waited for left without a result.)
noreturn void nlibc_abort(void) {
    if (native_have_task()) {
        native_syscall(NATIVE_SYS_tgkill, native_syscall(NATIVE_SYS_getpid),
                native_syscall(NATIVE_SYS_gettid), SIGABRT_);
        native_checkpoint();
        // No flush of stdio: abort() makes no promise of one, and the stream
        // another thread is in the middle of writing is locked.
        do_exit_group(SIGABRT_);
    }
    pthread_exit(NULL);
}

#if defined(__APPLE__)
// Darwin's assert() calls this, and the host's version prints to the app's
// stderr and aborts the app. The message goes to the program's stderr, in
// Darwin's words, and the program aborts.
noreturn void nlibc_assert_rtn(const char *func, const char *file, int line, const char *expr) {
    char message[512];
    int n;
    if (func != NULL)
        n = snprintf(message, sizeof(message), "Assertion failed: (%s), function %s, file %s, line %d.\n",
                     expr, func, file, line);
    else
        n = snprintf(message, sizeof(message), "Assertion failed: (%s), file %s, line %d.\n", expr, file, line);
    if (n > (int) sizeof(message) - 1)
        n = (int) sizeof(message) - 1;
    if (n > 0 && native_have_task())
        nlibc_write(2, message, (size_t) n);
    nlibc_abort();
}
#endif
