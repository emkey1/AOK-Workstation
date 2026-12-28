#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#if defined(__APPLE__)
#include <netinet/tcp.h>
#endif
#include "debug.h"
#include "kernel/personality.h"
#include "kernel/fs.h"
#include "kernel/time.h"
#include "fs/devices.h"
#include "fs/fd.h"
#include "fs/poll.h"
#include "fs/tty.h"
#include "kernel/calls.h"

static int user_read_or_zero(guest_addr_t addr, void *data, size_t size) {
    if (addr == 0)
        memset(data, 0, size);
    else if (user_read(addr, data, size))
        return _EFAULT;
    return 0;
}

static bool poll_trace_comm(const char *comm) {
    if (comm == NULL)
        return false;
    return strcmp(comm, "apk") == 0 ||
        strcmp(comm, "apt") == 0 ||
        strcmp(comm, "apt-get") == 0 ||
        strncmp(comm, "http", 4) == 0 ||
        strcmp(comm, "wget") == 0 ||
        strcmp(comm, "curl") == 0 ||
        strcmp(comm, "ping") == 0 ||
        strcmp(comm, "cat") == 0 ||
        strcmp(comm, "grep") == 0 ||
        strcmp(comm, "which") == 0 ||
        strcmp(comm, "install") == 0 ||
        strncmp(comm, "deboots", 7) == 0 ||
        strncmp(comm, "debootstrap", 11) == 0 ||
        strncmp(comm, "update-ca-certi", 15) == 0;
}

static bool poll_trace_short_timeout(const struct timespec *timeout_ts_ptr, int timeout_trace) {
    if (!ENV_SWITCH("ISH_TRACE_POLL_WAIT"))
        return false;
    if (timeout_ts_ptr != NULL) {
        if (timeout_ts_ptr->tv_sec < 0 || timeout_ts_ptr->tv_sec > 2)
            return false;
        return true;
    }
    if (timeout_trace < 0)
        return false;
    return timeout_trace <= 2000;
}

static void poll_trace_short_wait_fd(struct fd *fd, int requested, int ready, int revents, const char *phase) {
    if (current == NULL || fd == NULL)
        return;
    if ((requested & (POLL_READ | POLL_PRI | POLL_HUP | POLL_ERR | POLL_WRITE)) == 0)
        return;
    if (fd->ops == &tty_dev.fd) {
        struct tty *tty = fd->tty;
        printk("INFO: wait %s pid=%d comm=%s tty=%d:%d requested=%#x ready=%#x revents=%#x\n",
               phase, current->pid, current->comm,
               tty != NULL && tty->driver != NULL ? tty->driver->major : -1,
               tty != NULL ? tty->num : -1,
               requested, ready, revents);
        return;
    }

    printk("INFO: wait %s pid=%d comm=%s real=%d requested=%#x ready=%#x revents=%#x file=%p\n",
           phase, current->pid, current->comm, fd->real_fd,
           requested, ready, revents, (void *) fd);
}

static bool poll_trace_net_enabled(void) {
    if (!ENV_SWITCH("ISH_TRACE_POLL_NET"))
        return false;
    if (current == NULL)
        return false;
    return poll_trace_comm(current->comm);
}

static void poll_trace_net_fd(struct fd *fd, int requested, int ready, int revents, const char *phase) {
    if (fd == NULL || !poll_trace_net_enabled())
        return;

    if (fd->ops == &tty_dev.fd) {
        struct tty *tty = fd->tty;
        printk("INFO: net poll %s pid=%d comm=%s tty=%d:%d requested=%#x ready=%#x revents=%#x\n",
               phase, current->pid, current->comm,
               tty != NULL ? tty->driver->major : -1,
               tty != NULL ? tty->num : -1,
               requested, ready, revents);
        return;
    }

    char path[MAX_PATH];
    path[0] = '\0';
    generic_getpath(fd, path);
    printk("INFO: net poll %s pid=%d comm=%s real=%d requested=%#x ready=%#x revents=%#x path=%s\n",
           phase, current->pid, current->comm, fd->real_fd, requested, ready, revents, path);
}

#define SELECT_READ (POLL_READ | POLL_HUP | POLL_ERR)
#define SELECT_WRITE (POLL_WRITE | POLL_ERR)
#define SELECT_EX (POLL_PRI)
struct select_context {
    char *readfds;
    char *writefds;
    char *exceptfds;
    // What was asked of each fd, since the sets above are cleared to take
    // the answer.
    char *want_read;
    char *want_write;
    char *want_except;
};
static int select_event_callback(void *context, int types, union poll_fd_info info) {
    struct select_context *c = context;
    // Linux's core_sys_select bumps the return count once per descriptor set
    // the fd is reported in, so an fd that is both readable and writable
    // contributes 2. Count the sets rather than the fd.
    //
    // And only in the sets the fd was passed in. POLL_ERR belongs to both
    // SELECT_READ and SELECT_WRITE, so a pipe's write end whose reader had
    // gone, asked about for writing only, came back in the read set too and
    // counted twice.
    int count = 0;
    if ((types & SELECT_READ) && bit_test(info.fd, c->want_read)) {
        bit_set(info.fd, c->readfds);
        count++;
    }
    if ((types & SELECT_WRITE) && bit_test(info.fd, c->want_write)) {
        bit_set(info.fd, c->writefds);
        count++;
    }
    if ((types & SELECT_EX) && bit_test(info.fd, c->want_except)) {
        bit_set(info.fd, c->exceptfds);
        count++;
    }
    return count;
}

static void select_trace_net_fd(struct fd *fd, int requested, int ready, const char *phase) {
    if (fd == NULL || !poll_trace_net_enabled())
        return;

    if (fd->ops == &tty_dev.fd) {
        struct tty *tty = fd->tty;
        fprintf(stderr, "ish-select: %s pid=%d comm=%s tty=%d:%d requested=%#x ready=%#x\n",
               phase, current->pid, current->comm,
               tty != NULL ? tty->driver->major : -1,
               tty != NULL ? tty->num : -1,
               requested, ready);
        return;
    }

    char path[MAX_PATH];
    path[0] = '\0';
    generic_getpath(fd, path);
    int recv_q = -1;
    int so_error = -1;
#if defined(__APPLE__)
    struct tcp_connection_info tcp_info = {};
    socklen_t tcp_info_len = sizeof(tcp_info);
    bool have_tcp_info = false;
#endif
    if (fd->real_fd >= 0) {
        (void) ioctl(fd->real_fd, FIONREAD, &recv_q);
        socklen_t so_error_len = sizeof(so_error);
        if (getsockopt(fd->real_fd, SOL_SOCKET, SO_ERROR, &so_error, &so_error_len) < 0)
            so_error = -1;
#if defined(__APPLE__)
        have_tcp_info = getsockopt(fd->real_fd, IPPROTO_TCP, TCP_CONNECTION_INFO,
                                   &tcp_info, &tcp_info_len) == 0;
#endif
    }
    fprintf(stderr, "ish-select: %s pid=%d comm=%s real=%d requested=%#x ready=%#x recv_q=%d so_error=%d path=%s\n",
           phase, current->pid, current->comm, fd->real_fd, requested, ready, recv_q, so_error, path);
#if defined(__APPLE__)
    if (have_tcp_info) {
        fprintf(stderr, "ish-select-tcp: %s pid=%d comm=%s real=%d state=%u options=%#x flags=%#x snd_sbbytes=%u snd_cwnd=%u snd_wnd=%u rcv_wnd=%u rtt=%u srtt=%u txbytes=%llu rxbytes=%llu retrans=%llu\n",
               phase, current->pid, current->comm, fd->real_fd,
               tcp_info.tcpi_state, tcp_info.tcpi_options, tcp_info.tcpi_flags,
               tcp_info.tcpi_snd_sbbytes, tcp_info.tcpi_snd_cwnd,
               tcp_info.tcpi_snd_wnd, tcp_info.tcpi_rcv_wnd,
               tcp_info.tcpi_rttcur, tcp_info.tcpi_srtt,
               (unsigned long long) tcp_info.tcpi_txbytes,
               (unsigned long long) tcp_info.tcpi_rxbytes,
               (unsigned long long) tcp_info.tcpi_txretransmitbytes);
    }
#endif
}

static bool select_timeout_valid(struct timespec timeout_ts) {
    return timeout_ts.tv_sec >= 0 && timeout_ts.tv_nsec >= 0 && timeout_ts.tv_nsec < 1000000000;
}

static int read_select_timeout(enum guest_abi abi, guest_addr_t timeout_addr, struct timespec *timeout_ts) {
    struct timeval timeout_timeval;
    if (read_guest_timeval_abi(abi, timeout_addr, &timeout_timeval))
        return _EFAULT;
    timeout_ts->tv_sec = timeout_timeval.tv_sec;
    timeout_ts->tv_nsec = timeout_timeval.tv_usec * 1000;
    *timeout_ts = timespec_normalize(*timeout_ts);
    return 0;
}

static int read_pselect_timeout(enum guest_abi abi, guest_addr_t timeout_addr, struct timespec *timeout_ts) {
    if (read_guest_timespec_abi(abi, timeout_addr, timeout_ts))
        return _EFAULT;
    if (!select_timeout_valid(*timeout_ts))
        return _EINVAL;
    return 0;
}

static int read_ppoll_timeout(enum guest_abi abi, guest_addr_t timeout_addr, struct timespec *timeout_ts, int *timeout_ms) {
    if (read_guest_timespec_abi(abi, timeout_addr, timeout_ts))
        return _EFAULT;
    if (!select_timeout_valid(*timeout_ts))
        return _EINVAL;
    int64_t timeout_ms64 = timeout_ts->tv_sec * 1000 + timeout_ts->tv_nsec / 1000000;
    *timeout_ms = timeout_ms64 > INT_MAX ? INT_MAX : (int) timeout_ms64;
    return 0;
}

// select, pselect6 and ppoll leave the time that was left in the caller's
// timeout, whatever they answer. A loop that waits again with the same one, after
// a signal or for the rest of what it is reading, counts on that to end. Not for
// a wait of no time at all, nor under STICKY_TIMEOUTS, and a timeout that cannot
// be written is no error (Linux's poll_select_finish).
static dword_t timeout_left(dword_t result, enum guest_abi abi, bool timeval, guest_addr_t addr,
        const struct timespec *asked, struct timespec start) {
    if (addr == 0 || (asked->tv_sec == 0 && asked->tv_nsec == 0) ||
            (current->group->personality & STICKY_TIMEOUTS_))
        return result;
    struct timespec left = timespec_subtract(*asked,
            timespec_subtract(timespec_now(CLOCK_MONOTONIC), start));
    if (!timespec_positive(left))
        left = (struct timespec) {0};
    if (timeval) {
        struct timeval tv = {.tv_sec = left.tv_sec, .tv_usec = (suseconds_t) (left.tv_nsec / 1000)};
        (void) write_guest_timeval_abi(abi, addr, &tv);
    } else {
        (void) write_guest_timespec_abi(abi, addr, &left);
    }
    return result;
}

// What a look at `fd` says of `events`: what poll_wait would report of it.
static int poll_look_for(struct fd *fd, int events) {
    return poll_look(fd, events) & (events | POLL_ERR | POLL_HUP | POLL_NVAL);
}

static int select_events(fd_t i, char *read, char *write, char *except) {
    return (bit_test(i, read) ? SELECT_READ : 0) | (bit_test(i, write) ? SELECT_WRITE : 0) |
        (bit_test(i, except) ? SELECT_EX : 0);
}

static dword_t sys_select_common(fd_t nfds, guest_addr_t readfds_addr, guest_addr_t writefds_addr,
        guest_addr_t exceptfds_addr, const struct timespec *timeout_ts_ptr) {
    // nfds is entirely the guest's, and everything below is sized from it on
    // the STACK -- three bitmap VLAs and an array of fd pointers. A negative
    // nfds made BITS_SIZE compute an enormous size and the memset walked off
    // the stack, taking the whole emulator down with SIGBUS; a merely huge one
    // did the same more slowly. Linux checks both, differently: negative is
    // EINVAL, and anything past the fd table is clamped rather than refused
    // (core_sys_select), so a caller passing FD_SETSIZE on a small table still
    // works.
    if (nfds < 0)
        return _EINVAL;
    lock(&current->files->lock, 0);
    fd_t max_fds = (fd_t) current->files->size;
    unlock(&current->files->lock);
    // (Linux's table has at least 64 slots, so a descriptor below that which is
    // not open is EBADF, not one past the end.)
    if (max_fds < 64)
        max_fds = 64;
    if (nfds > max_fds)
        nfds = max_fds;

    size_t fdset_size = BITS_SIZE(nfds);
    char readfds[fdset_size];
    if (user_read_or_zero(readfds_addr, readfds, fdset_size))
        return _EFAULT;
    char writefds[fdset_size];
    if (user_read_or_zero(writefds_addr, writefds, fdset_size))
        return _EFAULT;
    char exceptfds[fdset_size];
    if (user_read_or_zero(exceptfds_addr, exceptfds, fdset_size))
        return _EFAULT;
    // What was asked, kept for select_event_callback: the sets themselves are
    // cleared to take the answer.
    char want_read[fdset_size], want_write[fdset_size], want_except[fdset_size];
    memcpy(want_read, readfds, fdset_size);
    memcpy(want_write, writefds, fdset_size);
    memcpy(want_except, exceptfds, fdset_size);
    struct timespec timeout_ts = {};
    if (timeout_ts_ptr != NULL)
        timeout_ts = *timeout_ts_ptr;

    STRACE("select(%d, %#llx, %#llx, %#llx, %s{%lds %ldns}) ",
            nfds, (unsigned long long) readfds_addr, (unsigned long long) writefds_addr,
            (unsigned long long) exceptfds_addr,
            timeout_ts_ptr == NULL ? "NULL " : "", timeout_ts.tv_sec, timeout_ts.tv_nsec);

    struct fd *files[nfds != 0 ? nfds : 1];
    memset(files, 0, sizeof(files));
    int add_err = 0;
    int err = 0;
    struct poll *poll = NULL;
    bool trace_short_select = poll_trace_short_timeout(timeout_ts_ptr, -1);
    struct select_context context = {readfds, writefds, exceptfds, want_read, want_write, want_except};

    for (fd_t i = 0; i < nfds; i++) {
        int events = 0;
        if (bit_test(i, readfds))
            events |= SELECT_READ;
        if (bit_test(i, writefds))
            events |= SELECT_WRITE;
        if (bit_test(i, exceptfds))
            events |= SELECT_EX;
        if (events != 0) {
            STRACE("%d{%s%s%s} ", i,
                    bit_test(i, readfds) ? "r" : "",
                    bit_test(i, writefds) ? "w" : "",
                    bit_test(i, exceptfds) ? "x" : "");
            struct fd *fd = f_get_retain(i);
            // (O_PATH: not an open file, so EBADF like a closed one)
            if (fd != NULL && (fd->flags & O_PATH_)) {
                fd_close(fd);
                fd = NULL;
            }
            if (fd == NULL) {
                for (fd_t j = 0; j < i; j++) {
                    if (files[j] != NULL)
                        fd_close(files[j]);
                }
                return _EBADF;
            }
            files[i] = fd;
        }
    }
    STRACE("...\n");

    memset(readfds, 0, fdset_size);
    memset(writefds, 0, fdset_size);
    memset(exceptfds, 0, fdset_size);

    // Look first, as sys_poll_common does.
    for (fd_t i = 0; i < nfds; i++) {
        if (files[i] == NULL)
            continue;
        int ready = poll_look_for(files[i], select_events(i, want_read, want_write, want_except));
        if (ready != 0)
            err += select_event_callback(&context, ready, (union poll_fd_info) i);
    }
    if (err > 0) {
        current->poll_restart_valid = false; // poll_wait's, for a wait taken up again
        goto out;
    }
    // Nor for one that only wanted a look.
    if (timeout_ts_ptr != NULL && timeout_ts.tv_sec == 0 && timeout_ts.tv_nsec == 0) {
        err = poll_looked();
        goto out;
    }

    poll = poll_create();
    if (IS_ERR(poll)) {
        err = PTR_ERR(poll);
        poll = NULL;
        goto out;
    }
    for (fd_t i = 0; i < nfds; i++) {
        if (files[i] == NULL)
            continue;
        add_err = poll_add_fd(poll, files[i], -1, select_events(i, want_read, want_write, want_except),
                (union poll_fd_info) i);
        if (add_err < 0)
            goto out;
    }

    if (poll_trace_net_enabled()) {
        for (fd_t i = 0; i < nfds; i++) {
            if (files[i] == NULL)
                continue;
            int requested = 0;
            if (bit_test(i, want_read))
                requested |= SELECT_READ;
            if (bit_test(i, want_write))
                requested |= SELECT_WRITE;
            if (bit_test(i, want_except))
                requested |= SELECT_EX;
            if (requested == 0)
                continue;
            int ready = files[i]->ops->poll ? files[i]->ops->poll(files[i]) : 0;
            select_trace_net_fd(files[i], requested, ready, "enter");
        }
    }
    if (trace_short_select) {
        printk("INFO: wait select enter pid=%d comm=%s nfds=%d timeout=%lds.%09ld\n",
               current != NULL ? current->pid : -1,
               current != NULL ? current->comm : "?",
               nfds,
               timeout_ts_ptr != NULL ? timeout_ts.tv_sec : -1L,
               timeout_ts_ptr != NULL ? timeout_ts.tv_nsec : -1L);
        for (fd_t i = 0; i < nfds; i++) {
            if (files[i] == NULL)
                continue;
            int requested = 0;
            if (bit_test(i, want_read))
                requested |= SELECT_READ;
            if (bit_test(i, want_write))
                requested |= SELECT_WRITE;
            if (bit_test(i, want_except))
                requested |= SELECT_EX;
            if (requested == 0)
                continue;
            int ready = files[i]->ops->poll ? files[i]->ops->poll(files[i]) : 0;
            poll_trace_short_wait_fd(files[i], requested, ready, 0, "select-enter");
        }
    }

    TASK_MAY_BLOCK {
        err = poll_wait(poll, select_event_callback, &context, timeout_ts_ptr == NULL ? NULL : &timeout_ts);
    }
out:
    STRACE("%d end select ", current->pid);
    for (fd_t i = 0; i < nfds; i++) {
        if (bit_test(i, readfds) || bit_test(i, writefds) || bit_test(i, exceptfds)) {
            STRACE("%d{%s%s%s} ", i,
                    bit_test(i, readfds) ? "r" : "",
                    bit_test(i, writefds) ? "w" : "",
                    bit_test(i, exceptfds) ? "x" : "");
        }
    }
    if (poll != NULL)
        poll_destroy(poll);
    if (add_err < 0)
        err = add_err;

    if (err >= 0 && poll_trace_net_enabled()) {
        for (fd_t i = 0; i < nfds; i++) {
            if (files[i] == NULL)
                continue;
            int revents = 0;
            if (bit_test(i, readfds))
                revents |= SELECT_READ;
            if (bit_test(i, writefds))
                revents |= SELECT_WRITE;
            if (bit_test(i, exceptfds))
                revents |= SELECT_EX;
            if (revents == 0)
                continue;
            int ready = files[i]->ops->poll ? files[i]->ops->poll(files[i]) : 0;
            select_trace_net_fd(files[i], revents, ready, "exit");
        }
    }
    if (err >= 0 && trace_short_select) {
        printk("INFO: wait select exit pid=%d comm=%s err=%d\n",
               current != NULL ? current->pid : -1,
               current != NULL ? current->comm : "?",
               err);
        for (fd_t i = 0; i < nfds; i++) {
            if (files[i] == NULL)
                continue;
            int ready = files[i]->ops->poll ? files[i]->ops->poll(files[i]) : 0;
            int revents = 0;
            if (bit_test(i, readfds))
                revents |= SELECT_READ;
            if (bit_test(i, writefds))
                revents |= SELECT_WRITE;
            if (bit_test(i, exceptfds))
                revents |= SELECT_EX;
            poll_trace_short_wait_fd(files[i], revents, ready, revents, "select-exit");
        }
    }
    for (fd_t i = 0; i < nfds; i++) {
        if (files[i] != NULL)
            fd_close(files[i]);
    }
    if (err < 0)
        return err;

    if (readfds_addr && user_write(readfds_addr, readfds, fdset_size))
        return _EFAULT;
    if (writefds_addr && user_write(writefds_addr, writefds, fdset_size))
        return _EFAULT;
    if (exceptfds_addr && user_write(exceptfds_addr, exceptfds, fdset_size))
        return _EFAULT;
    return err;
}

static dword_t select_timed(enum guest_abi abi, fd_t nfds, guest_addr_t readfds_addr,
        guest_addr_t writefds_addr, guest_addr_t exceptfds_addr, guest_addr_t timeout_addr) {
    struct timespec start = timespec_now(CLOCK_MONOTONIC);
    struct timespec timeout_ts = {};
    const struct timespec *timeout_ts_ptr = NULL;
    if (timeout_addr != 0) {
        int err = read_select_timeout(abi, timeout_addr, &timeout_ts);
        if (err < 0)
            return err;
        timeout_ts_ptr = &timeout_ts;
    }
    return timeout_left(sys_select_common(nfds, readfds_addr, writefds_addr, exceptfds_addr, timeout_ts_ptr),
            abi, true, timeout_addr, &timeout_ts, start);
}

dword_t sys_select(fd_t nfds, addr_t readfds_addr, addr_t writefds_addr, addr_t exceptfds_addr, addr_t timeout_addr) {
    return select_timed(GUEST_ABI_I386, nfds, readfds_addr, writefds_addr, exceptfds_addr, timeout_addr);
}

// i386's first select(2), 82: one argument, which points at the five.
dword_t sys_old_select(addr_t args_addr) {
    struct {
        sdword_t nfds;
        addr_t readfds, writefds, exceptfds, timeout;
    } args;
    if (user_get(args_addr, args))
        return _EFAULT;
    return sys_select(args.nfds, args.readfds, args.writefds, args.exceptfds, args.timeout);
}

dword_t sys_select_amd64(fd_t nfds, addr_t readfds_addr, addr_t writefds_addr, addr_t exceptfds_addr, addr_t timeout_addr) {
    return sys_select_amd64_guest(nfds, readfds_addr, writefds_addr, exceptfds_addr, timeout_addr);
}

dword_t sys_select_amd64_guest(fd_t nfds, guest_addr_t readfds_addr, guest_addr_t writefds_addr,
        guest_addr_t exceptfds_addr, guest_addr_t timeout_addr) {
    return select_timed(GUEST_ABI_AMD64, nfds, readfds_addr, writefds_addr, exceptfds_addr, timeout_addr);
}

struct poll_context {
    struct pollfd_ *polls;
    struct fd **files;
    int nfds;
};

// Entry used to sort pollfd indices by the underlying `struct fd *` identity,
// so pollfd_ entries for the same fd (a program may list one fd more than
// once) end up adjacent and can be merged in a single linear pass.
struct poll_merge_entry {
    struct fd *file;
    word_t events;
};

static int poll_merge_entry_cmp(const void *a, const void *b) {
    struct fd *fa = ((const struct poll_merge_entry *) a)->file;
    struct fd *fb = ((const struct poll_merge_entry *) b)->file;
    if (fa < fb) return -1;
    if (fa > fb) return 1;
    return 0;
}

#define POLL_ALWAYS_LISTENING (POLL_ERR|POLL_HUP|POLL_NVAL)
static int poll_event_callback(void *context, int types, union poll_fd_info info) {
    struct poll_context *c = context;
    struct pollfd_ *polls = c->polls;
    int nfds = c->nfds;
    // Linux's do_sys_poll counts every pollfd entry that ends up with a
    // non-zero revents, so the same fd listed several times counts once per
    // entry. An entry whose ready types are all masked out by its own events
    // is not ready and must not be counted.
    int res = 0;
    for (int i = 0; i < nfds; i++) {
        if (c->files[i] == info.ptr) {
            polls[i].revents = types & (polls[i].events | POLL_ALWAYS_LISTENING);
            if (polls[i].revents != 0)
                res++;
        }
    }
    return res;
}
dword_t sys_poll_common(guest_addr_t fds, dword_t nfds, const struct timespec *timeout_ts_ptr, int_t timeout_trace) {
    STRACE("poll(%#llx, %d, %d)", (unsigned long long) fds, nfds, timeout_trace);
    // Same stack-VLA exposure as select above, and Linux bounds it the other
    // way: do_sys_poll refuses anything over RLIMIT_NOFILE outright rather
    // than clamping, because a pollfd array that large is a caller bug.
    if (nfds > (dword_t) rlimit(RLIMIT_NOFILE_))
        return _EINVAL;
    dword_t slots = nfds != 0 ? nfds : 1;   // C has no array of none
    struct pollfd_ polls[slots];
    if (fds != 0 || nfds != 0)
        if (user_read(fds, polls, sizeof(struct pollfd_) * nfds))
            return _EFAULT;
    struct poll *poll = NULL;

    for (unsigned i = 0; i < nfds; i++)
        STRACE(" {%d, %#x}", polls[i].fd, polls[i].events);
    STRACE("...\n");

    struct fd *files[slots];
    int add_err = 0;
    for (unsigned i = 0; i < nfds; i++) {
        files[i] = f_get_retain(polls[i].fd);
        // An O_PATH descriptor is POLLNVAL, as a closed one is.
        if (files[i] != NULL && (files[i]->flags & O_PATH_)) {
            fd_close(files[i]);
            files[i] = NULL;
        }
        // clear revents, which is reused to mark whether a pollfd has been added or not
        polls[i].revents = 0;
    }
    // Look before getting ready to wait, as Linux does. Most calls find
    // something, and a poll to wait with costs a kqueue, a filter for every
    // file, and closing it again. A negative descriptor is left out; one that
    // is not open is something to report too (POLLNVAL), and is counted.
    int res = 0;
    bool trace_short_poll = poll_trace_short_timeout(timeout_ts_ptr, timeout_trace);
    struct poll_merge_entry merge[slots];
    for (unsigned i = 0; i < nfds; i++) {
        if (files[i] != NULL)
            polls[i].revents = poll_look_for(files[i], polls[i].events) &
                (polls[i].events | POLL_ALWAYS_LISTENING);
        else if (polls[i].fd >= 0)
            polls[i].revents = POLL_NVAL;
        res += polls[i].revents != 0;
    }
    if (res > 0) {
        current->poll_restart_valid = false; // poll_wait's, for a wait taken up again
        goto out;
    }
    // Nor for one that only wanted a look.
    if (timeout_ts_ptr != NULL && timeout_ts_ptr->tv_sec == 0 && timeout_ts_ptr->tv_nsec == 0) {
        res = poll_looked();
        goto out;
    }
    poll = poll_create();
    if (IS_ERR(poll)) {
        res = PTR_ERR(poll);
        poll = NULL;
        goto out;
    }

    // Convert polls array into poll_add_fd calls, merging duplicate fds'
    // event bits together. Sort by `struct fd *` identity so duplicates end
    // up adjacent -- O(n log n) instead of the previous O(n^2) all-pairs scan.
    unsigned nmerge = 0;
    for (unsigned i = 0; i < nfds; i++) {
        if (polls[i].fd < 0)
            continue;
        merge[nmerge].file = files[i];
        merge[nmerge].events = polls[i].events;
        nmerge++;
    }
    qsort(merge, nmerge, sizeof(merge[0]), poll_merge_entry_cmp);
    for (unsigned i = 0; i < nmerge; ) {
        struct fd *file = merge[i].file;
        word_t events = merge[i].events;
        unsigned j = i + 1;
        while (j < nmerge && merge[j].file == file) {
            events |= merge[j].events;
            j++;
        }
        i = j;
        if (file == NULL)
            continue;

        add_err = poll_add_fd(poll, file, -1, events | POLL_ALWAYS_LISTENING, (union poll_fd_info) (void *) file);
        if (add_err < 0)
            goto out;
    }

    struct poll_context context = {polls, files, nfds};
    if (poll_trace_net_enabled()) {
        for (unsigned i = 0; i < nfds; i++) {
            if (files[i] == NULL)
                continue;
            int ready = files[i]->ops->poll ? files[i]->ops->poll(files[i]) : 0;
            poll_trace_net_fd(files[i], polls[i].events | POLL_ALWAYS_LISTENING, ready, polls[i].revents, "enter");
        }
    }
    if (trace_short_poll) {
        printk("INFO: wait poll enter pid=%d comm=%s nfds=%u timeout_ms=%d\n",
               current != NULL ? current->pid : -1,
               current != NULL ? current->comm : "?",
               nfds, timeout_trace);
        for (unsigned i = 0; i < nfds; i++) {
            int ready = files[i] != NULL && files[i]->ops->poll ? files[i]->ops->poll(files[i]) : 0;
            if (files[i] == NULL)
                continue;
            poll_trace_short_wait_fd(files[i], polls[i].events, ready, polls[i].revents, "poll-enter");
        }
    }
    struct timespec mutable_timeout;
    struct timespec *poll_timeout = NULL;
    if (timeout_ts_ptr != NULL) {
        mutable_timeout = *timeout_ts_ptr;
        poll_timeout = &mutable_timeout;
    }
    TASK_MAY_BLOCK {
        res = poll_wait(poll, poll_event_callback, &context, poll_timeout);
    }
out:
    if (poll != NULL)
        poll_destroy(poll);
    STRACE("%d end poll", current->pid);
    if (poll_trace_net_enabled()) {
        printk("INFO: net poll return pid=%d comm=%s res=%d timeout_ms=%d\n",
               current->pid, current->comm, res, timeout_trace);
        for (unsigned i = 0; i < nfds; i++) {
            if (files[i] == NULL)
                continue;
            int ready = files[i]->ops->poll ? files[i]->ops->poll(files[i]) : 0;
            poll_trace_net_fd(files[i], polls[i].events | POLL_ALWAYS_LISTENING, ready, polls[i].revents, "exit");
        }
    }
    if (trace_short_poll) {
        printk("INFO: wait poll exit pid=%d comm=%s res=%d timeout_ms=%d\n",
               current != NULL ? current->pid : -1,
               current != NULL ? current->comm : "?",
               res, timeout_trace);
        for (unsigned i = 0; i < nfds; i++) {
            int ready = files[i] != NULL && files[i]->ops->poll ? files[i]->ops->poll(files[i]) : 0;
            if (files[i] == NULL)
                continue;
            poll_trace_short_wait_fd(files[i], polls[i].events, ready, polls[i].revents, "poll-exit");
        }
    }
    for (unsigned i = 0; i < nfds; i++) {
        if (files[i] != NULL)
            fd_close(files[i]);
    }

    if (add_err < 0)
        return add_err;
    if (res < 0)
        return res;
    if (fds != 0 || nfds != 0)
        if (user_write(fds, polls, sizeof(struct pollfd_) * nfds))
            return _EFAULT;
    return res;
}

dword_t sys_poll(addr_t fds, dword_t nfds, int_t timeout) {
    return sys_poll_guest(fds, nfds, timeout);
}

dword_t sys_poll_guest(guest_addr_t fds, dword_t nfds, int_t timeout) {
    struct timespec timeout_ts;
    const struct timespec *timeout_ts_ptr = NULL;
    if (timeout >= 0) {
        timeout_ts.tv_sec = timeout / 1000;
        timeout_ts.tv_nsec = (timeout % 1000) * 1000000;
        timeout_ts_ptr = &timeout_ts;
    }
    return sys_poll_common(fds, nfds, timeout_ts_ptr, timeout);
}

dword_t sys_pselect(fd_t nfds, addr_t readfds_addr, addr_t writefds_addr, addr_t exceptfds_addr, addr_t timeout_addr, addr_t sigmask_addr) {
    // a system call can only take 6 parameters, so the last two need to be passed as a pointer to a struct
    struct {
        addr_t mask_addr;
        dword_t mask_size;
    } sigmask = {};
    if (sigmask_addr != 0) {
        if (user_get(sigmask_addr, sigmask))
            return _EFAULT;
    }
    sigset_t_ mask;
    struct timespec start = timespec_now(CLOCK_MONOTONIC);
    struct timespec timeout_ts = {};
    const struct timespec *timeout_ts_ptr = NULL;

    if (timeout_addr != 0) {
        int err = read_pselect_timeout(GUEST_ABI_I386, timeout_addr, &timeout_ts);
        if (err < 0)
            return err;
        timeout_ts_ptr = &timeout_ts;
    }

    if (sigmask.mask_addr != 0) {
        if (sigmask.mask_size != sizeof(sigset_t_))
            return _EINVAL;
        if (user_get(sigmask.mask_addr, mask))
            return _EFAULT;
        sigmask_set_temp(mask);
    }

    // Keep the temporary mask installed until interrupt-exit signal delivery
    // runs. That path knows how to restore saved_mask after deciding whether
    // the pending signal should interrupt the wait.
    return timeout_left(sys_select_common(nfds, readfds_addr, writefds_addr, exceptfds_addr, timeout_ts_ptr),
            GUEST_ABI_I386, false, timeout_addr, &timeout_ts, start);
}

dword_t sys_pselect_amd64(fd_t nfds, addr_t readfds_addr, addr_t writefds_addr, addr_t exceptfds_addr, addr_t timeout_addr, addr_t sigmask_addr) {
    return sys_pselect_amd64_guest(nfds, readfds_addr, writefds_addr, exceptfds_addr, timeout_addr, sigmask_addr);
}

dword_t sys_pselect_amd64_guest(fd_t nfds, guest_addr_t readfds_addr, guest_addr_t writefds_addr,
        guest_addr_t exceptfds_addr, guest_addr_t timeout_addr, guest_addr_t sigmask_addr) {
    struct {
        guest_addr_t mask_addr;
        dword_t mask_size;
    } sigmask = {};
    if (sigmask_addr != 0) {
        if (user_get(sigmask_addr, sigmask))
            return _EFAULT;
    }
    sigset_t_ mask;
    struct timespec start = timespec_now(CLOCK_MONOTONIC);
    struct timespec timeout_ts = {};
    const struct timespec *timeout_ts_ptr = NULL;

    if (timeout_addr != 0) {
        int err = read_pselect_timeout(GUEST_ABI_AMD64, timeout_addr, &timeout_ts);
        if (err < 0)
            return err;
        timeout_ts_ptr = &timeout_ts;
    }

    if (sigmask.mask_addr != 0) {
        if (sigmask.mask_size != sizeof(sigset_t_))
            return _EINVAL;
        if (user_get(sigmask.mask_addr, mask))
            return _EFAULT;
        sigmask_set_temp(mask);
    }

    return timeout_left(sys_select_common(nfds, readfds_addr, writefds_addr, exceptfds_addr, timeout_ts_ptr),
            GUEST_ABI_AMD64, false, timeout_addr, &timeout_ts, start);
}

dword_t sys_pselect_time64(fd_t nfds, addr_t readfds_addr, addr_t writefds_addr, addr_t exceptfds_addr,
        addr_t timeout_addr, addr_t sigmask_addr) {
    struct {
        addr_t mask_addr;
        dword_t mask_size;
    } sigmask = {};
    if (sigmask_addr != 0) {
        if (user_get(sigmask_addr, sigmask))
            return _EFAULT;
    }
    sigset_t_ mask;
    struct timespec start = timespec_now(CLOCK_MONOTONIC);
    struct timespec timeout_ts = {};
    const struct timespec *timeout_ts_ptr = NULL;

    if (timeout_addr != 0) {
        struct timespec64_ timeout_timespec;
        if (user_get(timeout_addr, timeout_timespec))
            return _EFAULT;
        timeout_ts.tv_sec = timeout_timespec.sec;
        timeout_ts.tv_nsec = timespec64_nsec_from_guest(timeout_timespec.nsec);
        if (!select_timeout_valid(timeout_ts))
            return _EINVAL;
        timeout_ts_ptr = &timeout_ts;
    }

    if (sigmask.mask_addr != 0) {
        if (sigmask.mask_size != sizeof(sigset_t_))
            return _EINVAL;
        if (user_get(sigmask.mask_addr, mask))
            return _EFAULT;
        sigmask_set_temp(mask);
    }

    // See sys_pselect(): receive_signals() restores the saved mask after it
    // handles any signal that interrupted the wait.
    return timeout_left(sys_select_common(nfds, readfds_addr, writefds_addr, exceptfds_addr, timeout_ts_ptr),
            GUEST_ABI_AMD64, false, timeout_addr, &timeout_ts, start);
}

static dword_t ppoll_timed(enum guest_abi abi, guest_addr_t fds, dword_t nfds, guest_addr_t timeout_addr,
        guest_addr_t sigmask_addr, dword_t sigsetsize) {
    struct timespec start = timespec_now(CLOCK_MONOTONIC);
    struct timespec timeout_timespec = {};
    const struct timespec *timeout_ptr = NULL;
    int timeout_ms = -1;
    if (timeout_addr != 0) {
        int err = read_ppoll_timeout(abi, timeout_addr, &timeout_timespec, &timeout_ms);
        if (err < 0)
            return err;
        timeout_ptr = &timeout_timespec;
    }

    sigset_t_ mask;
    if (sigmask_addr != 0) {
        if (sigsetsize != sizeof(sigset_t_))
            return _EINVAL;
        if (user_get(sigmask_addr, mask))
            return _EFAULT;
        sigmask_set_temp(mask);
    }

    // Leave restoration to receive_signals() so an interrupting signal is
    // observed against the temporary mask instead of the restored one.
    return timeout_left(sys_poll_common(fds, nfds, timeout_ptr, timeout_ms),
            abi, false, timeout_addr, &timeout_timespec, start);
}

dword_t sys_ppoll(addr_t fds, dword_t nfds, addr_t timeout_addr, addr_t sigmask_addr, dword_t sigsetsize) {
    return ppoll_timed(GUEST_ABI_I386, fds, nfds, timeout_addr, sigmask_addr, sigsetsize);
}

dword_t sys_ppoll_amd64(addr_t fds, dword_t nfds, addr_t timeout_addr, addr_t sigmask_addr, dword_t sigsetsize) {
    return sys_ppoll_amd64_guest(fds, nfds, timeout_addr, sigmask_addr, sigsetsize);
}

dword_t sys_ppoll_amd64_guest(guest_addr_t fds, dword_t nfds, guest_addr_t timeout_addr,
        guest_addr_t sigmask_addr, dword_t sigsetsize) {
    return ppoll_timed(GUEST_ABI_AMD64, fds, nfds, timeout_addr, sigmask_addr, sigsetsize);
}
