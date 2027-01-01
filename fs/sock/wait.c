#include "fs/sock/sock_internal.h"

static bool sock_trace_comm(const char *comm) {
    if (comm == NULL)
        return false;
    return strcmp(comm, "apk") == 0 ||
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

bool sock_debug_comm(const char *comm) {
    if (!ENV_SWITCH("ISH_TRACE_SOCK_DEBUG"))
        return false;
    if (comm == NULL)
        return false;
    return strcmp(comm, "apt") == 0 ||
        strcmp(comm, "apt-get") == 0 ||
        strncmp(comm, "http", 4) == 0;
}

void sock_debug_event(const char *op, struct fd *sock, ssize_t result, int mapped_err) {
    if (current == NULL || !sock_debug_comm(current->comm))
        return;
    fprintf(stderr,
            "ish-sock:%s pid=%d comm=%s guest_domain=%d guest_type=%d protocol=%d real=%d result=%zd err=%d\n",
            op, current->pid, current->comm,
            sock != NULL ? sock->socket.domain : -1,
            sock != NULL ? sock->socket.type : -1,
            sock != NULL ? sock->socket.protocol : -1,
            sock != NULL ? sock->real_fd : -1,
            result, mapped_err);
}

void sock_debug_guest_sockaddr(const char *op, struct fd *sock,
        guest_addr_t sockaddr_addr, uint_t sockaddr_len) {
    if (current == NULL || !sock_debug_comm(current->comm))
        return;
    if (sockaddr_addr == 0 || sockaddr_len < offsetof(struct sockaddr_, data) ||
            sockaddr_len > sizeof(struct sockaddr_max_)) {
        fprintf(stderr,
                "ish-sock:%s-addr pid=%d comm=%s real=%d guest_domain=%d guest_type=%d addr=%#llx len=%u detail=<none>\n",
                op, current->pid, current->comm,
                sock != NULL ? sock->real_fd : -1,
                sock != NULL ? sock->socket.domain : -1,
                sock != NULL ? sock->socket.type : -1,
                (unsigned long long) sockaddr_addr, sockaddr_len);
        return;
    }

    struct sockaddr_max_ fake_addr = {};
    if (user_read(sockaddr_addr, &fake_addr, sockaddr_len)) {
        fprintf(stderr,
                "ish-sock:%s-addr pid=%d comm=%s real=%d guest_domain=%d guest_type=%d addr=%#llx len=%u detail=<fault>\n",
                op, current->pid, current->comm,
                sock != NULL ? sock->real_fd : -1,
                sock != NULL ? sock->socket.domain : -1,
                sock != NULL ? sock->socket.type : -1,
                (unsigned long long) sockaddr_addr, sockaddr_len);
        return;
    }

    char detail[SOCKADDR_DATA_MAX + 32];
    if (fake_addr.family == AF_LOCAL_) {
        size_t path_size = sockaddr_len - offsetof(struct sockaddr_, data);
        if (path_size == 0) {
            snprintf(detail, sizeof(detail), "unix:<empty>");
        } else if (fake_addr.data[0] == '\0') {
            size_t copy = path_size - 1;
            if (copy > SOCKADDR_DATA_MAX)
                copy = SOCKADDR_DATA_MAX;
            char path[SOCKADDR_DATA_MAX + 1];
            memcpy(path, fake_addr.data + 1, copy);
            path[copy] = '\0';
            snprintf(detail, sizeof(detail), "unix-abstract:%s", path);
        } else {
            size_t copy = path_size;
            if (copy > SOCKADDR_DATA_MAX)
                copy = SOCKADDR_DATA_MAX;
            char path[SOCKADDR_DATA_MAX + 1];
            memcpy(path, fake_addr.data, copy);
            path[copy] = '\0';
            snprintf(detail, sizeof(detail), "unix:%s", path);
        }
    } else if (fake_addr.family == AF_INET_) {
        struct sockaddr_in_ *addr4 = (struct sockaddr_in_ *) &fake_addr;
        struct in_addr real_addr = {.s_addr = addr4->sin_addr};
        char host[INET_ADDRSTRLEN] = "";
        inet_ntop(AF_INET, &real_addr, host, sizeof(host));
        snprintf(detail, sizeof(detail), "inet:%s:%u", host, ntohs(addr4->sin_port));
    } else if (fake_addr.family == AF_INET6_) {
        snprintf(detail, sizeof(detail), "inet6");
    } else if (fake_addr.family == AF_NETLINK_) {
        struct sockaddr_nl_ *addr_nl = (struct sockaddr_nl_ *) &fake_addr;
        snprintf(detail, sizeof(detail), "netlink:pid=%u groups=%#x",
                addr_nl->nl_pid, addr_nl->nl_groups);
    } else {
        snprintf(detail, sizeof(detail), "family=%u", fake_addr.family);
    }

    fprintf(stderr,
            "ish-sock:%s-addr pid=%d comm=%s real=%d guest_domain=%d guest_type=%d addr=%#llx len=%u detail=%s\n",
            op, current->pid, current->comm,
            sock != NULL ? sock->real_fd : -1,
            sock != NULL ? sock->socket.domain : -1,
            sock != NULL ? sock->socket.type : -1,
            (unsigned long long) sockaddr_addr, sockaddr_len, detail);
}

bool sock_trace_enabled(void) {
    if (current == NULL)
        return false;
    return sock_trace_comm(current->comm) && false;
}

static bool sock_is_x11_unix_socket(struct fd *sock) {
    if (sock == NULL || sock->socket.domain != AF_LOCAL_)
        return false;
    size_t name_len = sock->socket.unix_name_len;
    if (name_len == 0)
        return false;
    const char *name = sock->socket.unix_name;
    if (name[0] == '\0') {
        name++;
        name_len--;
    }
    static const char x11_prefix[] = "/tmp/.X11-unix/X";
    return name_len >= sizeof(x11_prefix) - 1 &&
        memcmp(name, x11_prefix, sizeof(x11_prefix) - 1) == 0;
}

void sock_x11_event(const char *op, struct fd *sock, ssize_t result, int err, size_t requested) {
    if (!sock_is_x11_unix_socket(sock))
        return;
    size_t name_len = sock->socket.unix_name_len;
    const char *name = sock->socket.unix_name;
    if (name_len != 0 && name[0] == '\0') {
        name++;
        name_len--;
    }
    if (name_len > 107)
        name_len = 107;
    printk("INFO: x11sock %s pid=%d comm=%s real=%d requested=%zu result=%zd err=%d flags=%#x peer_pending=%d name=%.*s\n",
           op, current ? current->pid : -1, current ? current->comm : "?",
           sock->real_fd, requested, result, err, sock->flags,
           (int) sock->socket.unix_peer_pending, (int) name_len, name);
}

size_t sock_iov_requested(const struct iovec *iov, size_t iovlen) {
    size_t total = 0;
    for (size_t i = 0; i < iovlen; i++)
        total += iov[i].iov_len;
    return total;
}

bool sock_is_devlog_sink(const struct fd *sock) {
    return sock != NULL && sock->socket.domain == AF_LOCAL_ &&
        sock->socket.unix_devlog_sink;
}

bool sock_is_initctl_sink(const struct fd *sock) {
    return sock != NULL && sock->socket.domain == AF_LOCAL_ &&
        sock->socket.unix_initctl_sink;
}

bool guest_sockaddr_is_devlog(guest_addr_t sockaddr_addr, uint_t sockaddr_len) {
    if (sockaddr_addr == 0)
        return false;
    if (sockaddr_len < offsetof(struct sockaddr_, data))
        return false;
    if (sockaddr_len > sizeof(struct sockaddr_max_))
        return false;

    struct sockaddr_max_ fake_addr = {};
    if (user_read(sockaddr_addr, &fake_addr, sockaddr_len))
        return false;
    if (fake_addr.family != AF_LOCAL_)
        return false;

    size_t path_size = sockaddr_len - offsetof(struct sockaddr_, data);
    if (path_size == 0 || fake_addr.data[0] == '\0')
        return false;

    static const char devlog_path[] = "/dev/log";
    size_t guest_len = strnlen(fake_addr.data, path_size);
    return guest_len == strlen(devlog_path) &&
        memcmp(fake_addr.data, devlog_path, strlen(devlog_path)) == 0;
}

bool guest_sockaddr_is_initctl(guest_addr_t sockaddr_addr, uint_t sockaddr_len) {
    if (sockaddr_addr == 0)
        return false;
    if (sockaddr_len < offsetof(struct sockaddr_, data))
        return false;
    if (sockaddr_len > sizeof(struct sockaddr_max_))
        return false;

    struct sockaddr_max_ fake_addr = {};
    if (user_read(sockaddr_addr, &fake_addr, sockaddr_len))
        return false;
    if (fake_addr.family != AF_LOCAL_)
        return false;

    size_t path_size = sockaddr_len - offsetof(struct sockaddr_, data);
    if (path_size == 0 || fake_addr.data[0] == '\0')
        return false;

    static const char run_initctl_path[] = "/run/initctl";
    static const char dev_initctl_path[] = "/dev/initctl";
    size_t guest_len = strnlen(fake_addr.data, path_size);
    return (guest_len == strlen(run_initctl_path) &&
            memcmp(fake_addr.data, run_initctl_path, strlen(run_initctl_path)) == 0) ||
        (guest_len == strlen(dev_initctl_path) &&
            memcmp(fake_addr.data, dev_initctl_path, strlen(dev_initctl_path)) == 0);
}

bool guest_sockaddr_is_abstract_local(guest_addr_t sockaddr_addr, uint_t sockaddr_len) {
    if (sockaddr_addr == 0)
        return false;
    if (sockaddr_len < offsetof(struct sockaddr_, data))
        return false;
    if (sockaddr_len > sizeof(struct sockaddr_max_))
        return false;

    struct sockaddr_max_ fake_addr = {};
    if (user_read(sockaddr_addr, &fake_addr, sockaddr_len))
        return false;
    if (fake_addr.family != AF_LOCAL_)
        return false;

    size_t path_size = sockaddr_len - offsetof(struct sockaddr_, data);
    return path_size != 0 && fake_addr.data[0] == '\0';
}

// The host's pending error for a socket (SO_ERROR, read and cleared), as the
// guest is to hear it. Every such read goes through here.
//
// One value needs changing. iOS takes a suspended app's connections away
// once the device locks -- it "defuncts" them -- and XNU leaves EBADF as the
// pending error of a defunct socket, on a descriptor that is as good as it
// ever was. AOK reads the pending error itself whenever the guest polls a
// stream socket (socket_tcp_connect_write_ready) and keeps it for the guest's
// next call, so a client that sat in poll() across the suspension -- every
// ssh session there is -- came back to "Read from remote host: Bad file
// descriptor" (GH #631). No Linux socket reports EBADF for a connection the
// network took away; it says the connection was reset, and that is the word
// a program that reconnects is waiting for. A plain recv() on such a socket
// already said so (sock_translate_err); this is the same answer for the
// error that was read ahead of it.
int sock_host_so_error(int real_fd, int *so_error, socklen_t *len) {
    int res = getsockopt(real_fd, SOL_SOCKET, SO_ERROR, so_error, len);
    if (res == 0 && *len == sizeof(*so_error) && *so_error == EBADF)
        *so_error = ECONNRESET;
    return res;
}

// Has our own write direction gone? Asked by sending nothing. Linux answers a
// send with the error the connection has pending, if there is one, and that
// takes it: it is the program's to hear of, so it is kept for it, and the
// question put again.
bool sock_host_write_side_is_over(struct fd *sock) {
    for (int tries = 0; tries < 2; tries++) {
        if (send(sock->real_fd, "", 0, MSG_DONTWAIT) >= 0)
            return false;
        if (errno == EPIPE)
            return true;
        if (errno == EAGAIN || errno == ENOTCONN || errno == EINVAL || errno == EINTR || errno == ENOBUFS)
            return false;
        if (sock->socket.host_connect_error == 0)
            sock->socket.host_connect_error = errno == EBADF ? ECONNRESET : errno;
    }
    return false;
}

#if defined(__APPLE__)
void sock_trace_tcp_info(const char *label, struct fd *sock) {
    if (!sock_trace_enabled() || sock == NULL || sock->real_fd < 0)
        return;
    if (sock->socket.type != SOCK_STREAM_)
        return;
    if (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_)
        return;

    struct tcp_connection_info info = {};
    socklen_t info_len = sizeof(info);
    if (getsockopt(sock->real_fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &info_len) < 0)
        return;

    int so_error = 0;
    socklen_t so_error_len = sizeof(so_error);
    if (sock_host_so_error(sock->real_fd, &so_error, &so_error_len) < 0)
        so_error = -1;
    // This read-and-clears the host's SO_ERROR same as socket_tcp_connect_
    // write_ready; cache it too so an strace-enabled run doesn't itself steal
    // the one authoritative read a guest getsockopt(SO_ERROR) needs.
    else if (so_error != 0 && sock->socket.host_connect_error == 0)
        sock->socket.host_connect_error = so_error;

    printk("INFO: net tcp %s pid=%d comm=%s real=%d state=%u options=%#x flags=%#x so_error=%d snd_sbbytes=%u snd_cwnd=%u snd_wnd=%u rcv_wnd=%u rtt=%u srtt=%u txbytes=%llu rxbytes=%llu retrans=%llu\n",
           label, current->pid, current->comm, sock->real_fd,
           info.tcpi_state, info.tcpi_options, info.tcpi_flags, so_error,
           info.tcpi_snd_sbbytes, info.tcpi_snd_cwnd,
           info.tcpi_snd_wnd, info.tcpi_rcv_wnd,
           info.tcpi_rttcur, info.tcpi_srtt,
           (unsigned long long) info.tcpi_txbytes,
           (unsigned long long) info.tcpi_rxbytes,
           (unsigned long long) info.tcpi_txretransmitbytes);
}
#endif

// The same question realfs_guest_signal_pending() asks, and it has to be
// answered the same way -- these are the two I/O paths a native program can be
// blocked in from inside a host stdio callback, where signal delivery is
// deliberately deferred (native_delivery_deferred) so a handler cannot longjmp
// out of stdio's frames with its FILE lock held. A signal the program marked
// SA_RESTART must not cut the transfer short there: the handler will not run,
// so the interruption buys nothing and the caller sees an EINTR that Linux
// would have hidden. Waiting is exactly what SA_RESTART asked for.
//
// Everything else still interrupts, which is the half that matters: a fatal
// signal is never shim-held, so a native program stuck on a full socket still
// fails its callback, unwinds stdio and dies.
//
// Unlike fs/real.c this path already attempted the I/O before asking -- the
// host call runs non-blocking and only an EAGAIN reaches socket_wait_ready --
// so the "a transfer that could not block was failed anyway" half of that bug
// never existed here.
bool socket_guest_signal_pending(void) {
    // A CHECKPOINT FREEZE ends a socket wait as a signal does, for the reason
    // fs/poll.c spells out where it made the same change: every caller of this
    // exists to IGNORE a bare poke (a TLB shootdown, a notify for a signal the
    // task has blocked), which is right for those and wrong for a freeze -- a
    // freeze needs the syscall to RETURN so the dispatcher can rewind over it
    // and the task can park. The EINTR never reaches the guest: while the
    // freeze is on, syscall_result_should_restart turns it into a restart.
    //
    // Without this a process blocked in recv() was woken by every freeze poke,
    // found no signal, and went straight back to sleep, so the checkpoint
    // refused on "did not reach a syscall boundary". Measured on the CLI
    // 2026-09-11: a child blocked in recv() on a UDP socket refused the save
    // before this change and parks after it.
    //
    // A PTRACE_EVENT_STOP the task owes its tracer ends a socket wait for the
    // same reason, and is no more a signal than the freeze.
    if (checkpoint_freeze_pending() || task_trap_stop_pending(current))
        return true;
    lock(&current->sighand->lock, 0);
    sigset_t_ pending = (current->pending | task_group_pending(current)) &
            ~task_wake_blocked(current);
    if (native_delivery_deferred())
        pending &= ~__atomic_load_n(&current->native_restart, __ATOMIC_ACQUIRE);
    unlock(&current->sighand->lock);
    return !!pending;
}

// A host call interrupted by a signal (a guest signal's poke, or AOK's own) is
// retried unless a guest signal is waiting for the blocking call it belongs to.
// A non-blocking call is always retried: Linux never answers one with EINTR --
// it transfers or says EAGAIN, and nothing in it sleeps for a signal to cut
// short -- so programs treat EINTR there as a dead peer. Xwayland's recvmsg on
// its window-manager socket got EINTR this way, closed the compositor's
// connection, and labwc crashed on the end-of-file.
bool socket_should_retry_io_eintr(struct fd *sock, int real_flags) {
    if (errno != EINTR)
        return false;
    if (fd_getflags(sock) & O_NONBLOCK_)
        return true;
#ifdef MSG_DONTWAIT
    if (real_flags & MSG_DONTWAIT)
        return true;
#endif
    return !socket_guest_signal_pending();
}

bool socket_call_is_blocking(struct fd *sock, int real_flags) {
    if (fd_getflags(sock) & O_NONBLOCK_)
        return false;
#ifdef MSG_DONTWAIT
    if (real_flags & MSG_DONTWAIT)
        return false;
#endif
    return true;
}

bool socket_should_retry_io_eagain(struct fd *sock, int real_flags) {
    if (errno != EAGAIN && errno != EWOULDBLOCK)
        return false;
    return socket_call_is_blocking(sock, real_flags) && !sock_failed_dgram(sock);
}

// Those asleep over a datagram socket here, whose errors are not all the host's:
// a tun's come from the stack behind it. Nor is a local one's shutdown.
struct dgram_sleeper {
    struct list links;
    struct fd *sock;
    int bell;
};
static lock_t sleepers_lock = LOCK_INITIALIZER;
static struct list sleepers = LIST_INITIALIZER(sleepers);

bool sock_failed_dgram(const struct fd *sock) {
    return sock->socket.host_connect_error != 0 && sock->socket.type != SOCK_STREAM_ &&
        (sock_net_emul_dgram(sock) || atomic_load(&sock->socket.errq) != NULL || atomic_load(&sock->socket.net_main) != NULL ||
         sock_is_unix_dgram((struct fd *) sock));
}

void socket_wait_wake(struct fd *sock) {
    struct dgram_sleeper *sleeper;
    lock(&sleepers_lock, 0);
    list_for_each_entry(&sleepers, sleeper, links)
        if (sleeper->sock == sock)
            poll_bell_ring(sleeper->bell);
    unlock(&sleepers_lock);
}

bool socket_should_map_unix_eperm_to_eagain(struct fd *sock, int real_flags) {
    if (errno != EPERM)
        return false;
    // (From a datagram socket it is what it says: the receiver listens to another.)
    if (sock->socket.domain != AF_LOCAL_ || sock->socket.type == SOCK_DGRAM_)
        return false;
    return !socket_call_is_blocking(sock, real_flags);
}

void socket_blocking_syscall_end(void) {
    sigunwind_end();
}

// Keep the host description nonblocking so no guest task can ever park inside
// a host recvmsg/sendmsg/read/write, where nothing can reach it: a SIGUSR1
// poke aimed at a thread already blocked in a host wait is simply never
// delivered (see the long comment in socket_wait_ready). Every blocking-mode
// socket call therefore runs the host call nonblocking and does its waiting in
// socket_wait_ready(), which sleeps in a poll() that a signal can tear apart.
//
// The flag is a property of the open file description, so this deliberately
// diverges from the guest's O_NONBLOCK; fd->flags carries the guest's own and
// sock_getflags() reports that one, so the divergence is invisible. Same
// treatment sys_accept4_common gives listening sockets. Asked of the host once
// (fd->host_nonblock), and forgotten by sys_connect_common()'s host-flag
// restore, which writes the host's flags itself, so the next call re-forces.
void socket_force_host_nonblock(struct fd *sock) {
    realfs_force_nonblock(sock);
}

// A call that began trying again and has not been seen to give up: it got
// its data, which is how the next call learns the last one's trying paid.
static __thread bool socket_spin_open;

static void socket_io_wait_resolve(struct socket_io_wait *wait, struct fd *sock, short events) {
    wait->resolved = true;
    wait->has_deadline = false;
    if (sock->real_fd < 0)
        return;
    struct timeval timeo = {0, 0};
    socklen_t timeo_len = sizeof(timeo);
    if (getsockopt(sock->real_fd, SOL_SOCKET,
                   (events & POLLOUT) ? SO_SNDTIMEO : SO_RCVTIMEO,
                   &timeo, &timeo_len) < 0)
        return;
    if (timeo.tv_sec == 0 && timeo.tv_usec == 0)
        return;
    wait->deadline = timed_wait_deadline((struct timespec) {timeo.tv_sec, (long) timeo.tv_usec * 1000});
    wait->has_deadline = true;
}

// Linux's sock_intr_errno(timeo): what a guest socket call answers when a
// signal cuts it short. SA_RESTART may restart it only while no SO_RCVTIMEO/
// SO_SNDTIMEO is armed -- signal(7) puts a timed socket wait in the
// never-restarted list, because a restart would silently extend a timeout the
// guest asked for.
//
// This is the whole decision, not a first opinion. socket_fdops sets
// decides_restart, so the read/write dispatchers take a socket's _EINTR as
// final (kernel/fs.c); every _EINTR sock_read and sock_write return has to have
// been decided by now, here or by an equivalent that knows the timeout (the
// netlink receive's).
int socket_intr_errno(struct fd *sock, short events, struct socket_io_wait *wait) {
    if (!wait->resolved)
        socket_io_wait_resolve(wait, sock, events);
    if (wait->has_deadline)
        timed_wait_interrupted(wait->deadline);
    return wait->has_deadline ? signal_eintr_no_restart(_EINTR) : signal_restart_or_eintr(_EINTR);
}

// The one place a guest socket call sleeps. `wait` carries the SO_RCVTIMEO/
// SO_SNDTIMEO budget for the whole syscall; pass NULL from iSH's own internal
// handshakes, which must not inherit a guest's timeout.
//
// A SIGUSR1 poke alone is NOT enough to wake this sleep. SIGUSR1 does not
// queue and doubles as the TLB/quiesce shootdown poke, and a poke aimed at a
// thread already blocked inside a host wait is simply never delivered:
// measured with N tasks parked in recv(), all SIGKILLed, every pthread_kill
// returned 0 to a distinct, correct, started thread, each parked with SIGUSR1
// unblocked and its sigunwind point armed, yet only the first one or two ever
// ran the handler and the rest slept on with SIGKILL pending -- permanently
// deaf, since further kills only re-sent the same lost poke. Parallelism is
// the trigger: one task at a time always wakes, so a sequential test passes
// vacuously. fs/poll.c defends against this with the bell published below, and
// fs/real.c with a 100ms timeout; a periodic wakeup is the wrong trade here, since a blocked recv() on an idle connection is the
// common case and should cost nothing until something happens.
void unix_dgram_queue_full(struct fd *sock, struct socket_io_wait *wait) {
    if (errno != ENOBUFS || !sock_is_unix_dgram(sock))
        return;
    errno = EAGAIN;
    wait->queue_full = true;
}

int socket_wait_ready(struct fd *sock, short events, struct socket_io_wait *wait) {
    if (wait != NULL && !wait->resolved)
        socket_io_wait_resolve(wait, sock, events);

    // Try again for a little while before sleeping (util/wait_spin.h). A
    // client and its server on a unix socket is the case. The trying is the
    // caller's own recv or send: returning "ready" sends it round its loop to
    // make the call again, and it comes back here if that would still block.
    // (Asking poll() instead does not work: natively, two processes passing a
    // byte over a socket pair take 5.2us a round trip blocked in read(), 6.5us
    // looking with poll(0) before sleeping, and 1.4us retrying the read.)
    if (wait != NULL && wait->spin_state != 2) {
        if (wait->spin_state == 0) {
            if (socket_spin_open)
                wait_spin_end(true);
            socket_spin_open = false;
            wait->spin_state = wait_spin_begin(&wait->spin) ? 1 : 2;
            socket_spin_open = wait->spin_state == 1;
        }
        if (wait->spin_state == 1) {
            if (wait_spin_more(&wait->spin)) {
                errno = 0;
                return 0;
            }
            wait_spin_end(false);
            socket_spin_open = false;
            wait->spin_state = 2;
        }
    }

    // Created lazily, and only here: a call that never has to sleep must not
    // pay for a bell it will never wait on.
    int bell = -1;
    int err = 0;
    struct dgram_sleeper sleeper = {.sock = sock, .bell = -1};
    for (;;) {
        int timeout = -1;
        if (wait != NULL && wait->has_deadline) {
            struct timespec now = timespec_now(CLOCK_MONOTONIC);
            long long remaining_ms =
                (long long) (wait->deadline.tv_sec - now.tv_sec) * 1000 +
                (wait->deadline.tv_nsec - now.tv_nsec) / 1000000;
            if (remaining_ms <= 0) {
                err = _EAGAIN; // timeout expired, matching Linux
                break;
            }
            timeout = remaining_ms > INT_MAX ? INT_MAX : (int) remaining_ms;
        }
        // No unbounded host wait, for the reason fs/poll.c spells out at its
        // own cap: the wake poke that ends a wait like this is lost
        // permanently often enough to matter (util/sync.c
        // signal_thread_unwedge_wake_sigs), and a wait with no bound never
        // recovers from that. The socket's own readiness still ends this wait
        // the instant it arrives -- there is a real fd in the set here, unlike
        // the no-fd case that wedged every shell on a device -- so the cap only
        // ever costs a re-poll on a connection that is genuinely idle.
        // Bounded the same way fs/poll.c bounds its wait, and for the same
        // reason: a long guest timeout is as unbounded as none when the poke
        // that would end it early can be lost. `capped` keeps the guest's own
        // deadline honest -- without it the arm below reads this cap expiring
        // as the guest's timeout expiring and returns EAGAIN early.
        bool capped = false;
        int cap_ms = (int) (POLL_WAKE_RECHECK_NS / 1000000L);
        if (timeout < 0 || timeout > cap_ms) {
            timeout = cap_ms;
            capped = true;
        }
        // Made for this wait and closed after it. (It was a pipe, and one kept
        // per task was tried, to save the pipe() and two close(): every task that had ever
        // waited then held two host descriptors until it was freed, and a
        // host that allows 256 ran out -- thirteen suite tests failed on one.
        // Since a wait now tries again before it sleeps, this is the slow
        // path anyway.)
        if (bell < 0 && (bell = poll_bell_make()) >= 0) {
            // Same lock deliver_signal_unlocked_locked reads the fd under, so
            // it can never observe a closed or reused one (cleared below
            // before close).
            lock(&current->sighand->lock, 0);
            current->poll_bell = bell;
            unlock(&current->sighand->lock);
            if (sock_net_emul_dgram(sock) || sock_is_udp(sock) || sock_is_icmp(sock) || sock_is_unix_dgram(sock)) {
                sleeper.bell = bell;
                lock(&sleepers_lock, 0);
                list_add(&sleepers, &sleeper.links);
                unlock(&sleepers_lock);
            }
        }
        if (sock_failed_dgram(sock) ||
                ((events & POLLIN) && sock_is_unix_dgram(sock) && (atomic_load(&sock->socket.shut) & 1)))
            break;      // (the caller finds it)
        bool nap = wait != NULL && wait->queue_full;
        if (nap && timeout > 2) {
            timeout = 2;
            capped = true;
        }
        struct pollfd pfd[2];
        int npfd = 1;
        pfd[0] = (struct pollfd) {
            .fd = sock->real_fd,
            .events = (nap ? 0 : events) | POLLERR | POLLHUP,
        };
        if (bell >= 0) {
            pfd[1] = (struct pollfd) {.fd = bell, .events = POLLIN};
            npfd = 2;
        }
        sigset_t oldmask;
        int wait_res, wait_errno;
        if (!socket_blocking_syscall_begin(&oldmask)) {
            wait_res = -1;
            wait_errno = EINTR;
        } else {
            errno = 0;
            wait_res = poll(pfd, npfd, timeout);
            wait_errno = errno;
            socket_blocking_syscall_end();
        }
        // Quieten the bell so one poke does not leave every later poll
        // instantly readable and spin this loop. The wake needs no
        // interpretation of its own: what reports the signal is the pending
        // check below, and what reports readiness is the socket's revents.
        if (npfd == 2 && wait_res > 0 && (pfd[1].revents & POLLIN))
            poll_bell_quiet(bell);
        if (wait_res > 0 && pfd[0].revents != 0)
            break; // ready (or error/hangup): the caller retries the I/O
        if (wait_res == 0) {
            if (wait != NULL && wait->has_deadline && !capped) {
                err = _EAGAIN;
                break;
            }
            if (nap)
                break;
            // The cap above expired, not a deadline the caller asked for. Going
            // round is what makes the cap invisible to the guest: re-poll, and
            // the pending check below gets its chance at a wake that was lost.
            continue;
        }
        if (wait_res < 0 && wait_errno != EINTR) {
            errno = wait_errno;
            err = errno_map();
            break;
        }
        // EINTR, or woken by the bell alone. A real pending guest
        // signal MUST surface as EINTR so the guest can run its handler; a
        // purely spurious poke (a TLB-shootdown SIGUSR1, or a notify for a
        // signal this task has blocked) just re-enters the wait.
        if (socket_guest_signal_pending()) {
            // A NULL `wait` is one of iSH's own internal handshakes, which
            // has no timeout of the guest's and leaves the decision to the
            // call it runs inside.
            err = wait != NULL ? socket_intr_errno(sock, events, wait) : _EINTR;
            break;
        }
    }
    if (sleeper.bell >= 0) {
        lock(&sleepers_lock, 0);
        list_remove(&sleeper.links);
        unlock(&sleepers_lock);
    }
    // Unpublish before closing so a concurrent deliver_signal (which reads the
    // fd under sighand->lock) can never poke a closed or reused fd. Done
    // before any errno the caller cares about is restored: lock() clobbers it.
    if (bell >= 0) {
        lock(&current->sighand->lock, 0);
        current->poll_bell = -1;
        unlock(&current->sighand->lock);
        close(bell);
    }
    // Every caller's error path distinguishes an already-mapped negative code
    // from a raw host failure by testing errno == 0, so leave it that way: the
    // codes returned here are mapped (or synthesized, for a deadline that
    // expired), and the poll/drain/close/lock above all clobber errno.
    errno = 0;
    return err;
}

// Advance a scratch copy of an iovec array past `consumed` bytes. The copy is
// mandatory: free_msghdr_iov() frees each iov_base, and an advanced base is an
// interior pointer.
void socket_iov_advance(struct iovec *iov, int *iovlen, size_t consumed) {
    int i = 0;
    while (consumed > 0 && i < *iovlen) {
        size_t chunk = iov[i].iov_len < consumed ? iov[i].iov_len : consumed;
        iov[i].iov_base = (char *) iov[i].iov_base + chunk;
        iov[i].iov_len -= chunk;
        consumed -= chunk;
        if (iov[i].iov_len == 0)
            i++;
    }
    *iovlen -= i;
    if (i > 0 && *iovlen > 0)
        memmove(iov, iov + i, (size_t) *iovlen * sizeof(*iov));
}

// Only a byte stream can deliver half a request. Datagram and seqpacket sends
// are all-or-nothing and MSG_WAITALL is a no-op on them, so they only ever
// retry on EAGAIN.
bool socket_is_stream(struct fd *sock) {
    return sock->socket.type == SOCK_STREAM_;
}

#if defined(__APPLE__)
bool socket_tcp_connect_established(struct fd *sock) {
    if (sock == NULL)
        return true;
    if (sock->socket.type != SOCK_STREAM_)
        return true;
    if (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_)
        return true;

    struct sockaddr_storage peer = {};
    socklen_t peer_len = sizeof(peer);
    if (getpeername(sock->real_fd, (struct sockaddr *) &peer, &peer_len) == 0)
        return true;

    struct tcp_connection_info info = {};
    socklen_t info_len = sizeof(info);
    if (getsockopt(sock->real_fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &info_len) < 0)
        return true;
    return info.tcpi_state >= DARWIN_TCPS_ESTABLISHED;
}

bool socket_tcp_connect_write_ready(struct fd *sock) {
    if (sock == NULL)
        return true;
    if (sock->socket.type != SOCK_STREAM_)
        return true;
    if (sock->socket.domain != AF_INET_ && sock->socket.domain != AF_INET6_)
        return true;

    int so_error = 0;
    socklen_t so_error_len = sizeof(so_error);
    if (sock_host_so_error(sock->real_fd, &so_error, &so_error_len) < 0)
        return true;
    if (so_error != 0) {
        // This read just cleared the host's SO_ERROR (read-and-clear
        // semantics); stash it so a later guest getsockopt(SO_ERROR) still
        // sees it instead of a silently-reset 0. See the fd.h comment on
        // host_connect_error.
        if (sock->socket.host_connect_error == 0)
            sock->socket.host_connect_error = so_error;
        return true;
    }

    return socket_tcp_connect_established(sock);
}
#endif

int socket_finish_blocking_connect(struct fd *sock) {
    struct pollfd pfd = {
        .fd = sock->real_fd,
        .events = POLLOUT,
    };
    for (;;) {
        errno = 0;
        int wait_res = poll(&pfd, 1, -1);
        if (wait_res < 0) {
            if (errno == EINTR && !socket_guest_signal_pending())
                continue;
            return errno_map();
        }
        if (wait_res == 0)
            continue;

        int real_error = 0;
        socklen_t real_error_len = sizeof(real_error);
        if (sock_host_so_error(sock->real_fd, &real_error, &real_error_len) < 0)
            return errno_map();
#if defined(__APPLE__)
        // A concurrent poll/epoll scan on another thread (socket_tcp_connect_
        // write_ready, called from every sock_poll) may have already read and
        // cleared SO_ERROR before this getsockopt() got here.
        if (real_error == 0 && sock->socket.host_connect_error != 0)
            real_error = sock->socket.host_connect_error;
#endif
        if (real_error != 0) {
            sock->socket.host_connect_error = 0;
            return err_map(real_error);
        }
#if defined(__APPLE__)
        if (!socket_tcp_connect_established(sock))
            continue;
#endif
        return 0;
    }
}

void sock_trace(const char *op, struct fd *sock, ssize_t result, int err_code) {
    if (!sock_trace_enabled())
        return;
    printk("INFO: net %s pid=%d comm=%s guest_domain=%d guest_type=%d protocol=%d real=%d result=%zd err=%d\n",
           op, current->pid, current->comm, sock->socket.domain, sock->socket.type,
           sock->socket.protocol, sock->real_fd, result, err_code);
}

void sock_trace_sockaddr(const char *label, int real_fd) {
    if (!sock_trace_enabled() || real_fd < 0)
        return;

    struct sockaddr_storage addr = {};
    socklen_t len = sizeof(addr);
    int rc = strcmp(label, "peer") == 0
        ? getpeername(real_fd, (struct sockaddr *) &addr, &len)
        : getsockname(real_fd, (struct sockaddr *) &addr, &len);
    if (rc < 0) {
        printk("INFO: net %s real=%d unavailable errno=%d\n", label, real_fd, errno);
        return;
    }

    char host[INET6_ADDRSTRLEN];
    host[0] = '\0';
    unsigned port = 0;
    switch (addr.ss_family) {
        case AF_INET: {
            struct sockaddr_in *addr4 = (struct sockaddr_in *) &addr;
            if (inet_ntop(AF_INET, &addr4->sin_addr, host, sizeof(host)) == NULL)
                snprintf(host, sizeof(host), "<inet4-err>");
            port = ntohs(addr4->sin_port);
            break;
        }
        case AF_INET6: {
            struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *) &addr;
            if (inet_ntop(AF_INET6, &addr6->sin6_addr, host, sizeof(host)) == NULL)
                snprintf(host, sizeof(host), "<inet6-err>");
            port = ntohs(addr6->sin6_port);
            break;
        }
        default:
            snprintf(host, sizeof(host), "<family-%d>", addr.ss_family);
            break;
    }

    printk("INFO: net %s real=%d family=%d host=%s port=%u len=%u\n",
           label, real_fd, addr.ss_family, host, port, (unsigned) len);
}

void sock_trace_write_preview(struct fd *sock, const void *buf, size_t size) {
    if (!sock_trace_enabled() || sock == NULL || sock->real_fd < 0)
        return;
    if (sock->socket.type != SOCK_STREAM_)
        return;

    size_t limit = size;
    if (limit > 160)
        limit = 160;

    char preview[limit * 2 + 1];
    size_t out = 0;
    const unsigned char *bytes = buf;
    for (size_t i = 0; i < limit && out + 2 < sizeof(preview); i++) {
        unsigned char c = bytes[i];
        if (c == '\r') {
            preview[out++] = '\\';
            preview[out++] = 'r';
        } else if (c == '\n') {
            preview[out++] = '\\';
            preview[out++] = 'n';
        } else if (c >= 32 && c <= 126) {
            preview[out++] = (char) c;
        } else {
            preview[out++] = '.';
        }
    }
    preview[out] = '\0';
    printk("INFO: net write-preview real=%d size=%zu text=\"%s\"\n",
           sock->real_fd, size, preview);
}

void sock_trace_iov_preview(struct fd *sock, const struct iovec *iov, size_t iovlen) {
    if (!sock_trace_enabled() || sock == NULL || sock->real_fd < 0)
        return;
    if (sock->socket.type != SOCK_STREAM_)
        return;

    size_t total = 0;
    for (size_t i = 0; i < iovlen; i++)
        total += iov[i].iov_len;

    char preview[321];
    size_t out = 0;
    for (size_t i = 0; i < iovlen && out + 2 < sizeof(preview); i++) {
        const unsigned char *bytes = iov[i].iov_base;
        for (size_t j = 0; j < iov[i].iov_len && out + 2 < sizeof(preview); j++) {
            unsigned char c = bytes[j];
            if (c == '\r') {
                preview[out++] = '\\';
                preview[out++] = 'r';
            } else if (c == '\n') {
                preview[out++] = '\\';
                preview[out++] = 'n';
            } else if (c >= 32 && c <= 126) {
                preview[out++] = (char) c;
            } else {
                preview[out++] = '.';
            }
            if (out >= 160)
                break;
        }
        if (out >= 160)
            break;
    }
    preview[out] = '\0';
    printk("INFO: net write-preview real=%d size=%zu text=\"%s\"\n",
           sock->real_fd, total, preview);
}
