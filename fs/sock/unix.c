#include "fs/sock/sock_internal.h"

// *bound_type (when asked for) gets the guest type of the socket bound at the
// name, 0 when none is -- see inode_data.socket_type.
int unix_socket_get(const char *path_raw, struct fd *bind_fd, uint32_t *socket_id,
                           int *bound_type) {
    char path[MAX_PATH];
    // A bind CREATES the name, and Linux resolves it exactly as mknod does
    // (unix_bind_bsd: kern_path_create, then vfs_mknod), so it gets
    // generic_mknodat's flags: the final component is not followed -- a
    // dangling symlink there is a name in use, not a place to create the
    // socket -- a name that exists is EADDRINUSE before permission is asked,
    // "name/" asks for a directory and a socket is not one (N_SLASH_NOT_A_DIR,
    // which used to be a copy of the rule right here), and otherwise the
    // parent must be writable and searchable. Only lookups
    // were checked: bind followed the final symlink and asked nothing of the
    // parent, so an unprivileged guest bound sockets in root's directories --
    // /usr/lib, or a /tmp/.X11-unix a root session had left 0755, where a
    // later non-root compositor then bound X1. connect() follows symlinks and
    // needs search on the way and write on the socket (below). Measured on
    // Linux 6.12 by tests/manual/unix_bind_dir_perms.c.
    int flags = bind_fd != NULL
        ? N_SYMLINK_NOFOLLOW | N_PARENT_ONLY | N_PARENT_DIR_WRITE | N_CREATE_EEXIST_FIRST | N_SLASH_NOT_A_DIR
        : N_SYMLINK_FOLLOW;
    int err = path_normalize(AT_PWD, path_raw, path, flags);
    if (err < 0)
        return err;
    char guest_path[MAX_PATH]; // pre-trim path for inotify; see generic_openat
    strcpy(guest_path, path);
    int mount_flags = 0;
    struct mount *mount = find_mount_and_trim_path_flags(path, &mount_flags);
    if (mount == NULL)
        return _ENOENT;
    struct statbuf stat;
    err = mount->fs->stat(mount, path, &stat);

    // If bind was called, there are some funny semantics.
    if (bind_fd != NULL) {
        // If the file exists, fail.
        if (err == 0) {
            err = _EADDRINUSE;
            goto out;
        }
        if (mount_flags & MS_READONLY_) {
            err = _EROFS;
            goto out;
        }
        // If the file can't be found, try to create it as a socket.
        if (err < 0) {
            mode_t_ mode = 0777;
            struct fs_info *fs = current->fs;
            lock(&fs->lock, 0);
            // In a directory with a default ACL too: bind(2) takes the umask
            // off before the filesystem is asked, as Linux's does.
            mode &= ~fs->umask;
            unlock(&fs->lock);
            err = landlock_check_make(guest_path, S_IFSOCK);
            if (err >= 0)
                err = mount->fs->mknod(mount, path, S_IFSOCK | mode, 0);
            if (err < 0)
                goto out;
            // bind() creating the socket inode is a filesystem create like
            // any other and must raise IN_CREATE (generic_mknodat does the
            // same for guest mknod). sd-bus depends on it: a daemon started
            // before dbus.socket exists parks in WATCH_BIND state watching
            // /run/dbus with inotify and only retries its connection when
            // the bind of system_bus_socket fires the event. Without it,
            // early-starting bus clients (systemd-resolved, logind) never
            // connected, never triggered dbus-broker's socket activation,
            // and ran nameless forever -- every D-Bus call to them ate the
            // full 25s/120s method-call timeout.
            notify_created(guest_path, false);
            err = mount->fs->stat(mount, path, &stat);
            if (err < 0)
                goto out;
        }
    }

    // If something other than bind was called, just do the obvious thing and
    // fail if stat failed.
    if (bind_fd == NULL && err < 0)
        goto out;

    if (!S_ISSOCK(stat.mode)) {
        err = _ENOTSOCK;
        goto out;
    }

    // Connecting to a unix socket needs write permission on the socket file --
    // Linux's unix_find_other() calls inode_permission(MAY_WRITE) at exactly
    // this point. Without it the socket's own mode meant nothing: mode 0700,
    // 0666 and even 0000 all connected for any uid, so every daemon whose
    // access control IS its socket mode (0660 root:docker and friends) was
    // open to the whole guest. Only bind is exempt -- it is creating the
    // socket, not reaching one that already exists.
    if (bind_fd == NULL) {
        err = access_check_file(&stat, AC_W, mount, path, NULL);
        if (err < 0)
            goto out;
    }

    // Look up the socket ID for the inode number.
    struct inode_data *inode = inode_get(mount, stat.inode);
    lock(&inode->lock, 0);
    if (inode->socket_id == 0)
        inode->socket_id = unix_socket_next_id();
    if (bind_fd != NULL)
        inode->socket_type = bind_fd->socket.type;
    if (bound_type != NULL)
        *bound_type = inode->socket_type;
    unlock(&inode->lock);
    *socket_id = inode->socket_id;

    mount_release(mount);
    // A bind keeps the reference until its socket closes (release_unix_names),
    // which is what keeps socket_id on the node while something is bound there
    // -- and nothing longer. Once the listener is gone, the node is a stale
    // name: a lookup finds no id, draws a fresh one with no host socket behind
    // it, and is refused (unix_host_missing_is_refused), as on Linux.
    if (bind_fd != NULL) {
        bind_fd->socket.unix_name_inode = inode;
        bind_fd->socket.unix_name_at = strdup(guest_path);
    } else
        inode_release(inode);
    return 0;

out:
    mount_release(mount);
    return err;
}

// ---- unix peer-token registry ----
//
// The connect side of a guest AF_UNIX stream sends an 8-byte token as the
// first bytes on the wire so the accept side can link socket.unix_peer (for
// SO_PEERCRED and friends). This used to be the sender's raw `struct fd *`,
// and the accept side dereferenced whatever 8 bytes it read. Two fatal
// flaws, both observed as emulator SIGBUS crashes during fresh Arch systemd
// boots (three identical crash reports in unix_socket_finish_peer, each
// "pointer" decoding to a CLOCK_MONOTONIC timestamp matching the moment of
// the message -- i.e. real application payload interpreted as a pointer):
//
//   1. a stream whose first bytes are NOT a token -- whatever guest path
//      produces one -- got those bytes dereferenced as a host pointer;
//   2. even a genuine token had no lifetime guarantee: the sender could be
//      closed and freed before the acceptor consumed the token.
//
// Now the wire carries a random 64-bit cookie and this registry maps live
// cookies to their sender fds. The acceptor PEEKs the first 8 bytes,
// validates them against the registry, and only consumes them on a match;
// unknown bytes are left in the stream untouched and the socket simply has
// no unix_peer (SO_PEERCRED degrades the same way it already does for
// datagram sockets). Entries die with their sender (sock_close), so a
// dangling cookie can never resolve to a freed fd. unix_token_lock nests
// OUTSIDE peer_lock: the consume path holds it across lookup+link so a
// concurrent sender close (which unregisters under the same lock, then
// unlinks under peer_lock) either wins entirely -- lookup misses, no link --
// or blocks until the link is made and then tears it down normally.
//
// A token also carries the SCM_RIGHTS parcels its sender posted before the
// accept side linked the peer. Linux allows fd passing the moment connect()
// returns -- the transport connection exists then, and accept() only hands
// the server a descriptor for a child socket that is already connected --
// but a stream parcel here is queued on the RECEIVING fd, which does not
// exist until accept() creates it. So it waits with the cookie, on the
// connection rather than on either fd, and unix_socket_finish_peer() moves
// it onto the accepted socket's queue at link time. Parking it here rather
// than on the sender also means a client that sends and closes immediately
// still delivers: the entry survives as a tombstone, exactly as the cookie
// itself does.
struct unix_token {
    uint64_t cookie;
    struct fd *sender;
    struct list scm;      // struct scm parcels sent before the link
    struct ucred_ cred;   // who connected, who may be gone by the accept
    struct unix_groups *groups;
    struct list tokens;
};
lock_t unix_token_lock = LOCK_INITIALIZER;
static struct list unix_tokens = LIST_INITIALIZER(unix_tokens);

static void unix_token_free_scm_locked(struct unix_token *token) {
    struct scm *scm, *tmp;
    list_for_each_entry_safe(&token->scm, scm, tmp, queue) {
        list_remove(&scm->queue);
        scm_free(scm);
    }
}

static struct unix_token *unix_token_find_locked(uint64_t cookie) {
    struct unix_token *token;
    list_for_each_entry(&unix_tokens, token, tokens) {
        if (token->cookie == cookie)
            return token;
    }
    return NULL;
}

// Register a fresh token for `sock` and return its cookie (never 0).
static uint64_t unix_token_register(struct fd *sock) {
    struct unix_token *token = malloc(sizeof(*token));
    if (token == NULL)
        return 0;
    struct unix_groups *groups = unix_groups_now();
    lock(&unix_token_lock, 0);
    do {
        arc4random_buf(&token->cookie, sizeof(token->cookie));
    } while (token->cookie == 0 || unix_token_find_locked(token->cookie) != NULL);
    token->sender = sock;
    fill_cred(&token->cred);
    token->groups = groups;
    list_init(&token->scm);
    list_add(&unix_tokens, &token->tokens);
    uint64_t cookie = token->cookie;
    sock->socket.unix_peer_cookie = cookie;
    unlock(&unix_token_lock);
    return cookie;
}

// Park an SCM_RIGHTS parcel with the cookie this socket's connect() put on
// the wire, for unix_socket_finish_peer() to deliver when the accept side
// links the peer. Caller holds unix_token_lock. Takes ownership of `scm` and
// returns true on success; false means there is no unconsumed cookie, i.e.
// this socket genuinely has no peer and the caller owes the guest EPIPE.
bool unix_token_queue_scm_locked(struct fd *sock, struct scm *scm) {
    if (sock->socket.unix_peer_cookie == 0)
        return false;
    struct unix_token *token = unix_token_find_locked(sock->socket.unix_peer_cookie);
    if (token == NULL || token->sender != sock)
        return false;
    list_add_tail(&token->scm, &scm->queue);
    return true;
}

// Tombstone every token registered by `sock` (unconsumed sends). Called
// from sock_close, so a cookie can never resolve to a freed fd. The entry
// itself must SURVIVE as a tombstone (sender=NULL): its 8 cookie bytes are
// already on the wire, and the acceptor must still recognize and consume
// them -- just without linking a peer -- or the guest would read 8 bytes of
// garbage ahead of its real data. Any parcels it carries survive with it,
// so an fd sent by a client that closed before the server accepted still
// arrives, the way it does on Linux. Tombstones of connections that never
// get accepted are capped; evicting an ancient one merely re-opens the
// stray-8-bytes corner for a connection nobody accepted in ages (and drops
// its parcels' fd references, which nothing can reach any more).
#define UNIX_TOKEN_TOMBSTONE_MAX 1024
static unsigned unix_token_tombstones = 0;

void unix_token_unregister_sender(struct fd *sock) {
    lock(&unix_token_lock, 0);
    struct unix_token *token, *tmp;
    list_for_each_entry_safe(&unix_tokens, token, tmp, tokens) {
        if (token->sender == sock) {
            token->sender = NULL;
            unix_token_tombstones++;
        }
    }
    sock->socket.unix_peer_cookie = 0;
    if (unix_token_tombstones > UNIX_TOKEN_TOMBSTONE_MAX) {
        list_for_each_entry_safe(&unix_tokens, token, tmp, tokens) {
            if (unix_token_tombstones <= UNIX_TOKEN_TOMBSTONE_MAX)
                break;
            if (token->sender == NULL) {
                list_remove(&token->tokens);
                unix_token_free_scm_locked(token);
                unix_groups_put(token->groups);
                free(token);
                unix_token_tombstones--;
            }
        }
    }
    unlock(&unix_token_lock);
}

int unix_socket_send_peer_token(struct fd *sock) {
    uint64_t cookie = unix_token_register(sock);
    if (cookie == 0)
        return _ENOMEM;
    size_t sent = 0;
    const char *buf = (const char *) &cookie;
    socket_force_host_nonblock(sock);
    while (sent < sizeof(cookie)) {
        ssize_t res = 0;
        TASK_MAY_BLOCK {
            while (1) {
                errno = 0;
                res = write(sock->real_fd, buf + sent, sizeof(cookie) - sent);
                if (res >= 0)
                    break;
                if (socket_should_retry_io_eintr(sock, 0))
                    continue;
                if ((errno == EAGAIN || errno == EWOULDBLOCK) &&
                        socket_call_is_blocking(sock, 0)) {
                    // NULL: iSH's own handshake, not a guest call, so it must
                    // not inherit the guest's SO_SNDTIMEO.
                    int wait_err = socket_wait_ready(sock, POLLOUT, NULL);
                    if (wait_err < 0) {
                        res = wait_err;
                        break;
                    }
                    continue;
                }
                break;
            }
        }
        if (res < 0) {
            unix_token_unregister_sender(sock);
            return res > -4096 && res < 0 ? (int) res : errno_map();
        }
        if (res == 0) {
            unix_token_unregister_sender(sock);
            return _EPIPE;
        }
        sent += (size_t) res;
    }
    return 0;
}

int unix_socket_finish_peer(struct fd *sock) {
    if (sock->socket.domain != AF_LOCAL_)
        return 0;

    if (sock->socket.unix_peer_pending) {
        // PEEK at the first 8 bytes without consuming them: only a cookie
        // that resolves in the token registry may be taken off the wire.
        // MSG_PEEK always reads from the front of the stream, so no partial
        // -read offset bookkeeping is needed (or possible).
        uint64_t cookie = 0;
        ssize_t res = 0;
        socket_force_host_nonblock(sock);
        for (;;) {
            TASK_MAY_BLOCK {
                while (1) {
                    errno = 0;
                    res = recv(sock->real_fd, &cookie, sizeof(cookie), MSG_PEEK);
                    if (res >= 0)
                        break;
                    if (errno == EINTR) {
                        if (socket_guest_signal_pending())
                            break;
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        int wait_err = socket_wait_ready(sock, POLLIN, NULL);
                        if (wait_err < 0) {
                            res = wait_err;
                            break;
                        }
                        continue;
                    }
                    break;
                }
            }
            if (res < 0)
                return res > -4096 && res < 0 ? (int) res : errno_map();
            if (res == 0)
                return _ECONNRESET;
            if ((size_t) res >= sizeof(cookie))
                break;
            // Fewer than 8 bytes available yet: wait for more, then re-peek.
            int wait_err = socket_wait_ready(sock, POLLIN, NULL);
            if (wait_err < 0)
                return wait_err;
        }

        // Hold unix_token_lock across lookup AND linking: a concurrent
        // sender close unregisters under this lock before unlinking under
        // peer_lock, so it either wins entirely (lookup misses, no link) or
        // waits for the link and then tears it down normally.
        lock(&unix_token_lock, 0);
        struct unix_token *token = unix_token_find_locked(cookie);
        if (token == NULL) {
            unlock(&unix_token_lock);
            // Not a token: a stream whose first bytes are application data
            // (or whose sender already closed). Leave the bytes for the
            // guest to read; the socket just has no linked unix_peer.
            printk("INFO: unix accept without peer token (comm=%s first-bytes=%#llx)\n",
                   current != NULL ? current->comm : "?",
                   (unsigned long long) cookie);
            sock->socket.unix_peer_pending = false;
            return 0;
        }
        struct fd *peer = token->sender; // NULL: tombstone (sender closed);
                                         // consume the bytes, link nothing
        if (peer == NULL)
            unix_token_tombstones--;
        list_remove(&token->tokens);
        // Parcels the connector sent before this accept ran. They belong to
        // THIS socket's queue -- it is the receiving fd they were addressed
        // to, it just did not exist yet -- and they must land on it before
        // the guest can call recvmsg, which accept4 guarantees by calling
        // this before it returns the descriptor. Delivered even for a
        // tombstone: the fds crossed, the sender merely closed afterwards.
        struct list pending_scm;
        list_init(&pending_scm);
        struct scm *pending, *pending_tmp;
        list_for_each_entry_safe(&token->scm, pending, pending_tmp, queue) {
            list_remove(&pending->queue);
            list_add_tail(&pending_scm, &pending->queue);
        }
        const struct ucred_ client = token->cred;
        struct unix_groups *client_groups = token->groups;
        free(token);

        // The cookie is validated and its sender is live (its close would
        // have unregistered it); now actually consume the 8 peeked bytes.
        size_t got = 0;
        while (got < sizeof(cookie)) {
            errno = 0;
            res = recv(sock->real_fd, (char *) &cookie + got, sizeof(cookie) - got, 0);
            if (res < 0 && errno == EINTR)
                continue;
            if (res <= 0)
                break; // peeked bytes vanished: connection died underneath
            got += (size_t) res;
        }

        lock(&peer_lock, 0);
        // Who connected, whether or not they are still there.
        if (got == sizeof(cookie))
            unix_peer_cred_set_locked(sock, &client, client_groups);
        if (peer != NULL && got == sizeof(cookie) && sock->socket.unix_peer == NULL) {
            sock->socket.unix_peer = peer;
            peer->socket.unix_peer = sock;
            // (The client has the listener's since it connected, and keeps them
            // whoever accepts.)
            if (!peer->socket.unix_peer_cred_valid)
                unix_peer_cred_set_locked(peer, &sock->socket.unix_cred, sock->socket.unix_groups);
            peer->socket.unix_peer_cookie = 0; // consumed: later sends go
                                               // straight to this queue
            notify(&peer->socket.unix_got_peer);
            // (Either may have been shut before this.)
            if (atomic_load(&peer->socket.shut) != 0)
                unix_conn_shut_locked(peer);
            if (atomic_load(&sock->socket.shut) != 0)
                unix_conn_shut_locked(sock);
        }
        sock->socket.unix_peer_pending = false;
        unlock(&peer_lock);
        unix_groups_put(client_groups);
        if (!list_empty(&pending_scm)) {
            if (got == sizeof(cookie)) {
                lock(&sock->lock, 0);
                list_for_each_entry_safe(&pending_scm, pending, pending_tmp, queue) {
                    list_remove(&pending->queue);
                    list_add_tail(&sock->socket.unix_scm, &pending->queue);
                }
                unlock(&sock->lock);
            } else {
                // The peeked bytes vanished, so the connection died under
                // us: nothing can ever read these.
                list_for_each_entry_safe(&pending_scm, pending, pending_tmp, queue) {
                    list_remove(&pending->queue);
                    scm_free(pending);
                }
            }
        }
        unlock(&unix_token_lock);
        return 0;
    }

    // Once there is no pending peer token left to consume, ordinary AF_UNIX
    // I/O must keep following the underlying socket state. Returning ENOTCONN
    // here breaks clients that read EOF or continue using the socket after the
    // peer has already closed.
    return 0;
}

// Dan Bernstein's simple and decently effective hash function
static uint32_t name_hash(const char *str, size_t len) {
    uint32_t hash = 5381;
    for (size_t i = 0; i < len; i++) {
        hash = 33 * hash ^ str[i];
    }
    return hash;
}

// The abstract socket namespace is a lot simpler than it sounds: if the first
// byte of the path is a null byte, then it gets looked up in this hashtable
// instead of the filesystem.
//
// An entry belongs to the socket bound to it and to nothing else, as a name in
// Linux's unix_socket_table does: `refcount` counts binders, which is at most
// one (a second bind is EADDRINUSE), and the entry goes when that socket's last
// descriptor closes (sock_close -> release_unix_names). An accepted socket
// copies the name for getsockname() but holds no reference, and neither does a
// connect(), sendto() or sendmsg() that merely looks the name up.

#define ABSTRACT_HASH_SIZE 1024
static struct list abstract_hash[ABSTRACT_HASH_SIZE];
static lock_t unix_abstract_lock = LOCK_INITIALIZER;

// `name` is name_len bytes, any of which may be NUL: all of them are the name.
int unix_abstract_get(const char *name, size_t name_len, struct fd *bind_fd, uint32_t *socket_id,
                             int *bound_type) {
    uint32_t hash = name_hash(name, name_len);
    const struct net_namespace *net_ns = bind_fd != NULL ? bind_fd->socket.net_ns : current_net_ns();
    lock(&unix_abstract_lock, 0);
    struct unix_abstract *sock_tmp;
    struct unix_abstract *sock = NULL;
    struct list *bucket = &abstract_hash[hash % ABSTRACT_HASH_SIZE];
    if (list_null(bucket))
        list_init(bucket);
    list_for_each_entry(bucket, sock_tmp, links) {
        if (sock_tmp->hash == hash && sock_tmp->net_ns == net_ns &&
                sock_tmp->name_len == name_len &&
                memcmp(sock_tmp->name, name, name_len) == 0) {
            sock = sock_tmp;
            break;
        }
    }

    if (bind_fd != NULL && sock != NULL) {
        unlock(&unix_abstract_lock);
        // Linux's unix_bind_abstract answers a name in use with EADDRINUSE.
        // This said EEXIST, which no caller checks for.
        return _EADDRINUSE;
    }
    if (bind_fd == NULL && sock == NULL) {
        unlock(&unix_abstract_lock);
        return _ENOENT;
    }
    if (bind_fd == NULL && !landlock_may_reach_abstract(sock->landlock)) {
        unlock(&unix_abstract_lock);
        return _EPERM;
    }

    if (sock == NULL) {
        sock = malloc(sizeof(struct unix_abstract));
        if (sock == NULL) {
            unlock(&unix_abstract_lock);
            return _ENOMEM;
        }
        sock->name = malloc(name_len + 1);
        if (sock->name == NULL) {
            free(sock);
            unlock(&unix_abstract_lock);
            return _ENOMEM;
        }
        memcpy(sock->name, name, name_len);
        sock->name[name_len] = '\0';
        sock->refcount = 0;
        sock->hash = hash;
        sock->name_len = name_len;
        sock->socket_id = unix_socket_next_id();
        sock->socket_type = 0;
        sock->net_ns = net_ns;
        sock->landlock = landlock_retain(bind_fd->socket.landlock);
        list_add(bucket, &sock->links);
    }

    // Only a bind holds the name. A lookup took a reference too, and nothing
    // ever dropped it, so the first connect() pinned the name for the life of
    // the process: close the listener, bind the name again, EEXIST -- a
    // session bus or compositor could never restart on its address. The id is
    // read under the lock, since without a reference the entry may be freed
    // the moment it is dropped.
    *socket_id = sock->socket_id;
    if (bind_fd != NULL) {
        sock->refcount++;
        sock->socket_type = bind_fd->socket.type;
        bind_fd->socket.unix_name_abstract = sock;
    }
    if (bound_type != NULL)
        *bound_type = sock->socket_type;
    unlock(&unix_abstract_lock);
    return 0;
}

static bool unix_socket_should_fallback_x11_path(const char *name) {
    static const char x11_prefix[] = "/tmp/.X11-unix/";
    return strncmp(name, x11_prefix, strlen(x11_prefix)) == 0;
}

void unix_abstract_release(struct unix_abstract *name) {
    struct landlock_domain *gone = NULL;
    lock(&unix_abstract_lock, 0);
    if (--name->refcount == 0) {
        list_remove(&name->links);
        gone = name->landlock;
        free(name->name);
        free(name);
    }
    unlock(&unix_abstract_lock);
    landlock_release(gone);
}

// ---- host paths for guest unix sockets ----
//
// A bound guest AF_UNIX socket is a host socket bound at a host path, and a
// connect or send to the guest name goes to that path. The path is named by an
// id that is unique within this process (unix_socket_next_id):
//
//   - The app sets sock_tmp_prefix to a name in its own container's tmp
//     (app/AppDelegate.m) and gets "<prefix>.<id>". One guest runs there.
//   - Everything else -- the CLI, and the app in the simulator -- leaves it
//     NULL and gets a directory of its own: "<dir>/<id>".
//
// That directory is new. The default prefix used to be "/tmp/ishsock", shared
// by every ish process on the machine, while the ids restart at 1 in each and
// bind unlinks its path before binding. So two CLI guests at once took each
// other's sockets: the second guest's first bind deleted the first guest's
// /tmp/ishsock.1 and bound its own server there, and the first guest's clients
// reached the wrong server, or nothing. A session D-Bus died with ECONNREFUSED
// that way while other runs recreated /tmp/ishsock.1 and .2, and concurrent
// CLI tests of D-Bus, X and Wayland failed for no reason of their own.
//
// The directory comes from mkdtemp, so it is mode 0700 and nobody else's:
// $TMPDIR/ishsock.XXXXXX, or /tmp/ishsock.XXXXXX when $TMPDIR is unset, not
// absolute, not usable, or too long for "<dir>/<largest id>" to fit sun_path
// (104 bytes on Darwin, 108 on Linux). The process holds a flock on it for its
// whole life. sock_host_dir_cleanup() removes it at exit; a process that never
// gets there -- killed, crashed -- leaves it unlocked, and the next ish to make
// a directory in the same place removes it (sock_host_dir_sweep).
const char *sock_tmp_prefix = NULL;

#define SOCK_HOST_DIR_STEM "ishsock."
#define SOCK_HOST_ID_DIGITS 10  // UINT32_MAX

static lock_t sock_host_dir_lock = LOCK_INITIALIZER;
// Written once, under the lock, before sock_host_dir_made is set; read freely
// after that.
static char sock_host_dir[sizeof(((struct sockaddr_un *) NULL)->sun_path)];
static _Atomic bool sock_host_dir_made;
static int sock_host_dir_errno;
static pid_t sock_host_dir_pid;

// Empty a socket directory, which only ever holds sockets, and remove it.
static void sock_host_dir_remove(const char *dir) {
    DIR *d = opendir(dir);
    if (d != NULL) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (!is_dot_or_dotdot(e->d_name))
                unlinkat(dirfd(d), e->d_name, 0);
        }
        closedir(d);
    }
    rmdir(dir);
}

// Remove the directories of ish processes that no longer exist. A live one
// holds a flock on its directory, and the kernel drops that lock however the
// process ends, SIGKILL included.
static void sock_host_dir_sweep(const char *base) {
    DIR *d = opendir(base);
    if (d == NULL)
        return;
    uid_t uid = getuid();
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, SOCK_HOST_DIR_STEM, strlen(SOCK_HOST_DIR_STEM)) != 0)
            continue;
        char path[PATH_MAX];
        if (snprintf(path, sizeof(path), "%s/%s", base, e->d_name) >= (int) sizeof(path))
            continue;
        // Directories only. /tmp/ishsock.<id> SOCKETS are the layout an older
        // ish uses, and one may well be running.
        struct stat st;
        if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != uid)
            continue;
        int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            continue;
        if (flock(fd, LOCK_EX | LOCK_NB) == 0)
            sock_host_dir_remove(path);
        close(fd);
    }
    closedir(d);
}

// Make this process's directory under `base`. False if it cannot be made there.
static bool sock_host_dir_make(const char *base) {
    static const char leaf[] = "/" SOCK_HOST_DIR_STEM "XXXXXX";
    size_t base_len = strlen(base);
    while (base_len > 1 && base[base_len - 1] == '/')
        base_len--;
    // "<base>/ishsock.XXXXXX", then "/" and the widest id, then the NUL.
    char dir[sizeof(sock_host_dir)];
    if (base_len + (sizeof(leaf) - 1) + 1 + SOCK_HOST_ID_DIGITS + 1 > sizeof(dir))
        return false;
    char trimmed[sizeof(dir)];
    memcpy(trimmed, base, base_len);
    trimmed[base_len] = '\0';

    sock_host_dir_sweep(trimmed);
    for (int attempt = 0; attempt < 8; attempt++) {
        memcpy(dir, trimmed, base_len);
        memcpy(dir + base_len, leaf, sizeof(leaf));
        if (mkdtemp(dir) == NULL) {
            sock_host_dir_errno = errno_map();
            return false;
        }
        int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            sock_host_dir_errno = errno_map();
            rmdir(dir);
            return false;
        }
        // Another process's sweep can find the directory between mkdtemp and
        // this lock. If it did, it holds the lock (EWOULDBLOCK) or has removed
        // the directory already, so demand the lock and the same directory
        // still at the name; otherwise leave that one to the sweep and make
        // another. Any other flock failure is a filesystem without locks,
        // where no sweep can take the lock either: carry on without it.
        struct stat by_fd, by_name;
        bool swept = flock(fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK;
        if (!swept && fstat(fd, &by_fd) == 0 &&
                stat(dir, &by_name) == 0 && by_fd.st_dev == by_name.st_dev &&
                by_fd.st_ino == by_name.st_ino) {
            // The descriptor stays open, unused, for the lock's sake.
            memcpy(sock_host_dir, dir, sizeof(sock_host_dir));
            sock_host_dir_pid = getpid();
            return true;
        }
        close(fd);
    }
    sock_host_dir_errno = _EAGAIN;
    return false;
}

static const char *sock_host_dir_get(void) {
    if (sock_host_dir_made)
        return sock_host_dir;
    lock(&sock_host_dir_lock, 0);
    if (!sock_host_dir_made) {
        sock_host_dir_errno = _EACCES;
        const char *tmpdir = getenv("TMPDIR");
        if ((tmpdir != NULL && tmpdir[0] == '/' && sock_host_dir_make(tmpdir)) ||
                sock_host_dir_make("/tmp")) {
            sock_host_dir_made = true;
            // For the exits that run atexit handlers. The CLI's usual exit is
            // _exit from its halt hook, which calls sock_host_dir_cleanup
            // itself (main.c).
            atexit(sock_host_dir_cleanup);
        }
    }
    unlock(&sock_host_dir_lock);
    return sock_host_dir_made ? sock_host_dir : NULL;
}

void sock_host_dir_cleanup(void) {
    // Lock-free on purpose: this runs on the way out of the process, from
    // whatever thread is ending it, with guest locks still held.
    if (!sock_host_dir_made || sock_host_dir_pid != getpid())
        return;
    sock_host_dir_remove(sock_host_dir);
}

// Where the guest socket `socket_id` is bound on the host.
int unix_host_sun_path(uint32_t socket_id, struct sockaddr_un *addr, size_t *len_out) {
    int n;
    if (sock_tmp_prefix != NULL) {
        n = snprintf(addr->sun_path, sizeof(addr->sun_path), "%s.%u", sock_tmp_prefix, socket_id);
    } else {
        const char *dir = sock_host_dir_get();
        if (dir == NULL)
            return sock_host_dir_errno;
        n = snprintf(addr->sun_path, sizeof(addr->sun_path), "%s/%u", dir, socket_id);
    }
    if (n < 0 || (size_t) n >= sizeof(addr->sun_path))
        return _ENAMETOOLONG;
    *len_out = (size_t) n;
    return 0;
}

// A guest name that resolves to a socket, whose host path does not exist, has
// nothing bound to it in this process: a socket file left by an earlier run,
// say, or one made with mknod. Linux refuses such a connection (ECONNREFUSED,
// which daemons take to mean "stale, safe to replace"); the host call says
// ENOENT. It used to say ECONNREFUSED only by luck, when some other process's
// /tmp/ishsock.<id> happened to sit at the same path.
int unix_host_missing_is_refused(struct fd *sock, int err) {
    if (sock->socket.domain == AF_LOCAL_ && err == _ENOENT)
        return _ECONNREFUSED;
    return err;
}

// The host's address for the socket of that id.
static int unix_host_address(uint32_t socket_id, struct sockaddr_un *addr, uint_t *len, bool to_bind) {
    size_t path_len = 0;
    int err = unix_host_sun_path(socket_id, addr, &path_len);
    if (err < 0)
        return err;
#ifdef __APPLE__
    addr->sun_len = offsetof(struct sockaddr_un, sun_path) + path_len;
#endif
    addr->sun_family = PF_LOCAL;
    // The call to real bind will fail if the backing socket already
    // exists from a previous run or something. We already checked that
    // the fake file doesn't exist in unix_socket_get, so try a simple
    // solution.
    if (to_bind)
        unlink(addr->sun_path);
    *len = offsetof(struct sockaddr_un, sun_path) + path_len;
    return 0;
}

// *peer_type, when asked for: the guest type of the AF_UNIX socket bound at
// the address, or 0 (nothing bound there, or not AF_UNIX).
static int sockaddr_read_bind_type(guest_addr_t sockaddr_addr, void *sockaddr, uint_t *sockaddr_len,
                                   struct fd *bind_fd, int *peer_type) {
    if (peer_type != NULL)
        *peer_type = 0;
    // Make sure we can read things without overflowing buffers
    if (*sockaddr_len < 2)
        return _EINVAL;
    uint16_t guest_family;
    if (user_read(sockaddr_addr, &guest_family, sizeof(guest_family)))
        return _EFAULT;
    int real_family = sock_family_to_real(guest_family);

    switch (real_family) {
        case PF_INET: {
            if (*sockaddr_len < sizeof(struct sockaddr_in_))
                return _EINVAL;
            struct sockaddr_in_ guest_addr;
            if (user_read(sockaddr_addr, &guest_addr, sizeof(guest_addr)))
                return _EFAULT;
            {
                struct sockaddr_in *real_addr = (struct sockaddr_in *) sockaddr;
                memset(real_addr, 0, sizeof(*real_addr));
#ifdef __APPLE__
                real_addr->sin_len = sizeof(*real_addr);
#endif
                real_addr->sin_family = PF_INET;
                real_addr->sin_port = guest_addr.sin_port;
                real_addr->sin_addr.s_addr = guest_addr.sin_addr;
            }
            *sockaddr_len = sizeof(struct sockaddr_in);
            break;
        }
        case PF_INET6: {
            if (*sockaddr_len < sizeof(struct sockaddr_in6_))
                return _EINVAL;
            struct sockaddr_in6_ guest_addr;
            if (user_read(sockaddr_addr, &guest_addr, sizeof(guest_addr)))
                return _EFAULT;
            {
                struct sockaddr_in6 *real_addr = (struct sockaddr_in6 *) sockaddr;
                memset(real_addr, 0, sizeof(*real_addr));
#ifdef __APPLE__
                real_addr->sin6_len = sizeof(*real_addr);
#endif
                real_addr->sin6_family = PF_INET6;
                real_addr->sin6_port = guest_addr.sin6_port;
                real_addr->sin6_flowinfo = guest_addr.sin6_flowinfo;
                real_addr->sin6_addr = guest_addr.sin6_addr;
                real_addr->sin6_scope_id = guest_addr.sin6_scope_id;
            }
            *sockaddr_len = sizeof(struct sockaddr_in6);
            break;
        }
        case PF_NETLINK_:
            if (*sockaddr_len < sizeof(struct sockaddr_nl_))
                return _EINVAL;
            if (user_read(sockaddr_addr, sockaddr, sizeof(struct sockaddr_nl_)))
                return _EFAULT;
            *sockaddr_len = sizeof(struct sockaddr_nl_);
            break;

        case PF_LOCAL: {
            if (*sockaddr_len > sizeof(struct sockaddr_max_))
                return _EINVAL;
            if (user_read(sockaddr_addr, sockaddr, *sockaddr_len))
                return _EFAULT;
            struct sockaddr_ *fake_addr = sockaddr;
            // First pull out the path, being careful to not overflow anything.
            char path[SOCKADDR_DATA_MAX + 1];
            size_t path_size = *sockaddr_len - offsetof(struct sockaddr_, data);
            memcpy(path, fake_addr->data, path_size);
            path[path_size] = '\0';

            uint32_t socket_id;
            int err;
            // (No name: a bind takes one made up for it, sys_bind_common, and
            // there is nobody there to send to.)
            if (path_size == 0)
                return _EINVAL;
            // Before any name is taken, so a bind that can have no host path
            // leaves no socket file or abstract name behind.
            if (sock_tmp_prefix == NULL && sock_host_dir_get() == NULL)
                return sock_host_dir_errno;
            if (path[0] != '\0') {
                STRACE(" unix socket %s", path);
                err = unix_socket_get(path, bind_fd, &socket_id, peer_type);
            } else {
                STRACE(" unix abstract socket %s", path + 1);
                err = unix_abstract_get(path + 1, path_size - 1, bind_fd, &socket_id, peer_type);
                if (err == _ENOENT && bind_fd == NULL &&
                        unix_socket_should_fallback_x11_path(path + 1)) {
                    STRACE(" unix abstract fallback to path %s", path + 1);
                    err = unix_socket_get(path + 1, bind_fd, &socket_id, peer_type);
                }
                // An abstract name nobody holds is refused, never missing:
                // unix_find_abstract() is ECONNREFUSED for connect, sendto and
                // sendmsg alike. connect() already mapped it; the sends
                // reported ENOENT, which only went unseen while every name
                // that had ever been used was leaked (above) and so never
                // looked unbound.
                if (err == _ENOENT && bind_fd == NULL)
                    err = _ECONNREFUSED;
            }
            if (err < 0)
                return err;
            if (bind_fd != NULL) {
                // A path is as long as it is, with its NUL, whatever length was
                // given for the address: often the whole sockaddr_un, which
                // getsockname and getpeername then said it was.
                if (path[0] != '\0')
                    path_size = strlen(path) + 1;
                memcpy(bind_fd->socket.unix_name, path, path_size);
                __atomic_store_n(&bind_fd->socket.unix_name_len, path_size, __ATOMIC_RELEASE);
            }
            return unix_host_address(socket_id, sockaddr, sockaddr_len, bind_fd != NULL);
        }
        default:
            return _EINVAL;
    }
    return 0;
}

// A bind to no name at all (the family alone): the socket is given an abstract
// one nobody has, five hexadecimal digits, as Linux's unix_autobind does.
int unix_autobind(struct fd *sock, void *sockaddr, uint_t *sockaddr_len) {
    if (sock_tmp_prefix == NULL && sock_host_dir_get() == NULL)
        return sock_host_dir_errno;
    uint32_t at;
    arc4random_buf(&at, sizeof(at));
    for (uint32_t tries = 0; tries < 1 << 20; tries++) {
        char name[7] = "";
        snprintf(name + 1, sizeof(name) - 1, "%05x", (at + tries) & ((1 << 20) - 1));
        uint32_t socket_id;
        int err = unix_abstract_get(name + 1, 5, sock, &socket_id, NULL);
        if (err == _EADDRINUSE)
            continue;
        if (err < 0)
            return err;
        memcpy(sock->socket.unix_name, name, 6);
        __atomic_store_n(&sock->socket.unix_name_len, 6, __ATOMIC_RELEASE);
        return unix_host_address(socket_id, sockaddr, sockaddr_len, true);
    }
    return _ENOSPC;
}

int sockaddr_read_bind(guest_addr_t sockaddr_addr, void *sockaddr, uint_t *sockaddr_len,
                              struct fd *bind_fd) {
    return sockaddr_read_bind_type(sockaddr_addr, sockaddr, sockaddr_len, bind_fd, NULL);
}

// A destination address; *peer_type as for sockaddr_read_bind_type, or NULL.
int sockaddr_read_type(guest_addr_t sockaddr_addr, void *sockaddr, uint_t *sockaddr_len,
                              int *peer_type) {
    int err = sockaddr_read_bind_type(sockaddr_addr, sockaddr, sockaddr_len, NULL, peer_type);
    if (err < 0)
        return err;
    // As a *destination* (connect/sendto/sendmsg -- everything except bind,
    // which uses sockaddr_read_bind directly), the wildcard address means
    // "this host" on Linux: 0.0.0.0 behaves like 127.0.0.1 and :: like ::1.
    // Darwin instead fails such sends with EHOSTUNREACH. stress-ng --udp's
    // client targets 0.0.0.0, so every send died instantly and the server
    // side sat in recvfrom forever.
    struct sockaddr *real_addr = sockaddr;
    if (real_addr->sa_family == PF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *) real_addr;
        if (sin->sin_addr.s_addr == htonl(INADDR_ANY))
            sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else if (real_addr->sa_family == PF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) real_addr;
        if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr))
            sin6->sin6_addr = in6addr_loopback;
    }
    return err;
}

int sockaddr_read(guest_addr_t sockaddr_addr, void *sockaddr, uint_t *sockaddr_len) {
    return sockaddr_read_type(sockaddr_addr, sockaddr, sockaddr_len, NULL);
}

int sockaddr_write(guest_addr_t sockaddr_addr, void *sockaddr, uint_t buffer_len, uint_t *sockaddr_len) {
    // The host returned no address at all: a recvmsg or recvfrom on an
    // AF_UNIX stream socket, whose peer carries no name. Linux reports a
    // length of 0 there too. The buffer still holds whatever was in it before
    // the call, so its "family" is noise -- translating it was an EINVAL that
    // broke every recvmsg given a name buffer, which Python always passes
    // (3.14's multiprocessing forkserver died on it).
    if (*sockaddr_len == 0)
        return 0;
    struct sockaddr *real_addr = sockaddr;
    struct sockaddr_ *fake_addr = sockaddr;
    fake_addr->family = sock_family_from_real(real_addr->sa_family);
    switch (fake_addr->family) {
        case PF_LOCAL_: {
            // Most callers of sockaddr_write use it to return a peer name, and
            // since we don't know the peer name in this case, just return the
            // default peer name, which is the null address.
            static struct sockaddr_ unix_domain_null = {.family = PF_LOCAL_};
            sockaddr = &unix_domain_null;
            *sockaddr_len = sizeof(unix_domain_null);
            break;
        }
        case PF_INET_:
        case PF_INET6_:
            break;
        case PF_NETLINK_:
            break;
        default:
            return _EINVAL;
    }

    if (buffer_len > *sockaddr_len)
        buffer_len = *sockaddr_len;
    // The address is supposed to be truncated if the specified length is too
    // short, instead of returning an error.
    if (user_write(sockaddr_addr, sockaddr, buffer_len))
        return _EFAULT;
    return 0;
}
