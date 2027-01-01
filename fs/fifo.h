#ifndef FS_FIFO_H
#define FS_FIFO_H
#include <stdbool.h>
#include <sys/types.h>
#include <stddef.h>

struct fd;

// The buffer of a pipe (fs/pipe.c), or of a named pipe, shared by every fd
// opened on one FIFO inode: a filesystem that backs one (tmpfs, fakefs, an
// overlay) keeps one of these for the inode and routes the fd's
// read/write/poll/close to the helpers below.
//
// A guest's pipes were host pipes until 2026-12-28. Darwin's are not Linux's: a
// write of more than 512 bytes, not 4096, may be split by another's, a blocking
// write may come back having written part, and when many are full at once the
// next hold 512 bytes. A named one of its is a pair of sockets that holds 8 KB
// and reports neither end's leaving.
//
// (Named fifo_file* to avoid colliding with util/fifo.c's generic byte FIFO.)
// Linux's PIPE_BUF. Darwin's is 512, which is why the atomicity has to be
// imposed here rather than inherited from the host.
#define PIPE_BUF_ 4096
//
// PACKETS. What is written through an fd that has O_DIRECT goes in as packets of up
// to PIPE_BUF_ bytes, each of which takes a page's room whatever it holds. A read(2)
// gets no more than one, and what of it does not fit is gone. splice(2) and tee(2)
// move bytes, and what they leave or copy of a packet is a packet.

struct fifo_file;

struct fifo_file *fifo_file_new(void);
// Each reference is given up with fifo_file_free; new's is the first.
struct fifo_file *fifo_file_retain(struct fifo_file *fifo);
void fifo_file_free(struct fifo_file *fifo);

// Attach fd as a reader and/or writer (per fd->flags) and wait for nobody.
void fifo_file_attach(struct fifo_file *fifo, struct fd *fd);

// Attach fd as a reader and/or writer (per fd->flags) and perform the POSIX
// FIFO open rendezvous: a blocking O_RDONLY waits for a writer and a blocking
// O_WRONLY waits for a reader. Returns 0 with fd attached, or a negative errno
// with fd left unattached (_ENXIO for O_NONBLOCK|O_WRONLY with no reader,
// _EINTR if interrupted by a signal).
int fifo_file_open(struct fifo_file *fifo, struct fd *fd);
// Detach fd. Safe (no-op) on an fd that was never attached.
void fifo_file_close(struct fifo_file *fifo, struct fd *fd);

ssize_t fifo_file_read(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize);
ssize_t fifo_file_write(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize);
// For tee(2) and splice(2). `wait` false is one call's own O_NONBLOCK. The read
// leaving the bytes to be read; a write of what fits, which waits only for there
// to be any room; and how much that is, waiting as it does.
ssize_t fifo_file_look(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize, bool wait);
// The bytes a look gave, taken now that they have gone on. Never waits.
ssize_t fifo_file_take(struct fifo_file *fifo, struct fd *fd, void *buf, size_t bufsize);
ssize_t fifo_file_put(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize, bool wait);
// What a look gave has, at `offset`, this many bytes that belong together: of one
// packet, or of none. Put as what they are.
size_t fifo_file_run(struct fifo_file *fifo, size_t offset, bool *packet);
ssize_t fifo_file_put_packet(struct fifo_file *fifo, struct fd *fd, const void *buf, size_t bufsize, bool wait);
ssize_t fifo_file_room(struct fifo_file *fifo, struct fd *fd, bool wait);
int fifo_file_poll(struct fifo_file *fifo, struct fd *fd);
// What FIONREAD says: the bytes waiting to be read.
size_t fifo_file_queued(struct fifo_file *fifo);
// How much it holds, and to hold this much: EBUSY with more than that in it.
size_t fifo_file_capacity(struct fifo_file *fifo);
int fifo_file_set_capacity(struct fifo_file *fifo, size_t capacity);

// For a checkpoint: a copy of what is buffered, without consuming it (NULL with
// *len 0 when empty), and on the far side, those bytes put back into a FIFO as
// though written. The buffer belongs to the INODE, and a restore makes the
// node afresh, so without these a byte written and not yet read was lost.
// What a save holds says where its packets end.
char *fifo_file_save(struct fifo_file *fifo, size_t *len);
int fifo_file_load(struct fifo_file *fifo, const char *saved, size_t len);
// Plain bytes, put into one without a writer.
int fifo_file_prime(struct fifo_file *fifo, const char *buf, size_t len);
// Whether a read end is one no writer has come to since it was opened, which poll does
// not call hung up; and one that is made anew told that there had been one.
bool fifo_file_awaits_writer(struct fifo_file *fifo, struct fd *fd);
void fifo_file_had_writer(struct fifo_file *fifo, struct fd *fd);
// The buffer behind a named pipe's fd, from whichever filesystem backs it; NULL
// if the fd is not one there. (fs/tmp.c, fs/fake.c, fs/overlay)
struct fifo_file *tmpfs_fd_fifo(struct fd *fd);
struct fifo_file *fakefs_fd_fifo(struct fd *fd);
struct fifo_file *overlay_fd_fifo(struct fd *fd);
// From any of them.
struct fifo_file *named_fifo_of(struct fd *fd);
// That or a pipe's. NULL for what is the host's: a FIFO on a realfs mount, and
// a pipe that is one of the host's own streams.
struct fifo_file *fifo_of(struct fd *fd);

#endif
