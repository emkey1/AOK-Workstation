#ifndef UTIL_THREAD_BUFFER_H
#define UTIL_THREAD_BUFFER_H
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>

// A large buffer per thread, for the threads that use it.
//
// Not a __thread array: Darwin builds a thread's whole block of those the first
// time it touches any one of them, and zeroes it, so an array here cost its size
// in memory for every guest thread, used or not. This one is mapped when it is
// first asked for, only the pages written are memory, and it goes with the
// thread. From mmap and not malloc, because printk uses one and may be called
// where the heap's lock is held.
struct thread_buffer {
    size_t size;
    void (*leaving)(void *buffer); // on the thread, before its buffer goes; may be NULL
    atomic_int state;
    pthread_key_t key;
};
#define THREAD_BUFFER(size_, leaving_) { .size = (size_), .leaving = (leaving_) }

// The calling thread's buffer, zeroed the first time; NULL if there is no memory.
void *thread_buffer_get(struct thread_buffer *tb);

#endif
