#include <stdint.h>
#include <sys/mman.h>
#include "util/thread-buffer.h"

enum { TB_NEW, TB_READY, TB_FAILED };

// What is mapped is this and then the buffer, so that the destructor, which gets
// one pointer, can find the size. 64 bytes keeps the buffer aligned.
struct thread_buffer_head {
    _Alignas(64) struct thread_buffer *owner;
    size_t mapped;
};

static void thread_buffer_free(void *p) {
    struct thread_buffer_head *head = p;
    if (head->owner->leaving != NULL)
        head->owner->leaving(head + 1);
    munmap(head, head->mapped);
}

static int thread_buffer_ready(struct thread_buffer *tb) {
    static pthread_mutex_t making = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&making);
    int state = atomic_load_explicit(&tb->state, memory_order_relaxed);
    if (state == TB_NEW) {
        state = pthread_key_create(&tb->key, thread_buffer_free) == 0 ? TB_READY : TB_FAILED;
        atomic_store_explicit(&tb->state, state, memory_order_release);
    }
    pthread_mutex_unlock(&making);
    return state;
}

void *thread_buffer_get(struct thread_buffer *tb) {
    int state = atomic_load_explicit(&tb->state, memory_order_acquire);
    if (state == TB_NEW)
        state = thread_buffer_ready(tb);
    if (state != TB_READY)
        return NULL;
    struct thread_buffer_head *head = pthread_getspecific(tb->key);
    if (head == NULL) {
        size_t mapped = sizeof(*head) + tb->size;
        head = mmap(NULL, mapped, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (head == MAP_FAILED)
            return NULL;
        head->owner = tb;
        head->mapped = mapped;
        if (pthread_setspecific(tb->key, head) != 0) {
            munmap(head, mapped);
            return NULL;
        }
    }
    return head + 1;
}
