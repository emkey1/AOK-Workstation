#ifndef UTIL_THREAD_LOCALS_H
#define UTIL_THREAD_LOCALS_H
// On Darwin, let a thread have only the pages of this program's __thread variables
// that it writes. Once, from a constructor, while there is one thread. Elsewhere, and
// where something is not as expected, it does nothing.
void thread_locals_by_page(void);
#endif
