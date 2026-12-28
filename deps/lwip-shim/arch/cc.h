#ifndef AOK_LWIP_ARCH_CC_H
#define AOK_LWIP_ARCH_CC_H

// lwIP's idea of the platform, for fs/net_stack.c.

// Names that something else in the program has.
#define mem_init lwip_mem_init
#define tcp_close lwip_tcp_close
#define tcp_connect lwip_tcp_connect
#define tcp_shutdown lwip_tcp_shutdown

#include <stdint.h>
#include <stdlib.h>

#define LWIP_NO_CTYPE_H 0
#define LWIP_TIMEVAL_PRIVATE 0
#include <sys/time.h>

// The system's own byte order functions, by lwIP's names.
#define lwip_htons(x) __builtin_bswap16((uint16_t) (x))
#define lwip_htonl(x) __builtin_bswap32((uint32_t) (x))
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS

void net_stack_assert(const char *message, const char *file, int line);
#define LWIP_PLATFORM_DIAG(x) do { } while (0)
#define LWIP_PLATFORM_ASSERT(message) net_stack_assert(message, __FILE__, __LINE__)

uint32_t net_stack_random(void);
#define LWIP_RAND() net_stack_random()

#endif
