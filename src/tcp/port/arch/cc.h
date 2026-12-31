#ifndef TSC_LWIP_CC_H
#define TSC_LWIP_CC_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "tailscalec/config.h"
#ifndef BYTE_ORDER
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define BYTE_ORDER BIG_ENDIAN
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define BYTE_ORDER LITTLE_ENDIAN
#elif defined(_WIN32) || defined(__XTENSA__) || defined(__riscv)
#define BYTE_ORDER LITTLE_ENDIAN
#else
#error "Set BYTE_ORDER in the TCP port for this compiler/target"
#endif
#endif
#define LWIP_PLATFORM_DIAG(message) do { } while (0)
#define LWIP_PLATFORM_ASSERT(message) do { (void)(message); abort(); } while (0)
uint32_t tsc_tcp_random_word(void);
#endif
