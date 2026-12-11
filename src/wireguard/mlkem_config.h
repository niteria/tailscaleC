/* mlkem-native configuration for hybrid WireGuard handshakes (kem.c). */
#ifndef TSC_MLKEM_CONFIG_H
#define TSC_MLKEM_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX tsc_mlkem768
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
/* Callers supply all randomness through the WireGuard hooks. */
#define MLK_CONFIG_NO_RANDOMIZED_API
/* One Keccak state at a time keeps the working set small. */
#define MLK_CONFIG_SERIAL_FIPS202_ONLY
/* Large temporaries come from the heap instead of small RTOS task stacks. */
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#if !defined(__ASSEMBLER__)
#include <stdlib.h>
#define MLK_CUSTOM_ALLOC(v, T, N) T *(v) = (T *)malloc(sizeof(T) * (N))
#define MLK_CUSTOM_FREE(v, T, N) free(v)
#endif

#endif
