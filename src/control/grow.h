#ifndef TSC_CONTROL_GROW_H
#define TSC_CONTROL_GROW_H

#include <stdint.h>
#include <stdlib.h>

/* Retain the original allocation and capacity on failure. The caller checks
 * addition when computing needed. Keep spare capacity for subsequent input,
 * but under memory pressure retry with just the requested size. */
static inline void *tsc_control_grow(void *data, size_t *capacity,
                                     size_t needed, size_t element_size)
{
    size_t max = PTRDIFF_MAX / element_size;
    if (needed <= *capacity) return data;
    if (needed > max) return NULL;
    size_t next = *capacity ? *capacity : 8;
    while (next < needed && next <= max / 2) next *= 2;
    if (next < needed || next > max) next = needed;
    void *result = realloc(data, next * element_size);
    if (!result && next != needed) {
        next = needed;
        result = realloc(data, next * element_size);
    }
    if (result) *capacity = next;
    return result;
}
#endif
