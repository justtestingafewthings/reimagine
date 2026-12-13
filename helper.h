#ifndef __HELPER_H
#define __HELPER_H

#include <stdint.h>
#include <stddef.h>

#define add_ptr2(x, y) ((uintptr_t)((uintptr_t)x + (uintptr_t)y))

void hexdump(void *mem, unsigned int len);

#endif
