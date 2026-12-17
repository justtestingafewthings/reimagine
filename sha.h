#ifndef __SHA_H
#define __SHA_H

#include <stdint.h>
#include <stddef.h>

void sha1 (const void *data, size_t len, uint8_t out[20]);
void sha256 (const void *data, size_t len, uint8_t out[32]);
/* zlib-compatible CRC-32: crc32_iso (p, n) == crc32 (0, p, n). */
uint32_t crc32_iso (const void *data, size_t len);

#endif /* __SHA_H */
