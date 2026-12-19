#ifndef __SHA_H
#define __SHA_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
	uint32_t h[8];
	uint8_t buf[64];
	uint64_t len;
} sha256_ctx;

void sha1 (const void *data, size_t len, uint8_t out[20]);
void sha256 (const void *data, size_t len, uint8_t out[32]);
void sha256_init (sha256_ctx *c);
void sha256_update (sha256_ctx *c, const void *data, size_t len);
void sha256_final (sha256_ctx *c, uint8_t out[32]);
/* zlib-compatible CRC-32: crc32_iso (p, n) == crc32 (0, p, n). */
uint32_t crc32_iso (const void *data, size_t len);

#endif /* __SHA_H */
