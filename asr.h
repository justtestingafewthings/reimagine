#ifndef __ASR_H
#define __ASR_H

#include <stdint.h>
#include <stddef.h>

#define ASR_MAX_BLOBS 64
#define ASR_MAX_WRAPPED 64

typedef struct {
	uint8_t blob[ASR_MAX_BLOBS][ASR_MAX_WRAPPED];
	size_t size[ASR_MAX_BLOBS];
	int count;
} AsrRootfs;

/* NULL-terminated. */
extern const char *const asr_platforms[];

/* size must be below 4 GiB and nonzero. */
void asr_passphrase (const uint8_t *ramdisk, size_t size, const char *platform, uint8_t out[32]);
int asr_rootfs_open (const char *path, AsrRootfs *fs);
int asr_unwrap (const AsrRootfs *fs, const uint8_t pass[32], uint8_t *key, size_t *keylen);

#endif /* __ASR_H */
