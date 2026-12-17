#ifndef __AES_H
#define __AES_H

#include <stdint.h>
#include <stddef.h>

/*
 * AES-CBC, in place. keybits is 128, 192 or 256; len must be a multiple of 16.
 * Self-contained (no external crypto library).
 */
void aes_cbc_decrypt (const uint8_t *key, int keybits, const uint8_t iv[16],
                      uint8_t *buf, size_t len);
void aes_cbc_encrypt (const uint8_t *key, int keybits, const uint8_t iv[16],
                      uint8_t *buf, size_t len);
/* Encrypts one 16-byte block in place. */
void aes_ecb_encrypt (const uint8_t *key, int keybits, uint8_t block[16]);

#endif /* __AES_H */
