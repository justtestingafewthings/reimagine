#ifndef __DES_H
#define __DES_H

#include <stdint.h>
#include <stddef.h>

/* 3DES-EDE-CBC, in place; len must be a multiple of 8. */
void des3_cbc_decrypt (const uint8_t key[24], const uint8_t iv[8], uint8_t *buf, size_t len);

#endif /* __DES_H */
