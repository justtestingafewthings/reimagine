#ifndef REIMAGINE_VERIFY_H
#define REIMAGINE_VERIFY_H

#include "img4.h"

void sha384(const void *data, size_t n, unsigned char out[48]);
/* SHA-1, SHA-256 or SHA-384 by digest length; 1 for any other length. */
int digest_sized(const void *data, size_t n, size_t digest_n,
                 unsigned char out[48]);
/* 1 when the DGST in a manifest object's property set covers the IM4P. */
int im4m_digest_ok(const Der *object, const Im4p *im4p);
/* Name of the manifest object whose DGST covers the IM4P, or 0. */
uint32_t im4m_digest_owner(const Der *im4m, const Im4p *im4p);
/* Check the IM4M signature against the certificate it carries; this shows
   the manifest is intact, not that Apple issued it (see img4_trust). */
int im4m_verify(const Der *im4m);
/* 0 when the manifest fits a build identity of a BuildManifest.plist. */
int im4m_check_build(const char *path, const Der *im4m);
int im4m_check_generator(const Der *im4m, uint64_t generator);
/* --verify-chain: Apple Root CA chain, certificate constraints, digest,
   nonce and the device values in info. */
int img4_trust(const Img4 *img, const char *info);

#endif
