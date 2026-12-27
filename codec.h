#ifndef REIMAGINE_CODEC_H
#define REIMAGINE_CODEC_H

#include "common.h"

enum { CODEC_NONE, CODEC_LZSS, CODEC_LZFSE };

int codec_detect(const unsigned char *p, size_t n);
/* extra receives what follows a complzss stream (KPP, monitor, hypervisor).
   usize is the LZFSE output size when known, else 0. */
int codec_decode(const unsigned char *p, size_t n, uint64_t usize, Blob *out,
                 Blob *extra);
/* header_from, when set, is a complzss stream whose header past the sizes
   (0x14 to 0x180) is kept. */
int codec_encode(int codec, const unsigned char *p, size_t n, const Blob *extra,
                 const unsigned char *header_from, Buf *out);
/* A complzss stream as is, with extra in place of what followed it. */
int codec_replace_trailer(const unsigned char *p, size_t n, const Blob *extra,
                          Buf *out);

#endif
