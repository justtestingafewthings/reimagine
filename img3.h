#ifndef REIMAGINE_IMG3_H
#define REIMAGINE_IMG3_H

#include "container.h"

typedef struct {
  uint32_t type;
  const char *version;
  /* Value tags, e.g. SEPO or BORD; ECID is eight bytes wide. */
  struct {
    char name[5];
    uint64_t value;
  } tags[16];
  size_t tag_count;
  const Blob *cert;
  /* iv and key encrypt DATA; kbag is the GID-wrapped IV and key. */
  const unsigned char *iv, *key, *kbag;
  size_t key_n, kbag_n;
  int dev_kbag;
} Img3Params;

int img3_create(const Img3Params *params, const Blob *payload, Buf *out);
int img3_wrap_kbag(const Gid *gid, const unsigned char iv[16],
                   const unsigned char *key, size_t key_n,
                   unsigned char out[48], size_t *out_n);
/* Parse NAME=value into params, with the names image3maker spelled out:
   SEPO takes a chip, SDOM darwin or manufacturer, PROD a production mode. */
int img3_add_tag(Img3Params *params, const char *spec);

typedef struct {
  int list, dump, kbags, raw, decompress, compress;
  const char *stitch;
} TagOps;
/* The tag-level IMG3 options: -l, -d, -b, -data, and decrypting,
   decompressing or compressing while keeping the container. */
int img3_tag_tool(const char *source, const char *output, const TagOps *ops,
                  Img3Options *options);

#endif
