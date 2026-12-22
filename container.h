#ifndef REIMAGINE_CONTAINER_H
#define REIMAGINE_CONTAINER_H

#include "common.h"

typedef struct {
  unsigned char key[32];
  size_t size;
  /* dev picks the development kbag (number 2) over the production one. */
  int pseudo, dev;
} Gid;

typedef struct {
  Gid gid;
  unsigned char ivkey[48];
  size_t key_size;
  int print_ivkey;
} Img3Options;

/* fields[i] = {tag offset, tag length, data size} for IMG3. */
typedef struct {
  int format, encrypted, encryption;
  size_t off, size, header;
  uint32_t name;
  size_t fields[128][3], count;
} Image;

typedef struct {
  uint32_t state, bits;
  const unsigned char *data;
  /* The IV and key are plain_n bytes, wrapped_n once padded to CBC blocks;
     avail is what the tag holds. */
  size_t plain_n, wrapped_n, avail;
} Img3Kbag;

/* 0 for a usable KBAG at field i, 1 for a malformed one, -1 for another tag. */
int img3_kbag(const Blob *file, const Image *image, size_t i, Img3Kbag *out);
/* Fill options->ivkey from the production KBAG, using options->gid. */
int img3_unwrap_key(const Blob *file, const Image *image, Img3Options *options);

#define PWNAGE_DEFAULT_REDIRECT 0x200057ecU

int container_inspect(const char *source);
int container_extract(const char *source, const char *output,
                      Img3Options *options, int decompress);
/* Repack payload into the container source, written to output. */
int container_replace(const char *source, const char *payload,
                      const char *output, const char *key, const char *iv);
int container_pwnage(const char *source, const char *output, uint32_t redirect);
int container_24kpwn(const char *template_path, const char *payload_path,
                     const char *output, const char *key, const char *iv,
                     const char *board);
/* LZSS compress or decompress a bare kernel, optionally after a template. */
int container_kernel(const char *source, const char *destination, int compress,
                     const char *template_path);
int container_rootfs_key(const char *source, const char *rootfs,
                         const char *platform, Img3Options *options);
/* 1 for an IMG1/IMG2/IMG3 file, 0 for anything else, -1 if unreadable. */
int container_magic(const char *path);

int container_is(const unsigned char *p, size_t n);
int container_parse(const Blob *b, Image *m);
/* IMG3 only: tolerate trailing bytes and any number of DATA tags. */
int container_parse_lenient(const Blob *b, Image *m);
int container_decode(const Blob *b, const Image *m, Img3Options *options,
                     int decompress, Blob *out);
int container_repack(const Blob *b, const Image *m, const Blob *raw,
                     const char *path, const char *key, const char *iv);
int container_gid(const char *option, Gid *gid);
int container_parse_ivkey(const char *key, const char *iv,
                          unsigned char ivkey[48], size_t *key_size);

#endif
