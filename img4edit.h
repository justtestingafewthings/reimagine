#ifndef REIMAGINE_IMG4EDIT_H
#define REIMAGINE_IMG4EDIT_H

#include "img4.h"

/* What to change when re-encoding an IM4P or IMG4; unset fields keep the
   original. */
typedef struct {
  const char *type, *desc, *tz0s;
  /* Files: payload properties, and a manifest (IM4M, IMG4 or SHSH). */
  const char *payp, *im4m;
  /* Hex keybags, production then development; one serves for both. */
  const char *kbag[2];
  size_t kbag_count;
  const char *generator;
  int update_digest, force_img4;
  /* A new payload and what follows an LZSS kernel. Stored with codec (recode
     also re-encodes one already compressed), decrypted unless encrypt.
     lzss_header is the complzss stream it came from, whose header is kept;
     as_stored says it is the image's own payload, unchanged. */
  const Blob *plain, *trailer;
  const unsigned char *lzss_header;
  int codec, recode, encrypt, as_stored;
  const unsigned char *ivkey;
  size_t key_n;
} Im4Edit;

int img4_rebuild(const Img4 *img, const Im4Edit *edit, Buf *out);
/* An IM4P shell for building a new image with img4_rebuild. */
void img4_blank(Img4 *img);
/* Fetch the IM4M of an IM4M, IMG4 or SHSH file; file owns the bytes. */
int im4m_load(const char *path, Blob *file, Der *im4m, uint64_t *generator,
              int *has_generator);

#endif
