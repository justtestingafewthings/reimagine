#ifndef REIMAGINE_KEYS_H
#define REIMAGINE_KEYS_H

#include "container.h"
#include "img4.h"

/* Look a KBAG up in local.json, then fwkeydb.json. key_n of 0 accepts the
   stored key length; otherwise the stored key is cut to key_n bytes. */
int keys_lookup(const char *db, const unsigned char *kbag, size_t kbag_n,
                unsigned char ivkey[48], size_t *key_n);
/* The same for the production KBAG of an IMG3, or any keybag of an IM4P. */
int keys_for_img3(const char *db, const Blob *file, const Image *image,
                  unsigned char ivkey[48], size_t *key_n);
int keys_for_im4p(const char *db, const Im4p *im4p, unsigned char ivkey[48],
                  size_t *key_n);
/* Print the KBAGs under a file or folder as the JSON array pwnagetool
   --batch-decrypt reads; missing leaves out those with a stored key. */
int keys_list(const char *db, const char *path, int missing);
/* Merge a pwnagetool --batch-decrypt result or a KBAGMap into local.json. */
int keys_import(const char *db, const char *file);
/* Replace fwkeydb.json from a KBAGMap .zip/.json, downloaded when file is NULL. */
int keys_sync(const char *db, const char *file);

#endif
