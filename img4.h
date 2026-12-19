#ifndef REIMAGINE_IMG4_H
#define REIMAGINE_IMG4_H

#include "der.h"

typedef struct {
  Der der;
  char type[5];
  const unsigned char *desc, *data, *keybag;
  size_t desc_n, data_n, keybag_n;
  /* algorithm is 1 for LZFSE; usize is the decompressed size. */
  int has_compression, has_payp;
  uint64_t algorithm, usize;
  /* payp is the [0] wrapper as stored in the IM4P. */
  Der payp;
} Im4p;

typedef struct {
  int is_img4, has_im4p, has_im4m, has_im4r;
  Im4p im4p;
  Der im4m, im4r;
} Img4;

typedef struct {
  uint64_t num;
  const unsigned char *iv, *key;
  size_t key_n;
} Kbag;

/* Fourcc of the outer magic (IMG4, IM4P, IM4M, IM4R), or 0. */
uint32_t img4_magic(const unsigned char *p, size_t n);
int img4_parse(const unsigned char *p, size_t n, Img4 *out);
int im4p_kbag(const Im4p *p, size_t index, Kbag *out);

/* A property element is [PRIVATE name] SEQUENCE { IA5 name, value }. */
int im4_prop_decode(const Der *element, uint32_t *name, Der *value);
int im4_prop_find(const Der *set, uint32_t name, Der *value);
int im4m_parts(const Der *im4m, Der *signed_set, Der *signature, Der *certs);
/* body receives the SET of manifest objects (MANP and one per image). */
int im4m_body(const Der *im4m, Der *body);
/* name is MANP or an image type; set receives its property SET. */
int im4m_object(const Der *im4m, uint32_t name, Der *set);
int im4r_nonce(const Der *im4r, const unsigned char **bncn, size_t *n);

void im4p_build(Buf *out, const char *type, const void *desc, size_t desc_n,
                const void *data, size_t data_n, const void *keybag,
                size_t keybag_n, uint64_t algorithm, uint64_t usize,
                const Der *payp);
void img4_build(Buf *out, const unsigned char *im4p, size_t im4p_n,
                const Der *im4m, const Der *im4r);
void im4r_build(Buf *out, const unsigned char bncn[8]);
/* Each bag is a 16-byte IV followed by a 32-byte key. */
void keybag_build(Buf *out, const unsigned char *bag1, const unsigned char *bag2);
void tz0s_desc(Buf *out, uint32_t size);

void img4_print(const Img4 *img, int all);
int img4_print_kbags(const Img4 *img);
void img4_dump(const Img4 *img);
void img4_inspect(const Img4 *img);
void im4_print_value(const Der *value);
int art_print(const unsigned char *p, size_t n);

#endif
