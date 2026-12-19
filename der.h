#ifndef REIMAGINE_DER_H
#define REIMAGINE_DER_H

#include "common.h"

enum { DER_UNIVERSAL, DER_APPLICATION, DER_CONTEXT, DER_PRIVATE };
enum {
  DER_BOOLEAN = 1,
  DER_INTEGER = 2,
  DER_BITSTRING = 3,
  DER_OCTETS = 4,
  DER_OID = 6,
  DER_UTF8 = 12,
  DER_SEQUENCE = 16,
  DER_SET = 17,
  DER_PRINTABLE = 19,
  DER_IA5 = 22
};

/* raw covers the whole TLV, p the content. */
typedef struct {
  int cls, constructed;
  uint64_t tag;
  const unsigned char *raw, *p;
  size_t raw_n, n;
} Der;

/* Decode the TLV at *p and advance past it. */
int der_next(const unsigned char **p, size_t *n, Der *out);
int der_parse(const unsigned char *p, size_t n, Der *out);
/* index-th element of a constructed value; 1 when there is none. */
int der_child(const Der *parent, size_t index, Der *out);
size_t der_count(const Der *parent);
/* Walk the elements of a constructed value, starting at the skip-th. */
typedef struct {
  const unsigned char *p;
  size_t n;
} DerIter;
DerIter der_iter(const Der *parent, size_t skip);
/* 1 while an element was read into out. */
int der_step(DerIter *it, Der *out);
int der_is(const Der *d, int cls, uint64_t tag);
int der_is_str(const Der *d, const char *s);
int der_uint(const Der *d, uint64_t *value);

void der_header(Buf *b, int cls, int constructed, uint64_t tag, size_t n);
void der_put(Buf *b, int cls, int constructed, uint64_t tag, const void *p,
             size_t n);
void der_put_uint(Buf *b, uint64_t value);
void der_put_str(Buf *b, const char *s, size_t n);
void der_put_octets(Buf *b, const void *p, size_t n);

#endif
