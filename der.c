#include "der.h"
#include <string.h>

int der_next(const unsigned char **pp, size_t *np, Der *out) {
  const unsigned char *p = *pp;
  size_t n = *np, at = 0;
  if (n < 2)
    return 1;
  out->raw = p;
  out->cls = p[0] >> 6;
  out->constructed = (p[0] >> 5) & 1;
  out->tag = p[0] & 0x1f;
  at = 1;
  if (out->tag == 0x1f) {
    uint64_t tag = 0;
    int more;
    do {
      if (at >= n || tag >> 57)
        return 1;
      more = p[at] & 0x80;
      tag = (tag << 7) | (p[at++] & 0x7f);
    } while (more);
    out->tag = tag;
  }
  if (at >= n)
    return 1;
  size_t len = p[at++];
  if (len & 0x80) {
    size_t count = len & 0x7f;
    if (!count || count > sizeof(size_t) || count > n - at)
      return 1;
    len = 0;
    while (count--)
      len = (len << 8) | p[at++];
  }
  if (len > n - at)
    return 1;
  out->p = p + at;
  out->n = len;
  out->raw_n = at + len;
  *pp = p + at + len;
  *np = n - at - len;
  return 0;
}

int der_parse(const unsigned char *p, size_t n, Der *out) {
  return der_next(&p, &n, out);
}

int der_child(const Der *parent, size_t index, Der *out) {
  const unsigned char *p = parent->p;
  size_t n = parent->n;
  if (!parent->constructed)
    return 1;
  for (size_t i = 0; n; i++) {
    if (der_next(&p, &n, out))
      return 1;
    if (i == index)
      return 0;
  }
  return 1;
}

DerIter der_iter(const Der *parent, size_t skip) {
  DerIter it = {parent->p, parent->constructed ? parent->n : 0};
  Der item;
  while (skip-- && der_step(&it, &item))
    ;
  return it;
}

int der_step(DerIter *it, Der *out) {
  if (!it->n || der_next(&it->p, &it->n, out)) {
    it->n = 0;
    return 0;
  }
  return 1;
}

size_t der_count(const Der *parent) {
  const unsigned char *p = parent->p;
  size_t n = parent->n, count = 0;
  Der item;
  if (!parent->constructed)
    return 0;
  while (n && !der_next(&p, &n, &item))
    count++;
  return count;
}

int der_is(const Der *d, int cls, uint64_t tag) {
  return d->cls == cls && d->tag == tag;
}

int der_is_str(const Der *d, const char *s) {
  return der_is(d, DER_UNIVERSAL, DER_IA5) && d->n == strlen(s) &&
         !memcmp(d->p, s, d->n);
}

int der_uint(const Der *d, uint64_t *value) {
  const unsigned char *p = d->p;
  size_t n = d->n;
  uint64_t v = 0;
  if (!der_is(d, DER_UNIVERSAL, DER_INTEGER) || !n)
    return 1;
  while (n > 1 && !*p) {
    p++;
    n--;
  }
  if (n > 8)
    return 1;
  while (n--)
    v = (v << 8) | *p++;
  *value = v;
  return 0;
}

void der_header(Buf *b, int cls, int constructed, uint64_t tag, size_t n) {
  unsigned char t[24];
  size_t at = 0;
  unsigned int first = (unsigned int)(cls << 6) | (constructed ? 0x20 : 0);
  if (tag < 0x1f)
    t[at++] = (unsigned char)(first | tag);
  else {
    int groups = 1;
    while (groups < 10 && tag >> (7 * groups))
      groups++;
    t[at++] = (unsigned char)(first | 0x1f);
    while (groups--)
      t[at++] = (unsigned char)(((tag >> (7 * groups)) & 0x7f) |
                                (groups ? 0x80 : 0));
  }
  if (n < 0x80)
    t[at++] = (unsigned char)n;
  else {
    int bytes = 1;
    while (bytes < (int)sizeof(size_t) && n >> (8 * bytes))
      bytes++;
    t[at++] = (unsigned char)(0x80 | bytes);
    while (bytes--)
      t[at++] = (unsigned char)(n >> (8 * bytes));
  }
  buf_put(b, t, at);
}

void der_put(Buf *b, int cls, int constructed, uint64_t tag, const void *p,
             size_t n) {
  der_header(b, cls, constructed, tag, n);
  buf_put(b, p, n);
}

void der_put_uint(Buf *b, uint64_t value) {
  unsigned char t[9] = {0};
  size_t skip = 0;
  for (int i = 0; i < 8; i++)
    t[1 + i] = (unsigned char)(value >> (8 * (7 - i)));
  while (skip < 8 && !t[skip] && !(t[skip + 1] & 0x80))
    skip++;
  der_put(b, DER_UNIVERSAL, 0, DER_INTEGER, t + skip, 9 - skip);
}

void der_put_str(Buf *b, const char *s, size_t n) {
  der_put(b, DER_UNIVERSAL, 0, DER_IA5, s, n);
}

void der_put_octets(Buf *b, const void *p, size_t n) {
  der_put(b, DER_UNIVERSAL, 0, DER_OCTETS, p, n);
}
