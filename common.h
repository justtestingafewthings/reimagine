#ifndef REIMAGINE_COMMON_H
#define REIMAGINE_COMMON_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  unsigned char *p;
  size_t n;
} Blob;

/* Growable output buffer; err latches on allocation failure. */
typedef struct {
  unsigned char *p;
  size_t n, cap;
  int err;
} Buf;

static inline uint32_t rd(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static inline void wr(unsigned char *p, uint32_t v) {
  for (int i = 0; i < 4; i++)
    p[i] = (unsigned char)(v >> (8 * i));
}
static inline uint32_t rd_be(const unsigned char *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline void wr_be(unsigned char *p, uint32_t v) {
  for (int i = 0; i < 4; i++)
    p[i] = (unsigned char)(v >> (8 * (3 - i)));
}
static inline uint32_t fourcc(const char *s) {
  return rd_be((const unsigned char *)s);
}

int fail(const char *s);
/* While on, fail and failf return 1 without printing: for probing input. */
void fail_mute(int on);
int failf(const char *format, ...);
int read_blob(const char *path, Blob *b);
int write_blob(const char *path, const unsigned char *p, size_t n);
int unhex(const char *s, unsigned char *p, size_t *n, size_t max);
void print_hex(const unsigned char *p, size_t n);
void hex_string(const unsigned char *p, size_t n, char *out);
void print_text(const unsigned char *p, size_t n);
/* A quoted JSON string; bytes outside printable ASCII become \u00XX. */
void print_json(const unsigned char *p, size_t n);

void buf_put(Buf *b, const void *p, size_t n);
void buf_zero(Buf *b, size_t n);
void buf_u8(Buf *b, unsigned int v);
void buf_le32(Buf *b, uint32_t v);
void buf_free(Buf *b);

#endif
