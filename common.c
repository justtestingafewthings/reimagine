#include "common.h"
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int muted;

void fail_mute(int on) { muted = on; }

int fail(const char *s) {
  if (!muted)
    fprintf(stderr, "reimagine: %s\n", s);
  return 1;
}

int failf(const char *format, ...) {
  va_list ap;
  if (muted)
    return 1;
  fputs("reimagine: ", stderr);
  va_start(ap, format);
  vfprintf(stderr, format, ap);
  va_end(ap);
  fputc('\n', stderr);
  return 1;
}

int read_blob(const char *path, Blob *b) {
  FILE *f = fopen(path, "rb");
  long n;
  if (!f)
    return failf("cannot open %s: %s", path, strerror(errno));
  if (fseek(f, 0, SEEK_END) || (n = ftell(f)) < 0 || fseek(f, 0, SEEK_SET)) {
    fclose(f);
    return failf("cannot size %s", path);
  }
  b->n = (size_t)n;
  b->p = malloc(b->n ? b->n : 1);
  if (!b->p) {
    fclose(f);
    return fail("out of memory");
  }
  if (fread(b->p, 1, b->n, f) != b->n) {
    fclose(f);
    free(b->p);
    b->p = NULL;
    return failf("cannot read %s", path);
  }
  fclose(f);
  return 0;
}

int write_blob(const char *path, const unsigned char *p, size_t n) {
  FILE *f = fopen(path, "wb");
  if (!f)
    return fail("cannot open output");
  int bad = fwrite(p, 1, n, f) != n;
  if (fclose(f) != 0)
    bad = 1;
  return bad ? fail("cannot write output") : 0;
}

int unhex(const char *s, unsigned char *p, size_t *n, size_t max) {
  size_t len = strlen(s);
  if (len % 2 || len / 2 > max)
    return 1;
  for (size_t i = 0; i < len / 2; i++) {
    if (!isxdigit((unsigned char)s[2 * i]) ||
        !isxdigit((unsigned char)s[2 * i + 1]))
      return 1;
    unsigned int x;
    if (sscanf(s + 2 * i, "%2x", &x) != 1)
      return 1;
    p[i] = (unsigned char)x;
  }
  *n = len / 2;
  return 0;
}

void print_hex(const unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++)
    printf("%02x", p[i]);
}

void hex_string(const unsigned char *p, size_t n, char *out) {
  for (size_t i = 0; i < n; i++)
    sprintf(out + 2 * i, "%02x", p[i]);
  out[2 * n] = 0;
}

void print_text(const unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++)
    putchar(p[i] >= 0x20 && p[i] < 0x7f ? p[i] : '.');
}

void print_json(const unsigned char *p, size_t n) {
  putchar('"');
  for (size_t i = 0; i < n; i++)
    if (p[i] == '"' || p[i] == '\\' || p[i] < 0x20 || p[i] >= 0x7f)
      printf("\\u%04x", p[i]);
    else
      putchar(p[i]);
  putchar('"');
}

static int buf_grow(Buf *b, size_t n) {
  if (b->err)
    return 1;
  if (n > SIZE_MAX - b->n) {
    b->err = 1;
    return 1;
  }
  if (b->n + n > b->cap) {
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->n + n)
      cap = cap > SIZE_MAX / 2 ? b->n + n : cap * 2;
    unsigned char *p = realloc(b->p, cap);
    if (!p) {
      b->err = 1;
      return 1;
    }
    b->p = p;
    b->cap = cap;
  }
  return 0;
}

void buf_put(Buf *b, const void *p, size_t n) {
  if (!n || buf_grow(b, n))
    return;
  memcpy(b->p + b->n, p, n);
  b->n += n;
}

void buf_zero(Buf *b, size_t n) {
  if (!n || buf_grow(b, n))
    return;
  memset(b->p + b->n, 0, n);
  b->n += n;
}

void buf_u8(Buf *b, unsigned int v) {
  unsigned char c = (unsigned char)v;
  buf_put(b, &c, 1);
}

void buf_le32(Buf *b, uint32_t v) {
  unsigned char t[4];
  wr(t, v);
  buf_put(b, t, 4);
}

void buf_free(Buf *b) {
  free(b->p);
  memset(b, 0, sizeof(*b));
}
