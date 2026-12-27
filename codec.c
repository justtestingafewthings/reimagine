#include "codec.h"
#include "lzss.h"
#include "vendor/lzfse/lzfse.h"
#include <stdlib.h>
#include <string.h>

#define COMPLZSS_HEADER 0x180

int codec_detect(const unsigned char *p, size_t n) {
  if (n >= COMPLZSS_HEADER && !memcmp(p, "complzss", 8))
    return CODEC_LZSS;
  if (n >= 4 && !memcmp(p, "bvx", 3) &&
      (p[3] == '2' || p[3] == '1' || p[3] == 'n' || p[3] == '-'))
    return CODEC_LZFSE;
  return CODEC_NONE;
}

static int copy_blob(const unsigned char *p, size_t n, Blob *out) {
  out->p = malloc(n ? n : 1);
  if (!out->p)
    return fail("out of memory");
  memcpy(out->p, p, n);
  out->n = n;
  return 0;
}

static int decode_lzss(const unsigned char *p, size_t n, Blob *out,
                       Blob *extra) {
  size_t usize = rd_be(p + 12), csize = rd_be(p + 16);
  if (csize > n - COMPLZSS_HEADER)
    return fail("truncated complzss payload");
  out->p = malloc(usize ? usize : 1);
  if (!out->p)
    return fail("out of memory");
  out->n = usize;
  if (lzss_decode(out->p, usize, p + COMPLZSS_HEADER, csize) != usize) {
    free(out->p);
    out->p = NULL;
    return fail("complzss payload does not decode to its stated size");
  }
  if (adler32_update(1, out->p, usize) != rd_be(p + 8)) {
    free(out->p);
    out->p = NULL;
    return fail("complzss checksum mismatch");
  }
  size_t tail = n - COMPLZSS_HEADER - csize;
  if (extra && tail && copy_blob(p + COMPLZSS_HEADER + csize, tail, extra)) {
    free(out->p);
    out->p = NULL;
    return 1;
  }
  return 0;
}

static int decode_lzfse(const unsigned char *p, size_t n, uint64_t usize,
                        Blob *out) {
  uint64_t stated = usize;
  size_t cap = usize && usize < SIZE_MAX / 2 ? (size_t)usize + 1 : n * 4 + 4096;
  void *scratch = malloc(lzfse_decode_scratch_size());
  unsigned char *dst = NULL;
  int result = 1;
  if (!scratch)
    return fail("out of memory");
  for (;;) {
    unsigned char *grown = realloc(dst, cap);
    if (!grown) {
      fail("out of memory");
      break;
    }
    dst = grown;
    size_t got = lzfse_decode_buffer(dst, cap, p, n, scratch);
    if (got && got < cap) {
      if (stated && got != stated)
        fail("warning: LZFSE payload size differs from its compression info");
      out->p = dst;
      out->n = got;
      dst = NULL;
      result = 0;
      break;
    }
    if (!got || cap > SIZE_MAX / 2) {
      fail("LZFSE decompression failed");
      break;
    }
    cap *= 2;
  }
  free(dst);
  free(scratch);
  return result;
}

int codec_decode(const unsigned char *p, size_t n, uint64_t usize, Blob *out,
                 Blob *extra) {
  switch (codec_detect(p, n)) {
  case CODEC_LZSS:
    return decode_lzss(p, n, out, extra);
  case CODEC_LZFSE:
    return decode_lzfse(p, n, usize, out);
  default:
    return copy_blob(p, n, out);
  }
}

int codec_replace_trailer(const unsigned char *p, size_t n, const Blob *extra,
                          Buf *out) {
  if (codec_detect(p, n) != CODEC_LZSS)
    return fail("payload is not a complzss stream");
  size_t csize = rd_be(p + 16);
  if (csize > n - COMPLZSS_HEADER)
    return fail("truncated complzss payload");
  buf_put(out, p, COMPLZSS_HEADER + csize);
  if (extra)
    buf_put(out, extra->p, extra->n);
  return out->err ? fail("out of memory") : 0;
}

int codec_encode(int codec, const unsigned char *p, size_t n, const Blob *extra,
                 const unsigned char *header_from, Buf *out) {
  if (n > UINT32_MAX - 0x1000)
    return fail("payload too large to compress");
  if (codec == CODEC_LZSS) {
    unsigned char header[COMPLZSS_HEADER] = "complzss";
    /* complzss consumers expect a thin Mach-O: unwrap a one-slice fat file. */
    if (n >= 28 && rd_be(p) == 0xcafebabe && rd_be(p + 4) == 1) {
      size_t offset = rd_be(p + 16), size = rd_be(p + 20);
      if (offset <= n && size <= n - offset) {
        p += offset;
        n = size;
      }
    }
    unsigned char *packed = malloc(n + n / 8 + 64);
    if (!packed)
      return fail("out of memory");
    size_t packed_n = lzss_encode(packed, p, n);
    if (header_from)
      memcpy(header + 20, header_from + 20, COMPLZSS_HEADER - 20);
    else
      wr_be(header + 20, 1);
    wr_be(header + 8, adler32_update(1, p, n));
    wr_be(header + 12, (uint32_t)n);
    wr_be(header + 16, (uint32_t)packed_n);
    buf_put(out, header, sizeof(header));
    buf_put(out, packed, packed_n);
    free(packed);
    if (extra)
      buf_put(out, extra->p, extra->n);
  } else if (codec == CODEC_LZFSE) {
    size_t cap = n + n / 16 + 4096;
    unsigned char *packed = malloc(cap);
    void *scratch = malloc(lzfse_encode_scratch_size());
    size_t packed_n = packed && scratch
                          ? lzfse_encode_buffer(packed, cap, p, n, scratch)
                          : 0;
    if (packed_n)
      buf_put(out, packed, packed_n);
    free(packed);
    free(scratch);
    if (!packed_n)
      return fail("LZFSE compression failed");
  } else
    buf_put(out, p, n);
  return out->err ? fail("out of memory") : 0;
}
