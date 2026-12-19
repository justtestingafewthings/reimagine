/* iBoot embedded images: 64-byte header, raw LZSS pixels, inverted alpha. */
#include "ibootim.h"
#include "lzss.h"
#include "vendor/lodepng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEADER 64
#define SPACE_ARGB 0x61726762u
#define SPACE_GREY 0x67726579u
#define TYPE_LZSS 0x6c7a7373u

int ibootim_is(const unsigned char *p, size_t n) {
  return n >= HEADER && !memcmp(p, "iBootIm", 8);
}

int png_is(const unsigned char *p, size_t n) {
  return n >= 8 && !memcmp(p, "\x89PNG\r\n\x1a\n", 8);
}

static uint32_t checksum(const unsigned char *header, const unsigned char *data,
                         size_t n) {
  return adler32_update(adler32_update(1, header + 12, HEADER - 12), data, n);
}

int ibootim_from_png(const Blob *png, int offset_x, int offset_y, Buf *out) {
  LodePNGState state;
  unsigned char *rgba = NULL, *pixels = NULL, *packed = NULL;
  unsigned width = 0, height = 0;
  int result = 1;
  lodepng_state_init(&state);
  state.info_raw.colortype = LCT_RGBA;
  state.info_raw.bitdepth = 8;
  unsigned error = lodepng_decode(&rgba, &width, &height, &state, png->p, png->n);
  LodePNGColorType source = state.info_png.color.colortype;
  lodepng_state_cleanup(&state);
  if (error) {
    failf("cannot decode PNG: %s", lodepng_error_text(error));
    goto done;
  }
  if (!width || !height || width > 0xffff || height > 0xffff) {
    fail("iBootIm images are at most 65535 pixels wide and high");
    goto done;
  }
  int grey = source == LCT_GREY || source == LCT_GREY_ALPHA;
  size_t count = (size_t)width * height, bytes = count * (grey ? 2 : 4);
  if (bytes > 0x7fffffff) {
    fail("image is too large for an iBootIm");
    goto done;
  }
  pixels = malloc(bytes);
  packed = malloc(bytes + bytes / 8 + 64);
  if (!pixels || !packed) {
    fail("out of memory");
    goto done;
  }
  for (size_t i = 0; i < count; i++) {
    const unsigned char *in = rgba + 4 * i;
    if (grey) {
      pixels[2 * i] = (unsigned char)((in[0] + in[1] + in[2]) / 3);
      pixels[2 * i + 1] = (unsigned char)(255 - in[3]);
    } else {
      pixels[4 * i] = in[2];
      pixels[4 * i + 1] = in[1];
      pixels[4 * i + 2] = in[0];
      pixels[4 * i + 3] = (unsigned char)(255 - in[3]);
    }
  }
  size_t packed_n = lzss_encode(packed, pixels, bytes);
  unsigned char header[HEADER] = "iBootIm";
  wr(header + 12, TYPE_LZSS);
  wr(header + 16, grey ? SPACE_GREY : SPACE_ARGB);
  header[20] = (unsigned char)width;
  header[21] = (unsigned char)(width >> 8);
  header[22] = (unsigned char)height;
  header[23] = (unsigned char)(height >> 8);
  header[24] = (unsigned char)offset_x;
  header[25] = (unsigned char)((unsigned)offset_x >> 8);
  header[26] = (unsigned char)offset_y;
  header[27] = (unsigned char)((unsigned)offset_y >> 8);
  wr(header + 28, (uint32_t)packed_n);
  wr(header + 8, checksum(header, packed, packed_n));
  buf_put(out, header, HEADER);
  buf_put(out, packed, packed_n);
  result = out->err ? fail("out of memory") : 0;
done:
  free(rgba);
  free(pixels);
  free(packed);
  return result;
}

static int write_png(const unsigned char *header, const unsigned char *data,
                     size_t packed_n, const char *path) {
  unsigned width = header[20] | (header[21] << 8);
  unsigned height = header[22] | (header[23] << 8);
  int grey = rd(header + 16) == SPACE_GREY;
  size_t count = (size_t)width * height, step = grey ? 2 : 4;
  unsigned char *pixels = NULL, *image = NULL, *png = NULL;
  size_t png_n = 0;
  int result = 1;
  if (!count)
    return fail("iBootIm image is empty");
  /* An LZSS match turns two bytes into at most eighteen. */
  if (count > (packed_n * 9 + 64) / step)
    return fail("iBootIm dimensions exceed its pixel data");
  pixels = calloc(count, step);
  image = malloc(count * 4);
  if (!pixels || !image) {
    fail("out of memory");
    goto done;
  }
  size_t got = lzss_decode(pixels, count * step, data, packed_n);
  if (got == (size_t)-1) {
    fail("iBootIm pixel data is larger than its dimensions");
    goto done;
  }
  if (got != count * step)
    fprintf(stderr, "reimagine: warning: iBootIm pixel data is short\n");
  for (size_t i = 0; i < count; i++) {
    const unsigned char *in = pixels + step * i;
    if (grey) {
      image[2 * i] = in[0];
      image[2 * i + 1] = (unsigned char)(255 - in[1]);
    } else {
      image[4 * i] = in[2];
      image[4 * i + 1] = in[1];
      image[4 * i + 2] = in[0];
      image[4 * i + 3] = (unsigned char)(255 - in[3]);
    }
  }
  /* Keep the colour type: a re-import must see grey as grey. */
  LodePNGState state;
  lodepng_state_init(&state);
  state.info_raw.colortype = grey ? LCT_GREY_ALPHA : LCT_RGBA;
  state.info_raw.bitdepth = 8;
  state.info_png.color.colortype = state.info_raw.colortype;
  state.info_png.color.bitdepth = 8;
  state.encoder.auto_convert = 0;
  unsigned error = lodepng_encode(&png, &png_n, image, width, height, &state);
  lodepng_state_cleanup(&state);
  if (error) {
    failf("cannot encode PNG: %s", lodepng_error_text(error));
    goto done;
  }
  result = write_blob(path, png, png_n);
done:
  free(pixels);
  free(image);
  free(png);
  return result;
}

int ibootim_to_png(const Blob *file, const char *output) {
  size_t at = 0, index = 0;
  while (file->n - at >= HEADER && ibootim_is(file->p + at, file->n - at)) {
    const unsigned char *header = file->p + at;
    size_t packed_n = rd(header + 28);
    /* Early images leave the size zero: the pixel data runs to the end. */
    if (!packed_n)
      packed_n = file->n - at - HEADER;
    if (rd(header + 12) != TYPE_LZSS ||
        (rd(header + 16) != SPACE_ARGB && rd(header + 16) != SPACE_GREY))
      return fail("unsupported iBootIm compression or colour space");
    if (packed_n > file->n - at - HEADER)
      return fail("truncated iBootIm image");
    if (rd(header + 8) != checksum(header, header + HEADER, packed_n))
      fprintf(stderr, "reimagine: warning: iBootIm checksum mismatch\n");
    char *path = malloc(strlen(output) + 24);
    if (!path)
      return fail("out of memory");
    if (!index)
      strcpy(path, output);
    else {
      const char *slash = strrchr(output, '/'), *dot = strrchr(output, '.');
      if (!dot || (slash && dot < slash) || dot == output)
        dot = output + strlen(output);
      sprintf(path, "%.*s_%zu%s", (int)(dot - output), output, index, dot);
    }
    int x = (int16_t)(header[24] | (header[25] << 8));
    int y = (int16_t)(header[26] | (header[27] << 8));
    printf("%s: %ux%u %s", path, header[20] | (header[21] << 8),
           header[22] | (header[23] << 8),
           rd(header + 16) == SPACE_GREY ? "grey" : "argb");
    if (x || y)
      printf(", offset %d,%d", x, y);
    putchar('\n');
    int result = write_png(header, header + HEADER, packed_n, path);
    free(path);
    if (result)
      return 1;
    at += HEADER + packed_n;
    index++;
  }
  return index ? 0 : fail("not an iBootIm file");
}
