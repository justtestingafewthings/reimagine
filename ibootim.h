#ifndef REIMAGINE_IBOOTIM_H
#define REIMAGINE_IBOOTIM_H

#include "common.h"

int ibootim_is(const unsigned char *p, size_t n);
int png_is(const unsigned char *p, size_t n);
/* A grey PNG becomes a grey image, anything else ARGB. */
int ibootim_from_png(const Blob *png, int offset_x, int offset_y, Buf *out);
/* Writes one PNG per embedded image: <output>, then <stem>_<i><ext>. */
int ibootim_to_png(const Blob *file, const char *output);

#endif
