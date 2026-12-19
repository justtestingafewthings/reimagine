#ifndef REIMAGINE_NOR_H
#define REIMAGINE_NOR_H

#include "common.h"

/* List the IMG3/IMG4 containers in a dump, or with output write one: the
   index-th listed (from 1), else the first of type, else the only one. */
int nor_extract(const char *source, const char *output, const char *type,
                 size_t index);

#endif
