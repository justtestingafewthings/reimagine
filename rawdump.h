#ifndef REIMAGINE_RAWDUMP_H
#define REIMAGINE_RAWDUMP_H

#include "common.h"

/* An Odysseus-style raw dump: records of a component tag, a size and data,
   starting with the LLB's personalised tags. */
int rawdump_is(const unsigned char *p, size_t n);
/* Turn it into an SHSH blob, taking PartialDigests from a BuildManifest. */
int rawdump_to_shsh(const Blob *dump, const char *manifest, const char *output);

#endif
