#ifndef REIMAGINE_PLIST_H
#define REIMAGINE_PLIST_H

#include "common.h"

typedef enum { PL_DICT, PL_ARRAY, PL_STRING, PL_DATA, PL_INT, PL_BOOL, PL_OTHER } PlType;

/* key is set on dictionary members; data is NUL-terminated for strings. */
typedef struct Plist {
  PlType type;
  char *key;
  unsigned char *data;
  size_t n;
  int64_t integer;
  struct Plist **items;
  size_t count;
} Plist;

int plist_is(const unsigned char *p, size_t n);
/* XML or binary property list. */
Plist *plist_parse(const unsigned char *p, size_t n);
void plist_free(Plist *node);
Plist *plist_get(const Plist *dict, const char *key);
const char *plist_string(const Plist *dict, const char *key);
/* Pieces of an XML plist laid out as Apple's tools write it. */
void plist_xml_head(Buf *out);
void plist_xml_tail(Buf *out);
void plist_xml_key(Buf *out, int depth, const char *key);
void plist_xml_data(Buf *out, int depth, const unsigned char *p, size_t n);
int shsh_write(const char *path, const unsigned char *im4m, size_t n,
               const char *generator);

#endif
