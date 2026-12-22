#ifndef REIMAGINE_DT_H
#define REIMAGINE_DT_H

#include "common.h"

typedef struct {
  /* 32 bytes on disk, not always NUL-terminated */
  char name[33];
  /* Bit 31 of the length field: iBoot replaces the value at boot. */
  int placeholder;
  unsigned char *value;
  size_t n;
} DtProp;

typedef struct DtNode {
  DtProp *props;
  size_t nprops;
  struct DtNode **kids;
  size_t nkids;
} DtNode;

/* NULL unless the buffer is one flattened device tree, zero padding aside. */
DtNode *dt_parse(const unsigned char *p, size_t n);
DtNode *dt_from_json(const unsigned char *p, size_t n);
void dt_free(DtNode *node);
int dt_serialize(const DtNode *node, Buf *out);
DtNode *dt_find(DtNode *root, const char *path);
void dt_print(const DtNode *node);
void dt_print_json(const DtNode *node);

/* spec is <path>/<prop>=<type>:<value>. */
int dt_set(DtNode *root, const char *spec);
int dt_del_prop(DtNode *root, const char *path);
int dt_add_node(DtNode *root, const char *path);
int dt_del_node(DtNode *root, const char *path);

#endif
