#ifndef REIMAGINE_CONTAINER_H
#define REIMAGINE_CONTAINER_H

#include <stddef.h>

typedef struct {
  unsigned char key[32];
  size_t size;
  int pseudo;
} Gid;

typedef struct {
  Gid gid;
  unsigned char ivkey[48];
  size_t key_size;
  int print_ivkey;
} Img3Options;

int img3_unwrap_key(void *data, size_t size, Img3Options *options);

/* Return -2 when the original IMG3 CLI should handle the arguments. */
int container_cli(int argc, char **argv, Img3Options *options);

#endif
