#define _POSIX_C_SOURCE 200809L
#include "nor.h"
#include "sha.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
  size_t offset, end;
  char type[5], description[64];
  int format;
} Found;

typedef struct {
  Found *v;
  size_t n;
} List;

static int is_fourcc(const unsigned char *p) {
  for (int i = 0; i < 4; i++)
    if (p[i] < 0x20 || p[i] > 0x7e)
      return 0;
  return 1;
}

/* Strict DER for scanning: single-byte tags and minimal lengths only, so
   random data rarely passes. Returns 1 when the field is not acceptable. */
static int tlv(const unsigned char *d, size_t offset, size_t limit, int want,
               int *tag, size_t *content, size_t *end) {
  if (offset > limit || limit - offset < 2)
    return 1;
  *tag = d[offset];
  if ((*tag & 0x1f) == 0x1f || (want >= 0 && *tag != want))
    return 1;
  size_t length = d[offset + 1], at = offset + 2;
  if (length & 0x80) {
    size_t count = length & 0x7f;
    if (!count || count > sizeof(size_t) || count > limit - at || !d[at])
      return 1;
    length = 0;
    while (count--)
      length = (length << 8) | d[at++];
    if (length < 0x80)
      return 1;
  }
  if (length > limit - at)
    return 1;
  *content = at;
  *end = at + length;
  return 0;
}

static int ia5(const unsigned char *d, size_t offset, size_t limit,
               size_t *content, size_t *end) {
  int tag;
  if (tlv(d, offset, limit, 0x16, &tag, content, end))
    return 1;
  for (size_t i = *content; i < *end; i++)
    if (d[i] >= 0x80)
      return 1;
  return 0;
}

static void describe(Found *found, const unsigned char *text, size_t n) {
  if (n >= sizeof(found->description))
    n = sizeof(found->description) - 1;
  memcpy(found->description, text, n);
  found->description[n] = 0;
}

static int parse_img4(const unsigned char *d, size_t n, size_t offset,
                      size_t marker, Found *out) {
  size_t content, end, at, text, payload, payload_end, cursor, skip;
  int tag;
  memset(out, 0, sizeof(*out));
  if (tlv(d, offset, n, 0x30, &tag, &content, &end) || content != marker ||
      ia5(d, content, end, &text, &cursor) || cursor - text != 4 ||
      memcmp(d + text, "IMG4", 4) ||
      tlv(d, cursor, end, 0x30, &tag, &payload, &payload_end) ||
      ia5(d, payload, payload_end, &text, &at) || at - text != 4 ||
      memcmp(d + text, "IM4P", 4) ||
      ia5(d, at, payload_end, &text, &at) || at - text != 4 ||
      !is_fourcc(d + text))
    return 1;
  memcpy(out->type, d + text, 4);
  if (ia5(d, at, payload_end, &text, &at))
    return 1;
  describe(out, d + text, at - text);
  if (tlv(d, at, payload_end, 0x04, &tag, &skip, &at))
    return 1;
  while (at < payload_end)
    if (tlv(d, at, payload_end, -1, &tag, &skip, &at))
      return 1;
  for (at = payload_end; at < end;)
    if (tlv(d, at, end, -1, &tag, &skip, &at) || (tag != 0xa0 && tag != 0xa1))
      return 1;
  out->offset = offset;
  out->end = end;
  out->format = 4;
  return 0;
}

static uint32_t word(const unsigned char *p, int big) {
  return big ? rd_be(p) : rd(p);
}

static int parse_img3(const unsigned char *d, size_t n, size_t offset,
                      Found *out) {
  int big, found_data = 0, found_signature = 0;
  memset(out, 0, sizeof(*out));
  if (offset > n || n - offset < 20)
    return 1;
  const unsigned char *h = d + offset;
  if (!memcmp(h, "3gmI", 4))
    big = 0;
  else if (!memcmp(h, "Img3", 4))
    big = 1;
  else
    return 1;
  size_t total = word(h + 4, big), data_size = word(h + 8, big),
         shsh = word(h + 12, big);
  if (total < 20 || total > n - offset || data_size > total - 20 ||
      shsh > data_size)
    return 1;
  /* A check area that covers all the tags means SHSH and CERT were stripped. */
  if (shsh == data_size)
    shsh = 0;
  for (int i = 0; i < 4; i++)
    out->type[i] = (char)h[16 + (big ? i : 3 - i)];
  if (!is_fourcc((const unsigned char *)out->type))
    return 1;
  size_t end = offset + total, cursor = offset + 20;
  size_t data_end = cursor + data_size, signature = cursor + shsh;
  while (cursor < data_end) {
    if (data_end - cursor < 12)
      return 1;
    const unsigned char *t = d + cursor;
    size_t size = word(t + 4, big), value_n = word(t + 8, big);
    char name[4];
    for (int i = 0; i < 4; i++)
      name[i] = (char)t[big ? i : 3 - i];
    if (size < 12 || value_n > size - 12 || size > end - cursor ||
        value_n > data_end - cursor - 12)
      return 1;
    if (!memcmp(name, "TYPE", 4)) {
      if (value_n != 4 || memcmp(t + 12, h + 16, 4))
        return 1;
    } else if (!memcmp(name, "DATA", 4))
      found_data = 1;
    else if (!memcmp(name, "VERS", 4) && value_n >= 4) {
      size_t length = word(t + 12, big);
      if (length <= value_n - 4)
        describe(out, t + 16, length);
    }
    if (shsh && cursor == signature) {
      if (memcmp(name, "SHSH", 4))
        return 1;
      found_signature = 1;
    }
    /* The last tag may be padded past data_size, within the total size. */
    cursor += size;
  }
  if (!found_data || (shsh && !found_signature))
    return 1;
  out->offset = offset;
  out->end = end;
  out->format = 3;
  return 0;
}

static int push(List *list, const Found *found) {
  if (!(list->n & (list->n + 1))) {
    Found *grown = realloc(list->v, (2 * list->n + 2) * sizeof(*grown));
    if (!grown)
      return fail("out of memory");
    list->v = grown;
  }
  list->v[list->n++] = *found;
  return 0;
}

/* Scan for markers anywhere, skipping the contents of whatever validates. */
static int scan(const unsigned char *d, size_t n, List *list) {
  Found found;
  for (size_t at = 0; n >= 6 && at <= n - 4;) {
    unsigned char c = d[at];
    if ((c == '3' && !memcmp(d + at, "3gmI", 4)) ||
        (c == 'I' && !memcmp(d + at, "Img3", 4))) {
      if (!parse_img3(d, n, at, &found)) {
        if (push(list, &found))
          return 1;
        at = found.end;
        continue;
      }
    } else if (c == 0x16 && n - at >= 6 && !memcmp(d + at, "\x16\x04IMG4", 6)) {
      int matched = 0;
      /* A DER SEQUENCE header is a tag plus one to nine length bytes. */
      for (size_t back = 2; back <= 10 && back <= at && !matched; back++)
        if (d[at - back] == 0x30 && !parse_img4(d, n, at - back, at, &found))
          matched = 1;
      if (matched) {
        if (push(list, &found))
          return 1;
        at = found.end;
        continue;
      }
    }
    at++;
  }
  return 0;
}

/* An IMG2 NOR superblock gives the image region and its granule size. */
static int superblock(const unsigned char *d, size_t n, size_t *start,
                      size_t *limit, size_t *granule) {
  if (n < 0x34)
    return fail("truncated IMG2 superblock");
  uint64_t unit = rd(d + 4), offset = rd(d + 8), boot = rd(d + 12),
           avail = rd(d + 16);
  if (crc32_iso(d, 0x30) != rd(d + 0x30))
    return fail("invalid IMG2 superblock checksum");
  uint64_t first = (offset + boot) * unit, last = avail * unit;
  if (last > n)
    last = n;
  if (unit < 4 || unit % 4 || first < 0x34 || first >= last)
    return fail("invalid IMG2 superblock image region");
  *start = (size_t)first;
  *limit = (size_t)last;
  *granule = (size_t)unit;
  return 0;
}

static int walk(const unsigned char *d, size_t start, size_t limit,
                size_t granule, List *list) {
  Found found;
  size_t at = start;
  if (limit - at >= 4 && (!memcmp(d + at, "3gmI", 4) || !memcmp(d + at, "Img3", 4))) {
    /* IMG3 images are chained back to back. */
    while (at < limit && !parse_img3(d, limit, at, &found)) {
      if (push(list, &found))
        return 1;
      at = found.end;
    }
    return 0;
  }
  while (at < limit) {
    size_t left = limit - at, step = granule;
    int have = 0;
    if (left >= 4 && (!memcmp(d + at, "3gmI", 4) || !memcmp(d + at, "Img3", 4)))
      have = !parse_img3(d, limit, at, &found);
    else if (left >= 0x68 && !memcmp(d + at, "2gmI", 4)) {
      /* IMG2 images can precede the IMG3 ones; step over them. */
      size_t size = 0x400 + (size_t)rd(d + at + 0x10);
      if (crc32_iso(d + at, 0x64) == rd(d + at + 0x64) && size <= left) {
        at += (size + granule - 1) / granule * granule;
        continue;
      }
    } else if (left >= 8 && d[at] == 0x30) {
      size_t reach = left < 11 ? left : 11;
      for (size_t marker = at + 2; marker + 6 <= at + reach && !have; marker++)
        if (!memcmp(d + marker, "\x16\x04IMG4", 6))
          have = !parse_img4(d, limit, at, marker, &found);
    }
    if (have) {
      if (push(list, &found))
        return 1;
      step = (found.end - found.offset + granule - 1) / granule * granule;
    }
    if (step > limit - at)
      break;
    at += step;
  }
  return 0;
}

static void print_list(const List *list) {
  printf("%3s  %-6s  %-4s  %12s  %10s  DESCRIPTION\n", "#", "FORMAT", "TYPE",
         "OFFSET", "SIZE");
  for (size_t i = 0; i < list->n; i++) {
    const Found *f = &list->v[i];
    printf("%3zu  IMG%d    %s  0x%010zx  %10zu  '", i + 1, f->format, f->type,
           f->offset, f->end - f->offset);
    for (const char *c = f->description; *c; c++)
      if (*c == '\'' || *c == '\\')
        printf("\\%c", *c);
      else if (*c >= 0x20 && *c < 0x7f)
        putchar(*c);
      else
        printf("\\x%02x", (unsigned char)*c);
    puts("'");
  }
}

int nor_extract(const char *source, const char *output, const char *type,
                 size_t index) {
  struct stat st, out_st;
  List list = {0};
  int result = 1;
  if (type && (strlen(type) != 4 || !is_fourcc((const unsigned char *)type)))
    return fail("--type must be exactly four printable characters");
  if (type && index)
    return fail("--index and --type are two ways to pick one image");
  if (index && !output)
    return fail("--index requires an output file");
  int fd = open(source, O_RDONLY);
  if (fd < 0 || fstat(fd, &st)) {
    int error = errno;
    if (fd >= 0)
      close(fd);
    return failf("cannot open %s: %s", source, strerror(error));
  }
  if (st.st_size <= 0) {
    close(fd);
    return fail("input file is empty");
  }
  if (output && !stat(output, &out_st) && out_st.st_dev == st.st_dev &&
      out_st.st_ino == st.st_ino) {
    close(fd);
    return fail("input and output must be different files");
  }
  size_t n = (size_t)st.st_size;
  unsigned char *d = mmap(NULL, n, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (d == MAP_FAILED)
    return fail("cannot map input");

  if (n >= 4 && !memcmp(d, "2GMI", 4)) {
    size_t start, limit, granule;
    if (superblock(d, n, &start, &limit, &granule) ||
        walk(d, start, limit, granule, &list))
      goto done;
  } else if (scan(d, n, &list))
    goto done;
  if (!list.n) {
    fail("no complete IMG3 or IMG4 containers found");
    goto done;
  }
  if (!output) {
    print_list(&list);
    result = 0;
    goto done;
  }
  const Found *pick = NULL;
  size_t matches = 0;
  for (size_t i = 0; i < list.n; i++)
    if (!type || !strcmp(list.v[i].type, type)) {
      if (!pick)
        pick = &list.v[i];
      matches++;
    }
  if (index) {
    if (index > list.n) {
      failf("--index %zu is past the %zu images found", index, list.n);
      goto done;
    }
    pick = &list.v[index - 1];
    matches = 1;
  } else if (!type && list.n != 1) {
    failf("found %zu images, use --type or --index to select one", list.n);
    goto done;
  }
  if (!pick) {
    fprintf(stderr, "reimagine: type '%s' not found, available:", type);
    for (size_t i = 0; i < list.n; i++) {
      size_t j = 0;
      while (j < i && strcmp(list.v[j].type, list.v[i].type))
        j++;
      if (j == i)
        fprintf(stderr, " %s", list.v[i].type);
    }
    fputc('\n', stderr);
    goto done;
  }
  if (write_blob(output, d + pick->offset, pick->end - pick->offset))
    goto done;
  printf("Extracted IMG%d %s at 0x%zx, %zu bytes, to %s\n", pick->format,
         pick->type, pick->offset, pick->end - pick->offset, output);
  if (matches > 1)
    printf("Found %zu images of this type, extracted the first.\n", matches);
  result = 0;
done:
  free(list.v);
  munmap(d, n);
  return result;
}
