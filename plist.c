#include "plist.h"
#include "vendor/yxml.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PL_MAX_DEPTH 64

int plist_is(const unsigned char *p, size_t n) {
  if (n >= 8 && !memcmp(p, "bplist00", 8))
    return 1;
  while (n && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t' ||
               *p >= 0x80)) {
    p++;
    n--;
  }
  return n >= 6 && (!memcmp(p, "<?xml", 5) || !memcmp(p, "<plist", 6) ||
                    !memcmp(p, "<!DOCT", 6));
}

void plist_free(Plist *node) {
  if (!node)
    return;
  for (size_t i = 0; i < node->count; i++)
    plist_free(node->items[i]);
  free(node->items);
  free(node->data);
  free(node->key);
  free(node);
}

Plist *plist_get(const Plist *dict, const char *key) {
  if (!dict || dict->type != PL_DICT)
    return NULL;
  for (size_t i = 0; i < dict->count; i++)
    if (dict->items[i]->key && !strcmp(dict->items[i]->key, key))
      return dict->items[i];
  return NULL;
}

const char *plist_string(const Plist *dict, const char *key) {
  const Plist *value = plist_get(dict, key);
  return value && value->type == PL_STRING ? (const char *)value->data : NULL;
}

static Plist *node_new(PlType type) {
  Plist *node = calloc(1, sizeof(*node));
  if (node)
    node->type = type;
  return node;
}

static int node_add(Plist *parent, Plist *child) {
  Plist **items = realloc(parent->items, (parent->count + 1) * sizeof(*items));
  if (!items)
    return 1;
  parent->items = items;
  items[parent->count++] = child;
  return 0;
}

static int base64_decode(unsigned char *p, size_t *n) {
  size_t out = 0;
  unsigned int bits = 0, count = 0;
  for (size_t i = 0; i < *n; i++) {
    unsigned char c = p[i];
    int value = c >= 'A' && c <= 'Z'   ? c - 'A'
                : c >= 'a' && c <= 'z' ? c - 'a' + 26
                : c >= '0' && c <= '9' ? c - '0' + 52
                : c == '+'             ? 62
                : c == '/'             ? 63
                                       : -1;
    if (c == '=')
      break;
    if (value < 0) {
      if (c == ' ' || c == '\n' || c == '\r' || c == '\t')
        continue;
      return 1;
    }
    bits = (bits << 6) | (unsigned int)value;
    count += 6;
    if (count >= 8) {
      count -= 8;
      p[out++] = (unsigned char)(bits >> count);
    }
  }
  *n = out;
  return 0;
}

static Plist *xml_parse(const unsigned char *p, size_t n) {
  enum { T_NONE, T_KEY, T_STRING, T_DATA, T_INT, T_SKIP };
  static char stack_space[4096];
  yxml_t xml;
  Plist *root = NULL, *open[PL_MAX_DEPTH];
  /* kinds mirrors the element nesting; containers also sit on open[]. */
  unsigned char kinds[PL_MAX_DEPTH + 8];
  size_t depth = 0, level = 0;
  Buf text = {0};
  char *key = NULL;
  int bad = 0;
  yxml_init(&xml, stack_space, sizeof(stack_space));
  for (size_t i = 0; i < n && !bad; i++) {
    yxml_ret_t token = yxml_parse(&xml, p[i]);
    if (token < 0) {
      bad = 1;
    } else if (token == YXML_ELEMSTART) {
      const char *name = xml.elem;
      Plist *node = NULL;
      int kind = T_NONE;
      if (level >= sizeof(kinds)) {
        bad = 1;
        break;
      }
      if (!strcmp(name, "dict") || !strcmp(name, "array")) {
        node = node_new(name[0] == 'd' ? PL_DICT : PL_ARRAY);
        kind = 'c';
      } else if (!strcmp(name, "true") || !strcmp(name, "false")) {
        node = node_new(PL_BOOL);
        if (node)
          node->integer = name[0] == 't';
      } else if (!strcmp(name, "key"))
        kind = T_KEY;
      else if (!strcmp(name, "string"))
        kind = T_STRING;
      else if (!strcmp(name, "data"))
        kind = T_DATA;
      else if (!strcmp(name, "integer"))
        kind = T_INT;
      else if (strcmp(name, "plist"))
        kind = T_SKIP;
      kinds[level++] = (unsigned char)kind;
      text.n = 0;
      if (kind == 'c' || (kind == T_NONE && strcmp(name, "plist"))) {
        if (!node || (kind == 'c' && depth == PL_MAX_DEPTH)) {
          plist_free(node);
          bad = 1;
          break;
        }
        node->key = key;
        key = NULL;
        if (depth ? node_add(open[depth - 1], node) : root != NULL) {
          plist_free(node);
          bad = 1;
          break;
        }
        if (!depth)
          root = node;
        if (kind == 'c')
          open[depth++] = node;
      }
    } else if (token == YXML_CONTENT) {
      if (level && kinds[level - 1] != 'c' && kinds[level - 1] != T_NONE)
        buf_put(&text, xml.data, strlen(xml.data));
    } else if (token == YXML_ELEMEND && level) {
      int kind = kinds[--level];
      if (kind == 'c')
        depth--;
      else if (kind == T_KEY) {
        free(key);
        key = malloc(text.n + 1);
        if (!key) {
          bad = 1;
          break;
        }
        if (text.n)
          memcpy(key, text.p, text.n);
        key[text.n] = 0;
      } else if (kind != T_NONE) {
        Plist *node = node_new(kind == T_STRING ? PL_STRING
                               : kind == T_DATA ? PL_DATA
                               : kind == T_INT  ? PL_INT
                                                : PL_OTHER);
        if (!node || !(node->data = malloc(text.n + 1))) {
          plist_free(node);
          bad = 1;
          break;
        }
        if (text.n)
          memcpy(node->data, text.p, text.n);
        node->data[text.n] = 0;
        node->n = text.n;
        if (kind == T_DATA && base64_decode(node->data, &node->n))
          bad = 1;
        if (kind == T_INT)
          node->integer = (int64_t)strtoll((char *)node->data, NULL, 0);
        node->key = key;
        key = NULL;
        if (bad || (depth ? node_add(open[depth - 1], node) : root != NULL)) {
          plist_free(node);
          bad = 1;
          break;
        }
        if (!depth)
          root = node;
      }
      text.n = 0;
    }
  }
  if (text.err || yxml_eof(&xml) < 0)
    bad = 1;
  buf_free(&text);
  free(key);
  if (bad) {
    plist_free(root);
    return NULL;
  }
  return root;
}

/* budget caps the nodes built, since objects can be referenced repeatedly. */
typedef struct {
  const unsigned char *p;
  size_t n, count, table, budget;
  unsigned offset_size, ref_size;
} Binary;

static uint64_t be_uint(const unsigned char *p, size_t n) {
  uint64_t value = 0;
  while (n--)
    value = (value << 8) | *p++;
  return value;
}

static int binary_length(const Binary *b, size_t *at, unsigned low,
                         size_t *length) {
  if (low != 15) {
    *length = low;
    return 0;
  }
  if (*at >= b->n || (b->p[*at] & 0xf0) != 0x10)
    return 1;
  size_t bytes = (size_t)1 << (b->p[*at] & 0x0f);
  if (bytes > 8 || bytes > b->n - *at - 1)
    return 1;
  *length = (size_t)be_uint(b->p + *at + 1, bytes);
  *at += 1 + bytes;
  return 0;
}

static Plist *binary_object(Binary *b, uint64_t index, int depth) {
  if (index >= b->count || depth > PL_MAX_DEPTH || !b->budget)
    return NULL;
  b->budget--;
  size_t at = (size_t)be_uint(b->p + b->table + index * b->offset_size,
                              b->offset_size);
  if (at >= b->n)
    return NULL;
  unsigned marker = b->p[at++], high = marker >> 4, low = marker & 0x0f;
  size_t length;
  Plist *node = NULL;
  if (marker == 0x08 || marker == 0x09) {
    if ((node = node_new(PL_BOOL)))
      node->integer = marker == 0x09;
  } else if (high == 1) {
    size_t bytes = (size_t)1 << low;
    if (bytes > 16 || bytes > b->n - at || !(node = node_new(PL_INT)))
      return NULL;
    node->integer = (int64_t)be_uint(b->p + at + (bytes > 8 ? bytes - 8 : 0),
                                     bytes > 8 ? 8 : bytes);
  } else if (high == 4 || high == 5 || high == 6) {
    if (binary_length(b, &at, low, &length))
      return NULL;
    size_t bytes = high == 6 ? length * 2 : length;
    if (length > b->n || bytes > b->n - at ||
        !(node = node_new(high == 4 ? PL_DATA : PL_STRING)))
      return NULL;
    node->data = malloc(length * 3 + 1);
    if (!node->data) {
      free(node);
      return NULL;
    }
    if (high == 6) {
      /* UTF-16BE; surrogate pairs are passed through as two code units. */
      size_t out = 0;
      for (size_t i = 0; i < length; i++) {
        unsigned c = (unsigned)(b->p[at + 2 * i] << 8) | b->p[at + 2 * i + 1];
        if (c < 0x80)
          node->data[out++] = (unsigned char)c;
        else if (c < 0x800) {
          node->data[out++] = (unsigned char)(0xc0 | (c >> 6));
          node->data[out++] = (unsigned char)(0x80 | (c & 0x3f));
        } else {
          node->data[out++] = (unsigned char)(0xe0 | (c >> 12));
          node->data[out++] = (unsigned char)(0x80 | ((c >> 6) & 0x3f));
          node->data[out++] = (unsigned char)(0x80 | (c & 0x3f));
        }
      }
      node->n = out;
    } else {
      memcpy(node->data, b->p + at, length);
      node->n = length;
    }
    node->data[node->n] = 0;
  } else if (high == 0xa || high == 0xd) {
    if (binary_length(b, &at, low, &length))
      return NULL;
    size_t refs = high == 0xd ? 2 : 1;
    if (length > (b->n - at) / (b->ref_size * refs) ||
        !(node = node_new(high == 0xd ? PL_DICT : PL_ARRAY)))
      return NULL;
    for (size_t i = 0; i < length; i++) {
      const unsigned char *ref = b->p + at + i * b->ref_size;
      Plist *value = binary_object(
          b, be_uint(ref + (refs - 1) * length * b->ref_size, b->ref_size),
          depth + 1);
      if (value && high == 0xd) {
        Plist *key = binary_object(b, be_uint(ref, b->ref_size), depth + 1);
        if (key && key->type == PL_STRING) {
          value->key = (char *)key->data;
          key->data = NULL;
        }
        plist_free(key);
      }
      if (!value || (high == 0xd && !value->key) || node_add(node, value)) {
        plist_free(value);
        plist_free(node);
        return NULL;
      }
    }
  } else
    node = node_new(PL_OTHER);
  return node;
}

static Plist *binary_parse(const unsigned char *p, size_t n) {
  Binary b = {p, n, 0, 0, 0, 0, 0};
  if (n < 8 + 32)
    return NULL;
  const unsigned char *trailer = p + n - 32;
  b.offset_size = trailer[6];
  b.ref_size = trailer[7];
  uint64_t count = be_uint(trailer + 8, 8), top = be_uint(trailer + 16, 8),
           table = be_uint(trailer + 24, 8);
  if (!b.offset_size || b.offset_size > 8 || !b.ref_size || b.ref_size > 8 ||
      table > n - 32 || count > (n - 32 - table) / b.offset_size)
    return NULL;
  b.count = (size_t)count;
  b.table = (size_t)table;
  b.budget = b.count > 100000 ? 2000000 : 20 * b.count + 1000;
  return binary_object(&b, top, 0);
}

Plist *plist_parse(const unsigned char *p, size_t n) {
  Plist *root = n >= 8 && !memcmp(p, "bplist00", 8) ? binary_parse(p, n)
                                                    : xml_parse(p, n);
  if (!root)
    fail("cannot parse property list");
  return root;
}

static void xml_indent(Buf *out, int depth) {
  for (int i = 0; i < depth; i++)
    buf_u8(out, '\t');
}

void plist_xml_key(Buf *out, int depth, const char *key) {
  xml_indent(out, depth);
  buf_put(out, "<key>", 5);
  buf_put(out, key, strlen(key));
  buf_put(out, "</key>\n", 7);
}

/* Apple's writer wraps base64 at 76 columns less a tab stop per level. */
void plist_xml_data(Buf *out, int depth, const unsigned char *p, size_t n) {
  static const char alphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t width = depth < 8 ? (size_t)(76 - 8 * depth) : 16, column = 0;
  xml_indent(out, depth);
  buf_put(out, "<data>\n", 7);
  for (size_t i = 0; i < n; i += 3) {
    unsigned int chunk = (unsigned int)p[i] << 16;
    char quad[4];
    if (i + 1 < n)
      chunk |= (unsigned int)p[i + 1] << 8;
    if (i + 2 < n)
      chunk |= p[i + 2];
    quad[0] = alphabet[chunk >> 18];
    quad[1] = alphabet[(chunk >> 12) & 63];
    quad[2] = i + 1 < n ? alphabet[(chunk >> 6) & 63] : '=';
    quad[3] = i + 2 < n ? alphabet[chunk & 63] : '=';
    if (!column)
      xml_indent(out, depth);
    buf_put(out, quad, 4);
    if ((column += 4) == width || i + 3 >= n) {
      buf_u8(out, '\n');
      column = 0;
    }
  }
  xml_indent(out, depth);
  buf_put(out, "</data>\n", 8);
}

void plist_xml_head(Buf *out) {
  static const char head[] =
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
      "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
      "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
      "<plist version=\"1.0\">\n<dict>\n";
  buf_put(out, head, sizeof(head) - 1);
}

void plist_xml_tail(Buf *out) { buf_put(out, "</dict>\n</plist>\n", 17); }

int shsh_write(const char *path, const unsigned char *im4m, size_t n,
               const char *generator) {
  Buf out = {0};
  plist_xml_head(&out);
  plist_xml_key(&out, 1, "ApImg4Ticket");
  plist_xml_data(&out, 1, im4m, n);
  if (generator) {
    plist_xml_key(&out, 1, "generator");
    buf_put(&out, "\t<string>", 9);
    buf_put(&out, generator, strlen(generator));
    buf_put(&out, "</string>\n", 10);
  }
  plist_xml_tail(&out);
  int result = out.err ? fail("out of memory") : write_blob(path, out.p, out.n);
  buf_free(&out);
  return result;
}
