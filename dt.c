#include "dt.h"
#include "jsonutil.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DT_MAX_DEPTH 64
#define DT_PLACEHOLDER 0x80000000u

void dt_free(DtNode *node) {
  if (!node)
    return;
  for (size_t i = 0; i < node->nprops; i++)
    free(node->props[i].value);
  for (size_t i = 0; i < node->nkids; i++)
    dt_free(node->kids[i]);
  free(node->props);
  free(node->kids);
  free(node);
}

static DtProp *add_prop(DtNode *node) {
  DtProp *props = realloc(node->props, (node->nprops + 1) * sizeof(*props));
  if (!props)
    return NULL;
  node->props = props;
  memset(&props[node->nprops], 0, sizeof(*props));
  return &props[node->nprops++];
}

static int add_kid(DtNode *node, DtNode *kid) {
  DtNode **kids = realloc(node->kids, (node->nkids + 1) * sizeof(*kids));
  if (!kids)
    return 1;
  node->kids = kids;
  kids[node->nkids++] = kid;
  return 0;
}

static DtNode *parse_node(const unsigned char **pp, size_t *np, int depth) {
  const unsigned char *p = *pp;
  size_t n = *np;
  if (n < 8 || depth > DT_MAX_DEPTH)
    return NULL;
  uint32_t nprops = rd(p), nkids = rd(p + 4);
  p += 8;
  n -= 8;
  if (nprops > n / 36 || nkids > n / 8)
    return NULL;
  DtNode *node = calloc(1, sizeof(*node));
  if (!node)
    return NULL;
  for (uint32_t i = 0; i < nprops; i++) {
    if (n < 36 || p[31])
      goto bad;
    uint32_t field = rd(p + 32), length = field & ~DT_PLACEHOLDER;
    size_t padded = ((size_t)length + 3) & ~(size_t)3;
    /* Trees from IPSWs may lack the padding after their last value. */
    if (length > n - 36 || (padded > n - 36 && n - 36 != length))
      goto bad;
    DtProp *prop = add_prop(node);
    if (!prop)
      goto bad;
    memcpy(prop->name, p, 32);
    prop->placeholder = (field & DT_PLACEHOLDER) != 0;
    prop->n = length;
    prop->value = malloc(length ? length : 1);
    if (!prop->value)
      goto bad;
    memcpy(prop->value, p + 36, length);
    if (padded > n - 36)
      padded = length;
    p += 36 + padded;
    n -= 36 + padded;
  }
  for (uint32_t i = 0; i < nkids; i++) {
    DtNode *kid = parse_node(&p, &n, depth + 1);
    if (!kid || add_kid(node, kid)) {
      dt_free(kid);
      goto bad;
    }
  }
  *pp = p;
  *np = n;
  return node;
bad:
  dt_free(node);
  return NULL;
}

DtNode *dt_parse(const unsigned char *p, size_t n) {
  DtNode *root = parse_node(&p, &n, 0);
  /* A decrypted payload keeps its cipher block padding. */
  while (root && n && n < 16 && !p[n - 1])
    n--;
  if (root && (n || !root->nprops)) {
    dt_free(root);
    return NULL;
  }
  return root;
}

int dt_serialize(const DtNode *node, Buf *out) {
  buf_le32(out, (uint32_t)node->nprops);
  buf_le32(out, (uint32_t)node->nkids);
  for (size_t i = 0; i < node->nprops; i++) {
    const DtProp *prop = &node->props[i];
    if (prop->n >= DT_PLACEHOLDER)
      return fail("device tree property too large");
    buf_put(out, prop->name, 32);
    buf_le32(out, (uint32_t)prop->n | (prop->placeholder ? DT_PLACEHOLDER : 0));
    buf_put(out, prop->value, prop->n);
    buf_zero(out, (4 - prop->n % 4) % 4);
  }
  for (size_t i = 0; i < node->nkids; i++)
    if (dt_serialize(node->kids[i], out))
      return 1;
  return out->err ? fail("out of memory") : 0;
}

static size_t text_length(const unsigned char *p, size_t n) {
  const unsigned char *nul = memchr(p, 0, n);
  return nul ? (size_t)(nul - p) : n;
}

static DtProp *find_prop(const DtNode *node, const char *name) {
  for (size_t i = 0; i < node->nprops; i++)
    if (!strcmp(node->props[i].name, name))
      return &node->props[i];
  return NULL;
}

static int name_is(const DtNode *node, const char *name, size_t length) {
  const DtProp *prop = find_prop(node, "name");
  return prop && text_length(prop->value, prop->n) == length &&
         !memcmp(prop->value, name, length);
}

static DtNode *find_node(DtNode *root, const char *path, size_t length) {
  DtNode *node = root;
  size_t at = 0;
  while (node && at < length) {
    size_t end = at;
    while (end < length && path[end] != '/')
      end++;
    if (end > at) {
      DtNode *next = NULL;
      for (size_t i = 0; i < node->nkids && !next; i++)
        if (name_is(node->kids[i], path + at, end - at))
          next = node->kids[i];
      node = next;
    }
    at = end + 1;
  }
  return node;
}

DtNode *dt_find(DtNode *root, const char *path) {
  return find_node(root, path, strlen(path));
}

/* Split "a/b/leaf" into the node for "a/b" and the leaf name. */
static DtNode *find_parent(DtNode *root, const char *path, size_t length,
                           const char **leaf, size_t *leaf_n) {
  size_t slash = length;
  while (slash && path[slash - 1] != '/')
    slash--;
  *leaf = path + slash;
  *leaf_n = length - slash;
  if (!*leaf_n || *leaf_n > 31)
    return NULL;
  return find_node(root, path, slash ? slash - 1 : 0);
}

static int set_value(DtProp *prop, const unsigned char *value, size_t n) {
  unsigned char *copy = malloc(n ? n : 1);
  if (!copy)
    return fail("out of memory");
  memcpy(copy, value, n);
  free(prop->value);
  prop->value = copy;
  prop->n = n;
  return 0;
}

static int parse_value(const char *text, Blob *out) {
  static const struct {
    const char *prefix;
    size_t bytes;
  } integers[] = {{"u8:", 1}, {"u16:", 2}, {"u32:", 4}, {"u64:", 8}};
  out->p = NULL;
  for (size_t i = 0; i < sizeof(integers) / sizeof(*integers); i++) {
    size_t length = strlen(integers[i].prefix);
    if (strncmp(text, integers[i].prefix, length))
      continue;
    char *end;
    unsigned long long value = strtoull(text + length, &end, 0);
    size_t bytes = integers[i].bytes;
    if (!text[length] || *end || (bytes < 8 && value >> (8 * bytes)))
      return fail("invalid integer for --dt-set");
    out->p = malloc(8);
    if (!out->p)
      return fail("out of memory");
    for (size_t j = 0; j < bytes; j++)
      out->p[j] = (unsigned char)(value >> (8 * j));
    out->n = bytes;
    return 0;
  }
  if (!strncmp(text, "hex:", 4)) {
    size_t length = strlen(text + 4) / 2;
    out->p = malloc(length ? length : 1);
    if (!out->p)
      return fail("out of memory");
    if (unhex(text + 4, out->p, &out->n, length)) {
      free(out->p);
      return fail("invalid hex for --dt-set");
    }
    return 0;
  }
  if (!strncmp(text, "file:", 5))
    return read_blob(text + 5, out);
  if (!strncmp(text, "str:", 4))
    text += 4;
  out->n = strlen(text) + 1;
  out->p = malloc(out->n);
  if (!out->p)
    return fail("out of memory");
  memcpy(out->p, text, out->n);
  return 0;
}

int dt_set(DtNode *root, const char *spec) {
  const char *equals = strchr(spec, '='), *leaf;
  size_t leaf_n;
  Blob value;
  if (!equals)
    return fail("--dt-set requires <path>/<property>=<type>:<value>");
  DtNode *node = find_parent(root, spec, (size_t)(equals - spec), &leaf, &leaf_n);
  if (!node)
    return failf("no device tree node for '%.*s'", (int)(equals - spec), spec);
  if (parse_value(equals + 1, &value))
    return 1;
  char name[32] = {0};
  memcpy(name, leaf, leaf_n);
  DtProp *prop = find_prop(node, name);
  if (!prop) {
    prop = add_prop(node);
    if (!prop) {
      free(value.p);
      return fail("out of memory");
    }
    memcpy(prop->name, name, 32);
  }
  int result = set_value(prop, value.p, value.n);
  prop->placeholder = 0;
  free(value.p);
  return result;
}

int dt_del_prop(DtNode *root, const char *path) {
  const char *leaf;
  size_t leaf_n;
  DtNode *node = find_parent(root, path, strlen(path), &leaf, &leaf_n);
  DtProp *prop = node ? find_prop(node, leaf) : NULL;
  if (!prop)
    return failf("no device tree property '%s'", path);
  free(prop->value);
  size_t index = (size_t)(prop - node->props);
  memmove(prop, prop + 1, (node->nprops - index - 1) * sizeof(*prop));
  node->nprops--;
  return 0;
}

int dt_add_node(DtNode *root, const char *path) {
  const char *leaf;
  size_t leaf_n;
  DtNode *parent = find_parent(root, path, strlen(path), &leaf, &leaf_n);
  if (!parent)
    return failf("no parent device tree node for '%s'", path);
  if (find_node(parent, leaf, leaf_n))
    return failf("device tree node '%s' already exists", path);
  DtNode *node = calloc(1, sizeof(*node));
  DtProp *prop = node ? add_prop(node) : NULL;
  if (!prop || set_value(prop, (const unsigned char *)leaf, leaf_n + 1) ||
      add_kid(parent, node)) {
    dt_free(node);
    return fail("out of memory");
  }
  strcpy(prop->name, "name");
  return 0;
}

int dt_del_node(DtNode *root, const char *path) {
  const char *leaf;
  size_t leaf_n;
  DtNode *parent = find_parent(root, path, strlen(path), &leaf, &leaf_n);
  DtNode *node = parent ? find_node(parent, leaf, leaf_n) : NULL;
  if (!node)
    return failf("no device tree node '%s'", path);
  for (size_t i = 0; i < parent->nkids; i++)
    if (parent->kids[i] == node) {
      memmove(&parent->kids[i], &parent->kids[i + 1],
              (parent->nkids - i - 1) * sizeof(*parent->kids));
      parent->nkids--;
      break;
    }
  dt_free(node);
  return 0;
}

enum { SHOW_EMPTY, SHOW_STRINGS, SHOW_DEC, SHOW_HEX, SHOW_RANGES, SHOW_SEGMENTS,
       SHOW_ESCAPED, SHOW_ZEROS, SHOW_BYTES };

static uint64_t read_uint(const unsigned char *p, size_t n) {
  uint64_t value = 0;
  for (size_t i = 0; i < n; i++)
    value |= (uint64_t)p[i] << (8 * i);
  return value;
}

/* NUL-terminated printable strings back to back, none empty. */
static size_t string_count(const DtProp *prop) {
  size_t count = 0, run = 0;
  if (!prop->n || prop->value[prop->n - 1])
    return 0;
  for (size_t i = 0; i < prop->n; i++) {
    unsigned char c = prop->value[i];
    if (!c) {
      if (!run) {
        /* Trailing NUL padding after one string still reads as a string. */
        for (size_t j = i; j < prop->n; j++)
          if (prop->value[j])
            return 0;
        return count == 1 ? 1 : 0;
      }
      count++;
      run = 0;
    } else if (isprint(c))
      run++;
    else
      return 0;
  }
  return count;
}

static int phys_ranges(const DtProp *prop) {
  for (size_t i = 0; i < prop->n; i += 16) {
    uint64_t phys = read_uint(prop->value + i, 8);
    uint64_t size = read_uint(prop->value + i + 8, 8);
    if (phys > 0x980000000ull || (phys & 0xfff) || size > 0x80000000ull)
      return 0;
  }
  return 1;
}

/* The classification order follows Brandon Azad's devicetree-parse. */
static int display_type(const DtProp *prop) {
  size_t n = prop->n, printable = 0, nuls = 0, runs = 0, run = 0;
  if (!n)
    return SHOW_EMPTY;
  if (n <= 2)
    return SHOW_HEX;
  if (prop->name[0] == '#' && (n == 4 || n == 8))
    return SHOW_DEC;
  if (!strcmp(prop->name, "segment-ranges") && n % 32 == 0)
    return SHOW_SEGMENTS;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = prop->value[i];
    if (isprint(c)) {
      printable++;
      run++;
    } else {
      if (run >= 8)
        runs += run;
      run = 0;
      if (!c)
        nuls++;
    }
  }
  if (run >= 8)
    runs += run;
  if (n > 8 && nuls == n)
    return SHOW_ZEROS;
  size_t strings = string_count(prop);
  if (strings && ((n != 4 && n != 8) || printable >= n - 1))
    return SHOW_STRINGS;
  if (printable * 4 >= n * 3)
    return SHOW_ESCAPED;
  if (n % 16 == 0 && (strstr(prop->name, "reg") || phys_ranges(prop)))
    return SHOW_RANGES;
  if (n >= 24 && printable >= 2 && (printable + nuls) * 10 >= n * 9)
    return SHOW_ESCAPED;
  if (n >= 24 && runs && (runs + nuls) * 10 >= n * 6)
    return SHOW_ESCAPED;
  if (n == 4 || n == 8)
    return SHOW_HEX;
  return SHOW_BYTES;
}

static void print_escaped(const unsigned char *p, size_t n, int json) {
  if (json) {
    print_json(p, n);
    return;
  }
  putchar('"');
  for (size_t i = 0; i < n; i++) {
    unsigned char c = p[i];
    if (c == '"' || c == '\\')
      printf("\\%c", c);
    else if (isprint(c))
      putchar(c);
    else
      printf("\\x%02x", c);
  }
  putchar('"');
}

static void print_strings(const DtProp *prop, int json) {
  const unsigned char *p = prop->value;
  size_t at = 0, count = 0;
  while (at < prop->n && p[at]) {
    size_t length = strlen((const char *)p + at);
    if (count++)
      printf(", ");
    print_escaped(p + at, length, json);
    at += length + 1;
  }
}

static void print_value(const DtProp *prop) {
  const unsigned char *p = prop->value;
  switch (display_type(prop)) {
  case SHOW_STRINGS:
    print_strings(prop, 0);
    break;
  case SHOW_DEC:
    printf("%llu", (unsigned long long)read_uint(p, prop->n));
    break;
  case SHOW_HEX:
    printf("0x%llx", (unsigned long long)read_uint(p, prop->n));
    break;
  case SHOW_RANGES:
    for (size_t i = 0; i < prop->n; i += 16)
      printf("%s<0x%llx 0x%llx>", i ? " " : "",
             (unsigned long long)read_uint(p + i, 8),
             (unsigned long long)read_uint(p + i + 8, 8));
    break;
  case SHOW_SEGMENTS:
    for (size_t i = 0; i < prop->n; i += 32)
      printf("%s{phys=0x%llx virt=0x%llx remap=0x%llx size=0x%x flags=0x%x}",
             i ? " " : "", (unsigned long long)read_uint(p + i, 8),
             (unsigned long long)read_uint(p + i + 8, 8),
             (unsigned long long)read_uint(p + i + 16, 8), rd(p + i + 24),
             rd(p + i + 28));
    break;
  case SHOW_ESCAPED:
    print_escaped(p, prop->n, 0);
    break;
  case SHOW_ZEROS:
    printf("[00 * %zu]", prop->n);
    break;
  default:
    putchar('[');
    for (size_t i = 0; i < prop->n; i++)
      printf("%s%02x", i ? " " : "", p[i]);
    putchar(']');
  }
}

static void print_node(const DtNode *node, int depth) {
  const DtProp *name = find_prop(node, "name");
  printf("%*s", depth * 2, "");
  if (name)
    print_text(name->value, text_length(name->value, name->n));
  puts(" {");
  for (size_t i = 0; i < node->nprops; i++) {
    const DtProp *prop = &node->props[i];
    printf("%*s", depth * 2 + 2, "");
    print_text((const unsigned char *)prop->name, strlen(prop->name));
    if (prop->n) {
      printf(" = ");
      print_value(prop);
    }
    puts(prop->placeholder ? " (placeholder)" : "");
  }
  for (size_t i = 0; i < node->nkids; i++)
    print_node(node->kids[i], depth + 1);
  printf("%*s}\n", depth * 2, "");
}

void dt_print(const DtNode *node) { print_node(node, 0); }

static void json_node(const DtNode *node, int depth) {
  const DtProp *name = find_prop(node, "name");
  int pad = depth * 2;
  printf("%*s{\n%*s\"name\": ", pad, "", pad + 2, "");
  print_escaped(name ? name->value : (const unsigned char *)"",
                name ? text_length(name->value, name->n) : 0, 1);
  printf(",\n%*s\"properties\": [", pad + 2, "");
  for (size_t i = 0; i < node->nprops; i++) {
    const DtProp *prop = &node->props[i];
    int type = display_type(prop);
    printf("%s\n%*s{\"name\": ", i ? "," : "", pad + 4, "");
    print_escaped((const unsigned char *)prop->name, strlen(prop->name), 1);
    if (prop->placeholder)
      printf(", \"placeholder\": true");
    if (type == SHOW_STRINGS) {
      printf(", \"value\": [");
      print_strings(prop, 1);
      putchar(']');
    } else if ((type == SHOW_DEC || type == SHOW_HEX) &&
               read_uint(prop->value, prop->n) < (1ull << 53))
      printf(", \"value\": %llu",
             (unsigned long long)read_uint(prop->value, prop->n));
    printf(", \"hex\": \"");
    print_hex(prop->value, prop->n);
    printf("\"}");
  }
  if (node->nprops)
    printf("\n%*s", pad + 2, "");
  printf("],\n%*s\"children\": [", pad + 2, "");
  for (size_t i = 0; i < node->nkids; i++) {
    printf("%s\n", i ? "," : "");
    json_node(node->kids[i], depth + 2);
  }
  if (node->nkids)
    printf("\n%*s", pad + 2, "");
  printf("]\n%*s}", pad, "");
}

void dt_print_json(const DtNode *node) {
  json_node(node, 0);
  putchar('\n');
}

static int json_prop(struct json_object_s *object, DtProp *prop) {
  struct json_value_s *name = json_member(object, "name");
  struct json_value_s *hex = json_member(object, "hex");
  struct json_value_s *value = json_member(object, "value");
  struct json_value_s *flag = json_member(object, "placeholder");
  struct json_string_s *text = name ? json_value_as_string(name) : NULL;
  Buf bytes = {0};
  if (!text || text->string_size > 31)
    return fail("device tree JSON property needs a name of at most 31 bytes");
  memcpy(prop->name, text->string, text->string_size);
  prop->placeholder = flag && json_value_is_true(flag);
  if (hex && (text = json_value_as_string(hex))) {
    size_t n = text->string_size / 2;
    unsigned char *raw = malloc(n ? n : 1);
    if (!raw)
      return fail("out of memory");
    if (unhex(text->string, raw, &n, n)) {
      free(raw);
      return failf("invalid hex in device tree JSON property '%s'", prop->name);
    }
    prop->value = raw;
    prop->n = n;
    return 0;
  }
  if (value && (text = json_value_as_string(value)))
    buf_put(&bytes, text->string, text->string_size + 1);
  else if (value && json_value_as_array(value)) {
    for (struct json_array_element_s *e = json_value_as_array(value)->start; e;
         e = e->next) {
      if (!(text = json_value_as_string(e->value))) {
        buf_free(&bytes);
        return failf("device tree JSON property '%s' mixes value types",
                     prop->name);
      }
      buf_put(&bytes, text->string, text->string_size + 1);
    }
  } else if (value && json_value_as_number(value)) {
    struct json_value_s *size = json_member(object, "size");
    unsigned long long number =
        strtoull(json_value_as_number(value)->number, NULL, 0);
    size_t n = size && json_value_as_number(size)
                   ? (size_t)strtoul(json_value_as_number(size)->number, NULL, 0)
                   : 4;
    if (n != 1 && n != 2 && n != 4 && n != 8)
      return failf("device tree JSON property '%s' has a bad size", prop->name);
    for (size_t i = 0; i < n; i++)
      buf_u8(&bytes, (unsigned int)(number >> (8 * i)) & 0xff);
  }
  if (bytes.err) {
    buf_free(&bytes);
    return fail("out of memory");
  }
  prop->value = bytes.p ? bytes.p : malloc(1);
  prop->n = bytes.n;
  return prop->value ? 0 : fail("out of memory");
}

static DtNode *json_to_node(struct json_value_s *value, int depth) {
  struct json_object_s *object = json_value_as_object(value);
  if (!object || depth > DT_MAX_DEPTH) {
    fail(object ? "device tree JSON is nested too deeply"
                : "device tree JSON node must be an object");
    return NULL;
  }
  DtNode *node = calloc(1, sizeof(*node));
  if (!node)
    return NULL;
  struct json_value_s *props = json_member(object, "properties");
  struct json_value_s *kids = json_member(object, "children");
  struct json_array_s *list = props ? json_value_as_array(props) : NULL;
  for (struct json_array_element_s *e = list ? list->start : NULL; e;
       e = e->next) {
    struct json_object_s *entry = json_value_as_object(e->value);
    DtProp *prop = entry ? add_prop(node) : NULL;
    if (!prop || json_prop(entry, prop))
      goto bad;
  }
  list = kids ? json_value_as_array(kids) : NULL;
  for (struct json_array_element_s *e = list ? list->start : NULL; e;
       e = e->next) {
    DtNode *kid = json_to_node(e->value, depth + 1);
    if (!kid || add_kid(node, kid)) {
      dt_free(kid);
      goto bad;
    }
  }
  return node;
bad:
  dt_free(node);
  return NULL;
}

DtNode *dt_from_json(const unsigned char *p, size_t n) {
  struct json_value_s *root = json_parse(p, n);
  if (!root) {
    fail("cannot parse device tree JSON");
    return NULL;
  }
  DtNode *node = json_to_node(root, 0);
  free(root);
  if (node && !node->nprops) {
    fail("device tree JSON has no root properties");
    dt_free(node);
    node = NULL;
  }
  return node;
}
