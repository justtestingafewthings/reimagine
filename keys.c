#define _POSIX_C_SOURCE 200809L
#include "keys.h"
#include "container.h"
#include "img4.h"
#include "jsonutil.h"
#include "sha.h"
#include "vendor/lodepng.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define FWKEYDB_URL                                                            \
  "https://github.com/tihmstar/fwkeydb/releases/latest/download/KBAGMap.zip"

typedef struct {
  char *kbag, *iv, *key, *name;
} Entry;

typedef struct {
  Entry *e;
  size_t n;
} Entries;

static char *store_path(const char *db, const char *name) {
  const char *data = getenv("XDG_DATA_HOME"), *home = getenv("HOME");
  size_t size = strlen(name) + 64 + (db ? strlen(db) : 0) +
                (data ? strlen(data) : 0) + (home ? strlen(home) : 0);
  char *path = malloc(size);
  if (!path)
    return NULL;
  if (db)
    snprintf(path, size, "%s/%s", db, name);
  else if (data && *data)
    snprintf(path, size, "%s/reimagine/%s", data, name);
  else
    snprintf(path, size, "%s/.local/share/reimagine/%s", home ? home : ".",
             name);
  return path;
}

static int make_parents(char *path) {
  for (char *slash = strchr(path + 1, '/'); slash; slash = strchr(slash + 1, '/')) {
    *slash = 0;
    int bad = mkdir(path, 0755) && errno != EEXIST;
    *slash = '/';
    if (bad)
      return failf("cannot create %s", path);
  }
  return 0;
}

static int read_quiet(const char *path, Blob *out) {
  FILE *f = fopen(path, "rb");
  out->p = NULL;
  out->n = 0;
  if (!f)
    return 1;
  fclose(f);
  return read_blob(path, out);
}

static int is_hex(const char *s, size_t n) {
  if (!n || n % 2)
    return 0;
  for (size_t i = 0; i < n; i++)
    if (!isxdigit((unsigned char)s[i]))
      return 0;
  return 1;
}

static char *lower_copy(const char *s, size_t n) {
  char *copy = malloc(n + 1);
  if (!copy)
    return NULL;
  for (size_t i = 0; i < n; i++)
    copy[i] = (char)tolower((unsigned char)s[i]);
  copy[n] = 0;
  return copy;
}

static void entry_free(Entry *entry) {
  free(entry->kbag);
  free(entry->iv);
  free(entry->key);
  free(entry->name);
}

static void entries_free(Entries *list) {
  for (size_t i = 0; i < list->n; i++)
    entry_free(&list->e[i]);
  free(list->e);
  list->e = NULL;
  list->n = 0;
}

/* Adds or replaces; returns 1 when out of memory, -1 when the entry is unusable. */
static int entries_put(Entries *list, struct json_string_s *kbag,
                       struct json_string_s *iv, struct json_string_s *key,
                       struct json_string_s *name) {
  if (!kbag || !iv || !key || !is_hex(kbag->string, kbag->string_size) ||
      iv->string_size != 32 || !is_hex(iv->string, 32) ||
      !is_hex(key->string, key->string_size) ||
      (key->string_size != 32 && key->string_size != 48 &&
       key->string_size != 64))
    return -1;
  Entry entry = {lower_copy(kbag->string, kbag->string_size),
                 lower_copy(iv->string, iv->string_size),
                 lower_copy(key->string, key->string_size), NULL};
  if (name && (entry.name = malloc(name->string_size + 1)))
    memcpy(entry.name, name->string, name->string_size + 1);
  if (!entry.kbag || !entry.iv || !entry.key || (name && !entry.name)) {
    entry_free(&entry);
    return 1;
  }
  for (size_t i = 0; i < list->n; i++)
    if (!strcmp(list->e[i].kbag, entry.kbag)) {
      entry_free(&list->e[i]);
      list->e[i] = entry;
      return 0;
    }
  Entry *grown = realloc(list->e, (list->n + 1) * sizeof(entry));
  if (!grown) {
    entry_free(&entry);
    return 1;
  }
  list->e = grown;
  list->e[list->n++] = entry;
  return 0;
}

/* Accepts {kbag: {iv, key}} and [{kbag, iv, key, relative_path}]. */
static int entries_load(const Blob *file, Entries *list, size_t *added,
                        size_t *skipped) {
  struct json_value_s *root = json_parse(file->p, file->n);
  struct json_object_s *object = root ? json_value_as_object(root) : NULL;
  struct json_array_s *array = root ? json_value_as_array(root) : NULL;
  int result = 0;
  if (!object && !array) {
    free(root);
    return fail("key file is not a JSON object or array of kbag entries");
  }
  for (struct json_object_element_s *e = object ? object->start : NULL;
       e && result <= 0; e = e->next) {
    struct json_object_s *value = json_value_as_object(e->value);
    result = value ? entries_put(list, e->name, json_member_string(value, "iv"),
                                 json_member_string(value, "key"), json_member_string(value, "name"))
                   : -1;
    if (added)
      *(result ? skipped : added) += 1;
  }
  for (struct json_array_element_s *e = array ? array->start : NULL;
       e && result <= 0; e = e->next) {
    struct json_object_s *value = json_value_as_object(e->value);
    result = value ? entries_put(list, json_member_string(value, "kbag"),
                                 json_member_string(value, "iv"), json_member_string(value, "key"),
                                 json_member_string(value, "relative_path"))
                   : -1;
    if (added)
      *(result ? skipped : added) += 1;
  }
  free(root);
  return result > 0 ? fail("out of memory") : 0;
}

static int write_atomic(const char *path, const unsigned char *p, size_t n) {
  size_t size = strlen(path) + 8;
  char *temp = malloc(size);
  if (!temp)
    return fail("out of memory");
  snprintf(temp, size, "%s.tmp", path);
  int result = write_blob(temp, p, n);
  if (!result && rename(temp, path))
    result = failf("cannot replace %s", path);
  free(temp);
  return result;
}

static void put_json_string(Buf *out, const char *s) {
  buf_u8(out, '"');
  for (; *s; s++) {
    unsigned char c = (unsigned char)*s;
    char escaped[8];
    if (c == '"' || c == '\\' || c < 0x20) {
      snprintf(escaped, sizeof(escaped), "\\u%04x", c);
      buf_put(out, escaped, 6);
    } else
      buf_u8(out, c);
  }
  buf_u8(out, '"');
}

static int entries_save(const char *path, const Entries *list) {
  Buf out = {0};
  buf_put(&out, "{\n", 2);
  for (size_t i = 0; i < list->n; i++) {
    const Entry *e = &list->e[i];
    buf_u8(&out, ' ');
    put_json_string(&out, e->kbag);
    buf_put(&out, ": {\"iv\": ", 9);
    put_json_string(&out, e->iv);
    buf_put(&out, ", \"key\": ", 9);
    put_json_string(&out, e->key);
    if (e->name) {
      buf_put(&out, ", \"name\": ", 10);
      put_json_string(&out, e->name);
    }
    buf_put(&out, i + 1 < list->n ? "},\n" : "}\n", i + 1 < list->n ? 3 : 2);
  }
  buf_put(&out, "}\n", 2);
  int result = out.err ? fail("out of memory") : write_atomic(path, out.p, out.n);
  buf_free(&out);
  return result;
}

int keys_import(const char *db, const char *file) {
  char *path = store_path(db, "local.json");
  Blob existing = {0}, incoming = {0};
  Entries list = {0};
  size_t added = 0, skipped = 0;
  int result = 1;
  if (!path)
    return fail("out of memory");
  if (read_blob(file, &incoming))
    goto done;
  if (!read_quiet(path, &existing) && entries_load(&existing, &list, NULL, NULL))
    goto done;
  if (entries_load(&incoming, &list, &added, &skipped) || make_parents(path) ||
      entries_save(path, &list))
    goto done;
  printf("imported %zu keys into %s", added, path);
  if (skipped)
    printf(" (%zu entries without a usable kbag, IV and key skipped)", skipped);
  putchar('\n');
  result = 0;
done:
  entries_free(&list);
  free(existing.p);
  free(incoming.p);
  free(path);
  return result;
}

static int run_curl(char *const argv[]) {
  pid_t child = fork();
  int status = 0;
  if (child < 0)
    return -1;
  if (!child) {
    execvp("curl", argv);
    _exit(127);
  }
  if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status))
    return -1;
  return WEXITSTATUS(status);
}

/* etag names the validator of the copy we hold, or is NULL to always fetch.
   A server that reports no change leaves path absent. */
static int download(const char *url, const char *path, const char *etag,
                    const char *new_etag) {
  char *conditional[] = {"curl", "-fsSL", "--etag-save", (char *)new_etag,
                         "-o", (char *)path, (char *)url, NULL, NULL, NULL};
  char *plain[] = {"curl", "-fsSL", "-o", (char *)path, (char *)url, NULL};
  if (etag) {
    conditional[7] = "--etag-compare";
    conditional[8] = (char *)etag;
  }
  int status = run_curl(conditional);
  /* curl before 7.68 has no ETag options and exits with 2. */
  if (status == 2) {
    remove(new_etag);
    status = run_curl(plain);
  }
  if (status < 0)
    return fail("cannot run curl");
  if (status == 127)
    return fail("--keys-sync needs curl on PATH; alternatively download "
                "KBAGMap.zip yourself and give it as the input file");
  return status ? fail("curl could not download KBAGMap.zip") : 0;
}

static int exists(const char *path) {
  FILE *f = fopen(path, "rb");
  if (f)
    fclose(f);
  return f != NULL;
}

static unsigned le16(const unsigned char *p) { return p[0] | (p[1] << 8); }

static int unzip_map(Blob *file) {
  const unsigned char *d = file->p, *entry = NULL;
  size_t n = file->n, at = n;
  unsigned char *json = NULL;
  size_t json_n = 0;
  /* The end record sits before an archive comment of up to 64 KiB. */
  for (size_t back = 22; back <= n && back <= 22 + 0xffff && at == n; back++)
    if (!memcmp(d + n - back, "PK\x05\x06", 4))
      at = n - back;
  if (at == n)
    return fail("cannot read KBAGMap zip");
  size_t count = le16(d + at + 10), cursor = rd(d + at + 16);
  for (size_t i = 0; i < count && !entry; i++) {
    if (cursor > n || n - cursor < 46 || memcmp(d + cursor, "PK\x01\x02", 4))
      return fail("cannot read KBAGMap zip");
    size_t name_n = le16(d + cursor + 28);
    size_t skip = 46 + name_n + le16(d + cursor + 30) + le16(d + cursor + 32);
    if (skip > n - cursor)
      return fail("cannot read KBAGMap zip");
    if (name_n >= 12 && !memcmp(d + cursor + 46 + name_n - 12, "KBAGMap.json", 12))
      entry = d + cursor;
    cursor += skip;
  }
  if (!entry)
    return fail("zip has no KBAGMap.json");
  unsigned method = le16(entry + 10);
  size_t packed_n = rd(entry + 20), size = rd(entry + 24), local = rd(entry + 42);
  if (local > n || n - local < 30 || memcmp(d + local, "PK\x03\x04", 4))
    return fail("cannot read KBAGMap zip");
  size_t data = local + 30 + le16(d + local + 26) + le16(d + local + 28);
  if (data > n || packed_n > n - data)
    return fail("cannot read KBAGMap zip");
  if (method == 8) {
    LodePNGDecompressSettings settings = lodepng_default_decompress_settings;
    if (lodepng_inflate(&json, &json_n, d + data, packed_n, &settings)) {
      free(json);
      return fail("cannot inflate KBAGMap.json");
    }
  } else if (method == 0) {
    json_n = packed_n;
    json = malloc(json_n ? json_n : 1);
    if (!json)
      return fail("out of memory");
    memcpy(json, d + data, json_n);
  } else
    return fail("KBAGMap.json uses an unsupported zip method");
  if (json_n != size || crc32_iso(json, json_n) != rd(entry + 16)) {
    free(json);
    return fail("KBAGMap.json is corrupt in the zip");
  }
  free(file->p);
  file->p = json;
  file->n = json_n;
  return 0;
}

int keys_sync(const char *db, const char *file) {
  char *path = store_path(db, "fwkeydb.json");
  char *temp = store_path(db, "KBAGMap.zip.part");
  char *etag = store_path(db, "fwkeydb.etag");
  char *new_etag = store_path(db, "fwkeydb.etag.part");
  Blob map = {0};
  int fetched = !file, result = 1;
  if (!path || !temp || !etag || !new_etag) {
    fail("out of memory");
    goto done;
  }
  if (make_parents(path))
    goto done;
  if (fetched) {
    remove(temp);
    if (download(FWKEYDB_URL, temp,
                 exists(path) && exists(etag) ? etag : NULL, new_etag))
      goto done;
    if (!exists(temp)) {
      printf("fwkeydb keys in %s are already up to date\n", path);
      result = 0;
      goto done;
    }
    file = temp;
  }
  if (read_blob(file, &map))
    goto done;
  if (map.n >= 4 && !memcmp(map.p, "PK\x03\x04", 4) && unzip_map(&map))
    goto done;
  struct json_value_s *root = json_parse(map.p, map.n);
  struct json_object_s *object = root ? json_value_as_object(root) : NULL;
  size_t count = object ? object->length : 0;
  free(root);
  if (!object) {
    fail("KBAGMap is not a JSON object");
    goto done;
  }
  if (write_atomic(path, map.p, map.n))
    goto done;
  /* A copy read from a file has no validator, so the next sync refetches. */
  if (!fetched || rename(new_etag, etag))
    remove(etag);
  printf("synced %zu keys into %s\n", count, path);
  result = 0;
done:
  if (temp)
    remove(temp);
  if (new_etag)
    remove(new_etag);
  free(map.p);
  free(path);
  free(temp);
  free(etag);
  free(new_etag);
  return result;
}

static int match(const char *stored, size_t stored_n, const char *want,
                 size_t want_n) {
  size_t shorter = stored_n < want_n ? stored_n : want_n;
  /* IMG3 KBAGs are listed with or without their CBC block padding. */
  return shorter >= 64 && !strncasecmp(stored, want, shorter);
}

/* Each store file is read and parsed once per run. */
static struct json_object_s *store_object(const char *path) {
  static struct {
    char *path;
    struct json_value_s *root;
  } cache[2];
  size_t i = 0;
  while (i < 2 && cache[i].path && strcmp(cache[i].path, path))
    i++;
  if (i == 2) {
    free(cache[1].path);
    free(cache[1].root);
    cache[1] = cache[0];
    cache[0].path = NULL;
    i = 0;
  }
  if (!cache[i].path) {
    Blob file;
    if (!(cache[i].path = malloc(strlen(path) + 1)))
      return NULL;
    strcpy(cache[i].path, path);
    cache[i].root = NULL;
    if (!read_quiet(path, &file)) {
      cache[i].root = json_parse(file.p, file.n);
      free(file.p);
    }
  }
  return cache[i].root ? json_value_as_object(cache[i].root) : NULL;
}

static int lookup_file(const char *path, const char *want, size_t want_n,
                       unsigned char ivkey[48], size_t *key_n) {
  int found = 0;
  struct json_object_s *object = store_object(path);
  for (struct json_object_element_s *e = object ? object->start : NULL;
       e && !found; e = e->next) {
    struct json_object_s *value = json_value_as_object(e->value);
    struct json_string_s *iv, *key;
    size_t iv_n, stored_n;
    if (!value || !match(e->name->string, e->name->string_size, want, want_n) ||
        !(iv = json_member_string(value, "iv")) || !(key = json_member_string(value, "key")) ||
        unhex(iv->string, ivkey, &iv_n, 16) || iv_n != 16 ||
        unhex(key->string, ivkey + 16, &stored_n, 32) ||
        (stored_n != 16 && stored_n != 24 && stored_n != 32))
      continue;
    if (!*key_n)
      *key_n = stored_n;
    found = stored_n >= *key_n;
  }
  return found;
}

int keys_lookup(const char *db, const unsigned char *kbag, size_t kbag_n,
                unsigned char ivkey[48], size_t *key_n) {
  static const char *const files[] = {"local.json", "fwkeydb.json"};
  char want[2 * 48 + 1];
  int found = 0;
  if (kbag_n > 48)
    return 1;
  hex_string(kbag, kbag_n, want);
  for (int i = 0; i < 2 && !found; i++) {
    char *path = store_path(db, files[i]);
    if (path)
      found = lookup_file(path, want, 2 * kbag_n, ivkey, key_n);
    free(path);
  }
  return !found;
}

int keys_for_img3(const char *db, const Blob *file, const Image *image,
                  unsigned char ivkey[48], size_t *key_n) {
  Img3Kbag bag;
  for (size_t i = 0; i < image->count; i++) {
    if (img3_kbag(file, image, i, &bag) || bag.wrapped_n > bag.avail)
      continue;
    unsigned char found[48] = {0};
    size_t found_n = bag.bits / 8;
    if (!keys_lookup(db, bag.data, bag.wrapped_n, found, &found_n)) {
      memcpy(ivkey, found, sizeof(found));
      *key_n = found_n;
      return 0;
    }
  }
  return 1;
}

int keys_for_im4p(const char *db, const Im4p *im4p, unsigned char ivkey[48],
                  size_t *key_n) {
  Kbag bag;
  for (size_t i = 0; !im4p_kbag(im4p, i, &bag); i++) {
    unsigned char raw[48], found[48] = {0};
    size_t found_n = 0;
    memcpy(raw, bag.iv, 16);
    memcpy(raw + 16, bag.key, bag.key_n);
    if (!keys_lookup(db, raw, 16 + bag.key_n, found, &found_n)) {
      memcpy(ivkey, found, sizeof(found));
      *key_n = found_n;
      return 0;
    }
  }
  return 1;
}

/* Production KBAG of an encrypted IMG3, IM4P or IMG4 file, as hex. */
static int file_kbag(const char *path, char hex[2 * 48 + 1]) {
  unsigned char head[16];
  Blob file = {0};
  Image image;
  Img4 img4;
  int found = 0;
  FILE *f = fopen(path, "rb");
  if (!f)
    return 0;
  size_t got = fread(head, 1, sizeof(head), f);
  fclose(f);
  /* Only read whole files that start like a container. */
  if (got < sizeof(head) || (memcmp(head, "3gmI", 4) && head[0] != 0x30))
    return 0;
  if (read_blob(path, &file))
    return 0;
  if (!memcmp(head, "3gmI", 4)) {
    Img3Kbag bag;
    if (!container_parse_lenient(&file, &image))
      for (size_t i = 0; i < image.count && !found; i++)
        if (!img3_kbag(&file, &image, i, &bag) && bag.state == 1 &&
            bag.wrapped_n <= bag.avail) {
          hex_string(bag.data, bag.wrapped_n, hex);
          found = 1;
        }
  } else if (img4_magic(file.p, file.n) &&
             !img4_parse(file.p, file.n, &img4) && img4.has_im4p) {
    Kbag bag, pick;
    for (size_t i = 0; !im4p_kbag(&img4.im4p, i, &bag); i++)
      if (!found || bag.num == 1) {
        pick = bag;
        found = 1;
        if (bag.num == 1)
          break;
      }
    if (found) {
      hex_string(pick.iv, 16, hex);
      hex_string(pick.key, pick.key_n, hex + 32);
    }
  }
  free(file.p);
  return found;
}

/* File names are UTF-8: only quotes, backslashes and controls are escaped. */
static void json_path(const char *s) {
  putchar('"');
  for (; *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\')
      printf("\\%c", c);
    else if (c < 0x20 || c == 0x7f)
      printf("\\u%04x", c);
    else
      putchar(c);
  }
  putchar('"');
}

static int by_name(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

/* relative is the path below the directory first given, "" for itself. */
static int kbag_walk(const char *db, int missing, const char *path,
                     const char *relative, int depth, size_t *count) {
  struct stat st;
  char hex[2 * 48 + 1];
  if (stat(path, &st))
    return depth ? 0 : failf("cannot open %s: %s", path, strerror(errno));
  if (S_ISREG(st.st_mode)) {
    const char *slash = strrchr(path, '/');
    unsigned char raw[48], ivkey[48];
    size_t raw_n = 0, key_n = 0;
    if (!file_kbag(path, hex))
      return 0;
    if (missing && !unhex(hex, raw, &raw_n, sizeof(raw)) &&
        !keys_lookup(db, raw, raw_n, ivkey, &key_n))
      return 0;
    printf("%s\n    {\"relative_path\": ", (*count)++ ? "," : "");
    const char *label = *relative ? relative : slash ? slash + 1 : path;
    json_path(label);
    printf(", \"kbag\": \"%s\"}", hex);
    return 0;
  }
  if (!S_ISDIR(st.st_mode) || depth > 32)
    return 0;
  DIR *dir = opendir(path);
  char **names = NULL;
  size_t n = 0;
  int result = 0;
  if (!dir)
    return depth ? 0 : failf("cannot open %s: %s", path, strerror(errno));
  for (struct dirent *e; (e = readdir(dir));) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
      continue;
    char **grown = realloc(names, (n + 1) * sizeof(*names));
    char *copy = grown ? malloc(strlen(e->d_name) + 1) : NULL;
    if (grown)
      names = grown;
    if (!copy) {
      result = fail("out of memory");
      break;
    }
    strcpy(copy, e->d_name);
    names[n++] = copy;
  }
  closedir(dir);
  qsort(names, n, sizeof(*names), by_name);
  for (size_t i = 0; i < n; i++) {
    size_t size = strlen(path) + strlen(relative) + strlen(names[i]) + 3;
    char *child = malloc(size), *below = malloc(size);
    if (!child || !below)
      result = fail("out of memory");
    else if (!result) {
      snprintf(child, size, "%s/%s", path, names[i]);
      snprintf(below, size, "%s%s%s", relative, *relative ? "/" : "", names[i]);
      result = kbag_walk(db, missing, child, below, depth + 1, count);
    }
    free(child);
    free(below);
    free(names[i]);
  }
  free(names);
  return result;
}

int keys_list(const char *db, const char *path, int missing) {
  size_t count = 0;
  putchar('[');
  int result = kbag_walk(db, missing, path, "", 0, &count);
  puts(count ? "\n]" : "]");
  if (!result && !count)
    fprintf(stderr, missing ? "reimagine: no kbags without a stored key\n"
                            : "reimagine: no encrypted IMG3 or IM4P files found\n");
  return result;
}
