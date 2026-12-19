/* Follows ticket.c from powdersn0w's xpwn, so the output matches it. */
#include "rawdump.h"
#include "plist.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct {
  const char *tag, *component;
} components[] = {
    {"illb", "LLB"},          {"krnl", "KernelCache"},
    {"logo", "AppleLogo"},    {"dtre", "DeviceTree"},
    {"ibot", "iBoot"},        {"recm", "RecoveryMode"},
    {"bat0", "BatteryLow0"},  {"bat1", "BatteryLow1"},
    {"batF", "BatteryFull"},  {"chg0", "BatteryCharging0"},
    {"chg1", "BatteryCharging1"}, {"glyC", "BatteryCharging"},
    {"glyP", "BatteryPlugin"}, {"nsrv", "NeedService"},
};

/* DRA and powdersn0w restores rename the LLB slot to one of these. */
static const char *const llb_aliases[] = {"illb", "ibob", "logb", "log4",
                                          "recb", "rec4"};

typedef struct {
  char tag[5];
  const unsigned char *data;
  size_t n;
} Record;

static void record_tag(const unsigned char *p, char tag[5]) {
  for (int i = 0; i < 4; i++)
    tag[i] = (char)p[3 - i];
  tag[4] = 0;
}

static int is_llb(const char *tag) {
  for (size_t i = 0; i < sizeof(llb_aliases) / sizeof(*llb_aliases); i++)
    if (!strcmp(tag, llb_aliases[i]))
      return 1;
  return 0;
}

/* Records cover the dump exactly; returns how many, or 0. */
static size_t records(const unsigned char *p, size_t n, Record *out,
                      size_t max) {
  size_t count = 0, at = 0;
  while (at < n) {
    if (n - at < 8 || count == max)
      return 0;
    size_t size = rd(p + at + 4);
    if (size > n - at - 8)
      return 0;
    if (out) {
      record_tag(p + at, out[count].tag);
      out[count].data = p + at + 8;
      out[count].n = size;
    }
    count++;
    at += 8 + size;
  }
  return count;
}

int rawdump_is(const unsigned char *p, size_t n) {
  char tag[5];
  if (n < 8)
    return 0;
  record_tag(p, tag);
  return is_llb(tag) && records(p, n, NULL, 64);
}

/* A tag of the LLB record, header included. */
static const unsigned char *find_tag(const Record *llb, const char *name,
                                     size_t *size) {
  char tag[5];
  for (size_t at = 0; llb->n - at >= 12;) {
    size_t total = rd(llb->data + at + 4);
    if (total < 12 || total > llb->n - at)
      return NULL;
    record_tag(llb->data + at, tag);
    if (!strcmp(tag, name)) {
      *size = total;
      return llb->data + at;
    }
    at += total;
  }
  return NULL;
}

static const Plist *partial_digest(const Plist *manifest, const char *name) {
  const Plist *identities = plist_get(manifest, "BuildIdentities");
  for (size_t i = 0; identities && i < identities->count; i++) {
    const Plist *entry = plist_get(plist_get(identities->items[i], "Manifest"),
                                   name);
    const Plist *digest = plist_get(entry, "PartialDigest");
    if (digest && digest->type == PL_DATA)
      return digest;
  }
  return NULL;
}

int rawdump_to_shsh(const Blob *dump, const char *manifest_path,
                     const char *output) {
  Record list[64];
  Blob file = {0};
  Buf out = {0}, blob = {0};
  Plist *manifest = NULL;
  const unsigned char *ecid, *cert;
  size_t ecid_n = 0, cert_n = 0, count, written = 0;
  int result = 1;
  if (!manifest_path)
    return fail("a raw dump needs --build-manifest for its PartialDigests");
  count = records(dump->p, dump->n, list, 64);
  if (!count || !is_llb(list[0].tag))
    return fail("not a raw dump");
  ecid = find_tag(&list[0], "ECID", &ecid_n);
  cert = find_tag(&list[0], "CERT", &cert_n);
  if (!ecid || !cert || ecid_n < 20)
    return fail("the LLB record has no ECID or CERT tag");
  if (read_blob(manifest_path, &file) ||
      !(manifest = plist_parse(file.p, file.n)))
    goto done;

  plist_xml_head(&out);
  for (size_t i = 0; i < count; i++) {
    const char *name = i ? NULL : "LLB";
    if (!strcmp(list[i].tag, "SCAB")) {
      plist_xml_key(&out, 1, "APTicket");
      plist_xml_data(&out, 1, list[i].data, list[i].n);
      continue;
    }
    for (size_t j = 0; j < sizeof(components) / sizeof(*components) && !name;
         j++)
      if (!strcmp(list[i].tag, components[j].tag))
        name = components[j].component;
    if (!name) {
      failf("unknown component '%s' in the raw dump", list[i].tag);
      goto done;
    }
    const Plist *digest = partial_digest(manifest, name);
    if (!digest) {
      fprintf(stderr, "reimagine: no PartialDigest for %s in the "
                      "BuildManifest, left out\n", name);
      continue;
    }
    /* Other components share the LLB's ECID and CERT around their SHSH. */
    blob.n = 0;
    if (i == 0)
      buf_put(&blob, list[i].data, list[i].n);
    else {
      unsigned char shsh[12] = "HSHS";
      wr(shsh + 4, (uint32_t)(list[i].n + 12));
      wr(shsh + 8, (uint32_t)list[i].n);
      buf_put(&blob, ecid, ecid_n);
      buf_put(&blob, shsh, 12);
      buf_put(&blob, list[i].data, list[i].n);
      buf_put(&blob, cert, cert_n);
    }
    plist_xml_key(&out, 1, name);
    buf_put(&out, "\t<dict>\n", 8);
    plist_xml_key(&out, 2, "Blob");
    plist_xml_data(&out, 2, blob.p, blob.n);
    plist_xml_key(&out, 2, "PartialDigest");
    plist_xml_data(&out, 2, digest->data, digest->n);
    buf_put(&out, "\t</dict>\n", 9);
    written++;
  }
  plist_xml_tail(&out);
  if (out.err || blob.err) {
    fail("out of memory");
    goto done;
  }
  if (!written)
    fprintf(stderr, "reimagine: warning: no component of the dump is in the "
                    "BuildManifest; is it the right build?\n");
  if (!(result = write_blob(output, out.p, out.n)))
    printf("saved blob for ECID %llu\n",
           (unsigned long long)rd(ecid + 12) |
               (unsigned long long)rd(ecid + 16) << 32);
done:
  plist_free(manifest);
  free(file.p);
  buf_free(&out);
  buf_free(&blob);
  return result;
}
