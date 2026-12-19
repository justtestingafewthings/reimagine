#include "verify.h"
#include "apple_root_ca.h"
#include "plist.h"
#include "sha.h"
#include "vendor/bearssl/inc/bearssl.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char oid_manifest_spec[] = {0x2a, 0x86, 0x48, 0x86, 0xf7,
                                                  0x63, 0x64, 0x06, 0x01, 0x0f};
static const unsigned char oid_rsa_prefix[] = {0x2a, 0x86, 0x48, 0x86,
                                               0xf7, 0x0d, 0x01, 0x01};

void sha384(const void *data, size_t n, unsigned char out[48]) {
  br_sha384_context context;
  br_sha384_init(&context);
  br_sha384_update(&context, data, n);
  br_sha384_out(&context, out);
}

int digest_sized(const void *data, size_t n, size_t digest_n,
                 unsigned char out[48]) {
  if (digest_n == 20)
    sha1(data, n, out);
  else if (digest_n == 32)
    sha256(data, n, out);
  else if (digest_n == 48)
    sha384(data, n, out);
  else
    return 1;
  return 0;
}

int im4m_digest_ok(const Der *object, const Im4p *im4p) {
  Der digest;
  unsigned char sum[48];
  return !im4_prop_find(object, fourcc("DGST"), &digest) &&
         !digest_sized(im4p->der.raw, im4p->der.raw_n, digest.n, sum) &&
         !memcmp(sum, digest.p, digest.n);
}

uint32_t im4m_digest_owner(const Der *im4m, const Im4p *im4p) {
  Der body, element, object;
  uint32_t name;
  if (im4m_body(im4m, &body))
    return 0;
  for (DerIter i = der_iter(&body, 0); der_step(&i, &element);)
    if (!im4_prop_decode(&element, &name, &object) &&
        im4m_digest_ok(&object, im4p))
      return name;
  return 0;
}

/* BNCH is SHA-1, or SHA-384 cut to the 32 bytes newer chips store. */
static int nonce_hash_ok(const unsigned char *nonce, size_t n, const Der *hash) {
  unsigned char sum[48];
  if (hash->n == 20)
    sha1(nonce, n, sum);
  else if (hash->n == 32 || hash->n == 48)
    sha384(nonce, n, sum);
  else
    return 0;
  if (!memcmp(sum, hash->p, hash->n))
    return 1;
  sha256(nonce, n, sum);
  return hash->n == 32 && !memcmp(sum, hash->p, 32);
}

typedef struct {
  br_x509_decoder_context decoder;
  const br_x509_pkey *key;
} Cert;

static int cert_key(Cert *cert, const Der *der) {
  br_x509_decoder_init(&cert->decoder, NULL, NULL);
  br_x509_decoder_push(&cert->decoder, der->raw, der->raw_n);
  cert->key = br_x509_decoder_get_pkey(&cert->decoder);
  return !cert->key || br_x509_decoder_last_error(&cert->decoder);
}

/* 1 when the signature over data verifies with a digest of digest_n bytes. */
static int signature_ok(const br_x509_pkey *key, const unsigned char *data,
                        size_t n, const unsigned char *signature,
                        size_t signature_n, size_t digest_n) {
  unsigned char sum[48], recovered[48];
  if (digest_sized(data, n, digest_n, sum))
    return 0;
  if (key->key_type == BR_KEYTYPE_RSA) {
    const unsigned char *oid = digest_n == 20   ? BR_HASH_OID_SHA1
                               : digest_n == 32 ? BR_HASH_OID_SHA256
                                                : BR_HASH_OID_SHA384;
    return br_rsa_i31_pkcs1_vrfy(signature, signature_n, oid, digest_n,
                                 &key->key.rsa, recovered) &&
           !memcmp(sum, recovered, digest_n);
  }
  if (key->key_type == BR_KEYTYPE_EC)
    return br_ecdsa_i31_vrfy_asn1(&br_ec_prime_i31, sum, digest_n, &key->key.ec,
                                  signature, signature_n) ||
           br_ecdsa_i31_vrfy_raw(&br_ec_prime_i31, sum, digest_n, &key->key.ec,
                                 signature, signature_n);
  return 0;
}

/* Returns the digest size that verified, or 0. */
static size_t manifest_signature(const br_x509_pkey *key, const Der *set,
                                 const Der *signature) {
  static const size_t sizes[] = {48, 20, 32};
  for (size_t i = 0; i < 3; i++)
    if (signature_ok(key, set->raw, set->raw_n, signature->p, signature->n,
                     sizes[i]))
      return sizes[i];
  return 0;
}

static const char *digest_name(size_t n) {
  return n == 20 ? "SHA-1" : n == 32 ? "SHA-256" : "SHA-384";
}

int im4m_verify(const Der *im4m) {
  Der set, signature, certs, leaf;
  Cert cert;
  if (im4m_parts(im4m, &set, &signature, &certs))
    return 1;
  size_t count = der_count(&certs);
  if (!count || der_child(&certs, count - 1, &leaf) || cert_key(&cert, &leaf))
    return fail("cannot read the IM4M signing certificate");
  size_t digest = manifest_signature(cert.key, &set, &signature);
  if (!digest)
    return fail("IM4M signature is INVALID");
  /* This proves integrity only: the certificate comes from the manifest. */
  printf("IM4M signature matches its own certificate (%s, %s)\n",
         cert.key->key_type == BR_KEYTYPE_RSA ? "RSA" : "ECDSA",
         digest_name(digest));
  return 0;
}

int im4m_check_generator(const Der *im4m, uint64_t generator) {
  Der manp, hash;
  unsigned char bytes[8];
  for (int i = 0; i < 8; i++)
    bytes[i] = (unsigned char)(generator >> (8 * i));
  if (im4m_object(im4m, fourcc("MANP"), &manp) ||
      im4_prop_find(&manp, fourcc("BNCH"), &hash))
    return fail("IM4M has no BNCH to check the generator against");
  if (!nonce_hash_ok(bytes, 8, &hash))
    return failf("generator 0x%016llx does NOT match the IM4M nonce hash",
                 (unsigned long long)generator);
  printf("generator 0x%016llx matches the IM4M nonce hash\n",
         (unsigned long long)generator);
  return 0;
}

static int identity_matches(const Plist *identity, const Der *im4m) {
  static const char *const keys[][2] = {{"ApBoardID", "BORD"},
                                        {"ApChipID", "CHIP"},
                                        {"ApSecurityDomain", "SDOM"}};
  Der manp, body, element, object, digest, value;
  uint32_t name;
  uint64_t number;
  if (im4m_object(im4m, fourcc("MANP"), &manp) || im4m_body(im4m, &body))
    return 0;
  for (size_t i = 0; i < 3; i++) {
    const char *text = plist_string(identity, keys[i][0]);
    if (!text || im4_prop_find(&manp, fourcc(keys[i][1]), &value) ||
        der_uint(&value, &number) || number != strtoull(text, NULL, 0))
      return 0;
  }
  const Plist *manifest = plist_get(identity, "Manifest");
  for (size_t i = 0; manifest && i < manifest->count; i++) {
    const Plist *entry = manifest->items[i];
    const Plist *want = plist_get(entry, "Digest");
    const Plist *trusted = plist_get(entry, "Trusted");
    int found = 0;
    if (!want || want->type != PL_DATA || !trusted || !trusted->integer)
      continue;
    for (DerIter j = der_iter(&body, 0); !found && der_step(&j, &element);)
      found = !im4_prop_decode(&element, &name, &object) &&
              !im4_prop_find(&object, fourcc("DGST"), &digest) &&
              digest.n == want->n && !memcmp(digest.p, want->data, want->n);
    if (!found)
      return 0;
  }
  return 1;
}

int im4m_check_build(const char *path, const Der *im4m) {
  Blob file = {0};
  int result = 1;
  if (read_blob(path, &file))
    return 1;
  Plist *root = plist_parse(file.p, file.n);
  const Plist *identities = plist_get(root, "BuildIdentities");
  for (size_t i = 0; identities && i < identities->count && result; i++) {
    const Plist *identity = identities->items[i];
    const Plist *info = plist_get(identity, "Info");
    if (!identity_matches(identity, im4m))
      continue;
    const char *class = plist_string(info, "DeviceClass");
    const char *variant = plist_string(info, "Variant");
    const char *behavior = plist_string(info, "RestoreBehavior");
    const char *build = plist_string(info, "BuildNumber");
    printf("IM4M matches build identity %zu: %s %s, %s (%s)\n", i,
           class ? class : "?", build ? build : "?", variant ? variant : "?",
           behavior ? behavior : "?");
    result = 0;
  }
  if (root && result)
    fail("IM4M does NOT match any build identity in the BuildManifest");
  plist_free(root);
  free(file.p);
  return result;
}


typedef struct {
  Der tbs, issuer, subject, extensions, algorithm, signature;
  int has_extensions;
} X509;

static int x509_parse(const Der *cert, X509 *out) {
  Der item, oid;
  size_t at = 0;
  memset(out, 0, sizeof(*out));
  if (der_child(cert, 0, &out->tbs) || der_child(cert, 1, &item) ||
      der_child(&item, 0, &oid) || der_child(cert, 2, &out->signature) ||
      !out->signature.n || der_child(&out->tbs, 0, &item))
    return 1;
  out->algorithm = oid;
  if (der_is(&item, DER_CONTEXT, 0))
    at = 1;
  if (der_child(&out->tbs, at + 2, &out->issuer) ||
      der_child(&out->tbs, at + 4, &out->subject))
    return 1;
  for (DerIter i = der_iter(&out->tbs, at + 6); der_step(&i, &item);)
    if (der_is(&item, DER_CONTEXT, 3) &&
        !der_child(&item, 0, &out->extensions))
      out->has_extensions = 1;
  return 0;
}

static int signed_by(const X509 *child, const br_x509_pkey *parent) {
  size_t digest;
  if (child->algorithm.n != sizeof(oid_rsa_prefix) + 1 ||
      memcmp(child->algorithm.p, oid_rsa_prefix, sizeof(oid_rsa_prefix)))
    return 0;
  switch (child->algorithm.p[sizeof(oid_rsa_prefix)]) {
  case 5:
    digest = 20;
    break;
  case 11:
    digest = 32;
    break;
  case 12:
    digest = 48;
    break;
  default:
    return 0;
  }
  /* The BIT STRING starts with its unused-bit count. */
  return signature_ok(parent, child->tbs.raw, child->tbs.raw_n,
                      child->signature.p + 1, child->signature.n - 1, digest);
}

static int contains(const Der *where, const char *text) {
  size_t length = strlen(text);
  for (size_t i = 0; i + length <= where->n; i++)
    if (!memcmp(where->p + i, text, length))
      return 1;
  return 0;
}

static int extension(const X509 *cert, const unsigned char *oid, size_t oid_n,
                     Der *value) {
  Der entry, name;
  if (!cert->has_extensions)
    return 1;
  for (DerIter i = der_iter(&cert->extensions, 0); der_step(&i, &entry);)
    if (!der_child(&entry, 0, &name) && name.n == oid_n &&
        !memcmp(name.p, oid, oid_n))
      return der_child(&entry, der_count(&entry) - 1, value);
  return 1;
}

/* The leaf certificate pins manifest values: primitive ones must match,
   [0] ones must merely be present, [1] ones are optional. */
static int constraints(const X509 *leaf, const Der *manp, const Der *objp) {
  Der octets, set, group, props, element, want, have;
  uint32_t group_name, name;
  int bad = 0;
  if (extension(leaf, oid_manifest_spec, sizeof(oid_manifest_spec), &octets) ||
      der_parse(octets.p, octets.n, &set))
    return fail("leaf certificate has no IMG4 manifest constraints");
  for (DerIter i = der_iter(&set, 0); der_step(&i, &group);) {
    if (im4_prop_decode(&group, &group_name, &props))
      return fail("malformed certificate constraints");
    const Der *target = group_name == fourcc("MANP") ? manp : objp;
    for (DerIter j = der_iter(&props, 0); der_step(&j, &element);) {
      if (im4_prop_decode(&element, &name, &want))
        return fail("malformed certificate constraints");
      int missing = im4_prop_find(target, name, &have);
      int optional = der_is(&want, DER_CONTEXT, 1);
      int mismatch = want.cls == DER_UNIVERSAL &&
                     (missing || want.raw_n != have.raw_n ||
                      memcmp(want.raw, have.raw, want.raw_n));
      if ((missing && !optional) || mismatch) {
        unsigned char label[4];
        wr_be(label, name);
        fprintf(stderr, "reimagine: certificate constraint on %.4s not met\n",
                (const char *)label);
        bad = 1;
      }
    }
  }
  return bad;
}

static int check_number(const Der *manp, const char *name, uint64_t want,
                        int at_least) {
  Der value;
  uint64_t have = 0;
  int ok = !im4_prop_find(manp, fourcc(name), &value);
  if (ok && der_is(&value, DER_UNIVERSAL, DER_BOOLEAN))
    have = value.n == 1 && value.p[0];
  else if (ok)
    ok = !der_uint(&value, &have);
  ok = ok && (at_least ? have >= want : have == want);
  printf("  %s: %s (manifest 0x%llx, expected %s0x%llx)\n", name,
         ok ? "ok" : "MISMATCH", (unsigned long long)have,
         at_least ? ">= " : "", (unsigned long long)want);
  return !ok;
}

static int device_values(const Der *manp, const char *info) {
  int bad = 0;
  while (*info) {
    char name[5] = {0};
    char *end;
    while (*info == ',' || *info == ' ' || *info == '\t')
      info++;
    if (!*info)
      break;
    if (strlen(info) < 6 || info[4] != '=')
      return fail("--verify-chain takes NAME=value pairs such as CHIP=0x8960");
    memcpy(name, info, 4);
    uint64_t value = strtoull(info + 5, &end, 0);
    if (end == info + 5)
      return fail("--verify-chain takes NAME=value pairs such as CHIP=0x8960");
    info = end;
    if (!strcmp(name, "SEPO"))
      bad |= check_number(manp, "CEPO", value, 1);
    else
      bad |= check_number(manp, name, value, 0);
  }
  return bad;
}

int img4_trust(const Img4 *img, const char *info) {
  Der set, signature, certs, manp, objp, der[2], hash;
  X509 x509[2], root_x509;
  Cert root, parent, leaf;
  Der root_der;
  int bad = 0;
  if (!img->has_im4m || !img->has_im4p)
    return fail("--verify-chain needs an IMG4 with a payload and a manifest");
  if (im4m_parts(&img->im4m, &set, &signature, &certs) ||
      im4m_object(&img->im4m, fourcc("MANP"), &manp))
    return fail("invalid IM4M");
  if (im4m_object(&img->im4m, fourcc(img->im4p.type), &objp))
    return failf("manifest has no entry for '%s'", img->im4p.type);

  if (der_count(&certs) == 2) {
    if (der_parse(apple_root_ca, sizeof(apple_root_ca), &root_der) ||
        x509_parse(&root_der, &root_x509) || cert_key(&root, &root_der) ||
        der_child(&certs, 0, &der[0]) || der_child(&certs, 1, &der[1]) ||
        x509_parse(&der[0], &x509[0]) || x509_parse(&der[1], &x509[1]) ||
        cert_key(&parent, &der[0]) || cert_key(&leaf, &der[1]))
      return fail("cannot read the IM4M certificate chain");
    int chain = signed_by(&x509[0], root.key) &&
                x509[0].issuer.raw_n == root_x509.subject.raw_n &&
                !memcmp(x509[0].issuer.raw, root_x509.subject.raw,
                        root_x509.subject.raw_n) &&
                contains(&x509[0].subject,
                         "Apple Secure Boot Certification Authority") &&
                signed_by(&x509[1], parent.key) &&
                x509[1].issuer.raw_n == x509[0].subject.raw_n &&
                !memcmp(x509[1].issuer.raw, x509[0].subject.raw,
                        x509[0].subject.raw_n);
    printf("certificate chain to the Apple Root CA: %s\n",
           chain ? "ok" : "INVALID");
    bad |= !chain;
    int constrained = !constraints(&x509[1], &manp, &objp);
    printf("certificate manifest constraints: %s\n",
           constrained ? "ok" : "NOT MET");
    bad |= !constrained;
  } else {
    if (der_child(&certs, der_count(&certs) - 1, &der[0]) ||
        cert_key(&leaf, &der[0]))
      return fail("cannot read the IM4M signing certificate");
    /* Without an anchor the signature only proves self-consistency. */
    printf("certificate chain to the Apple Root CA: NOT VERIFIED (the "
           "manifest does not carry the two-certificate chain)\n");
    bad = 1;
  }
  size_t signed_with = manifest_signature(leaf.key, &set, &signature);
  printf("manifest signature: %s\n", signed_with ? "ok" : "INVALID");
  bad |= !signed_with;

  int digest_ok = im4m_digest_ok(&objp, &img->im4p);
  printf("payload digest: %s\n", digest_ok ? "ok" : "MISMATCH");
  bad |= !digest_ok;

  if (img->has_im4r) {
    const unsigned char *nonce;
    size_t nonce_n;
    int nonce_ok = !im4r_nonce(&img->im4r, &nonce, &nonce_n) &&
                   !im4_prop_find(&manp, fourcc("BNCH"), &hash) &&
                   nonce_hash_ok(nonce, nonce_n, &hash);
    printf("boot nonce hash: %s\n", nonce_ok ? "ok" : "MISMATCH");
    bad |= !nonce_ok;
  }
  if (info && *info) {
    printf("device values:\n");
    bad |= device_values(&manp, info);
  }
  printf("chain verification %s\n", bad ? "FAILED" : "passed");
  return bad;
}
