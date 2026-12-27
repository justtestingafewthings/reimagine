#include "cli.h"
#include "aes.h"
#include "rawdump.h"
#include "codec.h"
#include "dt.h"
#include "ibootim.h"
#include "img3.h"
#include "img4.h"
#include "img4edit.h"
#include "keys.h"
#include "nor.h"
#include "plist.h"
#include "verify.h"
#include <ctype.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { DT_SET, DT_DEL_PROP, DT_ADD_NODE, DT_DEL_NODE };

typedef struct {
  int argc;
  const char *program, *source, *output;
  const char *key_hex, *iv_hex, *ivk, *gid;
  const char *template, *create, *type, *desc, *vers;
  const char *payp, *im4m, *trailer, *patch, *stitch;
  const char *query, *verify_chain, *build_manifest, *generator, *tz0s;
  const char *dt_node, *keys_db, *cert, *offset;
  const char *rootfs, *platform, *board, *redirect, *index;
  int list, kbags, raw, decompress, compress, lzfse, inspect, dump, all;
  int encrypt, update_digest, print_nonce, verify, shsh, art;
  int dt_print, json, patch_force, gid_8930;
  int gid_pseudo, dev_kbag, pwnage, print_ivkey, in_place;
  int nor, keys_sync, keys_import, keys_list, missing, png;
  /* Set when an option only fits the IMG4-era or only the IMG1/2/3 paths. */
  int modern, legacy;
  struct {
    int kind;
    const char *arg;
  } edits[64];
  const char *kbag[2], *tags[16], *saves[8];
  size_t edit_count, kbag_count, tag_count, save_count;
  unsigned char ivkey[48];
  size_t key_n;
  /* Generator recorded in an SHSH input, checked by --verify. */
  uint64_t shsh_generator;
  int has_shsh_generator;
  Img3Options img3;
} Options;

enum { ANY, MODERN, LEGACY };
enum { FLAG, TEXT, EDIT, KBAG, TAG, SAVE };

static const struct {
  const char *name;
  int kind, scope;
  size_t offset;
} option_table[] = {
#define F(name, scope, field) {name, FLAG, scope, offsetof(Options, field)}
#define T(name, scope, field) {name, TEXT, scope, offsetof(Options, field)}
    T("-iv", ANY, iv_hex),
    T("-k", ANY, key_hex),
    T("-ivk", ANY, ivk),
    T("--gid", ANY, gid),
    F("--8930-gid", ANY, gid_8930),
    F("--pseudo-gid", ANY, gid_pseudo),
    F("--dev-kbag", ANY, dev_kbag),
    F("--print-ivkey", ANY, print_ivkey),
    F("-l", ANY, list),
    F("--list", ANY, list),
    F("-b", ANY, kbags),
    F("--kbags", ANY, kbags),
    F("-d", ANY, dump),
    F("--dump", ANY, dump),
    F("-r", ANY, raw),
    F("--raw", ANY, raw),
    F("-x", ANY, decompress),
    F("--decompress", ANY, decompress),
    F("-c", ANY, compress),
    F("--compress", ANY, compress),
    F("--inspect", ANY, inspect),
    T("-t", ANY, template),
    T("--template", ANY, template),
    F("--in-place", ANY, in_place),
    T("--keys-db", ANY, keys_db),
    F("--pwnage", LEGACY, pwnage),
    T("--redirect", LEGACY, redirect),
    T("--24kpwn", LEGACY, board),
    T("--rootfs-key", LEGACY, rootfs),
    T("--platform", LEGACY, platform),
    T("-data", LEGACY, stitch),
    T("--create", MODERN, create),
    T("--type", MODERN, type),
    T("--desc", MODERN, desc),
    T("--vers", MODERN, vers),
    {"--tag", TAG, MODERN, 0},
    T("--cert", MODERN, cert),
    {"--kbag", KBAG, MODERN, 0},
    F("--lzfse", MODERN, lzfse),
    T("--payp", MODERN, payp),
    T("--tz0s", MODERN, tz0s),
    T("--im4m", MODERN, im4m),
    T("--generator", MODERN, generator),
    T("--trailer", MODERN, trailer),
    T("--patch", MODERN, patch),
    F("--patch-force", MODERN, patch_force),
    F("--encrypt", MODERN, encrypt),
    F("--update-digest", MODERN, update_digest),
    {"--save", SAVE, MODERN, 0},
    F("--all", MODERN, all),
    T("--query", MODERN, query),
    F("--print-generator", MODERN, print_nonce),
    F("--verify", MODERN, verify),
    T("--build-manifest", MODERN, build_manifest),
    T("--verify-chain", MODERN, verify_chain),
    F("--shsh", MODERN, shsh),
    F("--art", MODERN, art),
    F("--dt-print", MODERN, dt_print),
    F("--dt-json", MODERN, json),
    T("--dt-node", MODERN, dt_node),
    {"--dt-set", EDIT, MODERN, DT_SET},
    {"--dt-del-prop", EDIT, MODERN, DT_DEL_PROP},
    {"--dt-add-node", EDIT, MODERN, DT_ADD_NODE},
    {"--dt-del-node", EDIT, MODERN, DT_DEL_NODE},
    T("--offset", MODERN, offset),
    F("--nor", MODERN, nor),
    F("--png", MODERN, png),
    T("--index", MODERN, index),
    F("--keys-sync", MODERN, keys_sync),
    F("--keys-import", MODERN, keys_import),
    F("--keys-list", MODERN, keys_list),
    F("--missing", MODERN, missing),
#undef F
#undef T
};

/* decrypted is the payload as stored, minus encryption; payload and trailer
   are what it decompresses to. kind: 1 IMG1/2/3, 4 IMG4 family, 0 raw. */
typedef struct {
  Blob file, decrypted, payload, trailer;
  Image image;
  Img4 img4;
  int kind, codec, have_decrypted, have_payload;
} Input;

static void input_free(Input *in) {
  free(in->file.p);
  free(in->decrypted.p);
  free(in->payload.p);
  free(in->trailer.p);
  memset(in, 0, sizeof(*in));
}

static int parse_options(int argc, char **argv, int first, Options *o) {
  size_t count = sizeof(option_table) / sizeof(*option_table);
  for (int i = first; i < argc; i++) {
    const char *arg = argv[i], *value = NULL;
    size_t j = 0;
    while (j < count && strcmp(arg, option_table[j].name))
      j++;
    if (j == count)
      return failf("unknown option: %s", arg);
    if (option_table[j].scope == MODERN)
      o->modern = 1;
    else if (option_table[j].scope == LEGACY)
      o->legacy = 1;
    void *field = (char *)o + option_table[j].offset;
    if (option_table[j].kind == FLAG) {
      *(int *)field = 1;
      continue;
    }
    if (i + 1 == argc)
      return failf("%s requires a value", arg);
    value = argv[++i];
    switch (option_table[j].kind) {
    case TEXT:
      *(const char **)field = value;
      break;
    case EDIT:
      if (o->edit_count == sizeof(o->edits) / sizeof(*o->edits))
        return fail("too many device tree edits");
      o->edits[o->edit_count].kind = (int)option_table[j].offset;
      o->edits[o->edit_count++].arg = value;
      break;
    case KBAG:
      if (o->kbag_count == 2)
        return fail("--kbag is given at most twice");
      o->kbag[o->kbag_count++] = value;
      break;
    case TAG:
      if (o->tag_count == sizeof(o->tags) / sizeof(*o->tags))
        return fail("too many --tag options");
      o->tags[o->tag_count++] = value;
      break;
    default:
      if (o->save_count == sizeof(o->saves) / sizeof(*o->saves))
        return fail("too many --save options");
      o->saves[o->save_count++] = value;
    }
  }
  return 0;
}

static int common_keys(Options *o) {
  static char split_iv[33];
  if (o->ivk && (o->key_hex || o->iv_hex))
    return fail("-ivk cannot be combined with -iv or -k");
  if (o->ivk) {
    size_t length = strlen(o->ivk);
    if (length != 64 && length != 80 && length != 96)
      return fail("-ivk requires a 16-byte IV and 16-, 24-, or 32-byte key");
    memcpy(split_iv, o->ivk, 32);
    o->iv_hex = split_iv;
    o->key_hex = o->ivk + 32;
  }
  if (!!o->gid + o->gid_8930 + o->gid_pseudo > 1)
    return fail("specify only one GID option");
  if (o->gid_8930)
    container_gid("--8930-gid", &o->img3.gid);
  else if (o->gid_pseudo)
    container_gid("--pseudo-gid", &o->img3.gid);
  else if (o->gid && (unhex(o->gid, o->img3.gid.key, &o->img3.gid.size, 32) ||
                      (o->img3.gid.size != 16 && o->img3.gid.size != 24 &&
                       o->img3.gid.size != 32)))
    return fail("--gid requires a 16-, 24-, or 32-byte hex key");
  if (o->dev_kbag && !o->img3.gid.size)
    return fail("--dev-kbag needs a GID option");
  o->img3.gid.dev = o->dev_kbag;
  return 0;
}

static int parse_key(Options *o) {
  if (o->img3.gid.size && (o->key_hex || o->iv_hex) && !o->create)
    return fail("GID decryption cannot be combined with explicit IV or key");
  if (o->key_hex || o->iv_hex)
    return container_parse_ivkey(o->key_hex, o->iv_hex, o->ivkey, &o->key_n);
  return 0;
}

static int load_file(const char *path, Input *in) {
  memset(in, 0, sizeof(*in));
  if (read_blob(path, &in->file))
    return 1;
  if (container_is(in->file.p, in->file.n)) {
    in->kind = 1;
    return container_parse(&in->file, &in->image);
  }
  if (img4_magic(in->file.p, in->file.n)) {
    in->kind = 4;
    return img4_parse(in->file.p, in->file.n, &in->img4);
  }
  return 0;
}

static const char print_ivkey_use[] =
    "--print-ivkey takes only an IMG3, IM4P or IMG4 input and a GID option";

static int im4p_gid_key(Options *o, const Img4 *img) {
  static const unsigned char zero_iv[16] = {0};
  Kbag bag;
  if (o->gid_8930 || o->gid_pseudo)
    return fail("--8930-gid and --pseudo-gid only unwrap IMG3 kbags");
  if (!img->has_im4p || !img->im4p.keybag) {
    if (o->print_ivkey)
      return fail("image has no kbags");
    if (o->output && !o->encrypt)
      fprintf(stderr, "reimagine: image has no kbags, so it is not "
                      "decrypted\n");
    return 0;
  }
  for (size_t i = 0; !im4p_kbag(&img->im4p, i, &bag); i++) {
    unsigned char ivkey[48];
    size_t n = 16 + bag.key_n;
    if (bag.num != (o->dev_kbag ? 2u : 1u) || n % 16)
      continue;
    memcpy(ivkey, bag.iv, 16);
    memcpy(ivkey + 16, bag.key, bag.key_n);
    aes_cbc_decrypt(o->img3.gid.key, (int)o->img3.gid.size * 8, zero_iv, ivkey,
                    n);
    memcpy(o->ivkey, ivkey, n);
    o->key_n = bag.key_n;
    return 0;
  }
  return failf("GID requires a valid %s kbag",
               o->dev_kbag ? "development" : "production");
}

static void note_stored_key(void) {
  fprintf(stderr, "reimagine: using a key from the key store\n");
}

/* With no key or GID option, an encrypted IMG3's key comes from the store. */
static void stored_img3_key(const Options *o, const Blob *file,
                            const Image *image, Img3Options *keys) {
  if (image->format == 3 && image->encrypted && !keys->key_size &&
      !keys->gid.size &&
      !keys_for_img3(o->keys_db, file, image, keys->ivkey, &keys->key_size))
    note_stored_key();
}

static int run_legacy(Options *o) {
  Img3Options *options = &o->img3;
  const char *source = o->source, *output = o->output;
  int tags = o->list || o->dump || o->kbags || o->stitch != NULL;
  int raw = o->raw, gid = options->gid.size != 0;
  TagOps ops = {o->list, o->dump, o->kbags, o->raw, o->decompress,
                o->compress, o->stitch};

  int container = container_magic(source);
  if (!container && !tags && (o->compress || o->decompress))
    raw = 1;
  options->print_ivkey = o->print_ivkey;
  if (o->print_ivkey &&
      (!gid || output || raw || o->compress || o->decompress || tags))
    return fail(print_ivkey_use);
  if (gid && (o->key_hex || o->iv_hex))
    return fail("GID decryption cannot be combined with explicit IV or key");
  int exclusive = o->inspect || o->template || o->pwnage || o->board || o->rootfs;
  if (tags && exclusive)
    return fail("new container options cannot be combined with IMG3 tag options");
  if (o->platform && !o->rootfs)
    return fail("--platform only applies to --rootfs-key");
  if (o->rootfs) {
    if (output || o->inspect || o->template || raw || o->compress ||
        o->decompress || o->pwnage || o->board || o->redirect || o->print_ivkey)
      return fail("--rootfs-key takes only a RAMDISK, an optional "
                  "--platform and IMG3 decryption options");
    if ((o->key_hex || o->iv_hex) &&
        container_parse_ivkey(o->key_hex, o->iv_hex, options->ivkey,
                              &options->key_size))
      return 1;
    if (!options->key_size && !gid) {
      Input in;
      fail_mute(1);
      int bad = load_file(source, &in);
      fail_mute(0);
      if (!bad && in.kind == 1)
        stored_img3_key(o, &in.file, &in.image, options);
      else if (!bad && in.kind == 4 && in.img4.im4p.keybag &&
               !keys_for_im4p(o->keys_db, &in.img4.im4p, options->ivkey,
                              &options->key_size))
        note_stored_key();
      input_free(&in);
    }
    return container_rootfs_key(source, o->rootfs, o->platform, options);
  }
  if (o->board) {
    if (!output || !o->template || !o->key_hex || !o->iv_hex || o->inspect ||
        raw || o->compress || o->decompress || gid || o->pwnage)
      return fail("--24kpwn <n88|n72> requires PAYLOAD OUTPUT "
                  "-t TEMPLATE -iv IV -k KEY");
    return container_24kpwn(o->template, source, output, o->key_hex, o->iv_hex,
                            o->board);
  }
  if (o->pwnage) {
    if (!output || o->inspect || o->template || raw || o->compress ||
        o->decompress || o->key_hex || o->iv_hex || gid)
      return fail("--pwnage requires only INPUT OUTPUT [--redirect ADDR]");
    return container_pwnage(source, output,
                            o->redirect
                                ? (uint32_t)strtoul(o->redirect, NULL, 16)
                                : PWNAGE_DEFAULT_REDIRECT);
  }
  if (o->redirect)
    return fail("--redirect only applies to --pwnage");
  if (o->inspect) {
    if (output || o->template || raw || o->compress || o->decompress ||
        o->key_hex || o->iv_hex || gid)
      return fail("--inspect takes only an input file");
    return container_inspect(source);
  }
  if (o->template) {
    if (raw && o->compress && !o->decompress && output && !o->key_hex &&
        !o->iv_hex && !gid)
      return container_kernel(source, output, 1, o->template);
    if (gid)
      return fail("an IMG1/2/3 template is repacked unencrypted, so it takes "
                  "no GID option");
    if (!output || raw || o->compress || o->decompress ||
        (o->key_hex == NULL) != (o->iv_hex == NULL))
      return fail("-t/--template requires PAYLOAD OUTPUT and a template; "
                  "supply both -iv and -k for encrypted UID images");
    return container_replace(o->template, source, output, o->key_hex,
                             o->iv_hex);
  }
  if ((o->key_hex || o->iv_hex) &&
      container_parse_ivkey(o->key_hex, o->iv_hex, options->ivkey,
                            &options->key_size))
    return 1;
  if (raw && o->compress && o->decompress)
    return fail("-c and -x cannot be combined");

  if (raw && !tags && container < 0 && gid)
    return failf("cannot open %s", source);
  /* Everything else keeps the IMG3 container, or is not IMG1/2/3 at all. */
  if (!raw || tags || container < 0 || (container && o->compress) ||
      (!container && !o->compress && !o->decompress)) {
    if (o->argc < 3) {
      cli_usage(o->program);
      return -1;
    }
    return img3_tag_tool(source, output, &ops, options);
  }
  if (gid && !container)
    return fail("GID decryption requires an IMG3 input file");
  if (!container && (o->key_hex || o->iv_hex))
    return fail("raw kernel compression does not use an IV or key");

  char *generated = NULL;
  if (!output) {
    generated = malloc(strlen(source) + 10);
    if (!generated)
      return fail("out of memory");
    sprintf(generated, "%s.%s", source,
            o->compress ? "lzss" : o->decompress ? "macho" : "raw");
    output = generated;
  }
  int result = container
                   ? container_extract(source, output, options, o->decompress)
                   : container_kernel(source, output, o->compress, NULL);
  free(generated);
  return result;
}

/* The payload of whatever the input is, decrypted but still compressed. */
static int load_decrypted(Options *o, Input *in) {
  Blob *stage = &in->decrypted;
  if (in->have_decrypted)
    return 0;
  if (in->kind == 1) {
    Img3Options keys = o->img3;
    if (o->key_n) {
      memcpy(keys.ivkey, o->ivkey, sizeof(keys.ivkey));
      keys.key_size = o->key_n;
    }
    stored_img3_key(o, &in->file, &in->image, &keys);
    if (container_decode(&in->file, &in->image, &keys, 0, stage))
      return 1;
  } else if (in->kind == 4) {
    const Im4p *im4p = &in->img4.im4p;
    if (!in->img4.has_im4p)
      return fail("image has no IM4P payload");
    if (im4p->keybag && !o->key_n &&
        !keys_for_im4p(o->keys_db, im4p, o->ivkey, &o->key_n))
      note_stored_key();
    if (im4p->keybag && !o->key_n)
      return fail("encrypted payload requires a valid IV and AES key");
    stage->n = im4p->data_n;
    stage->p = malloc(stage->n ? stage->n : 1);
    if (!stage->p)
      return fail("out of memory");
    memcpy(stage->p, im4p->data, stage->n);
    if (o->key_n && !im4p->keybag) {
      if (!o->encrypt)
        fprintf(stderr, "reimagine: image has no kbags, so it is not "
                        "decrypted\n");
    } else if (o->key_n)
      aes_cbc_decrypt(o->ivkey + 16, (int)o->key_n * 8, o->ivkey, stage->p,
                      stage->n & ~(size_t)15);
  } else {
    *stage = in->file;
    in->file.p = NULL;
    in->file.n = 0;
  }
  in->codec = codec_detect(stage->p, stage->n);
  in->have_decrypted = 1;
  return 0;
}

static int load_payload(Options *o, Input *in) {
  const Im4p *im4p = &in->img4.im4p;
  uint64_t usize = 0;
  if (in->have_payload)
    return 0;
  if (load_decrypted(o, in))
    return 1;
  if (in->kind == 4 && im4p->has_compression && im4p->algorithm == 1)
    usize = im4p->usize;
  if (codec_decode(in->decrypted.p, in->decrypted.n, usize, &in->payload,
                   &in->trailer))
    return 1;
  in->have_payload = 1;
  return 0;
}

static int apply_patch(const Options *o, Blob *payload) {
  Blob text = {0};
  size_t applied = 0, skipped = 0;
  int result = 1;
  if (read_blob(o->patch, &text))
    return 1;
  /* Two passes: check every line first, then write. */
  for (int pass = 0; pass < 2; pass++) {
    char *copy = malloc(text.n + 1), *line, *next;
    if (!copy) {
      fail("out of memory");
      goto done;
    }
    memcpy(copy, text.p, text.n);
    copy[text.n] = 0;
    for (line = copy; line && *line; line = next) {
      char *end;
      next = strchr(line, '\n');
      if (next)
        *next++ = 0;
      while (isspace((unsigned char)*line))
        line++;
      if (!*line || *line == '#' || *line == ';')
        continue;
      char *field = line;
      unsigned long offset = strtoul(field, &end, 0), old = 0, new = 0;
      int fields = end != field;
      if (fields && (old = strtoul(field = end, &end, 0), end != field))
        fields++;
      if (fields == 2 && (new = strtoul(field = end, &end, 0), end != field))
        fields++;
      while (isspace((unsigned char)*end))
        end++;
      if (fields != 3 || (*end && *end != '#' && *end != ';') || old > 0xff ||
          new > 0xff || offset >= payload->n) {
        failf("invalid patch line: %.40s", line);
        free(copy);
        goto done;
      }
      if (!pass) {
        if (payload->p[offset] == new)
          skipped++;
        else if (payload->p[offset] != old && !o->patch_force) {
          failf("patch mismatch at 0x%lx: found 0x%02x, expected 0x%02lx",
                offset, payload->p[offset], old);
          free(copy);
          goto done;
        }
      } else if (payload->p[offset] != new) {
        payload->p[offset] = (unsigned char)new;
        applied++;
      }
    }
    free(copy);
  }
  fprintf(stderr, "reimagine: patched %zu bytes (%zu already patched)\n",
          applied, skipped);
  result = 0;
done:
  free(text.p);
  return result;
}

/* --lzfse, -c and -x pick how a payload is stored; otherwise as it was. */
static int target_codec(const Options *o, int original) {
  return o->lzfse        ? CODEC_LZFSE
         : o->compress   ? CODEC_LZSS
         : o->decompress ? CODEC_NONE
                         : original;
}

static int read_trailer(const Options *o, int codec, Blob *out) {
  if (!o->trailer)
    return 0;
  if (codec != CODEC_LZSS)
    return fail("--trailer requires an LZSS payload");
  return read_blob(o->trailer, out);
}

static void edit_from_options(const Options *o, Im4Edit *e) {
  memset(e, 0, sizeof(*e));
  e->type = o->type;
  e->desc = o->desc;
  e->tz0s = o->tz0s;
  e->payp = o->payp;
  e->im4m = o->im4m;
  e->kbag[0] = o->kbag[0];
  e->kbag[1] = o->kbag[1];
  e->kbag_count = o->kbag_count;
  e->generator = o->generator;
  e->encrypt = o->encrypt;
  e->update_digest = o->update_digest;
  e->recode = o->lzfse || o->compress || o->decompress;
  e->ivkey = o->ivkey;
  e->key_n = o->key_n;
}

static int png_to_ibootim(const Options *o, Blob *file) {
  Buf image = {0};
  long x = 0, y = 0;
  char *end;
  if (!png_is(file->p, file->n))
    return 0;
  if (o->offset) {
    x = strtol(o->offset, &end, 0);
    y = *end == ',' ? strtol(end + 1, &end, 0) : 0;
    if (end == o->offset || *end || x < -32768 || x > 32767 || y < -32768 ||
        y > 32767)
      return fail("--offset takes x,y, each from -32768 to 32767");
  }
  if (ibootim_from_png(file, (int)x, (int)y, &image)) {
    buf_free(&image);
    return 1;
  }
  free(file->p);
  file->p = image.p;
  file->n = image.n;
  return 0;
}

static int create_img3(Options *o, const Blob *payload) {
  Img3Params p;
  Blob cert = {0}, trailer = {0}, plain = {0}, packed_view;
  Buf out = {0}, packed = {0};
  unsigned char wrapped[48];
  int result = 1, stored, codec;
  memset(&p, 0, sizeof(p));
  if (!o->type || strlen(o->type) != 4)
    return fail("--create img3 requires --type with four characters");
  p.type = fourcc(o->type);
  p.version = o->vers;
  for (size_t i = 0; i < o->tag_count; i++)
    if (img3_add_tag(&p, o->tags[i]))
      return 1;
  if (o->cert) {
    if (read_blob(o->cert, &cert))
      return 1;
    p.cert = &cert;
  }
  if (o->key_n) {
    p.iv = o->ivkey;
    p.key = o->ivkey + 16;
    p.key_n = o->key_n;
    if (o->kbag_count) {
      size_t want = (16 + o->key_n + 15) & ~(size_t)15;
      if (unhex(o->kbag[0], wrapped, &p.kbag_n, 48) || p.kbag_n != want) {
        failf("an IMG3 --kbag is the %zu-byte wrapped IV and key", want);
        goto done;
      }
    } else if (o->img3.gid.size &&
               img3_wrap_kbag(&o->img3.gid, p.iv, p.key, p.key_n, wrapped,
                              &p.kbag_n))
      goto done;
    if (p.kbag_n)
      p.kbag = wrapped;
    p.dev_kbag = o->dev_kbag;
  }
  stored = codec_detect(payload->p, payload->n);
  codec = target_codec(o, stored);
  if (codec == CODEC_LZFSE && stored != CODEC_LZFSE) {
    fail("an IMG3 payload cannot be LZFSE compressed");
    goto done;
  }
  if (read_trailer(o, codec, &trailer))
    goto done;
  const Blob *extra = o->trailer ? &trailer : NULL;
  if (extra && stored == CODEC_LZSS) {
    if (codec_replace_trailer(payload->p, payload->n, extra, &packed))
      goto done;
  } else {
    if (codec != stored && stored != CODEC_NONE) {
      if (codec_decode(payload->p, payload->n, 0, &plain, NULL))
        goto done;
      payload = &plain;
    }
    if (codec != stored && codec != CODEC_NONE &&
        codec_encode(codec, payload->p, payload->n, extra, NULL, &packed))
      goto done;
  }
  if (packed.n) {
    packed_view = (Blob){packed.p, packed.n};
    payload = &packed_view;
  }
  if (!img3_create(&p, payload, &out))
    result = write_blob(o->output, out.p, out.n);
done:
  buf_free(&out);
  buf_free(&packed);
  free(plain.p);
  free(cert.p);
  free(trailer.p);
  return result;
}

/* The wrapped bag takes its slot; a --kbag, or else the same bag, the other. */
static int gid_im4p_kbags(Options *o) {
  static char hex[2 * 48 + 1];
  unsigned char wrapped[48];
  size_t n;
  if (o->gid_8930 || o->gid_pseudo)
    return fail("--8930-gid and --pseudo-gid only wrap IMG3 kbags");
  if (!o->key_n)
    return fail("a GID option wraps the -iv and -k of a created image");
  if (o->key_n != 32)
    return fail("an IM4P kbag wraps a 32-byte key");
  if (o->kbag_count > 1)
    return fail("a GID option and two --kbag leave no kbag to wrap");
  if (img3_wrap_kbag(&o->img3.gid, o->ivkey, o->ivkey + 16, o->key_n, wrapped,
                     &n))
    return 1;
  hex_string(wrapped, n, hex);
  const char *other = o->kbag_count ? o->kbag[0] : hex;
  o->kbag[o->dev_kbag] = hex;
  o->kbag[!o->dev_kbag] = other;
  o->kbag_count = 2;
  return 0;
}

static int create_im4p(Options *o, const Blob *payload, Buf *out,
                       int force_img4) {
  Img4 blank;
  Im4Edit e;
  Blob trailer = {0};
  if (o->img3.gid.size && gid_im4p_kbags(o))
    return 1;
  img4_blank(&blank);
  edit_from_options(o, &e);
  e.plain = payload;
  e.force_img4 = force_img4;
  e.encrypt = o->key_n != 0;
  if (!o->type)
    return fail("--create im4p requires --type");
  if (o->key_n && !o->kbag_count)
    return fail("encrypting an IM4P needs --kbag");
  e.codec = target_codec(o, CODEC_NONE);
  int stored = codec_detect(payload->p, payload->n);
  if (read_trailer(o, stored != CODEC_NONE && !e.recode ? stored : e.codec, &trailer))
    return 1;
  if (o->trailer)
    e.trailer = &trailer;
  int result = img4_rebuild(&blank, &e, out);
  free(trailer.p);
  return result;
}

/* --create img4 from an IM4P; a --trailer has to see into its payload. */
static int create_img4_from_im4p(Options *o, const Img4 *im4p, Buf *out) {
  Im4Edit e;
  Input src;
  Blob trailer = {0};
  int result = 1;
  edit_from_options(o, &e);
  e.force_img4 = 1;
  if (!o->trailer)
    return img4_rebuild(im4p, &e, out);
  memset(&src, 0, sizeof(src));
  src.kind = 4;
  src.img4 = *im4p;
  if (!load_decrypted(o, &src) &&
      !read_trailer(o, target_codec(o, src.codec), &trailer)) {
    e.plain = &src.decrypted;
    e.trailer = &trailer;
    e.codec = target_codec(o, src.codec);
    result = img4_rebuild(im4p, &e, out);
  }
  free(trailer.p);
  input_free(&src);
  return result;
}

static int do_create(Options *o) {
  Blob file = {0};
  Buf out = {0};
  int result = 1;
  if (!o->output)
    return fail("--create requires an output file");
  if (read_blob(o->source, &file))
    return 1;
  if (!strcmp(o->create, "devicetree")) {
    DtNode *root = dt_from_json(file.p, file.n);
    if (root && !dt_serialize(root, &out))
      result = write_blob(o->output, out.p, out.n);
    dt_free(root);
  } else if (!strcmp(o->create, "ibootim")) {
    if (!png_is(file.p, file.n))
      fail("--create ibootim requires a PNG input");
    else if (!png_to_ibootim(o, &file))
      result = write_blob(o->output, file.p, file.n);
  } else if (!strcmp(o->create, "img3")) {
    if (!png_to_ibootim(o, &file))
      result = create_img3(o, &file);
  } else if (!strcmp(o->create, "im4p")) {
    if (!png_to_ibootim(o, &file) && !create_im4p(o, &file, &out, 0))
      result = write_blob(o->output, out.p, out.n);
  } else if (!strcmp(o->create, "img4")) {
    Img4 parsed;
    if (img4_magic(file.p, file.n)) {
      if (img4_parse(file.p, file.n, &parsed) || !parsed.has_im4p)
        fail("--create img4 needs an IM4P or a raw payload with --type");
      else if (!create_img4_from_im4p(o, &parsed, &out))
        result = write_blob(o->output, out.p, out.n);
    } else if (!png_to_ibootim(o, &file) && !create_im4p(o, &file, &out, 1))
      result = write_blob(o->output, out.p, out.n);
  } else
    fail("--create takes img3, im4p, img4, ibootim or devicetree");
  buf_free(&out);
  free(file.p);
  return result;
}

static int store_payload(Options *o, Input *in, const Blob *plain,
                         const char *path) {
  Buf out = {0};
  Blob trailer_file = {0};
  int result = 1, codec = target_codec(o, in->codec);
  if (in->kind != 4 && o->encrypt)
    return fail("--encrypt applies to IM4P and IMG4 images");
  if (read_trailer(o, codec, &trailer_file))
    return 1;
  const Blob *trailer = o->trailer ? &trailer_file : &in->trailer;
  const unsigned char *header = in->codec == CODEC_LZSS ? in->decrypted.p : NULL;
  if (in->kind == 1) {
    Blob packed;
    if (!codec_encode(codec, plain->p, plain->n, trailer, header, &out)) {
      packed.p = out.p;
      packed.n = out.n;
      result = container_repack(&in->file, &in->image, &packed, path,
                                o->key_hex, o->iv_hex);
    }
  } else if (in->kind == 4) {
    Im4Edit e;
    edit_from_options(o, &e);
    e.plain = plain;
    e.trailer = trailer;
    e.lzss_header = header;
    e.codec = codec;
    e.recode = 1;
    if (!img4_rebuild(&in->img4, &e, &out))
      result = write_blob(path, out.p, out.n);
  } else if (!codec_encode(codec, plain->p, plain->n, trailer, header, &out))
    result = write_blob(path, out.p, out.n);
  buf_free(&out);
  free(trailer_file.p);
  return result;
}

static int do_devicetree(Options *o, Input *in) {
  Buf out = {0};
  int result = 1;
  if (o->patch)
    return fail("--patch and device tree edits are separate steps");
  if (load_payload(o, in))
    return 1;
  DtNode *root = dt_parse(in->payload.p, in->payload.n);
  if (!root)
    return fail("payload is not a device tree (is it decrypted?)");
  for (size_t i = 0; i < o->edit_count; i++) {
    const char *arg = o->edits[i].arg;
    int bad = o->edits[i].kind == DT_SET        ? dt_set(root, arg)
              : o->edits[i].kind == DT_DEL_PROP ? dt_del_prop(root, arg)
              : o->edits[i].kind == DT_ADD_NODE ? dt_add_node(root, arg)
                                                : dt_del_node(root, arg);
    if (bad)
      goto done;
  }
  if (o->dt_print) {
    DtNode *node = o->dt_node ? dt_find(root, o->dt_node) : root;
    if (!node) {
      failf("no device tree node '%s'", o->dt_node);
      goto done;
    }
    if (o->json)
      dt_print_json(node);
    else
      dt_print(node);
  }
  if (o->edit_count) {
    Blob plain;
    if (!o->output) {
      fail("device tree edits require an output file or --in-place");
      goto done;
    }
    if (dt_serialize(root, &out))
      goto done;
    plain.p = out.p;
    plain.n = out.n;
    result = store_payload(o, in, &plain, o->output);
  } else
    result = 0;
done:
  buf_free(&out);
  dt_free(root);
  return result;
}

/* --patch, --lzfse and --type on an IMG1/2/3 container or a bare file. */
static int do_edit(Options *o, Input *in) {
  if (!o->output)
    return fail("changing an image requires an output file or --in-place");
  if (o->type && (in->kind != 1 || in->image.format != 3))
    return fail("--type renames an IMG3, IM4P or IMG4");
  if (o->type) {
    if (strlen(o->type) != 4)
      return fail("--type must be exactly four characters");
    for (size_t i = 0; i <= in->image.count; i++) {
      unsigned char *at = i == in->image.count
                              ? in->file.p + 16
                              : in->file.p + in->image.fields[i][0] + 12;
      if (i < in->image.count &&
          (memcmp(at - 12, "EPYT", 4) || in->image.fields[i][2] < 4))
        continue;
      for (int j = 0; j < 4; j++)
        at[j] = (unsigned char)o->type[3 - j];
    }
  }
  if (!o->patch && !o->lzfse) {
    Img3Options keys = o->img3;
    keys.key_size = o->key_n;
    if (in->kind == 1)
      stored_img3_key(o, &in->file, &in->image, &keys);
    if (keys.key_size && !o->key_n) {
      memcpy(o->ivkey, keys.ivkey, sizeof(o->ivkey));
      o->key_n = keys.key_size;
    }
    if (in->kind == 1 && in->image.encrypted && (o->key_n || keys.gid.size))
      return load_decrypted(o, in) ||
             container_repack(&in->file, &in->image, &in->decrypted, o->output,
                              o->key_hex, o->iv_hex);
    return write_blob(o->output, in->file.p, in->file.n);
  }
  if (load_payload(o, in) || (o->patch && apply_patch(o, &in->payload)))
    return 1;
  return store_payload(o, in, &in->payload, o->output);
}

static int do_verify(Options *o, const Img4 *img, const Der *im4m,
                     int has_generator, uint64_t generator) {
  int bad = 0;
  if (img->has_im4p) {
    uint32_t owner = im4m_digest_owner(im4m, &img->im4p);
    unsigned char name[4];
    wr_be(name, owner);
    if (owner)
      printf("IM4P digest matches manifest entry '%.4s'\n", (const char *)name);
    else
      bad = fail("IM4P digest is NOT in the manifest");
  }
  bad |= im4m_verify(im4m);
  if (o->build_manifest)
    bad |= im4m_check_build(o->build_manifest, im4m);
  if (o->generator) {
    generator = strtoull(o->generator, NULL, 16);
    has_generator = 1;
  }
  if (has_generator)
    bad |= im4m_check_generator(im4m, generator);
  return bad;
}

static int do_query(const Img4 *img, const Der *im4m, const char *prop) {
  Der set, value;
  if (strlen(prop) != 4)
    return fail("--query takes a four-character property name");
  if ((!im4m_object(im4m, fourcc("MANP"), &set) &&
       !im4_prop_find(&set, fourcc(prop), &value)) ||
      (img->has_im4p && !im4m_object(im4m, fourcc(img->im4p.type), &set) &&
       !im4_prop_find(&set, fourcc(prop), &value))) {
    im4_print_value(&value);
    putchar('\n');
    return 0;
  }
  return failf("manifest has no property '%s'", prop);
}

static int do_save(Options *o, Input *in, const char *spec) {
  const Img4 *img = &in->img4;
  const char *equals = strchr(spec, '='), *path = equals ? equals + 1 : "";
  size_t length = equals ? (size_t)(equals - spec) : 0;
  Der payp;
  if (!*path)
    return fail("--save takes <part>=<file>");
  if (length == 4 && !strncmp(spec, "im4p", 4))
    return !img->has_im4p ? fail("no IM4P in image")
                          : write_blob(path, img->im4p.der.raw,
                                       img->im4p.der.raw_n);
  if (length == 4 && !strncmp(spec, "im4m", 4))
    return !img->has_im4m ? fail("no IM4M in image")
                          : write_blob(path, img->im4m.raw, img->im4m.raw_n);
  if (length == 4 && !strncmp(spec, "payp", 4))
    return !img->im4p.has_payp || der_child(&img->im4p.payp, 0, &payp)
               ? fail("image has no payload properties")
               : write_blob(path, payp.raw, payp.raw_n);
  if (length == 7 && !strncmp(spec, "trailer", 7)) {
    if (load_payload(o, in))
      return 1;
    return !in->trailer.n ? fail("payload has nothing after its LZSS stream")
                          : write_blob(path, in->trailer.p, in->trailer.n);
  }
  return fail("--save takes im4p, im4m, payp or trailer");
}

static int do_img4(Options *o, Input *in) {
  Img4 *img = &in->img4;
  Blob manifest_file = {0}, trailer_file = {0};
  char *named = NULL;
  Der im4m = img->im4m;
  Buf out = {0};
  uint64_t generator = o->shsh_generator;
  int has_im4m = img->has_im4m, has_generator = o->has_shsh_generator;
  int did = 0, result = 1;

  if (o->im4m && !img->has_im4p) {
    fail("--im4m needs an IM4P or IMG4 input");
    goto done;
  }
  /* A manifest named on the command line is what the checks look at. */
  if (o->im4m && (o->verify || o->query || o->build_manifest ||
                  o->verify_chain)) {
    if (im4m_load(o->im4m, &manifest_file, &im4m, &generator, &has_generator))
      goto done;
    has_im4m = 1;
  }

  if (o->list) {
    img4_print(img, o->all);
    did = 1;
  }
  if (o->dump) {
    img4_dump(img);
    did = 1;
  }
  if (o->kbags) {
    if (img4_print_kbags(img))
      goto done;
    did = 1;
  }
  if (o->inspect) {
    img4_inspect(img);
    did = 1;
  }
  for (size_t i = 0; i < o->save_count; i++) {
    if (do_save(o, in, o->saves[i]))
      goto done;
    did = 1;
  }
  if (o->print_nonce) {
    const unsigned char *bncn;
    size_t n;
    if (!img->has_im4r || im4r_nonce(&img->im4r, &bncn, &n) || n != 8) {
      fail("image has no boot nonce");
      goto done;
    }
    printf("generator 0x");
    for (int i = 7; i >= 0; i--)
      printf("%02x", bncn[i]);
    printf(" (stored as ");
    print_hex(bncn, 8);
    puts(")");
    did = 1;
  }
  if (o->query) {
    if (!has_im4m ? fail("--query needs a manifest")
                  : do_query(img, &im4m, o->query))
      goto done;
    did = 1;
  }
  if (o->verify) {
    if (!has_im4m ? fail("--verify needs a manifest")
                  : do_verify(o, img, &im4m, has_generator, generator))
      goto done;
    did = 1;
  } else if (o->build_manifest) {
    if (!has_im4m ? fail("--build-manifest needs a manifest")
                  : im4m_check_build(o->build_manifest, &im4m))
      goto done;
    did = 1;
  }
  if (o->verify_chain) {
    Img4 checked = *img;
    checked.im4m = im4m;
    checked.has_im4m = has_im4m;
    if (img4_trust(&checked, o->verify_chain))
      goto done;
    did = 1;
  }
  if (o->shsh) {
    char text[32], *generator_text = NULL;
    const unsigned char *bncn;
    size_t n;
    if (!o->output || !img->has_im4m) {
      fail("--shsh requires an IM4M or IMG4 input and an output file");
      goto done;
    }
    if (img->has_im4r && !im4r_nonce(&img->im4r, &bncn, &n) && n == 8) {
      snprintf(text, sizeof(text), "0x%02x%02x%02x%02x%02x%02x%02x%02x",
               bncn[7], bncn[6], bncn[5], bncn[4], bncn[3], bncn[2], bncn[1],
               bncn[0]);
      generator_text = text;
    }
    result = shsh_write(o->output, img->im4m.raw, img->im4m.raw_n,
                        generator_text);
    goto done;
  }

  /* From here on the Image3 grammar: -r writes the payload, otherwise the
     container; a key, -x, -c and the edits apply to either. */
  if (o->compress && o->decompress) {
    fail("-c and -x cannot be combined");
    goto done;
  }
  int transform = o->decompress || o->compress || o->lzfse || o->patch ||
                  o->trailer;
  int meta = o->type || o->desc || o->tz0s || o->im4m || o->payp ||
             o->kbag_count || o->generator ||
             o->update_digest || o->encrypt;
  int codec = CODEC_NONE;
  if (!o->output && (o->key_hex || o->raw || o->decompress || o->compress)) {
    named = malloc(strlen(o->source) + sizeof(".dec.raw.macho.lzss"));
    if (!named) {
      fail("out of memory");
      goto done;
    }
    /* The names the IMG3 paths generate. */
    if (o->raw)
      sprintf(named, "%s.%s", o->source,
              o->compress ? "lzss" : o->decompress ? "macho" : "raw");
    else
      sprintf(named, "%s%s%s%s", o->source, o->key_hex ? ".dec" : "",
              o->decompress ? ".macho" : "", o->compress ? ".lzss" : "");
    o->output = named;
  }
  if (!o->output) {
    if ((transform || meta) && !did) {
      fail("changing an image requires an output file or --in-place");
      goto done;
    }
    if (!did)
      img4_print(img, o->all);
    result = 0;
    goto done;
  }
  if (!img->has_im4p) {
    fail("this needs an IM4P or IMG4 input");
    goto done;
  }
  /* A plain copy or a metadata edit leaves a payload it cannot decrypt. */
  int touch = transform || o->key_hex || o->raw || !meta || o->encrypt;
  if (img->im4p.keybag && !o->key_n &&
      !keys_for_im4p(o->keys_db, &img->im4p, o->ivkey, &o->key_n)) {
    note_stored_key();
    touch = 1;
  }
  if (touch && img->im4p.keybag && !o->key_n && !transform && !o->raw)
    touch = 0;
  const Blob *work = NULL;
  if (touch && transform) {
    if (load_payload(o, in) || (o->patch && apply_patch(o, &in->payload)))
      goto done;
    codec = target_codec(o, in->codec);
    if (read_trailer(o, codec, &trailer_file))
      goto done;
    if (o->trailer) {
      free(in->trailer.p);
      in->trailer = trailer_file;
      trailer_file.p = NULL;
    }
    work = &in->payload;
  } else if (touch) {
    if (load_decrypted(o, in))
      goto done;
    work = &in->decrypted;
  }
  if (o->raw) {
    if (!transform)
      result = write_blob(o->output, work->p, work->n);
    else if (!codec_encode(codec, work->p, work->n, &in->trailer,
                           in->codec == CODEC_LZSS ? in->decrypted.p : NULL,
                           &out))
      result = write_blob(o->output, out.p, out.n);
    goto done;
  }
  Im4Edit e;
  edit_from_options(o, &e);
  e.plain = work;
  e.trailer = transform ? &in->trailer : NULL;
  e.lzss_header = in->codec == CODEC_LZSS ? in->decrypted.p : NULL;
  e.codec = codec;
  e.recode = transform;
  if (!img4_rebuild(img, &e, &out))
    result = write_blob(o->output, out.p, out.n);
done:
  free(named);
  free(manifest_file.p);
  free(trailer_file.p);
  buf_free(&out);
  return result;
}

/* PAYLOAD OUTPUT -t TEMPLATE, for an IM4P or IMG4 template. */
static int do_template(Options *o) {
  Input tmpl;
  Blob payload = {0}, trailer_file = {0};
  Buf out = {0};
  int result = 1;
  if (load_file(o->template, &tmpl))
    return 1;
  if (!o->output)
    fail("-t/--template requires PAYLOAD OUTPUT and a template");
  else if (!tmpl.img4.has_im4p)
    fail("template has no IM4P");
  else {
    const Im4p *im4p = &tmpl.img4.im4p;
    if ((o->img3.gid.size || o->key_n) && !o->encrypt) {
      fail("a key given with a template needs --encrypt");
      goto done;
    }
    if (o->img3.gid.size) {
      if (!im4p->keybag) {
        fail("GID repacking needs an encrypted template");
        goto done;
      }
      if (im4p_gid_key(o, &tmpl.img4))
        goto done;
    }
    if (read_blob(o->source, &payload))
      goto done;
    /* Without a key, an encrypted template's codec and trailer are unknown. */
    int readable = !im4p->keybag || o->key_n;
    if (!readable &&
        (readable = !keys_for_im4p(o->keys_db, im4p, o->ivkey, &o->key_n)))
      note_stored_key();
    if (readable && load_payload(o, &tmpl))
      goto done;
    int original = im4p->has_compression ? CODEC_LZFSE
                   : readable            ? tmpl.codec
                                         : CODEC_NONE;
    int codec = target_codec(o, original);
    if (read_trailer(o, codec, &trailer_file))
      goto done;
    Im4Edit e;
    edit_from_options(o, &e);
    e.plain = &payload;
    e.lzss_header = original == CODEC_LZSS ? tmpl.decrypted.p : NULL;
    if (o->trailer)
      e.trailer = &trailer_file;
    else if (original == CODEC_LZSS && tmpl.trailer.n)
      e.trailer = &tmpl.trailer;
    e.codec = codec;
    if (!img4_rebuild(&tmpl.img4, &e, &out))
      result = write_blob(o->output, out.p, out.n);
  }
done:
  buf_free(&out);
  free(trailer_file.p);
  free(payload.p);
  input_free(&tmpl);
  return result;
}

int cli_main(int argc, char **argv) {
  static Options options;
  Options *o = &options;
  Input in;
  int result, first = 2;
  if (argc < 2) {
    cli_usage(argv[0]);
    return -1;
  }
  o->argc = argc;
  o->program = argv[0];
  /* Only --keys-sync works without an input file. */
  if (argv[1][0] == '-')
    first = 1;
  else {
    o->source = argv[1];
    if (argc > 2 && argv[2][0] != '-') {
      o->output = argv[2];
      first = 3;
    }
  }
  for (int i = 1; i < argc; i++)
    if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
      cli_usage(argv[0]);
      return 0;
    }
  if (parse_options(argc, argv, first, o) || common_keys(o))
    return 1;
  if (o->json)
    o->dt_print = 1;
  if (o->lzfse && (o->compress || o->decompress))
    return fail("--lzfse cannot be combined with -c or -x");
  if (o->in_place) {
    if (o->output)
      return fail("--in-place takes no output file");
    o->output = o->source;
  }
  if (o->keys_sync + o->keys_import + o->keys_list + o->nor > 1)
    return fail("--keys-sync, --keys-import, --keys-list and --nor are "
                "separate operations");
  if (o->keys_sync)
    return o->output ? fail("--keys-sync takes no output file")
                     : keys_sync(o->keys_db, o->source);
  if (!o->source)
    return failf("%s is not an input file", argv[1]);
  if (o->keys_import)
    return keys_import(o->keys_db, o->source);
  if (o->keys_list)
    return keys_list(o->keys_db, o->source, o->missing);
  if (o->nor) {
    char *end = NULL;
    unsigned long index = o->index ? strtoul(o->index, &end, 10) : 0;
    if (o->index && (!index || *end))
      return fail("--index takes a number from the --nor listing");
    return nor_extract(o->source, o->output, o->type, index);
  }
  if (o->index || o->missing)
    return fail("--index applies to --nor, --missing to --keys-list");
  if (o->modern && o->legacy)
    return fail("IMG1/2/3-only options cannot be combined with these");
  if (o->print_ivkey && (o->modern || o->template))
    return fail(print_ivkey_use);
  if (o->legacy)
    return run_legacy(o);
  if (o->create)
    return parse_key(o) || do_create(o);

  int devicetree = o->dt_print || o->edit_count;
  if (o->template) {
    Blob head = {0};
    if (read_blob(o->template, &head))
      return 1;
    int img4_template = img4_magic(head.p, head.n) != 0;
    free(head.p);
    if (img4_template)
      return parse_key(o) || do_template(o);
    return o->modern ? fail("these options need an IM4P or IMG4 template")
                     : run_legacy(o);
  }
  /* Without new options a bad container is the IMG1/2/3 path's to report. */
  fail_mute(!o->modern);
  result = load_file(o->source, &in);
  fail_mute(0);
  if (result) {
    input_free(&in);
    return o->modern ? 1 : run_legacy(o);
  }
  if (in.kind == 4 && o->img3.gid.size &&
      (parse_key(o) || im4p_gid_key(o, &in.img4))) {
    input_free(&in);
    return 1;
  }
  if (o->print_ivkey && in.kind != 1) {
    if (in.kind != 4 || !o->img3.gid.size || o->output || o->raw ||
        o->compress || o->decompress || o->list || o->kbags || o->dump ||
        o->inspect)
      result = fail(print_ivkey_use);
    else {
      print_hex(o->ivkey, 16 + o->key_n);
      putchar('\n');
    }
    input_free(&in);
    return result;
  }
  if (o->shsh && in.kind == 0 && rawdump_is(in.file.p, in.file.n)) {
    result = !o->output ? fail("--shsh requires an output file")
                        : rawdump_to_shsh(&in.file, o->build_manifest, o->output);
    input_free(&in);
    return result;
  }
  if (o->png) {
    result = !o->output ? fail("--png requires an output file")
             : parse_key(o) || load_payload(o, &in)
                 ? 1
             : !ibootim_is(in.payload.p, in.payload.n)
                 ? fail("payload is not an iBootIm image")
                 : ibootim_to_png(&in.payload, o->output);
    input_free(&in);
    return result;
  }
  int edit = o->patch || o->lzfse || (o->type && !o->create);
  if (in.kind == 1 && !devicetree && !edit) {
    int wants_payload = o->raw || o->decompress ||
                        (o->output && !o->list && !o->kbags && !o->dump);
    if (o->modern) {
      input_free(&in);
      return fail("these options do not apply to IMG1, IMG2 or IMG3 inputs");
    }
    if (wants_payload && !o->inspect && !o->key_hex && !o->iv_hex)
      stored_img3_key(o, &in.file, &in.image, &o->img3);
    input_free(&in);
    return run_legacy(o);
  }
  if (parse_key(o)) {
    input_free(&in);
    return 1;
  }
  if (o->art)
    result = art_print(in.file.p, in.file.n);
  else if (devicetree)
    result = do_devicetree(o, &in);
  else if (in.kind == 4)
    result = do_img4(o, &in);
  else if (in.kind == 1)
    result = do_edit(o, &in);
  else if (plist_is(in.file.p, in.file.n)) {
    /* An SHSH file stands in for the IM4M it carries. */
    Blob ticket = {0};
    Der im4m;
    result = im4m_load(o->source, &ticket, &im4m, &o->shsh_generator,
                       &o->has_shsh_generator);
    if (result)
      free(ticket.p);
    else {
      free(in.file.p);
      in.file = ticket;
      in.kind = 4;
      result = img4_parse(in.file.p, in.file.n, &in.img4) || do_img4(o, &in);
    }
  } else if (ibootim_is(in.file.p, in.file.n) || png_is(in.file.p, in.file.n)) {
    result = fail(png_is(in.file.p, in.file.n)
                      ? "this is a PNG; --create ibootim, img3 or im4p converts it"
                      : "this is an iBootIm image; --png converts it");
  } else if (edit) {
    result = do_edit(o, &in);
  } else if (o->decompress &&
             codec_detect(in.file.p, in.file.n) == CODEC_LZFSE) {
    if (!o->output)
      result = fail("decompressing requires an output file");
    else
      result = load_payload(o, &in) ||
               write_blob(o->output, in.payload.p, in.payload.n);
  } else if (o->modern)
    result = fail("these options do not apply to this input");
  else {
    input_free(&in);
    return run_legacy(o);
  }
  input_free(&in);
  return result;
}
