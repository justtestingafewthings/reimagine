/* Image3 creation, in the unsigned layout of winocm's image3maker, and the
   tag-level operations of danzatt's original reimagine. */
#include "img3.h"
#include "aes.h"
#include "helper.h"
#include "codec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static size_t round_up(size_t n, size_t m) { return (n + m - 1) / m * m; }

static void tag_header(Buf *out, const char *name, size_t size, size_t data) {
  unsigned char t[12];
  for (int i = 0; i < 4; i++)
    t[i] = (unsigned char)name[3 - i];
  wr(t + 4, (uint32_t)size);
  wr(t + 8, (uint32_t)data);
  buf_put(out, t, 12);
}

/* DATA and VERS end on a 16-byte file boundary. */
static void tag_aligned(Buf *out, const char *name, const void *data,
                        size_t n) {
  size_t size = round_up(out->n + round_up(n + 12, 2), 16) - out->n;
  tag_header(out, name, size, n);
  buf_put(out, data, n);
  buf_zero(out, size - 12 - n);
}

static void tag_value(Buf *out, const char *name, uint64_t value, size_t n) {
  unsigned char t[8];
  wr(t, (uint32_t)value);
  wr(t + 4, (uint32_t)(value >> 32));
  tag_header(out, name, 28, n);
  buf_put(out, t, n);
  buf_zero(out, 16 - n);
}

int img3_wrap_kbag(const Gid *gid, const unsigned char iv[16],
                   const unsigned char *key, size_t key_n,
                   unsigned char out[48], size_t *out_n) {
  static const unsigned char zero_iv[16] = {0};
  if (gid->pseudo && key_n != 16)
    return fail("the pseudo-GID only wraps AES-128 keys");
  memset(out, 0, 48);
  memcpy(out, iv, 16);
  memcpy(out + 16, key, key_n);
  *out_n = (16 + key_n + 15) & ~(size_t)15;
  aes_cbc_encrypt(gid->key, (int)gid->size * 8, zero_iv, out, *out_n);
  return 0;
}

int img3_add_tag(Img3Params *params, const char *spec) {
  static const struct {
    const char *tag, *word;
    uint64_t value;
  } words[] = {{"SEPO", "s5l8920x", 4},     {"SEPO", "s5l8922x", 2},
               {"SEPO", "s5l8930x", 2},     {"SEPO", "s5l8940x", 17},
               {"SEPO", "s5l8942x", 16},    {"SEPO", "s5l8945x", 16},
               {"SEPO", "s5l8947x", 16},    {"SEPO", "s5l8950x", 16},
               {"SEPO", "s5l8955x", 16},    {"SEPO", "s5l8747x", 16},
               {"SDOM", "manufacturer", 0}, {"SDOM", "darwin", 1},
               {"PROD", "development", 0},  {"PROD", "production", 1}};
  char *end;
  if (strlen(spec) < 6 || spec[4] != '=')
    return fail("--tag takes NAME=value with a four-character name");
  if (params->tag_count == sizeof(params->tags) / sizeof(*params->tags))
    return fail("too many --tag options");
  memcpy(params->tags[params->tag_count].name, spec, 4);
  for (size_t i = 0; i < sizeof(words) / sizeof(*words); i++)
    if (!strncmp(spec, words[i].tag, 4) && !strcasecmp(spec + 5, words[i].word)) {
      params->tags[params->tag_count++].value = words[i].value;
      return 0;
    }
  uint64_t value = strtoull(spec + 5, &end, 16);
  if (*end || (value >> 32 && strncmp(spec, "ECID", 4)))
    return failf("--tag %.4s takes a hex number of at most 32 bits", spec);
  params->tags[params->tag_count++].value = value;
  return 0;
}

int img3_create(const Img3Params *params, const Blob *payload, Buf *out) {
  unsigned char type[4];
  Blob data = {0};
  size_t n = payload->n;
  if (n > UINT32_MAX - 0x1000)
    return fail("IMG3 payload too large");
  if (params->key && !params->kbag)
    return fail("encrypting an IMG3 needs a GID option or --kbag");

  buf_put(out, "3gmI", 4);
  buf_zero(out, 12);
  wr(type, params->type);
  buf_put(out, type, 4);

  tag_header(out, "TYPE", 32, 4);
  buf_put(out, type, 4);
  buf_zero(out, 16);

  if (params->key) {
    size_t padded = (n + 15) & ~(size_t)15;
    data.p = calloc(1, padded ? padded : 1);
    if (!data.p)
      return fail("out of memory");
    memcpy(data.p, payload->p, n);
    aes_cbc_encrypt(params->key, (int)params->key_n * 8, params->iv, data.p,
                    padded);
    /* Ciphertext padding lives in the tag padding, past dataSize. */
    size_t size = round_up(out->n + round_up(n + 12, 2), 16) - out->n;
    if (size < 12 + padded)
      size = 12 + padded;
    tag_header(out, "DATA", size, n);
    buf_put(out, data.p, padded);
    buf_zero(out, size - 12 - padded);
    free(data.p);
  } else
    tag_aligned(out, "DATA", payload->p, n);

  if (params->version) {
    Buf vers = {0};
    size_t length = strlen(params->version);
    buf_le32(&vers, (uint32_t)length);
    buf_put(&vers, params->version, length);
    tag_aligned(out, "VERS", vers.p, vers.n);
    if (vers.err)
      out->err = 1;
    buf_free(&vers);
  }
  /* image3maker's order first, then anything else as given. */
  static const char *const order[] = {"SEPO", "CEPO", "SDOM", "PROD",
                                      "CHIP", "BORD", "ECID", NULL};
  for (size_t pass = 0; pass < 8; pass++)
    for (size_t i = 0; i < params->tag_count; i++) {
      const char *name = params->tags[i].name;
      size_t known = 0;
      while (order[known] && strcmp(name, order[known]))
        known++;
      if (known == pass)
        tag_value(out, name, params->tags[i].value, strcmp(name, "ECID") ? 4 : 8);
    }
  if (params->key) {
    unsigned char bag[56] = {0};
    wr(bag, params->dev_kbag ? 2 : 1);
    wr(bag + 4, (uint32_t)params->key_n * 8);
    memcpy(bag + 8, params->kbag, params->kbag_n);
    tag_header(out, "KBAG", 12 + sizeof(bag), sizeof(bag));
    buf_put(out, bag, sizeof(bag));
  }
  if (params->cert) {
    size_t padded = (params->cert->n + 3) & ~(size_t)3;
    tag_header(out, "CERT", 12 + padded, params->cert->n);
    buf_put(out, params->cert->p, params->cert->n);
    buf_zero(out, padded - params->cert->n);
  }
  if (out->err || out->n > UINT32_MAX)
    return fail("cannot build IMG3");
  wr(out->p + 4, (uint32_t)out->n);
  wr(out->p + 8, (uint32_t)(out->n - 20));
  return 0;
}

static void print_reversed(const unsigned char *p) {
  for (int i = 3; i >= 0; i--)
    putchar(p[i] >= 0x20 && p[i] < 0x7f ? p[i] : '.');
}

/* Decoded tag values, as imagine printed them. */
static void list_values(const Blob *file, const Image *image) {
  for (size_t i = 0; i < image->count; i++) {
    const unsigned char *tag = file->p + image->fields[i][0];
    const unsigned char *data = tag + 12;
    size_t n = image->fields[i][2];
    if (!memcmp(tag, "EPYT", 4) && n >= 4) {
      printf("Type: ");
      print_reversed(data);
      putchar('\n');
    } else if (!memcmp(tag, "SREV", 4) && n >= 4) {
      size_t length = rd(data);
      if (length > n - 4)
        length = n - 4;
      printf("Version: %.*s\n", (int)length, (const char *)data + 4);
    } else if (!memcmp(tag, "OPES", 4) && n >= 4)
      printf("Security epoch: 0x%x\n", rd(data));
    else if (!memcmp(tag, "OPEC", 4) && n >= 4)
      printf("Chip epoch: 0x%x\n", rd(data));
    else if (!memcmp(tag, "MODS", 4) && n >= 4)
      printf("Security domain: 0x%x\n", rd(data));
    else if (!memcmp(tag, "DORP", 4) && n >= 4)
      printf("Production: 0x%x\n", rd(data));
    else if (!memcmp(tag, "PIHC", 4) && n >= 4)
      printf("Chip: 0x%x\n", rd(data));
    else if (!memcmp(tag, "DROB", 4) && n >= 4)
      printf("Board: 0x%x\n", rd(data));
    else if (!memcmp(tag, "DICE", 4) && n >= 8)
      printf("ECID: 0x%08x%08x\n", rd(data + 4), rd(data));
  }
}

static void print_magic(const unsigned char *p) {
  printf("'%c%c%c%c'", p[3], p[2], p[1], p[0]);
}

/* 1 when a decrypted payload looks like what its image type should hold. */
static int verify_data(const unsigned char *type, const unsigned char *p,
                       size_t n) {
  if (!memcmp(type, "ssbi", 4) || !memcmp(type, "cebi", 4) ||
      !memcmp(type, "tobi", 4) || !memcmp(type, "blli", 4)) {
    int arm = n >= 4 && !memcmp(p, "\x0e\x00\x00\xea", 4);
    puts(arm ? "[i] This looks like ARM image."
            : "[W] This doesn't look like ARM image.");
    return arm;
  }
  if (!memcmp(type, "lnrk", 4)) {
    if (n >= 4 && !memcmp(p, "\xfe\xed\xfa\xce", 4))
      puts("[i] This is endian swapped MachO file.");
    else if (n >= 4 && !memcmp(p, "\xce\xfa\xed\xfe", 4))
      puts("[i] This is MachO file.");
    else if (n >= 4 && (!memcmp(p, "\xcf\xfa\xed\xfe", 4) ||
                        !memcmp(p, "\xca\xfe\xba\xbe", 4)))
      puts("[i] This is MachO file.");
    else if (n >= 8 && !memcmp(p, "complzss", 8))
      puts("[i] This is lzss compressed kernel.");
    else if (n >= 4 && !memcmp(p, "comp", 4))
      puts("[i] This is compressed kernel.");
    else {
      puts("[W] This doesn't look like kernel.");
      return 0;
    }
    return 1;
  }
  if (!memcmp(type, "ertd", 4)) {
    if (n >= 4 && rd(p) > 20) {
      puts("[W] Device tree has more than 20 properties.");
      return 0;
    }
    return 1;
  }
  if (n >= 8 && !memcmp(p, "iBootIm", 8)) {
    puts("[i] This is iBootIm image.");
    return 1;
  }
  printf("[W] Don't support verifying ");
  print_magic(type);
  puts(" files. You should check if the decryption went good manually.");
  return 1;
}

/* Decrypt one DATA tag. Early IMG3s encrypt only whole blocks and leave the
   rest, and the tag padding, as plaintext; later ones encrypt the padding. */
static int decrypt_data(const unsigned char *tag, size_t tag_size, size_t n,
                        const Img3Options *options, Blob *out) {
  size_t available = tag_size - 12;
  size_t padded = (n + 15) & ~(size_t)15, cipher = padded;
  if (n % 16) {
    if (padded > available)
      cipher = n & ~(size_t)15;
    else {
      size_t at = n;
      while (at < padded && !tag[12 + at])
        at++;
      if (at == padded)
        cipher = n & ~(size_t)15;
    }
  }
  if (!cipher || cipher > available) {
    fprintf(stderr, "[e] encrypted DATA has no complete AES block\n");
    return 1;
  }
  out->n = cipher > n ? cipher : n;
  out->p = malloc(out->n);
  if (!out->p)
    return fail("out of memory");
  memcpy(out->p, tag + 12, out->n);
  aes_cbc_decrypt(options->ivkey + 16, (int)options->key_size * 8,
                  options->ivkey, out->p, cipher);
  return 0;
}

/* Work out what replaces the content of a DATA tag; out stays empty when
   the tag is to be kept as it is. */
static int transform_data(const Blob *file, const Image *image, size_t index,
                          const TagOps *ops, const Img3Options *options,
                          Blob *out) {
  const unsigned char *tag = file->p + image->fields[index][0];
  const unsigned char *type = file->p + 16;
  size_t n = image->fields[index][2];
  int kernel = !memcmp(type, "lnrk", 4);
  if (options->key_size) {
    if (ops->stitch)
      puts("[i] Decrypting while file is set for stitching has no effect.");
    if (decrypt_data(tag, image->fields[index][1], n, options, out))
      return 1;
    if (!verify_data(type, out->p, n))
      puts("[W] You might have supplied wrong key/IV.");
    out->n = n;
  }
  if (ops->stitch) {
    Blob stitched = {0};
    FILE *probe = fopen(ops->stitch, "rb");
    if (!probe) {
      printf("[-] Cannot open %s.\n", ops->stitch);
      return -1;
    }
    fclose(probe);
    if (read_blob(ops->stitch, &stitched))
      return -1;
    free(out->p);
    *out = stitched;
  }
  if (ops->decompress && kernel) {
    const unsigned char *packed = out->p ? out->p : tag + 12;
    size_t packed_n = out->p ? out->n : n;
    Blob plain = {0};
    if (codec_detect(packed, packed_n) != CODEC_LZSS ||
        codec_decode(packed, packed_n, 0, &plain, NULL))
      puts("[-] Cannot decompress kernel.");
    else {
      printf("[i] decompressed kernelcache size %zu\n", plain.n);
      verify_data(type, plain.p, plain.n);
      free(out->p);
      *out = plain;
    }
  }
  if (ops->compress && kernel) {
    Buf packed = {0};
    if (codec_encode(CODEC_LZSS, out->p ? out->p : tag + 12,
                     out->p ? out->n : n, NULL, NULL, &packed)) {
      buf_free(&packed);
      puts("[-] Cannot compress kernel.");
    } else {
      free(out->p);
      out->p = packed.p;
      out->n = packed.n;
    }
  }
  return 0;
}

int img3_tag_tool(const char *source, const char *output, const TagOps *ops,
                  Img3Options *options) {
  Blob file = {0};
  Image image;
  Buf out = {0};
  char *named = NULL;
  size_t shsh = 0;
  int found_kbag = 0, bad_kbag = 0, found_shsh = 0, result = 1;
  FILE *probe = fopen(source, "rb");
  if (!probe) {
    puts("[-] Can't open file.");
    return -1;
  }
  fclose(probe);
  if (read_blob(source, &file))
    return -1;
  if (container_parse_lenient(&file, &image))
    goto done;
  if (options->gid.size && img3_unwrap_key(&file, &image, options))
    goto done;
  if (options->print_ivkey) {
    print_hex(options->ivkey, 16 + options->key_size);
    putchar('\n');
    result = 0;
    goto done;
  }
  if (!output && (options->key_size || ops->raw || ops->decompress ||
                  ops->compress)) {
    named = malloc(strlen(source) + sizeof(".dec.raw.macho.lzss"));
    if (!named) {
      fail("out of memory");
      goto done;
    }
    sprintf(named, "%s%s%s%s%s", source, options->key_size ? ".dec" : "",
            ops->raw ? ".raw" : "", ops->decompress ? ".macho" : "",
            ops->compress ? ".lzss" : "");
    output = named;
  }
  if (ops->dump || ops->list) {
    printf("Root magic: \t");
    print_magic(file.p);
    printf("\nRoot size: \t0x%x\nRoot data size: \t0x%x\n", rd(file.p + 4),
           rd(file.p + 8));
    printf("Root image type: \t");
    print_magic(file.p + 16);
    printf("\nRoot shsh offset: \t0x%x\n", rd(file.p + 12));
  }
  if (!ops->raw)
    buf_zero(&out, 20);

  for (size_t i = 0; i < image.count; i++) {
    const unsigned char *tag = file.p + image.fields[i][0];
    size_t size = image.fields[i][1], n = image.fields[i][2];
    int is_data = !memcmp(tag, "ATAD", 4), is_kbag = !memcmp(tag, "GABK", 4);
    Blob changed = {0};
    Img3Kbag bag;
    if (ops->kbags && is_kbag) {
      found_kbag = 1;
      if (!img3_kbag(&file, &image, i, &bag)) {
        print_hex(bag.data, bag.plain_n);
        putchar('\n');
      } else {
        bad_kbag = 1;
        fprintf(stderr, "[e] invalid kbag tag\n");
      }
    }
    if (is_data) {
      int status = transform_data(&file, &image, i, ops, options, &changed);
      if (status) {
        free(changed.p);
        result = status;
        goto done;
      }
    }
    if (ops->list || ops->dump) {
      print_magic(tag);
      printf(" (size: 0x%x\t dataSize: \t0x%x)%s\n", (unsigned)size, (unsigned)n,
             ops->dump ? ":" : "");
      if (ops->dump)
        hexdump((void *)(tag + 12), (unsigned)n);
    }
    int replaced = changed.p && changed.n;
    if (ops->raw) {
      if (is_data)
        buf_put(&out, replaced ? changed.p : tag + 12, replaced ? changed.n : n);
    } else if (replaced) {
      size_t padded = (changed.n + 3) & ~(size_t)3;
      unsigned char header[12];
      memcpy(header, tag, 4);
      wr(header + 4, (uint32_t)(padded + 12));
      wr(header + 8, (uint32_t)changed.n);
      buf_put(&out, header, 12);
      buf_put(&out, changed.p, changed.n);
      buf_zero(&out, padded - changed.n);
    } else if (!(is_kbag && options->key_size)) {
      /* SHSH is located relative to the first tag. */
      if (!memcmp(tag, "HSHS", 4)) {
        shsh = out.n - 20;
        found_shsh = 1;
      }
      buf_put(&out, tag, size);
    }
    free(changed.p);
  }
  if (ops->list && !ops->dump)
    list_values(&file, &image);
  if (ops->kbags && (!found_kbag || bad_kbag)) {
    if (!found_kbag)
      fprintf(stderr, "[e] no kbag tags in image\n");
    goto done;
  }
  if (out.err || out.n > UINT32_MAX) {
    fail("out of memory");
    goto done;
  }
  if (!ops->raw) {
    memcpy(out.p, "3gmI", 4);
    wr(out.p + 4, (uint32_t)out.n);
    wr(out.p + 8, (uint32_t)(out.n - 20));
    wr(out.p + 12, (uint32_t)(found_shsh ? shsh : out.n - 20));
    memcpy(out.p + 16, file.p + 16, 4);
  }
  if (output) {
    FILE *f = fopen(output, "wb");
    if (!f) {
      puts("[-] Can't open file for writing.");
      result = -1;
      goto done;
    }
    fwrite(out.p, out.n, 1, f);
    fclose(f);
  }
  result = 0;
done:
  free(named);
  free(file.p);
  buf_free(&out);
  return result;
}
