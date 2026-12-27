#include "img4edit.h"
#include "aes.h"
#include "codec.h"
#include "plist.h"
#include "verify.h"
#include <stdlib.h>
#include <string.h>

void img4_blank(Img4 *img) {
  memset(img, 0, sizeof(*img));
  img->has_im4p = 1;
  memcpy(img->im4p.type, "none", 4);
  img->im4p.desc = (const unsigned char *)"Unknown";
  img->im4p.desc_n = 7;
}

int im4m_load(const char *path, Blob *file, Der *im4m, uint64_t *generator,
              int *has_generator) {
  Img4 parsed;
  if (read_blob(path, file))
    return 1;
  if (plist_is(file->p, file->n)) {
    Plist *root = plist_parse(file->p, file->n);
    Plist *ticket = plist_get(root, "ApImg4Ticket");
    const char *text = plist_string(root, "generator");
    if (!ticket || ticket->type != PL_DATA) {
      plist_free(root);
      return fail("SHSH file has no ApImg4Ticket");
    }
    if (text && has_generator) {
      *generator = strtoull(text, NULL, 16);
      *has_generator = 1;
    }
    free(file->p);
    file->p = ticket->data;
    file->n = ticket->n;
    ticket->data = NULL;
    plist_free(root);
  }
  if (img4_parse(file->p, file->n, &parsed) || !parsed.has_im4m)
    return fail("no IM4M in the given manifest file");
  *im4m = parsed.im4m;
  return 0;
}

static int load_payp(const char *path, Blob *file, Der *payp) {
  Img4 parsed;
  Der item, magic;
  if (read_blob(path, file))
    return 1;
  if (img4_magic(file->p, file->n) && !img4_parse(file->p, file->n, &parsed) &&
      parsed.has_im4p && parsed.im4p.has_payp) {
    *payp = parsed.im4p.payp;
    return 0;
  }
  if (!der_parse(file->p, file->n, &item)) {
    if (der_is(&item, DER_CONTEXT, 0) && item.constructed) {
      *payp = item;
      return 0;
    }
    if (!der_child(&item, 0, &magic) && der_is_str(&magic, "PAYP")) {
      /* Re-wrap a bare PAYP as the [0] element an IM4P carries. */
      Buf wrapped = {0};
      der_put(&wrapped, DER_CONTEXT, 1, 0, item.raw, item.raw_n);
      if (wrapped.err)
        return fail("out of memory");
      free(file->p);
      file->p = wrapped.p;
      file->n = wrapped.n;
      return der_parse(file->p, file->n, payp);
    }
  }
  return fail("--payp file has no payload properties");
}

/* Overwrite the DGST of the manifest entry for type inside a copy of IM4M. */
static int update_digest(const Der *im4m, const char *type,
                         const unsigned char *im4p, size_t im4p_n, Blob *out,
                         Der *updated) {
  Der set, digest;
  unsigned char sum[48];
  if (im4m_object(im4m, fourcc(type), &set) ||
      im4_prop_find(&set, fourcc("DGST"), &digest))
    return failf("manifest has no digest for '%s'", type);
  if (digest_sized(im4p, im4p_n, digest.n, sum))
    return fail("manifest digest has an unsupported length");
  out->p = malloc(im4m->raw_n);
  if (!out->p)
    return fail("out of memory");
  memcpy(out->p, im4m->raw, im4m->raw_n);
  out->n = im4m->raw_n;
  memcpy(out->p + (digest.p - im4m->raw), sum, digest.n);
  return der_parse(out->p, out->n, updated);
}

/* Compress and encrypt a payload the way the target IM4P stores it. A payload
   that arrives compressed is kept as is, bar a new trailer, unless a codec
   was asked for; usize comes in as the stored image's, for when that holds. */
static int pack_payload(const Im4Edit *e, size_t key_n, Buf *data,
                        uint64_t *algorithm, uint64_t *usize) {
  const Blob *given = e->plain;
  int already = codec_detect(given->p, given->n), codec = e->codec;
  Blob plain = {0}, tail = {0};
  int result = 1;
  if (already != CODEC_NONE && !e->recode) {
    if (already == CODEC_LZSS && e->trailer) {
      if (codec_replace_trailer(given->p, given->n, e->trailer, data))
        goto done;
      *usize = rd_be(given->p + 12);
    } else {
      buf_put(data, given->p, given->n);
      if (already == CODEC_LZSS)
        *usize = rd_be(given->p + 12);
      else if (!*usize) {
        if (codec_decode(given->p, given->n, 0, &plain, NULL))
          goto done;
        *usize = plain.n;
      }
    }
    codec = already;
  } else if (already != CODEC_NONE) {
    if (codec_decode(given->p, given->n, 0, &plain, &tail))
      goto done;
    const Blob *trailer =
        codec == CODEC_LZSS
            ? (e->trailer ? e->trailer : (tail.n ? &tail : NULL))
            : NULL;
    if (codec_encode(codec, plain.p, plain.n, trailer,
                     already == CODEC_LZSS ? given->p : NULL, data))
      goto done;
    *usize = plain.n;
  } else {
    const Blob *trailer = codec == CODEC_LZSS ? e->trailer : NULL;
    if (codec_encode(codec, given->p, given->n, trailer, e->lzss_header,
                     data))
      goto done;
    *usize = given->n;
  }
  *algorithm = codec == CODEC_LZFSE;
  /* A partial last block stays plaintext, as decryption leaves it. */
  if (key_n)
    aes_cbc_encrypt(e->ivkey + 16, (int)key_n * 8, e->ivkey, data->p,
                    data->n & ~(size_t)15);
  result = data->err ? fail("out of memory") : 0;
done:
  free(plain.p);
  free(tail.p);
  return result;
}

static int parse_bag(const char *hex, unsigned char bag[48]) {
  size_t n;
  return unhex(hex, bag, &n, 48) || n != 48
             ? fail("an IM4P --kbag is 48 bytes of hex")
             : 0;
}

int img4_rebuild(const Img4 *img, const Im4Edit *e, Buf *out) {
  const Im4p *old = &img->im4p;
  Blob manifest_file = {0}, payp_file = {0}, digest_file = {0};
  Buf data = {0}, keybag = {0}, restore = {0}, im4p = {0}, desc = {0};
  Der im4m = img->im4m, im4r = img->im4r, payp = old->payp;
  int has_im4m = img->has_im4m, has_im4r = img->has_im4r;
  int has_payp = old->has_payp;
  uint64_t algorithm = old->has_compression ? old->algorithm : 0;
  const unsigned char *bytes = old->data, *bag = old->keybag;
  size_t bytes_n = old->data_n, bag_n = old->keybag_n;
  uint64_t usize = old->usize;
  unsigned char bag1[48], bag2[48];
  const char *type = e->type ? e->type : old->type;
  int result = 1;

  if (strlen(type) != 4) {
    fail("--type must be exactly four characters");
    goto done;
  }
  if (e->kbag_count) {
    if (parse_bag(e->kbag[0], bag1) ||
        parse_bag(e->kbag[e->kbag_count > 1], bag2))
      goto done;
    keybag_build(&keybag, bag1, bag2);
    bag = keybag.p;
    bag_n = keybag.n;
  }
  if (e->plain) {
    if (e->encrypt && (!bag || !e->key_n)) {
      fail("--encrypt needs -iv and -k, and a kbag (the image's or --kbag)");
      goto done;
    }
    if (pack_payload(e, e->encrypt ? e->key_n : 0, &data, &algorithm, &usize))
      goto done;
    if (!e->encrypt)
      bag = NULL;
    bytes = data.p;
    bytes_n = data.n;
  }
  if (e->tz0s) {
    char *end;
    unsigned long size = strtoul(e->tz0s, &end, 0);
    if (!*e->tz0s || *end || size > UINT32_MAX) {
      fail("--tz0s takes a 32-bit number");
      goto done;
    }
    tz0s_desc(&desc, (uint32_t)size);
  } else if (e->desc)
    buf_put(&desc, e->desc, strlen(e->desc));
  else
    buf_put(&desc, old->desc, old->desc_n);
  if (e->payp) {
    if (load_payp(e->payp, &payp_file, &payp))
      goto done;
    has_payp = 1;
  }
  im4p_build(&im4p, type, desc.p, desc.n, bytes, bytes_n, bag, bag_n, algorithm,
             usize, has_payp ? &payp : NULL);
  if (im4p.err || desc.err || keybag.err) {
    fail("out of memory");
    goto done;
  }

  if (e->im4m) {
    if (im4m_load(e->im4m, &manifest_file, &im4m, NULL, NULL))
      goto done;
    has_im4m = 1;
  }
  if (e->generator) {
    unsigned char bncn[8];
    char *end;
    uint64_t value = strtoull(e->generator, &end, 16);
    if (!*e->generator || *end) {
      fail("--generator takes a hex number");
      goto done;
    }
    if (!has_im4m) {
      fail("--generator needs a manifest (--im4m)");
      goto done;
    }
    /* A generator is stored little-endian. */
    for (int i = 0; i < 8; i++)
      bncn[i] = (unsigned char)(value >> (8 * i));
    im4r_build(&restore, bncn);
    if (restore.err || der_parse(restore.p, restore.n, &im4r)) {
      fail("out of memory");
      goto done;
    }
    has_im4r = 1;
  }
  if (e->update_digest) {
    if (!has_im4m) {
      fail("--update-digest needs a manifest");
      goto done;
    }
    if (update_digest(&im4m, type, im4p.p, im4p.n, &digest_file, &im4m))
      goto done;
  }
  if (has_im4m || img->is_img4 || e->force_img4)
    img4_build(out, im4p.p, im4p.n, has_im4m ? &im4m : NULL,
               has_im4m && has_im4r ? &im4r : NULL);
  else
    buf_put(out, im4p.p, im4p.n);
  result = out->err ? fail("out of memory") : 0;
done:
  free(manifest_file.p);
  free(payp_file.p);
  free(digest_file.p);
  buf_free(&data);
  buf_free(&keybag);
  buf_free(&restore);
  buf_free(&im4p);
  buf_free(&desc);
  return result;
}
