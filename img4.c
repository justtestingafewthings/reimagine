#include "img4.h"
#include "helper.h"
#include <stdio.h>
#include <string.h>

uint32_t img4_magic(const unsigned char *p, size_t n) {
  Der outer, magic;
  if (!n || p[0] != 0x30 || der_parse(p, n, &outer) ||
      der_child(&outer, 0, &magic) || !der_is(&magic, DER_UNIVERSAL, DER_IA5) ||
      magic.n != 4)
    return 0;
  uint32_t name = rd_be(magic.p);
  return name == fourcc("IMG4") || name == fourcc("IM4P") ||
         name == fourcc("IM4M") || name == fourcc("IM4R")
             ? name
             : 0;
}

static int im4p_parse(const Der *seq, Im4p *out) {
  Der item;
  memset(out, 0, sizeof(*out));
  out->der = *seq;
  if (der_child(seq, 0, &item) || !der_is_str(&item, "IM4P"))
    return 1;
  if (der_child(seq, 1, &item) || !der_is(&item, DER_UNIVERSAL, DER_IA5) ||
      item.n != 4 || item.p[0] < 0x20 || item.p[0] > 0x7e ||
      item.p[1] < 0x20 || item.p[1] > 0x7e || item.p[2] < 0x20 ||
      item.p[2] > 0x7e || item.p[3] < 0x20 || item.p[3] > 0x7e)
    return fail("IM4P type is not four printable characters");
  memcpy(out->type, item.p, 4);
  if (der_child(seq, 2, &item) || !der_is(&item, DER_UNIVERSAL, DER_IA5))
    return fail("IM4P has no description");
  out->desc = item.p;
  out->desc_n = item.n;
  if (der_child(seq, 3, &item) || !der_is(&item, DER_UNIVERSAL, DER_OCTETS))
    return fail("IM4P has no payload");
  out->data = item.p;
  out->data_n = item.n;
  for (DerIter i = der_iter(seq, 4); der_step(&i, &item);) {
    if (der_is(&item, DER_UNIVERSAL, DER_OCTETS) && !out->keybag) {
      out->keybag = item.p;
      out->keybag_n = item.n;
    } else if (der_is(&item, DER_UNIVERSAL, DER_SEQUENCE)) {
      Der algorithm, size;
      if (der_child(&item, 0, &algorithm) || der_child(&item, 1, &size) ||
          der_uint(&algorithm, &out->algorithm) || der_uint(&size, &out->usize))
        return fail("invalid IM4P compression info");
      out->has_compression = out->algorithm != 0;
    } else if (der_is(&item, DER_CONTEXT, 0) && item.constructed) {
      out->payp = item;
      out->has_payp = 1;
    }
  }
  return 0;
}

int img4_parse(const unsigned char *p, size_t n, Img4 *out) {
  Der outer, item;
  uint32_t magic = img4_magic(p, n);
  memset(out, 0, sizeof(*out));
  if (!magic || der_parse(p, n, &outer))
    return fail("not an IMG4, IM4P, IM4M or IM4R file");
  if (magic == fourcc("IM4P")) {
    out->has_im4p = 1;
    return im4p_parse(&outer, &out->im4p);
  }
  if (magic == fourcc("IM4M")) {
    out->has_im4m = 1;
    out->im4m = outer;
    return 0;
  }
  if (magic == fourcc("IM4R")) {
    out->has_im4r = 1;
    out->im4r = outer;
    return 0;
  }
  out->is_img4 = 1;
  for (DerIter i = der_iter(&outer, 1); der_step(&i, &item);) {
    Der inner;
    if (!out->has_im4p && der_is(&item, DER_UNIVERSAL, DER_SEQUENCE)) {
      if (im4p_parse(&item, &out->im4p))
        return fail("invalid IM4P inside IMG4");
      out->has_im4p = 1;
    } else if (der_is(&item, DER_CONTEXT, 0) && !der_child(&item, 0, &inner)) {
      out->im4m = inner;
      out->has_im4m = 1;
    } else if (der_is(&item, DER_CONTEXT, 1) && !der_child(&item, 0, &inner)) {
      out->im4r = inner;
      out->has_im4r = 1;
    }
  }
  return 0;
}

int im4p_kbag(const Im4p *p, size_t index, Kbag *out) {
  Der list, bag, num, iv, key;
  /* Real keybags hold two entries; the cap bounds repeated lookups. */
  if (index >= 16 || !p->keybag || der_parse(p->keybag, p->keybag_n, &list) ||
      der_child(&list, index, &bag) || der_child(&bag, 0, &num) ||
      der_child(&bag, 1, &iv) || der_child(&bag, 2, &key) ||
      der_uint(&num, &out->num) || iv.n != 16 ||
      (key.n != 16 && key.n != 24 && key.n != 32))
    return 1;
  out->iv = iv.p;
  out->key = key.p;
  out->key_n = key.n;
  return 0;
}

int im4_prop_decode(const Der *element, uint32_t *name, Der *value) {
  Der seq, label;
  if (element->cls != DER_PRIVATE || !element->constructed ||
      element->tag > UINT32_MAX || der_child(element, 0, &seq) ||
      !der_is(&seq, DER_UNIVERSAL, DER_SEQUENCE) ||
      der_child(&seq, 0, &label) || der_child(&seq, 1, value))
    return 1;
  *name = (uint32_t)element->tag;
  return 0;
}

int im4_prop_find(const Der *set, uint32_t name, Der *value) {
  Der element;
  uint32_t found;
  for (DerIter i = der_iter(set, 0); der_step(&i, &element);)
    if (!im4_prop_decode(&element, &found, value) && found == name)
      return 0;
  return 1;
}

int im4m_parts(const Der *im4m, Der *signed_set, Der *signature, Der *certs) {
  Der magic;
  if (der_child(im4m, 0, &magic) || !der_is_str(&magic, "IM4M") ||
      der_child(im4m, 2, signed_set) ||
      !der_is(signed_set, DER_UNIVERSAL, DER_SET))
    return fail("invalid IM4M");
  if (signature && (der_child(im4m, 3, signature) ||
                    !der_is(signature, DER_UNIVERSAL, DER_OCTETS)))
    return fail("IM4M has no signature");
  if (certs && (der_child(im4m, 4, certs) ||
                !der_is(certs, DER_UNIVERSAL, DER_SEQUENCE)))
    return fail("IM4M has no certificate chain");
  return 0;
}

int im4m_body(const Der *im4m, Der *body) {
  Der set;
  if (im4m_parts(im4m, &set, NULL, NULL))
    return 1;
  if (im4_prop_find(&set, fourcc("MANB"), body) ||
      !der_is(body, DER_UNIVERSAL, DER_SET))
    return fail("IM4M has no manifest body");
  return 0;
}

int im4m_object(const Der *im4m, uint32_t name, Der *set) {
  Der body;
  if (im4m_body(im4m, &body))
    return 1;
  return im4_prop_find(&body, name, set) ||
         !der_is(set, DER_UNIVERSAL, DER_SET);
}

int im4r_nonce(const Der *im4r, const unsigned char **bncn, size_t *n) {
  Der set, value;
  if (der_child(im4r, 1, &set) || im4_prop_find(&set, fourcc("BNCN"), &value) ||
      !der_is(&value, DER_UNIVERSAL, DER_OCTETS))
    return 1;
  *bncn = value.p;
  *n = value.n;
  return 0;
}

void im4p_build(Buf *out, const char *type, const void *desc, size_t desc_n,
                const void *data, size_t data_n, const void *keybag,
                size_t keybag_n, uint64_t algorithm, uint64_t usize,
                const Der *payp) {
  Buf body = {0};
  der_put_str(&body, "IM4P", 4);
  der_put_str(&body, type, 4);
  der_put_str(&body, desc, desc_n);
  der_put_octets(&body, data, data_n);
  if (keybag)
    der_put_octets(&body, keybag, keybag_n);
  if (algorithm) {
    Buf info = {0};
    der_put_uint(&info, algorithm);
    der_put_uint(&info, usize);
    der_put(&body, DER_UNIVERSAL, 1, DER_SEQUENCE, info.p, info.n);
    if (info.err)
      body.err = 1;
    buf_free(&info);
  }
  if (payp)
    buf_put(&body, payp->raw, payp->raw_n);
  der_put(out, DER_UNIVERSAL, 1, DER_SEQUENCE, body.p, body.n);
  if (body.err)
    out->err = 1;
  buf_free(&body);
}

void img4_build(Buf *out, const unsigned char *im4p, size_t im4p_n,
                const Der *im4m, const Der *im4r) {
  Buf body = {0};
  der_put_str(&body, "IMG4", 4);
  buf_put(&body, im4p, im4p_n);
  if (im4m)
    der_put(&body, DER_CONTEXT, 1, 0, im4m->raw, im4m->raw_n);
  if (im4r)
    der_put(&body, DER_CONTEXT, 1, 1, im4r->raw, im4r->raw_n);
  der_put(out, DER_UNIVERSAL, 1, DER_SEQUENCE, body.p, body.n);
  if (body.err)
    out->err = 1;
  buf_free(&body);
}

static void prop_build(Buf *out, const char *name, const Buf *value) {
  Buf seq = {0}, wrapped = {0};
  der_put_str(&seq, name, 4);
  buf_put(&seq, value->p, value->n);
  der_put(&wrapped, DER_UNIVERSAL, 1, DER_SEQUENCE, seq.p, seq.n);
  der_put(out, DER_PRIVATE, 1, fourcc(name), wrapped.p, wrapped.n);
  if (seq.err || wrapped.err || value->err)
    out->err = 1;
  buf_free(&seq);
  buf_free(&wrapped);
}

void im4r_build(Buf *out, const unsigned char bncn[8]) {
  Buf value = {0}, set = {0}, body = {0};
  der_put_octets(&value, bncn, 8);
  prop_build(&set, "BNCN", &value);
  der_put_str(&body, "IM4R", 4);
  der_put(&body, DER_UNIVERSAL, 1, DER_SET, set.p, set.n);
  der_put(out, DER_UNIVERSAL, 1, DER_SEQUENCE, body.p, body.n);
  if (value.err || set.err || body.err)
    out->err = 1;
  buf_free(&value);
  buf_free(&set);
  buf_free(&body);
}

void keybag_build(Buf *out, const unsigned char *bag1,
                  const unsigned char *bag2) {
  Buf list = {0};
  for (int i = 0; i < 2; i++) {
    const unsigned char *bag = i ? bag2 : bag1;
    Buf entry = {0};
    der_put_uint(&entry, (uint64_t)i + 1);
    der_put_octets(&entry, bag, 16);
    der_put_octets(&entry, bag + 16, 32);
    der_put(&list, DER_UNIVERSAL, 1, DER_SEQUENCE, entry.p, entry.n);
    if (entry.err)
      list.err = 1;
    buf_free(&entry);
  }
  der_put(out, DER_UNIVERSAL, 1, DER_SEQUENCE, list.p, list.n);
  if (list.err)
    out->err = 1;
  buf_free(&list);
}

/* SEP "impl" descriptor carrying tz0s, hex encoded as the IM4P description.
   The size is a fixed four-byte INTEGER, as img4tool writes it. */
void tz0s_desc(Buf *out, uint32_t size) {
  Buf value = {0}, set = {0}, impl = {0}, der = {0};
  unsigned char be[4];
  wr_be(be, size);
  der_put(&value, DER_UNIVERSAL, 0, DER_INTEGER, be, 4);
  prop_build(&set, "tz0s", &value);
  der_put(&impl, DER_UNIVERSAL, 1, DER_SET, set.p, set.n);
  prop_build(&der, "impl", &impl);
  for (size_t i = 0; i < der.n; i++) {
    char hex[3];
    sprintf(hex, "%02x", der.p[i]);
    buf_put(out, hex, 2);
  }
  if (value.err || set.err || impl.err || der.err)
    out->err = 1;
  buf_free(&value);
  buf_free(&set);
  buf_free(&impl);
  buf_free(&der);
}

static void print_fourcc(uint32_t name) {
  unsigned char t[4];
  wr_be(t, name);
  print_text(t, 4);
}

void im4_print_value(const Der *value) {
  uint64_t number;
  if (der_is(value, DER_UNIVERSAL, DER_INTEGER) && !der_uint(value, &number))
    printf("0x%llx", (unsigned long long)number);
  else if (der_is(value, DER_UNIVERSAL, DER_BOOLEAN) && value->n == 1)
    printf("%s", value->p[0] ? "true" : "false");
  else if (der_is(value, DER_UNIVERSAL, DER_IA5) ||
           der_is(value, DER_UNIVERSAL, DER_UTF8))
    print_text(value->p, value->n);
  else
    print_hex(value->p, value->n);
}

static void print_props(const Der *set, const char *indent) {
  Der element, value;
  uint32_t name;
  for (DerIter i = der_iter(set, 0); der_step(&i, &element);) {
    if (im4_prop_decode(&element, &name, &value))
      continue;
    printf("%s", indent);
    print_fourcc(name);
    printf(": ");
    im4_print_value(&value);
    putchar('\n');
  }
}

static const char *payload_codec(const Im4p *p) {
  if (p->has_compression)
    return p->algorithm == 1 ? "lzfse" : "unknown";
  if (p->data_n >= 8 && !memcmp(p->data, "complzss", 8))
    return "lzss";
  if (p->data_n >= 4 && !memcmp(p->data, "bvx2", 4))
    return "lzfse";
  return p->keybag ? "unknown (encrypted)" : "none";
}

static void im4p_print(const Im4p *p) {
  Kbag bag;
  printf("IM4P:\n  type: %s\n  description: ", p->type);
  print_text(p->desc, p->desc_n);
  printf("\n  payload size: 0x%zx\n  compression: %s", p->data_n,
         payload_codec(p));
  if (p->has_compression)
    printf(" (uncompressed size 0x%llx)", (unsigned long long)p->usize);
  putchar('\n');
  for (size_t i = 0; !im4p_kbag(p, i, &bag); i++) {
    printf("  kbag %llu: ", (unsigned long long)bag.num);
    print_hex(bag.iv, 16);
    print_hex(bag.key, bag.key_n);
    putchar('\n');
  }
  if (p->has_payp) {
    Der payp, set;
    printf("  PAYP:\n");
    if (!der_child(&p->payp, 0, &payp) && !der_child(&payp, 1, &set))
      print_props(&set, "    ");
  }
}

static void im4m_print(const Der *im4m, int all) {
  Der version, body, element, value;
  uint64_t number = 0;
  uint32_t name;
  printf("IM4M:\n");
  if (!der_child(im4m, 1, &version) && !der_uint(&version, &number))
    printf("  version: %llu\n", (unsigned long long)number);
  if (im4m_body(im4m, &body))
    return;
  for (DerIter i = der_iter(&body, 0); der_step(&i, &element);) {
    if (im4_prop_decode(&element, &name, &value) ||
        (!all && name != fourcc("MANP")))
      continue;
    printf("  ");
    print_fourcc(name);
    printf(":\n");
    print_props(&value, "    ");
  }
}

void img4_print(const Img4 *img, int all) {
  if (img->is_img4)
    printf("IMG4:\n");
  if (img->has_im4p)
    im4p_print(&img->im4p);
  if (img->has_im4m)
    im4m_print(&img->im4m, all);
  if (img->has_im4r) {
    Der set;
    printf("IM4R:\n");
    if (!der_child(&img->im4r, 1, &set))
      print_props(&set, "  ");
  }
}

static void dump_part(const char *name, const unsigned char *p, size_t n) {
  printf("'%s' (size: 0x%zx):\n", name, n);
  hexdump((void *)p, (unsigned)n);
}

void img4_dump(const Img4 *img) {
  const Im4p *p = &img->im4p;
  if (img->has_im4p) {
    dump_part("TYPE", (const unsigned char *)p->type, 4);
    dump_part("DESC", p->desc, p->desc_n);
    dump_part("DATA", p->data, p->data_n);
    if (p->keybag)
      dump_part("KBAG", p->keybag, p->keybag_n);
    if (p->has_payp)
      dump_part("PAYP", p->payp.p, p->payp.n);
  }
  if (img->has_im4m)
    dump_part("IM4M", img->im4m.raw, img->im4m.raw_n);
  if (img->has_im4r)
    dump_part("IM4R", img->im4r.raw, img->im4r.raw_n);
}

int img4_print_kbags(const Img4 *img) {
  Kbag bag;
  size_t count = 0;
  if (!img->has_im4p)
    return fail("no IM4P in image");
  for (; !im4p_kbag(&img->im4p, count, &bag); count++) {
    print_hex(bag.iv, 16);
    print_hex(bag.key, bag.key_n);
    putchar('\n');
  }
  return count ? 0 : fail("image has no kbags");
}

void img4_inspect(const Img4 *img) {
  const Im4p *p = &img->im4p;
  Kbag bag;
  printf("{\"format\":\"%s\",\"manifest\":%s,\"restore_info\":%s",
         img->is_img4    ? "IMG4"
         : img->has_im4p ? "IM4P"
         : img->has_im4m ? "IM4M"
                         : "IM4R",
         img->has_im4m ? "true" : "false", img->has_im4r ? "true" : "false");
  if (img->has_im4p) {
    printf(",\"type\":");
    print_json((const unsigned char *)p->type, 4);
    printf(",\"description\":");
    print_json(p->desc, p->desc_n);
    printf(",\"encrypted\":%s,\"payload_size\":%zu,\"compression\":\"%s\"",
           p->keybag ? "true" : "false", p->data_n,
           p->keybag && !p->has_compression ? "unknown" : payload_codec(p));
    if (p->has_compression)
      printf(",\"uncompressed_size\":%llu", (unsigned long long)p->usize);
    printf(",\"payload_properties\":%s,\"keybags\":[",
           p->has_payp ? "true" : "false");
    for (size_t i = 0; !im4p_kbag(p, i, &bag); i++) {
      printf("%s{\"state\":%llu,\"bits\":%zu,\"data\":\"", i ? "," : "",
             (unsigned long long)bag.num, bag.key_n * 8);
      print_hex(bag.iv, 16);
      print_hex(bag.key, bag.key_n);
      printf("\"}");
    }
    putchar(']');
  }
  puts("}");
}

int art_print(const unsigned char *p, size_t n) {
  Der art, version, body, item, counters, signature;
  uint64_t number;
  if (der_parse(p, n, &art) || der_child(&art, 0, &version) ||
      der_uint(&version, &number) || der_child(&art, 1, &body))
    return fail("not a SEP anti-replay token");
  printf("format version: %llu\n", (unsigned long long)number);
  if (!der_child(&body, 0, &item) && !der_uint(&item, &number))
    printf("hardware counter: %llu\n", (unsigned long long)number);
  if (!der_child(&body, 1, &item)) {
    printf("APTicket hash: ");
    print_hex(item.p, item.n);
    putchar('\n');
  }
  if (!der_child(&body, 4, &counters)) {
    printf("stored counters: %zu\n", der_count(&counters));
    for (DerIter i = der_iter(&counters, 0); der_step(&i, &item);) {
      Der integer = item;
      integer.cls = DER_UNIVERSAL;
      integer.tag = DER_INTEGER;
      printf("  %llu: ", (unsigned long long)item.tag);
      if (!der_uint(&integer, &number))
        printf("%llu (", (unsigned long long)number);
      print_hex(item.p, item.n);
      puts(der_uint(&integer, &number) ? "" : ")");
    }
  }
  if (!der_child(&art, 2, &signature)) {
    printf("signature: ");
    print_hex(signature.p, signature.n);
    putchar('\n');
  }
  return 0;
}
