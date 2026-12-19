/*
 * Minimal SHA-1, SHA-256 and CRC-32 (FIPS 180-4, ISO 3309), so reimagine
 * needs no external crypto or compression library.
 */

#include <string.h>
#include "sha.h"

#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static uint32_t
be32 (const uint8_t *p)
{
	return (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];
}

static void
put_be32 (uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t) (v >> 24);
	p[1] = (uint8_t) (v >> 16);
	p[2] = (uint8_t) (v >> 8);
	p[3] = (uint8_t) v;
}

/* Feeds every 64-byte block of the padded message to compress(). */
static void
md_blocks (const uint8_t *data, size_t len, uint32_t *h, void (*compress) (uint32_t *, const uint8_t *))
{
	uint8_t tail[128];
	size_t full = len & ~(size_t) 63, rest = len - full, padded;
	uint64_t bits = (uint64_t) len * 8;
	size_t off;
	int i;

	for (off = 0; off < full; off += 64)
		compress (h, data + off);
	memset (tail, 0, sizeof (tail));
	memcpy (tail, data + full, rest);
	tail[rest] = 0x80;
	padded = rest < 56 ? 64 : 128;
	for (i = 0; i < 8; i++)
		tail[padded - 1 - i] = (uint8_t) (bits >> (8 * i));
	for (off = 0; off < padded; off += 64)
		compress (h, tail + off);
}

static void
sha1_compress (uint32_t *h, const uint8_t *block)
{
	uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f, k, t;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = be32 (block + 4 * i);
	for (; i < 80; i++)
		w[i] = ROL (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	for (i = 0; i < 80; i++) {
		if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
		else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
		else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
		else { f = b ^ c ^ d; k = 0xca62c1d6; }
		t = ROL (a, 5) + f + e + k + w[i];
		e = d; d = c; c = ROL (b, 30); b = a; a = t;
	}
	h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

void
sha1 (const void *data, size_t len, uint8_t out[20])
{
	uint32_t h[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
	int i;

	md_blocks (data, len, h, sha1_compress);
	for (i = 0; i < 5; i++)
		put_be32 (out + 4 * i, h[i]);
}

static const uint32_t K256[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void
sha256_compress (uint32_t *h, const uint8_t *block)
{
	uint32_t w[64], v[8], t1, t2;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = be32 (block + 4 * i);
	for (; i < 64; i++)
		w[i] = w[i - 16] + (ROR (w[i - 15], 7) ^ ROR (w[i - 15], 18) ^ (w[i - 15] >> 3))
			+ w[i - 7] + (ROR (w[i - 2], 17) ^ ROR (w[i - 2], 19) ^ (w[i - 2] >> 10));
	memcpy (v, h, sizeof (v));
	for (i = 0; i < 64; i++) {
		t1 = v[7] + (ROR (v[4], 6) ^ ROR (v[4], 11) ^ ROR (v[4], 25))
			+ ((v[4] & v[5]) ^ (~v[4] & v[6])) + K256[i] + w[i];
		t2 = (ROR (v[0], 2) ^ ROR (v[0], 13) ^ ROR (v[0], 22))
			+ ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
		memmove (v + 1, v, 7 * sizeof (uint32_t));
		v[4] += t1;
		v[0] = t1 + t2;
	}
	for (i = 0; i < 8; i++)
		h[i] += v[i];
}

void
sha256_init (sha256_ctx *c)
{
	static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	                                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

	memcpy (c->h, iv, sizeof (iv));
	c->len = 0;
}

void
sha256_update (sha256_ctx *c, const void *data, size_t len)
{
	const uint8_t *p = data;
	size_t used = (size_t) (c->len & 63), take;

	c->len += len;
	if (used) {
		take = 64 - used < len ? 64 - used : len;
		memcpy (c->buf + used, p, take);
		p += take;
		len -= take;
		if (used + take < 64)
			return;
		sha256_compress (c->h, c->buf);
	}
	for (; len >= 64; p += 64, len -= 64)
		sha256_compress (c->h, p);
	memcpy (c->buf, p, len);
}

void
sha256_final (sha256_ctx *c, uint8_t out[32])
{
	uint8_t pad[72] = { 0x80 };
	uint64_t bits = c->len * 8;
	size_t n = 64 - (size_t) ((c->len + 8) & 63);
	int i;

	for (i = 0; i < 8; i++)
		pad[n + i] = (uint8_t) (bits >> (56 - 8 * i));
	sha256_update (c, pad, n + 8);
	for (i = 0; i < 8; i++)
		put_be32 (out + 4 * i, c->h[i]);
}

void
sha256 (const void *data, size_t len, uint8_t out[32])
{
	sha256_ctx c;

	sha256_init (&c);
	sha256_update (&c, data, len);
	sha256_final (&c, out);
}

uint32_t
crc32_iso (const void *data, size_t len)
{
	const uint8_t *p = data;
	uint32_t crc = 0xffffffff;
	int i;

	while (len--) {
		crc ^= *p++;
		for (i = 0; i < 8; i++)
			crc = crc >> 1 ^ (0xedb88320 & (0 - (crc & 1)));
	}
	return ~crc;
}
