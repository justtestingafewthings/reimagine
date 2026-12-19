/* Restore ramdisk -> asr passphrase -> rootfs vfdecrypt key, after xerub's asr4.c. */

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "asr.h"
#include "des.h"
#include "sha.h"

#define WINDOW 0x4000
#define CHUNK 0x100000

const char *const asr_platforms[] = {
	"s5l8900x", "s5l8720x", "s5l8920x", "s5l8922x", "s5l8930x",
	"s5l8940x", "s5l8942x", "s5l8945x", "s5l8947x", "s5l8950x",
	"s5l8955x", "s5l8960x", "t7000", "t7001", "s7002",
	"s8000", "s8001", "s8003",
	NULL
};

static uint64_t
be64 (const uint8_t *p)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++)
		v = v << 8 | p[i];
	return v;
}

static uint32_t
be32 (const uint8_t *p)
{
	return (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];
}

void
asr_passphrase (const uint8_t *rd, size_t size, const char *platform, uint8_t out[32])
{
	static const uint64_t base[4] = {
		0xAD79D29DE5E2AC9EULL, 0xE6AF2EB19E23925BULL,
		0x3F1375B4BD88815CULL, 0x3BDFF4E5564A9F87ULL
	};
	uint64_t seed[4];
	uint32_t salt[4], start[5], len[5], t;
	uint8_t md[20], seedbytes[32];
	int i, j, n = 0, last;

	sha1 (platform, strlen (platform), md);
	for (i = 0; i < 4; i++) {
		seed[i] = base[i] + be64 (md);
		salt[i] = (uint32_t) (seed[i] % size) & 0xFFFFFE00;
		for (j = 0; j < 8; j++)
			seedbytes[8 * i + j] = (uint8_t) (seed[i] >> (8 * j));
	}
	for (i = 1; i < 4; i++)
		for (j = i; j > 0 && salt[j - 1] > salt[j]; j--)
			t = salt[j], salt[j] = salt[j - 1], salt[j - 1] = t;

	/* each salt opens a 16 KiB window; close windows merge */
	for (i = 0; i < 4; i = last + 1) {
		start[n] = salt[i];
		for (last = i; last < 3 && salt[last + 1] - salt[last] < WINDOW; last++)
			;
		t = (uint32_t) (size - salt[last]);
		len[n++] = salt[last] - salt[i] + (t > WINDOW ? WINDOW : t);
	}
	if (size - salt[3] < WINDOW) {
		/* as in asr4.c, the wrapped head range displaces the last range */
		memmove (start + 1, start, (n - 1) * sizeof (*start));
		memmove (len + 1, len, (n - 1) * sizeof (*len));
		start[0] = 0;
		len[0] = (uint32_t) (salt[3] + WINDOW - size);
	}

	sha256_ctx c;
	sha256_init (&c);
	sha256_update (&c, seedbytes, sizeof (seedbytes));
	size_t whole = size & ~(size_t) 511;
	for (size_t off = 0; off < whole; off += CHUNK) {
		size_t end = whole - off > CHUNK ? off + CHUNK : whole;
		sha256_update (&c, rd + off, end - off);
		for (i = 0; i < n; i++) {
			size_t a = start[i], b = (size_t) start[i] + len[i];
			if (a < off)
				a = off;
			if (b > end)
				b = end;
			if (a < b)
				sha256_update (&c, rd + a, b - a);
		}
	}
	sha256_final (&c, out);
}

int
asr_rootfs_open (const char *path, AsrRootfs *fs)
{
	FILE *f = fopen (path, "rb");
	uint8_t hdr[0x4c], ent[20];
	uint32_t count, i;

	memset (fs, 0, sizeof (*fs));
	if (!f) {
		fprintf (stderr, "reimagine: cannot open %s\n", path);
		return -1;
	}
	if (fread (hdr, 1, sizeof (hdr), f) != sizeof (hdr) || memcmp (hdr, "encrcdsa", 8) ||
	    be32 (hdr + 8) != 2) {
		fclose (f);
		fprintf (stderr, "reimagine: %s is not an encrcdsa v2 encrypted DMG\n", path);
		return -1;
	}
	count = be32 (hdr + 0x48);
	for (i = 0; i < count && i < 256 && fs->count < ASR_MAX_BLOBS; i++) {
		if (fseek (f, 0x4c + 20 * (long) i, SEEK_SET) || fread (ent, 1, sizeof (ent), f) != sizeof (ent))
			break;
		uint64_t off = be64 (ent + 4), sz = be64 (ent + 12);
		/* type 1: passphrase keyblob, wrapped key at 0x68 */
		if (be32 (ent) != 1 || sz < 0x68 || off > (uint64_t) LONG_MAX)
			continue;
		uint8_t blob[0x68 + ASR_MAX_WRAPPED];
		size_t want = sz < sizeof (blob) ? (size_t) sz : sizeof (blob);
		if (fseek (f, (long) off, SEEK_SET) || fread (blob, 1, want, f) != want)
			continue;
		uint32_t wrapped = be32 (blob + 0x64);
		if (wrapped == 0 || wrapped % 8 || wrapped > ASR_MAX_WRAPPED || 0x68 + wrapped > want)
			continue;
		memcpy (fs->blob[fs->count], blob + 0x68, wrapped);
		fs->size[fs->count++] = wrapped;
	}
	fclose (f);
	if (!fs->count) {
		fprintf (stderr, "reimagine: %s has no passphrase keyblob\n", path);
		return -1;
	}
	return 0;
}

int
asr_unwrap (const AsrRootfs *fs, const uint8_t pass[32], uint8_t *key, size_t *keylen)
{
	for (int i = 0; i < fs->count; i++) {
		uint8_t buf[ASR_MAX_WRAPPED];
		size_t n = fs->size[i];
		memcpy (buf, fs->blob[i], n);
		des3_cbc_decrypt (pass, pass + 24, buf, n);
		/* AES key, HMAC-SHA1 key, "CKIE\0", PKCS#7 padding */
		uint8_t pad = buf[n - 1];
		if (pad == 0 || pad > 8)
			continue;
		size_t plain = n - pad, j;
		for (j = plain; j < n && buf[j] == pad; j++)
			;
		if (j != n || (plain != 16 + 20 + 5 && plain != 32 + 20 + 5) ||
		    memcmp (buf + plain - 5, "CKIE", 5))
			continue;
		memcpy (key, buf, plain - 5);
		*keylen = plain - 5;
		return 0;
	}
	return -1;
}
