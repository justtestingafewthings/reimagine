/*
 *  Copyright 2015, danzatt <twitter.com/danzatt>
 *  All rights reserved.
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include <stdio.h>

#include "cli.h"

void cli_usage(const char *program) {
  /* A row with an empty description is a section heading. */
  static const char *const help[][2] = {
      {"-h, --help", "print this help"},
      {"-iv <iv>", "set IV for decryption"},
      {"-k <key>", "set key for decryption"},
      {"-ivk <ivkey>", "set IV and key as one hex string"},
      {"-l, --list", "list tags present in file"},
      {"-b, --kbags", "print kbags"},
      {"-d, --dump", "print tag names and hexdump their content"},
      {"--inspect", "print metadata as JSON"},
      {"-r, --raw", "extract container payload to <outfile>"},
      {"-x, --decompress", "decompress the payload"},
      {"-c, --compress", "LZSS compress the payload"},
      {"--lzfse", "LZFSE compress the payload"},
      {"--patch <file>", "apply \"offset old new\" byte patches"},
      {"--patch-force", "ignore old-byte mismatches"},
      {"--type <4cc>", "set the image type"},
      {"-t, --template <file>", "repack with a container or LZSS template"},
      {"--create <format>", "img3, im4p, img4, ibootim or devicetree"},
      {"--kbag <hex>", "kbag of a created or re-encrypted image"},
      {"--in-place", "write over <infile>"},
      {"--gid <key>", "hex GID key to unwrap or wrap the production kbag"},
      {"--dev-kbag", "use the development kbag with a GID option"},
      {"--print-ivkey", "print the GID-unwrapped IV and key as one hex string"},
      {"IMG1 to IMG3:", ""},
      {"--8930-gid", "S5L8930 GID key"},
      {"--pseudo-gid", "pseudo-GID key (AES-128 kbags)"},
      {"--pwnage", "apply the pwnage 2.0 IMG1 certificate overflow"},
      {"--redirect <addr>", "pwnage overflow redirect (default 0x200057ec)"},
      {"--24kpwn <n88|n72>", "build a 24Kpwn LLB (needs -t)"},
      {"--rootfs-key <rootfs>", "vfdecrypt key of <rootfs>, from ramdisk <infile>"},
      {"--platform <name>", "platform for --rootfs-key (default: try all)"},
      {"--vers <string>", "version of a created IMG3"},
      {"--tag <NAME>=<hex>", "tag of a created IMG3, e.g. CHIP=8940"},
      {"--cert <file>", "certificate of a created IMG3"},
      {"IMG4:", ""},
      {"--encrypt", "keep the output encrypted"},
      {"--desc <string>", "description"},
      {"--payp <file>", "payload properties"},
      {"--tz0s <size>", "SEP tz0s description"},
      {"--im4m <file>", "manifest: IM4M, IMG4 or SHSH"},
      {"--generator <hex>", "nonce generator"},
      {"--trailer <file>", "replace the data after an LZSS kernel"},
      {"--update-digest", "update the manifest digest"},
      {"--save <part>=<file>", "im4p, im4m, payp or trailer"},
      {"--all", "list every manifest object"},
      {"--query <prop>", "print a manifest property"},
      {"--print-generator", "print the nonce generator"},
      {"--verify", "check signature, digest and generator"},
      {"--build-manifest <file>", "match a BuildManifest.plist"},
      {"--verify-chain <values>", "check the chain to Apple's root, e.g. CHIP=0x8960"},
      {"--shsh", "write an SHSH blob from a manifest or raw dump"},
      {"--art", "print a SEP anti-replay token"},
      {"iBootIm:", ""},
      {"--png", "write the iBootIm payload as PNG"},
      {"--offset <x,y>", "position on screen"},
      {"Device tree:", ""},
      {"--dt-print", "print the device tree"},
      {"--dt-json", "print the device tree as JSON"},
      {"--dt-node <path>", "print one node, e.g. chosen"},
      {"--dt-set <path>=<value>", "set a property, e.g. chosen/debug=u32:1"},
      {"--dt-del-prop <path>", "delete a property"},
      {"--dt-add-node <path>", "add a node"},
      {"--dt-del-node <path>", "delete a node"},
      {"NOR:", ""},
      {"--nor", "list the images in a dump, or extract one"},
      {"--index <n>", "extract the n-th image"},
      {"--type <4cc>", "extract the first image of that type"},
      {"Keys:", ""},
      {"--keys-db <dir>", "key store directory"},
      {"--keys-sync", "update keys from fwkeydb"},
      {"--keys-import", "import keys from a JSON file"},
      {"--keys-list", "print kbags as JSON"},
      {"--missing", "only kbags without a key"},
  };
  printf("Usage: %s <infile> [<outfile>] <options>\n", program);
  printf("       %s --keys-sync\n\n", program);
  for (size_t i = 0; i < sizeof(help) / sizeof(help[0]); i++)
    if (!help[i][1][0])
      printf("\n%s\n", help[i][0]);
    else
      printf("  %-24s%s\n", help[i][0], help[i][1]);
}

int main(int argc, char *argv[]) { return cli_main(argc, argv); }
