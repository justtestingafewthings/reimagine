# reimagine
This tool inspects, extracts, and repacks IMG1, IMG2, and IMG3 components. It also lists IMG3 tags and compresses or decompresses LZSS kernelcaches.

```
Usage: reimagine <infile> [<outfile>] <options>
  -iv <iv>                set IV for decryption
  -k <key>                set key for decryption
  -ivk <ivkey>            set IV and key as one hex string
  -d, --dump              print tag names and hexdump their content
                          (must be used on the decrypted file)
  -l, --list              list tags present in file
  -b, --kbags             print kbags
  -r, --raw               extract container payload to <outfile>
  -x, --decompress        decompress LZSS compressed kernelcache
  -c, --compress          LZSS compress an uncompressed kernelcache
  --inspect               print IMG1/IMG2/IMG3 metadata as JSON
  --gid <key>             decrypt IMG3 with a hex GID key
  --8930-gid              decrypt IMG3 with the S5L8930 GID key
  --pseudo-gid            decrypt IMG3 with the pseudo-GID (AES-128 KBAG)
  --print-ivkey           print the derived IV and key as one hex string
  --pwnage                apply the pwnage 2.0 IMG1 certificate overflow
  --redirect <addr>       pwnage overflow redirect (default 0x200057ec)
  --24kpwn <n88|n72>      build a 24Kpwn LLB (needs -t)
  -t, --template <file>   repack with a container or LZSS template
  --rootfs-key <rootfs>   derive the vfdecrypt key of the <rootfs> DMG from
                          <infile>, its restore ramdisk (raw DMG or IMG3)
  --platform <name>       platform for --rootfs-key, e.g. s5l8940x or s7002
                          (default: try every known platform)
```

## Example usage
* Decrypt an IMG3 component, keeping the IMG3 container
`reimagine iBEC.n90ap.RELEASE.dfu iBEC.dec -iv ... -k ...`

* Unpack the payload of a decrypted IMG3 component
`reimagine iBEC.dec iBEC.bin -r`

* Decrypt and unpack in one step
`reimagine iBEC.n90ap.RELEASE.dfu iBEC.bin -iv ... -k ... -r`

* Decrypt a kernelcache and extract it into a raw MachO file
`reimagine kernelcache.release.n90 kernel.macho -iv ... -k ... -x -r`

* Re-compress a raw kernelcache into a lzss `complzss` container
`reimagine kernel.macho kernelcache.lzss -c`

* Derive a rootfs vfdecrypt key from the restore ramdisk
`reimagine 012-3456-789.dmg --rootfs-key 987-6543-210.dmg -iv ... -k ...`
`reimagine ramdisk.raw --rootfs-key rootfs.dmg --platform s7002`

## Building
`make`
