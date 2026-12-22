# reimagine
A swiss army knife for Apple firmware images, IMG1 through IMG4.

```
Usage: reimagine <infile> [<outfile>] <options>
       reimagine --keys-sync

  -h, --help              print this help
  -iv <iv>                set IV for decryption
  -k <key>                set key for decryption
  -ivk <ivkey>            set IV and key as one hex string
  -l, --list              list tags present in file
  -b, --kbags             print kbags
  -d, --dump              print tag names and hexdump their content
  --inspect               print metadata as JSON
  -r, --raw               extract container payload to <outfile>
  -x, --decompress        decompress the payload
  -c, --compress          LZSS compress the payload
  --lzfse                 LZFSE compress the payload
  --patch <file>          apply "offset old new" byte patches
  --patch-force           ignore old-byte mismatches
  --type <4cc>            set the image type
  -t, --template <file>   repack with a container or LZSS template
  --create <format>       img3, im4p, img4, ibootim or devicetree
  --kbag <hex>            kbag of a created or re-encrypted image
  --in-place              write over <infile>
  --gid <key>             hex GID key to unwrap or wrap the production kbag
  --dev-kbag              use the development kbag with a GID option
  --print-ivkey           print the GID-unwrapped IV and key as one hex string

IMG1 to IMG3:
  --8930-gid              S5L8930 GID key
  --pseudo-gid            pseudo-GID key (AES-128 kbags)
  --pwnage                apply the pwnage 2.0 IMG1 certificate overflow
  --redirect <addr>       pwnage overflow redirect (default 0x200057ec)
  --24kpwn <n88|n72>      build a 24Kpwn LLB (needs -t)
  --rootfs-key <rootfs>   vfdecrypt key of <rootfs>, from ramdisk <infile>
  --platform <name>       platform for --rootfs-key (default: try all)
  --vers <string>         version of a created IMG3
  --tag <NAME>=<hex>      tag of a created IMG3, e.g. CHIP=8940
  --cert <file>           certificate of a created IMG3

IMG4:
  --encrypt               keep the output encrypted
  --desc <string>         description
  --payp <file>           payload properties
  --tz0s <size>           SEP tz0s description
  --im4m <file>           manifest: IM4M, IMG4 or SHSH
  --generator <hex>       nonce generator
  --trailer <file>        replace the data after an LZSS kernel
  --update-digest         update the manifest digest
  --save <part>=<file>    im4p, im4m, payp or trailer
  --all                   list every manifest object
  --query <prop>          print a manifest property
  --print-generator       print the nonce generator
  --verify                check signature, digest and generator
  --build-manifest <file> match a BuildManifest.plist
  --verify-chain <values> check the chain to Apple's root, e.g. CHIP=0x8960
  --shsh                  write an SHSH blob from a manifest or raw dump
  --art                   print a SEP anti-replay token

iBootIm:
  --png                   write the iBootIm payload as PNG
  --offset <x,y>          position on screen

Device tree:
  --dt-print              print the device tree
  --dt-json               print the device tree as JSON
  --dt-node <path>        print one node, e.g. chosen
  --dt-set <path>=<value> set a property, e.g. chosen/debug=u32:1
  --dt-del-prop <path>    delete a property
  --dt-add-node <path>    add a node
  --dt-del-node <path>    delete a node

NOR:
  --nor                   list the images in a dump, or extract one
  --index <n>             extract the n-th image
  --type <4cc>            extract the first image of that type

Keys:
  --keys-db <dir>         key store directory
  --keys-sync             update keys from fwkeydb
  --keys-import           import keys from a JSON file
  --keys-list             print kbags as JSON
  --missing               only kbags without a key
```

## Example usage
* Decrypt an IMG3 component, keeping the IMG3 container

  ```
  reimagine iBEC.n90ap.RELEASE.dfu iBEC.dec -iv ... -k ...
  ```

* Decrypt and unpack a payload; `-x` also decompresses it

  ```
  reimagine iBEC.n90ap.RELEASE.dfu iBEC.bin -iv ... -k ... -r
  reimagine kernelcache.release.n51 kernel.macho -iv ... -k ... -r -x
  ```

* Re-compress a raw kernelcache into a lzss `complzss` container

  ```
  reimagine kernel.macho kernelcache.lzss -c
  ```

* Derive a rootfs vfdecrypt key from the restore ramdisk

  ```
  reimagine 012-3456-789.dmg --rootfs-key 987-6543-210.dmg -iv ... -k ...
  ```

* Create an IMG3, an IM4P, or an IMG4 with a ticket

  ```
  reimagine iBSS.bin iBSS.img3 --create img3 --type ibss --tag CHIP=8940
  reimagine iBSS.bin iBSS.im4p --create im4p --type ibss
  reimagine iBSS.im4p iBSS.img4 --create img4 --im4m ticket.shsh2
  ```

* Print or edit a device tree, raw or inside an IMG3 or IM4P

  ```
  reimagine DeviceTree.n51ap.im4p --dt-print --dt-node chosen
  reimagine DeviceTree.n51ap.im4p DeviceTree.new.im4p --dt-set chosen/debug-enabled=u32:1
  ```

* Convert an Apple logo IMG3 to PNG, and back

  ```
  reimagine applelogo.s5l8930x.img3 applelogo.png --8930-gid --png
  reimagine applelogo.png applelogo.img3 --create img3 --type logo
  ```

* List the images in a NOR dump and extract one

  ```
  reimagine nor.bin --nor
  reimagine nor.bin iBoot.img3 --nor --type ibot
  ```

* Convert a dumped LLB into an SHSH blob (IMG4 devices)

  ```
  reimagine nand.bin llb.img4 --nor --type illb
  reimagine llb.img4 ticket.shsh --shsh
  ```

* Convert an Odysseus-style raw dump to an SHSH blob

  ```
  reimagine dump.raw ticket.shsh --shsh --build-manifest BuildManifest.plist
  ```

* Fill the key store

  ```
  reimagine --keys-sync
  ```

## Building
`make`
