# reimagine
This tool inspects, extracts, and repacks IMG1, IMG2, and IMG3 components. It also lists IMG3 tags and compresses or decompresses LZSS kernelcaches. 8900 format 0x03 uses the built-in S5L8900 key 0x837, while format 0x01 needs an explicit IV and key. Encrypted IMG3 images need an IV and key; `--pseudo-gid` derives a candidate from an AES-128 KBAG; check the decoded payload.

**Licensed under GNU GPL.**

```
Usage: reimagine <infile> [<outfile>] <options>
	-iv <IV>		set IV for decryption
	-k <key>		set key for decryption
	-ivk <ivkey>		set ivkey for decryption
	-d, --dump		print tag names and hexdump their content
				(Note: this option must be used on the decrypted file)
	-l, --list		list tags present in file
	-b, --kbags		print kbags
	-r, --raw		extract container payload to <outfile>
	-x, --decompress	decompress LZSS compressed kernelcache
	-c, --compress		LZSS compress an uncompressed kernelcache
	--inspect		print IMG1/IMG2/IMG3 metadata as JSON
	--gid <key>		decrypt IMG3 with a hex GID key
	--8930-gid		decrypt IMG3 with the S5L8930 GID key
	--pseudo-gid		decrypt IMG3 with the pseudo-GID (AES-128 KBAG)
	--print-ivkey		print the derived IV and key as one hex string
	--pwnage		apply the pwnage 2.0 IMG1 certificate overflow
	--24kpwn <n88|n72>	build a 24Kpwn LLB (needs -t)
	-t, --template <file>	repack with a container or LZSS template
```

## Example usage
* Decrypt a kernelcache and extract it into a raw MachO file
`reimagine kernelcache.release.n90 kernel.macho -iv ... -k ... -x -r`
* Re-compress a raw kernelcache into a lzss `complzss` container
`reimagine kernel.macho kernelcache.lzss -c -r`

## Building
`make` (requires OpenSSL and zlib development libraries)
