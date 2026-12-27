#!/bin/sh
# Self-contained round-trip checks; needs no firmware files.
# usage: tests/check.sh [path/to/reimagine]
R=${1:-./reimagine}
case $R in /*) ;; *) R=$PWD/$R ;; esac
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
same() { cmp -s "$1" "$2"; }
not() { ! "$@"; }

IV=000102030405060708090a0b0c0d0e0f
KEY128=00112233445566778899aabbccddeeff
KEY256=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
KBAG=$IV$KEY256

head -c 150001 "$R" > payload

"$R" payload plain.img3 --create img3 --type ibss --vers iBoot-1 --tag SEPO=s5l8940x --tag CHIP=8940 --tag BORD=8 --tag ECID=1122334455667788
"$R" plain.img3 plain.out -r
check "img3 create and extract" same payload plain.out
"$R" payload kc.img3 -c --type krnl --create img3
"$R" kc.img3 kc.lzss -r && "$R" kc.img3 kc.out -r -x
check "img3 create -c stores complzss" sh -c 'head -c 8 kc.lzss | grep -q complzss'
check "img3 create -c round trip" same payload kc.out
"$R" kc.lzss kcx.img3 -x --type krnl --create img3 && "$R" kcx.img3 kcx.out -r
check "img3 create -x stores the decompressed payload" same payload kcx.out
"$R" payload enc.img3 --create img3 --type ibss -iv $IV -k $KEY128 --pseudo-gid
"$R" enc.img3 enc.out -r --pseudo-gid
check "img3 encrypt with a wrapped KBAG" same payload enc.out
GID=$KEY256
"$R" payload dev.img3 --create img3 --type ibss -iv $IV -k $KEY128 --gid $GID --dev-kbag
"$R" dev.img3 dev.out -r --gid $GID --dev-kbag
check "img3 development kbag round trip" same payload dev.out
check "img3 development kbag is not production" not "$R" dev.img3 --gid $GID --print-ivkey

for codec in none lzss lzfse; do
  case $codec in none) flag= ;; lzss) flag=-c ;; lzfse) flag=--lzfse ;; esac
  "$R" payload $codec.im4p --create im4p --type krnl --desc test $flag
  "$R" $codec.im4p $codec.out -r -x
  check "im4p $codec round trip" same payload $codec.out
done
"$R" payload enc.im4p --create im4p --type krnl --lzfse -iv $IV -k $KEY256 --kbag $KBAG
"$R" enc.im4p enc4.out -r -x -iv $IV -k $KEY256
check "im4p encrypted round trip" same payload enc4.out
"$R" payload gid.im4p --create im4p --type ibss -iv $IV -k $KEY256 --gid $GID
check "im4p GID kbag unwraps to the IV and key" \
  test "$("$R" gid.im4p --gid $GID --print-ivkey)" = $KBAG
"$R" gid.im4p gid.out -r --gid $GID
check "im4p GID decrypt keeps an unaligned length" same payload gid.out
head -c 4097 "$R" > other
"$R" other tmpl.im4p -t gid.im4p --gid $GID --encrypt && "$R" tmpl.im4p tmpl.out -r --gid $GID
check "im4p template encrypts with the GID-unwrapped key" same other tmpl.out
check "a template key needs --encrypt" not "$R" other tmpl2.im4p -t gid.im4p --gid $GID
check "an IMG3 template takes no GID option" not "$R" other tmpl.img3 -t enc.img3 --pseudo-gid
check "a GID option leaves an unencrypted im4p readable" "$R" none.im4p -l --gid $GID
"$R" payload devk.im4p --create im4p --type ibss -iv $IV -k $KEY256 --gid $GID --dev-kbag --kbag $(printf '%096d' 0)
check "im4p development kbag" \
  test "$("$R" devk.im4p --gid $GID --dev-kbag --print-ivkey)" = $KBAG
"$R" lzss.im4p same.im4p --type krnl
check "im4p re-encode is byte identical" same lzss.im4p same.im4p
"$R" lzss.im4p conv.im4p --lzfse && "$R" conv.im4p conv.out -r -x
check "im4p lzss to lzfse" same payload conv.out

old=$(od -An -tu1 -j16 -N1 payload | tr -d ' ')
printf '# check\n0x10 %s 0x%02x\n' "$old" $(( (old + 1) % 256 )) > patch
printf '0x10 0x%02x %s\n' $(( (old + 1) % 256 )) "$old" > unpatch
"$R" lzss.im4p patched.im4p --patch patch 2>/dev/null && "$R" patched.im4p patched.out -r -x
if same payload patched.out; then bad "im4p patch changes the payload"; else ok "im4p patch changes the payload"; fi
"$R" patched.im4p undone.im4p --patch unpatch 2>/dev/null && "$R" undone.im4p undone.out -r -x
check "im4p reverse patch" same payload undone.out

"$R" lzss.im4p wrapped.img4 --create img4
"$R" wrapped.img4 --save im4p=unwrapped.im4p
check "img4 wrap and unwrap" same lzss.im4p unwrapped.im4p
"$R" wrapped.img4 wrapped.out -r -x
check "img4 payload extract" same payload wrapped.out

cat > dt.json <<'JSON'
{"name": "device-tree", "properties": [
  {"name": "compatible", "value": ["TEST1AP", "AppleARM"]},
  {"name": "#address-cells", "value": 2},
  {"name": "name", "value": "device-tree"}],
 "children": [
  {"name": "chosen", "properties": [
    {"name": "name", "value": "chosen"},
    {"name": "serial", "placeholder": true, "hex": "73797363666700"}],
   "children": []}]}
JSON
"$R" dt.json dt.bin --create devicetree
"$R" dt.bin --dt-json > dt2.json && "$R" dt2.json dt2.bin --create devicetree
check "device tree json round trip" same dt.bin dt2.bin
"$R" dt.bin dt.edit --dt-set chosen/debug-enabled=u32:1 --dt-add-node chosen/extra --dt-del-prop chosen/serial
"$R" dt.edit --dt-print > dt.txt
check "device tree set" grep -q "debug-enabled = 0x1" dt.txt
check "device tree add node" grep -q "extra {" dt.txt
if grep -q serial dt.txt; then bad "device tree delete property"; else ok "device tree delete property"; fi
"$R" dt.edit dt.back --dt-del-node chosen/extra --dt-del-prop chosen/debug-enabled --dt-set chosen/serial=hex:73797363666700
"$R" dt.back --dt-print > back.txt && "$R" dt.bin --dt-print | sed 's/ (placeholder)//' > orig.txt
check "device tree edits revert" same back.txt orig.txt
"$R" dt.bin dt.im4p --create im4p --type dtre --lzfse
"$R" dt.im4p dt.new.im4p --dt-set chosen/debug-enabled=u32:1 && "$R" dt.new.im4p --dt-print > dt4.txt
check "device tree edit inside im4p" grep -q "debug-enabled = 0x1" dt4.txt
"$R" dt.bin dt.img3 --create img3 --type dtre
"$R" dt.img3 dt.new.img3 --dt-set chosen/debug-enabled=u32:1 && "$R" dt.new.img3 --dt-print > dt3.txt
check "device tree edit inside img3" grep -q "debug-enabled = 0x1" dt3.txt
"$R" dt.bin dt.long --dt-set chosen/function-secondary_charge_status=u32:7 && "$R" dt.long --dt-json > long.json
"$R" long.json dt.long2 --create devicetree
check "a 32-byte property name has no NUL and round trips" same dt.long dt.long2

printf '\211\120\116\107\015\012\032\012\000\000\000\015\111\110\104\122\000\000\000\004\000\000\000\003\010\006\000\000\000\264\364\256\306\000\000\000\074\111\104\101\124\170\234\143\140\070\301\320\240\261\212\341\177\100\017\103\103\105\036\303\177\006\256\023\254\377\215\126\261\066\104\365\260\376\157\312\143\155\140\020\071\301\325\140\263\212\353\177\112\017\127\103\117\036\327\177\000\346\302\023\303\276\377\347\376\000\000\000\000\111\105\116\104\256\102\140\202' > logo.png
"$R" logo.png logo.ibootim --create ibootim --offset 3,0 && "$R" logo.ibootim logo2.png --png >/dev/null && "$R" logo2.png logo2.ibootim --create ibootim --offset 3,0
check "png and ibootim round trip" same logo.ibootim logo2.ibootim

cat payload plain.img3 payload lzss.im4p wrapped.img4 payload enc.img3 > dump
"$R" dump third.out --nor --index 3 >/dev/null
check "nor dump extract by index" same enc.img3 third.out
"$R" dump typed.out --nor --type krnl >/dev/null
check "nor dump extract by type" same wrapped.img4 typed.out
v=$(($(wc -c < enc.img3) + 40))
{ head -c 4 enc.img3
  printf "\\$(printf %03o $((v & 255)))\\$(printf %03o $((v >> 8 & 255)))\\$(printf %03o $((v >> 16 & 255)))\\$(printf %03o $((v >> 24)))"
  tail -c +9 enc.img3; head -c 40 payload; } > padded.img3
"$R" padded.img3 padded.out -r --pseudo-gid
check "img3 with padding after its tags, as read from NOR" same payload padded.out
"$R" payload repadded.img3 -t padded.img3 && "$R" payload unpadded.img3 -t enc.img3
check "template repack drops the padding" same unpadded.img3 repadded.img3
{ head -c 12 plain.img3; tail -c +9 plain.img3 | head -c 4; tail -c +17 plain.img3; } > stripped.img3
cat payload stripped.img3 > stripped.dump
"$R" stripped.dump stripped.out --nor --type ibss >/dev/null
check "nor dump with an IMG3 whose SHSH and CERT were stripped" same stripped.img3 stripped.out

mkdir fw && cp enc.img3 enc.im4p plain.img3 fw/
"$R" fw --keys-list > kbags.json
check "kbag list finds the encrypted images" test "$(grep -c relative_path kbags.json)" = 2

"$R" logo.ibootim logo.img3 --create img3 --type logo && "$R" logo.img3 logo3.png --png >/dev/null
"$R" logo.ibootim logo.im4p --create im4p --type logo --lzfse && "$R" logo.im4p logo4.png --png >/dev/null
check "--png from an img3" same logo2.png logo3.png
check "--png from an im4p" same logo2.png logo4.png
if "$R" enc.img3 notlogo.png --png 2>/dev/null; then bad "--png refuses a non-logo payload"; else ok "--png refuses a non-logo payload"; fi

# An Odysseus-style raw dump: an LLB record (ECID and CERT tags), a kernel
# signature and an APTicket.
printf 'DICE\024\000\000\000\010\000\000\000\021\042\063\104\125\146\000\000' > ecid.tag
printf 'TREC\020\000\000\000\004\000\000\000cert' > cert.tag
{ printf 'blli\044\000\000\000'; cat ecid.tag cert.tag
  printf 'lnrk\004\000\000\000sigs'
  printf 'BACS\003\000\000\000apt'; } > dump.raw
{ cat ecid.tag; printf 'HSHS\020\000\000\000\004\000\000\000sigs'; cat cert.tag; } > krnl.blob
cat > bm.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>BuildIdentities</key><array><dict>
<key>Manifest</key><dict>
<key>LLB</key><dict><key>PartialDigest</key><data>bGxiZGlnZXN0</data></dict>
<key>KernelCache</key><dict><key>PartialDigest</key><data>a3JubGRpZ2VzdA==</data></dict>
</dict></dict></array></dict></plist>
PLIST
"$R" dump.raw dump.shsh --shsh --build-manifest bm.plist >/dev/null
blob_of() { awk -v k="<key>$1</key>" '$0 ~ k {f=1} f && /<data>/ {d=1; next} d && /<\/data>/ {exit} d {gsub(/[ \t]/, ""); printf "%s", $0}' dump.shsh; }
check "raw dump to SHSH keeps the LLB blob" test "$(blob_of LLB)" = "$(cat ecid.tag cert.tag | base64 | tr -d '\n')"
check "raw dump to SHSH wraps other signatures" test "$(blob_of KernelCache)" = "$(base64 < krnl.blob | tr -d '\n')"
check "raw dump to SHSH keeps the APTicket" test "$(blob_of APTicket)" = "YXB0"

bag=$("$R" enc.img3 -b)
printf '[{"relative_path": "enc.img3", "kbag": "%s", "iv": "%s", "key": "%s"}]\n' "$bag" $IV $KEY128 > batch.json
"$R" batch.json --keys-import --keys-db "$T/db" >/dev/null
"$R" enc.img3 stored.out -r --keys-db "$T/db" 2>/dev/null
check "key store import and img3 lookup" same payload stored.out
printf '{"%s": {"iv": "%s", "key": "%s"}}\n' $KBAG $IV $KEY256 > map.json
"$R" map.json --keys-sync --keys-db "$T/db" >/dev/null
"$R" enc.im4p stored4.out -r -x --keys-db "$T/db" 2>/dev/null
check "key store sync and im4p lookup" same payload stored4.out
"$R" enc.img3 stored2.out -r --keys-db "$T/db" 2>/dev/null
check "sync keeps imported keys" same payload stored2.out
"$R" enc.img3 renamed.img3 --type ibec --keys-db "$T/db" 2>/dev/null && "$R" renamed.img3 renamed.out -r
check "--type decrypts with a stored key" same payload renamed.out
"$R" fw --keys-list --missing --keys-db "$T/db" > missing.json 2>/dev/null
check "keys list --missing leaves out stored keys" test "$(grep -c relative_path missing.json)" = 0

"$R" lzss.im4p raw.out -r
check "-r leaves an im4p payload compressed" test "$(head -c 8 raw.out)" = complzss
head -c 4099 payload > odd
"$R" odd odd.im4p --create im4p --type krnl
"$R" odd.im4p oddenc.im4p -iv $IV -k $KEY256 --kbag $KBAG --encrypt
"$R" oddenc.im4p odddec.im4p -iv $IV -k $KEY256
"$R" odddec.im4p oddre.im4p -iv $IV -k $KEY256 --kbag $KBAG --encrypt
check "re-encrypting keeps a partial last block as it was" same oddenc.im4p oddre.im4p
cp lzss.im4p broken.lzss.im4p && "$R" broken.lzss.im4p broken.lzss -r
printf '\377' | dd of=broken.lzss bs=1 seek=8 conv=notrunc 2>/dev/null
if "$R" broken.lzss broken.out -x 2>/dev/null; then bad "a bad LZSS checksum is an error"; else ok "a bad LZSS checksum is an error"; fi
"$R" lzss.im4p plain.im4p -x && "$R" plain.im4p plain4.out -r
check "-x without -r keeps the im4p container" same payload plain4.out
"$R" plain.im4p again.im4p -c
check "-c compresses inside the im4p" same lzss.im4p again.im4p
"$R" enc.im4p dec.im4p -iv $IV -k $KEY256 && "$R" dec.im4p dec.out -r -x
check "a key decrypts and keeps the im4p container" same payload dec.out
"$R" enc.im4p reenc.im4p -iv $IV -k $KEY256 --type rkrn --encrypt && "$R" reenc.im4p reenc.out -r -x -iv $IV -k $KEY256
check "--encrypt keeps an edited im4p encrypted" same payload reenc.out
head -c 2000 payload > small && "$R" small small.img3 --create img3 --type ibss
"$R" small.img3 small.p.img3 --patch patch 2>/dev/null && "$R" small.p.img3 small.p.out -r
if same small small.p.out; then bad "patch inside an img3"; else ok "patch inside an img3"; fi
"$R" small.p.img3 --patch unpatch --in-place 2>/dev/null && "$R" small.p.img3 small.u.out -r
check "reverse patch in place on an img3" same small small.u.out
cp lzss.im4p edit.im4p
if "$R" edit.im4p --type rkrn 2>/dev/null; then bad "changing in place needs --in-place"; else ok "changing in place needs --in-place"; fi
"$R" edit.im4p --type rkrn --in-place && "$R" edit.im4p -l > edit.txt
check "--in-place rewrites the input" grep -q "type: rkrn" edit.txt

# Trailer handling while creating and repacking kernels.
printf 'OLD-TRAILER' > trailer.old
printf 'NEW-TRAILER' > trailer.new
oldn=$(wc -c < trailer.old)
"$R" payload tr.im4p --create im4p --type krnl -c --trailer trailer.old
"$R" tr.im4p --save trailer=tr.got
check "--create im4p appends --trailer" same trailer.old tr.got
"$R" payload tr.img4 --create img4 --type krnl -c --trailer trailer.old
"$R" tr.img4 --save trailer=tr.got4
check "--create img4 appends --trailer" same trailer.old tr.got4
"$R" payload tr.img3 --create img3 --type krnl -c --trailer trailer.old
"$R" tr.img3 tr.stream -r && tail -c "$oldn" tr.stream > tr.got3
check "--create img3 appends --trailer" same trailer.old tr.got3
"$R" tr.im4p tr.stream.lzss -r
"$R" tr.stream.lzss tr.re.im4p --create im4p --type krnl -c --trailer trailer.new
"$R" tr.re.im4p --save trailer=tr.got5
check "repacking an LZSS payload takes the given trailer" same trailer.new tr.got5
"$R" tr.re.im4p tr.re.raw -r -x
check "repacked LZSS trailer round trip" same payload tr.re.raw
"$R" payload tr.enc.im4p --create im4p --type krnl -c --trailer trailer.old -iv $IV -k $KEY256 --kbag $KBAG
"$R" other tr.tmpl.im4p -t tr.enc.im4p -iv $IV -k $KEY256 --encrypt
"$R" tr.tmpl.im4p tr.tmpl.raw -r -x -iv $IV -k $KEY256
check "an encrypted template repacks its payload" same other tr.tmpl.raw
"$R" tr.tmpl.im4p --save trailer=tr.got6 -iv $IV -k $KEY256
check "an encrypted template keeps its trailer" same trailer.old tr.got6
"$R" tr.im4p tr.wrap.img4 --create img4 --trailer trailer.new
"$R" tr.wrap.img4 --save trailer=tr.got7
check "--create img4 from an IM4P swaps its trailer" same trailer.new tr.got7
"$R" tr.wrap.img4 tr.wrap.raw -r -x
check "swapping a trailer keeps the kernel" same payload tr.wrap.raw
"$R" tr.stream.lzss tr.swap.img3 --create img3 --type krnl --trailer trailer.new
"$R" tr.swap.img3 tr.swap.stream -r && tail -c "$oldn" tr.swap.stream > tr.got8
check "--create img3 swaps the trailer of an LZSS payload" same trailer.new tr.got8
check "--trailer needs an LZSS payload" not "$R" payload tr.bad.im4p --create im4p --type krnl --trailer trailer.old
"$R" other tr.nokey.im4p -t tr.enc.im4p
check "an encrypted template with no key still takes a payload" test -s tr.nokey.im4p


if [ $fails -ne 0 ]; then echo "$fails checks failed"; exit 1; fi
echo "all checks passed"
