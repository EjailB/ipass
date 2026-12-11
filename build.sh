#!/bin/bash
# build.sh — runs on the GitHub Actions macOS runner (or any Mac with
# Xcode). Produces out/app.ipa: the launcher (arm64), the freestanding
# loader blob, and the payload daemon with its embedded tar.
#
# Signing: the IPA is ad-hoc signed only. Sideloadly / AltServer / ESign
# re-sign it with your free Apple ID (7-day cert).
set -euo pipefail
cd "$(dirname "$0")"

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
CF="-arch arm64 -isysroot $SDK -mios-version-min=15.0"
rm -rf out
mkdir -p out

echo "== loader (freestanding, __TEXT only) =="
clang $CF -O2 -ffreestanding -fno-builtin -fno-stack-protector \
      -fno-jump-tables -c inmem_loader.c -o out/loader.o
# chained fixups, not classic lazy binding: classic makes ld64 emit an
# implicit undefined `dyld_stub_binder` (there is no dyld in the blob).
# Only __TEXT is extracted, and chained-fixup data lives in __LINKEDIT,
# so the blob shape is unchanged.
clang $CF -nostdlib -Wl,-e,_jb_loader_entry -Wl,-fixup_chains \
      -o out/loader.macho out/loader.o
# the blob must be self-contained: any undefined symbol is a bug
if nm -u out/loader.macho | grep -qv '^$'; then
  echo "FATAL: loader has undefined symbols:"; nm -u out/loader.macho; exit 1
fi
node gen_loader.js out/loader.macho out

echo "== payload daemon =="
clang $CF -x c -O2 -c ramfsd.m -o out/payload.o
# -nostartfiles: no crt1/_main; -e sets LC_MAIN to our naked entry, which
# the loader reads. libSystem stays linked so the daemon's mach_msg /
# strcmp binds resolve against the host's own images at load time.
clang $CF -nostartfiles -Wl,-e,_jb_payload_start -Wl,-no_fixup_chains \
      -o out/payload.macho out/payload.o

echo "== rootfs tar (appended after the macho) =="
rm -rf out/rootfs
mkdir -p out/rootfs/etc
printf 'hello from RAM\n' > out/rootfs/hello.txt
printf 'root:x:0:0:root:/:/bin/sh\n' > out/rootfs/etc/passwd
tar --format=ustar -cf out/payload.tar -C out/rootfs .
cat out/payload.macho out/payload.tar > out/payload_full.bin

echo "== launcher app (arm64 ONLY) =="
clang $CF -fobjc-arc -O2 -framework UIKit -framework Foundation \
      -o out/App Launcher/main.m jb_stage.c jb_root.c jb_cred.c \
      jb_hygiene.c jb_rollback.c jb_main.c jb_uaf.c out/jb_loader_blob.S

echo "== bundle + unsigned IPA =="
mkdir -p out/Payload/App.app
cp out/App out/Payload/App.app/
cp Launcher/Info.plist out/Payload/App.app/
cp out/payload_full.bin out/Payload/App.app/payload.bin
codesign --force --sign - --timestamp=none out/Payload/App.app \
    >/dev/null 2>&1 || true
(cd out && zip -qry app.ipa Payload)
ls -l out/app.ipa
