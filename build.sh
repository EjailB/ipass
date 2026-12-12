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
# classic (non-chained) fixups, because the payload mirror relies on the
# same interpretation; the blob itself carries no fixups. ld64 refuses a
# dynamic iOS executable that does not link libSystem, and its implicit
# lazy-bind helper `dyld_stub_binder` cannot be satisfied from inside the
# executable. So link libSystem (-nostartfiles keeps crt1/_main out) and
# extract only __TEXT: the loader never runs under dyld, our own thread
# jumps into it, so the dylib dependency is dead metadata in the file.
clang $CF -nostartfiles -Wl,-e,_jb_loader_entry -Wl,-no_fixup_chains \
      -o out/loader.macho out/loader.o
UNDEF=$(nm -u out/loader.macho | awk 'NF{print $NF}' | sort -u || true)
BAD=$(printf '%s\n' "$UNDEF" | grep -v '^$' | grep -vE '^_?dyld_stub_binder$' || true)
if [ -n "$BAD" ]; then
  echo "FATAL: loader has unexpected undefined symbols:"; echo "$BAD"; exit 1
fi
echo "loader undefined symbols: ${UNDEF:-none} (allowed set: _dyld_stub_binder)"
node gen_loader.js out/loader.macho out

echo "== payload daemon =="
clang $CF -x c -O2 -c ramfsd.m -o out/payload.o
# -nostartfiles: no crt1/_main; -e sets LC_MAIN to our naked entry, which
# the loader reads. libSystem stays linked so the daemon's mach_msg /
# strcmp binds resolve against the host's own images at load time.
clang $CF -nostartfiles -Wl,-e,_jb_payload_start -Wl,-no_fixup_chains \
      -o out/payload.macho out/payload.o

echo "== rootfs tar (separate resource) =="
rm -rf out/rootfs
mkdir -p out/rootfs/etc
printf 'hello from RAM\n' > out/rootfs/hello.txt
printf 'root:x:0:0:root:/:/bin/sh\n' > out/rootfs/etc/passwd
tar --format=ustar -cf out/payload.tar -C out/rootfs .
# payload.bin stays a bare Mach-O. Re-signing tools (Sideloadly/ESign)
# treat any file starting with 0xfeedfacf as a Mach-O: they append their
# signature and extend __LINKEDIT to EOF. If the tar were concatenated,
# that extension would swallow it (device 2026-12-12: 66656+4096 became
# 78128 and tar_len=0). The tar therefore travels as its own resource,
# and the launcher concatenates the two in RAM after signing.

echo "== launcher app (arm64 ONLY) =="
# ramfsd.m is linked into the app as well: the alpha self-test calls
# jb_payload_work() directly (signed code) instead of executing the
# loader blob from RWX memory. Same daemon, same protocol, no hijack.
clang $CF -fobjc-arc -O2 -I. -framework UIKit -framework Foundation \
      -framework IOKit -framework Security \
      -o out/App Launcher/main.m jb_stage.c jb_root.c jb_cred.c \
      jb_hygiene.c jb_rollback.c jb_main.c jb_uaf.c jb_ave2.c \
      jb_aks.c jb_aks_se.m ramfsd.m \
      out/jb_loader_blob.S

echo "== bundle + unsigned IPA =="
mkdir -p out/Payload/App.app
cp out/App out/Payload/App.app/
cp Launcher/Info.plist out/Payload/App.app/
cp out/payload.macho out/Payload/App.app/payload.bin
cp out/payload.tar out/Payload/App.app/rootfs.tar
codesign --force --sign - --timestamp=none out/Payload/App.app \
    >/dev/null 2>&1 || true
(cd out && zip -qry app.ipa Payload)
ls -l out/app.ipa
