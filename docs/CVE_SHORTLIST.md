# CVE shortlist — iPhone 11 (`iPhone12,1`), iOS 26.1 (23B85)

Дата: 2026-12-12. Источники: Apple Security Advisories (26.1/26.6/26.6.1),
Google TAG / iVerify (DarkSword), burrejak22/ios-26-jailbreak-research,
eddinos2/CVE-2026-64747, ByteV0rtex/CVE-2026-65343.

**Правило отбора:** устройство на 26.1, значит годятся только баги,
пропатченные ПОСЛЕ 26.1. Всё, что зафиксировано в самой 26.1, — мёртвое.

---

## 0. Уже исправлено в 26.1 — НЕ ТРАТИТЬ ВРЕМЯ

| CVE | Компонент | Роль | Почему мимо |
|---|---|---|---|
| CVE-2025-43398 | Kernel | kernel memory handling | фикс ровно в 26.1 |
| CVE-2025-43510 | Kernel (COW → mediaplaybackd) | sandbox escape (DarkSword) | фикс ровно в 26.1 |
| CVE-2025-43520 | Kernel (VFS race) | kernel R/W (DarkSword) | фикс ровно в 26.1 |

DarkSword-цепочка целиком построена на багах, которые 26.1 и закрывает.
Поэтому «взять DarkSword» на 26.1 нельзя.

---

## 1. Kernel code execution (app → kernel) — главный интерес для root

| CVE | Компонент | Тип | Fixed in | Публичный PoC | Заметки |
|---|---|---|---|---|---|
| **CVE-2026-64747** | AVEVideoEncoder / AppleAVE2 | 32-bit overflow размера LRB → heap/DART corruption → kernel code exec | 26.6 | **да**: eddinos2 — полный RE wire-протокола + reachability PoC | iPhone 11+ явно в списке Apple; capability-gate может отсечь overflow-размеры; не weaponized |
| CVE-2026-84607 | AVEVideoEncoder | race → kernel code exec из sandbox | 26.7 | нет | burre: «deprioritized, другой trigger shape» |
| CVE-2026-86916 | XNU Kernel | UAF → arbitrary code with kernel privileges | 26.7 | нет | Wang Yu; в burre помечен «Partial» |
| CVE-2026-112468/69/70 | AppleAVE2 | OOB write (Hcamael-family) | 26.7.2 | panic подтверждён на 26.6.2 (burre) | кандидат в write-примитив |
| CVE-2026-112466 | AppleAVE2 | OOB read → KASLR | 26.7.2 | burre top priority, не триггернут | infoleak |
| CVE-2026-112689 | AVEVideoEncoder | kernel memory corruption | 26.7.2 | нет | Franco Belman |
| CVE-2026-28968 | Kernel | OOB write → corrupt kernel memory | 26.6 | нет | Calif.io |
| CVE-2026-84507/84561/84566/84599 | Kernel | memory corruption | 26.7 / 26.7.2 | нет | STAR Labs и др. |
| CVE-2026-65350 / 112514 / 112516 / 112517 | Kernel | UAF | 26.7.x | нет | Pangu, STAR Labs и др. |

## 2. KASLR / kernel infoleak

| CVE | Компонент | Тип | Fixed in | Публичный PoC | Заметки |
|---|---|---|---|---|---|
| **CVE-2026-65343** | AppleKeyStore | OOB read → kernel ptr leak → KASLR | 26.6.1 | **да**: ByteV0rtex (sideload app, без entitlement) | на физ. iOS 26 SE-подпись уходит в `ctkd` XPC; прямой AKS заблокирован sandbox'ом → нужен post-sandbox |
| CVE-2026-112466 | AppleAVE2 | OOB read → KASLR | 26.7.2 | burre: не триггернут | альтернатива 65343 |
| CVE-2026-65405 / 112665 / 84530 / 84622 / 65359 / 113910 / 112476 / 112515 / 112554 | разные | info disclosure | 26.7+ | нет | пул запасных |
| CVE-2026-43687 | Kernel (via NFS) | kernel memory disclosure | 26.7 | нет | нужен NFS-вектор |

## 3. Root / privilege escalation

| CVE | Компонент | Тип | Fixed in | Публичный PoC | Заметки |
|---|---|---|---|---|---|
| CVE-2026-43689 | XNU Kernel | permissions issue: «app gains root» | 26.7 | burre тестировал на устройстве → EPERM | по факту chroot entitlement bypass, работает только из root; Apple-текст оптимистичнее реальности |

## 4. Sandbox escape (нужен, если вход через WebKit)

| CVE | Компонент | Тип | Fixed in | Публичный PoC | Заметки |
|---|---|---|---|---|---|
| **CVE-2025-14174** | ANGLE (WebGL/Metal) | OOB write | 26.2 | **да**: Satirush, houseofint3 | WebContent → GPU process; стадия 2 DarkSword |
| CVE-2026-84624 | CoreML | sandbox escape | 26.7.x | нет | доступ к restricted files |
| CVE-2026-65363 | Security framework | sandbox escape | 26.7.x | нет | |
| CVE-2026-112690 | App Store WebContent | sandbox escape | 26.7.x | нет | Cisco Talos |

## 5. WebKit / JSC entry (нужен, если старт со страницы)

| CVE | Компонент | Тип | Fixed in | Публичный PoC | Заметки |
|---|---|---|---|---|---|
| **CVE-2026-112659** | JavaScriptCore (DFG Spread) | type confusion | 26.7.2 | анализ в burre | самый контролируемый примитив |
| **CVE-2026-43715** | WebKit (CSSFontFace) | UAF → memory corruption | 26.5.2 / 26.7 | jailbreak-research опубликован 2026-11-01 | кандидат во вход |
| CVE-2026-112623 | WebKit | UAF → RCE | 26.7.2 | нет | |
| CVE-2026-86974 / 113949 | WebKit | type confusion | 26.7.x | нет | |

---

## Рекомендуемая цепочка (app-only, без браузера)

```
Stage 1  CVE-2026-64747   AVEVideoEncoder OOB → kernel write primitive
         └ если capability-gate режет размеры → CVE-2026-112468 (Hcamael OOB)
                                              или CVE-2026-112689
Stage 2  CVE-2026-65343   AppleKeyStore OOB read → KASLR slide
         └ fallback: CVE-2026-112466 (AppleAVE2 OOB read)
Stage 3  cred swap (jb_root.c / jb_cred.c) → uid 0
Stage 4  persistent rootless bootstrap (/var/jb) → Sileo
```

Альтернатива с веб-входом:

```
CVE-2025-14174 (ANGLE OOB, WebContent→GPU)
  → sandbox escape (CVE-2026-84624 / 65363 / 112690)
  → CVE-2026-64747 → root
```

## Честные оговорки

- Ни по 64747, ни по 84607, ни по 86916 нет готового weaponized-эксплойта под
  26.1/A13. 64747 — самый документированный (полный wire-протокол + математика
  overflow), но у автора PoC «reachability only», без живого overflow.
- 65343 на физическом устройстве требует уже выйти из sandbox (AKS через ctkd).
- Всё равно это настоящая exploit-разработка с итерациями на телефоне, а не
  «собрал и заработало».

## Скачанные исходники (`out/cve/`)

- `64747_poc_ave2_reach.c`, `64747_ave2_wire.h`, `64747_WIRE_FORMAT.md`,
  `64747_FIRE_READY.md` — eddinos2/CVE-2026-64747
- `65343_poc_aks_oob.m`, `65343_README.md` — ByteV0rtex/CVE-2026-65343
- `burre_ave2_oob_poc.m`, `burre_ave2_poc.m`, `burre_landscape.md`,
  `burre_112659.md`, `burre_strategy.md`, `burre_84607.md` —
  burrejak22/ios-26-jailbreak-research

## Device evidence (2026-12-12, iPhone12,1 / iOS 26.1 / 23B85)

First live run of the 64747 reachability probe:

```
ave2: svc=1 ver= o1=e00002e2 o0=e00002e2 crt=0 st=0 cfg=0
```

- `svc=1` — `AppleAVE2Driver` is in the IORegistry and visible to the app.
- `o1 = o0 = 0xe00002e2` = `kIOReturnNotPermitted` from `IOServiceOpen`,
  for both user-client types. The wall is at open, before `CREATE`:
  sandbox/entitlement, not a wire-format mismatch.
- `crt/st/cfg = 0` because no client was ever obtained, so the configure
  gate (and the 64747 overflow path) was never reached.
- `ver=` empty — the service node does not publish a version under the
  conventional keys. The launcher now scans all properties for
  `*version*` and accepts both `CFString` and `CFData`.

**Consequence:** CVE-2026-64747 is not reachable from a sideloaded app on
26.1 as-is. The next stage is a sandbox escape, not more AVE2 protocol
work. The launcher also maps a small IOKit surface (IOSurfaceRoot,
IOAccelerator, AppleJPEGDriver, AppleAVD, ANE, AKS, AMFI) to distinguish
an AVE2-specific denial from a wholesale sandbox wall.

Separately, the self-test reported `payload parse failed` when
`macho_len == payload_len` (a bare Mach-O without the appended tar). That
was a false negative in the launcher, not a corrupted payload: the parser
now reports magic/ncmds/lo/hi/mend and accepts a tar-less image.

### Root cause: the signing tool rewrites payload.bin

The device bundle's `payload.bin` is 78 128 bytes, while the built file is
70 752. The extra bytes are not a different build:

| | built | on device |
|---|---|---|
| ncmds | 17 | 18 |
| Mach-O end (`__LINKEDIT` fo+fs) | 66 656 | 78 128 |
| total | 70 752 (66 656 + 4 096 tar) | 78 128 |

Sideloadly/ESign treats `payload.bin` as a Mach-O (it starts with
`0xfeedfacf`), adds `LC_CODE_SIGNATURE` (ncmds 17 -> 18), appends a
7 376-byte signature after the tar and extends `__LINKEDIT` to EOF:
`70 752 + 7 376 = 78 128`. The tar now sits inside `__LINKEDIT`'s file
range, so `macho_len` becomes the whole file and `tar_len` becomes 0.

**Fix (v6):** `payload.bin` ships as a bare Mach-O; `rootfs.tar` is a
separate bundle resource (signing tools leave non-Mach-O files alone); the
launcher concatenates them in RAM after signing. Expected on device:
`payload.bin: ~74032`, `rootfs.tar: 4096`, `macho=~74032 tar=4096`,
`nodes>0`.

### IOKit surface (same device run)

```
iok: IOSurfaceRoot          found=1 open=0
iok: AppleJPEGDriver        found=1 open=0
iok: AppleAVD               found=1 open=e00002c7
iok: AppleKeyStore          found=1 open=0
iok: AppleMobileFileIntegrity found=1 open=e00002e2
```

- The wall is **not global**: IOSurfaceRoot, AppleJPEGDriver and
  AppleKeyStore open from the sandbox; AMFI and AVE2 return
  `kIOReturnNotPermitted`; AppleAVD type 0 returns `kIOReturnUnsupported`
  (`0xe00002c7`), so its client type must be swept (v6 does types 0..3).
- `AppleKeyStore open=0` matters for CVE-2026-65343: the OOB-read path
  needs a direct AKS client, and we now have one. The open challenge is
  the ACM session handle, not the service itself.

### Real class names (v7 run, IORegistry scan)

`scanned=957 interesting=14`. Guessed names were wrong; these are the
classes the kernel actually publishes (type-0 open):

```
H1xANELoadBalancer        e00002c7   AGXAcceleratorG12P_B0     e00002c7
H11ANEIn                  e00002c7   AGXArmFirmwareMapper      e00002c7
AppleVTempDispatcher      e00002c7   AGXFirmwareKextG12RTBuddy e00002c7
AppleChestnutDisplayPMU   e00002c7   ANEClientHints            e00002c7
IOSurfaceRoot             0          AppleAVD                  e00002c7
AppleJPEGDriver           0          AppleAVE2Driver           e00002e2
AppleKeyStore             0          AppleSMCSensorDispatcher  e00002c2
```

- `e00002c2` = `kIOReturnBadArgument`.
- **Every** GPU/ANE/AVD/ISP class returns `kIOReturnUnsupported`, and
  AppleAVD stays unsupported across types 0..3. That is not a wrong-name
  problem any more: the media and accelerator clients are simply not
  vended to a sandboxed app. CVE-2026-112415/112416 (AppleAVD) are out.
- The only open surfaces on 23B85 are `IOSurfaceRoot`, `AppleJPEGDriver`
  and `AppleKeyStore`. Nothing else in the scan is a door.

### RPC transport: descriptor rejected with MACH_SEND_INVALID_TYPE

First v7 run reported `LISTDIR rc=268435471` — the raw code finally
surfaced instead of `KERN_FAILURE`. `0x1000000F` is
`MACH_SEND_INVALID_TYPE` (xnu `osfmk/mach/message.h`).

Exact cause: `mach_msg_port_descriptor_t` is
`{ name; pad1; pad2:16; disposition:8; type:8 }`, and its `type` field is
the **descriptor kind** (`MACH_MSG_PORT_DESCRIPTOR = 0`), not a port-right
type. The launcher stored `MACH_MSG_TYPE_PORT_SEND` (0x11) there, so
`ipc_kmsg_measure_descriptors_from_user()` rejected the message with
`MACH_SEND_INVALID_TYPE` before any right was copied and before the
daemon saw the request.

Fix: use the canonical send-once receipt. The client sets
`msgh_bits = MACH_MSGH_BITS(COPY_SEND, MAKE_SEND_ONCE)` and puts the
reply port in `msgh_local_port`; the server replies to
`request.msgh_local_port`. This is what the kernel's copyout does anyway
(`ipc_kmsg_copyout_header`: `msgh_local_port = reply_name`,
`msgh_remote_port = dest_name`), and it removes the descriptor entirely.
The descriptor form stays as a fallback, now with
`type = MACH_MSG_PORT_DESCRIPTOR`, and the daemon accepts both.

The v8 run ended immediately after `daemon state=3 nodes=2 err=0`, before
any `rpc` line, so the failure is inside the first call and is not a
daemon problem. v9 therefore makes the (now correct) descriptor path
primary and logs the call step by step: `rpc op=N srv=X ptype=Y` before
the send, `sent via descriptor|receipt` after it, and both transport
codes if neither is accepted. The `ptype` bits also prove whether the
published server name carries a send right at all.

v10 added a mach_msg self-test, a bounded RPC that cannot silently eat
the log, and per-reply daemon counters. It broke the silence:

```
mach selftest: send=0 recv=268451844    = MACH_RCV_TOO_LARGE (0x10004004)
daemon served=1 reply_kr=10000008       = MACH_SEND_MSG_TOO_SMALL (0x10000008)
```

The daemon was fine all along: it got the request (`served=1`) and
answered. The reply was dropped because `mach_msg_trap_send()` (xnu
`osfmk/ipc/mach_msg.c`) rejects send sizes that are not 4-aligned:
`(send_msg_size & 3) -> MACH_SEND_MSG_TOO_SMALL`. The LISTDIR reply was
`sizeof(struct jb_rep_hdr) + strlen("hello.txt\netc/passwd\n")` =
48 + 21 = **69 bytes** — not a multiple of 4. The client waited on the
receive forever.

The selftest's `MACH_RCV_TOO_LARGE` was a bug in the selftest itself:
its receive buffer was 28 bytes, smaller than message + trailer, and the
kernel requires room for the trailer on top of the message.

v11 fixes all three sites:

- `ramfsd.m reply()`: `msgh_size = (sizeof *h + n + 3) & ~3` — every
  reply is 4-aligned (the tail is just unused bytes).
- `Launcher rpc()` receive buffer: `sizeof(struct jb_rep_hdr) + 4096 +
  JB_MSG_TRAILER (0x80)`.
- `phase_mach_selftest`: receive struct carries `JB_MSG_TRAILER` padding.

v11 on device — the transport is DONE:

```
mach selftest: send=0 recv=0 magic=abcd id=4a42
LISTDIR rc=0: ./hello.txt ./etc/passwd
READ ./hello.txt rc=0 size=15: hello from RAM
daemon served=1 reply_kr=0
```

The RAM daemon fully works: tar index, mach_msg request/reply, file
serving, all in RAM, zero APFS writes. The harness that broke from v4
(signature, descriptors, alignment) is closed.

### AKS / CVE-2026-65343 (v12)

With the transport proven, the only open door left on 23B85 is
`AppleKeyStore` (open=0; every AGX/ANE/AVD class returned
`kIOReturnUnsupported`, AVE2 `kIOReturnNotPermitted`). v12 adds an AKS
probe to the launcher:

- `jb_aks.c` (pure C): dlsym `IOConnectCallMethod`, a `DYLD_INTERPOSE`
  hook (static `__DATA,__interpose`, no runtime GOT write -> no SIGBUS
  on 26.x) that captures the first nonzero 16-byte ACM handle seen in an
  in-process AKS call, plus the kptr-scan probe.
- `jb_aks_se.m` (Objective-C): creates a Secure-Enclave EC key
  (no-biometric ACL), signs a 32-byte message (forces Security.framework
  to talk to AppleKeyStore via IOKit in-process), deletes the key.

Expected on device:

```
aks: rc=? resolve=? capture=? conn=? handle=?
aks: probe_kr=... outsz=... kptrs=... slide=...
```

`capture=1` + a nonzero handle would be the first real ACM session
handle and the green light to run the `declared_length=0x800` selector
sweep. `capture=0` means the SE path went through `ctkd`/XPC (as the
26.6 PoC warns) — the gate stays honest, no bogus selectors fired.

v13 on device: `capture=0` (SE sign went to `ctkd`/XPC, the interpose
saw nothing) and AKS `open=0` from the sandbox. So v13 adds the PoC's
own fallback — the **read-only zero-handle sweep**: open AppleKeyStore
directly (IOServiceMatching/IOServiceOpen via dlsym), replay selectors
1..163 with an all-zero ACM handle and `declared_length=0x800`, scan the
output for `0xfffffff0xxxxxxxx` pointers. Pure read; worst case every
selector rejects the zero handle. Log lines now include `se_key` and
`first_sel`.

v13 ran the sweep but reported only `probe_kr=0 outsz=0 kptrs=0` — which
could not say whether every selector *rejected* the zero handle or the
calls never reached the driver at all. v14 adds a per-code tally for the
whole sweep: `kr ok=… iokit=… fail=… other=… last=…` plus `outsz_max`
and `sel_changed` (selectors that touched the output). With that, the
next run distinguishes "ACM validation refused the zero handle" (all
`iokit`/`fail`) from "delivery broken" (`other`), which decides whether
the AKS door is closed for good or just needs a different message shape.

### Auto log upload (v15)

No more transcribing the screen: after `== done ==` the app POSTs the
persistent `run.log` to `https://paste.rs/` (HTTPS, body = the log) and
prints the paste URL as `LOG: <url>`. The user just installs, opens,
and pastes that one URL back. Nothing else leaves the device; the upload
is best-effort (on failure the log stays on screen/file as before).

v15/v14 device run finally answered the sweep question: `kr ok=2
iokit=67 fail=0 other=94 last=e00002c2` — **two selectors answered
KERN_SUCCESS with a zero handle**, so AKS is not fully walled off. But
which two, and what the 94 "other" codes were, was not logged. v16 adds:

- `aks: OK sel=N used=M` for every selector that answered KERN_SUCCESS
  (and how many bytes of output it actually touched — the "used" slot
  now carries the last byte that differs from the fill, instead of a
  boolean);
- `aks: OTH sel=N kr=X used=M` for the first 16 non-iokit non-success
  codes, so the 94 "other" are named, not a number;
- real output length in `outsz` for a leaking selector.

