# ezpezlemon — iOS 26.1 RAM-only jailbreak (alpha)

Цель: iPhone 11 (`iPhone12,1`, 23B85) → jailbreak **целиком в RAM**.
На диске остаётся только сам launcher-апп. Перезагрузка = сток, восстановление
не нужно (semi-tethered by construction). Ни одной записи в APFS: всё, что
делает цепочка, живёт в анонимной памяти процесса-хоста.

## Что уже работает (alpha)

| слой | файл | статус |
|---|---|---|
| launcher UI + фазы | `Launcher/main.m` | готов |
| region builder / hijack | `jb_main.c` | готов |
| in-memory mini-dyld | `inmem_loader.c` | готов |
| RAM file daemon (mach_msg) | `ramfsd.m` | готов |
| kernel stage | `jb_stage.c` | готов |
| root (cred/swap/flags) | `jb_root.c`, `jb_cred.c` | готов |
| rollback (thread state) | `jb_rollback.c` | готов |
| UAF CVE-2026-86916 | `jb_uaf.c` | **FILL**: триггера нет в паблике |

Следствие: боевая цепочка честно останавливается на `stage_kernel: -41`
(чистый отказ, ничего не пишется). Self-test путь работает без эксплойта:
тот же лоадер + демон поднимаются в **своей** задаче приложения, поэтому
проверяются RWX-маппинг, rebase/bind, `__mod_init_func`, mach_msg-сервер и
чтение файлов из встроенного tar. Худший случай self-test — креш приложения,
не паника.

## Сборка (GitHub Actions, macOS runner)

Локальный компилятор не нужен: сборка идёт на `macos-15` (настоящий Xcode,
iOS SDK, `ld64`, `codesign`).

1. Создай репозиторий на GitHub (можно private).
2. Залей каталог (см. «Как залить» ниже).
3. Actions → workflow **build-ipa** → Run workflow (или просто push в `main`).
4. Дождись зелёного job, скачай артефакт **jb-alpha-ipa** → внутри `app.ipa`.

Что делает CI:
- `node check_balance.js` (+ `Launcher`), `node check_symbols.js`;
- grep-запрет на `NSLog|os_log|shm_open|MAP_SHARED|fopen|assert(|system(`;
- `bash build.sh` → `out/app.ipa` (arm64, ad-hoc signed).

## Установка на телефон

IPA подписан ad-hoc, поэтому переподписываем своим Apple ID (free, 7 дней):

- **Sideloadly** (Windows/macOS) — Apple ID + пароль app-specific;
- либо **ESign / AltStore** на устройстве.

Trust: Настройки → Основные → VPN и управление устройством → доверять профилю.

## Что должно быть в логе

```
== run <дата> ==
payload.bin: NNNNN bytes
stage_kernel: -41 (UAF FILL — см. jb_uaf.c)
ram_only(self): 0
payload READY nodes=N
LISTDIR rc=0:
hello.txt
etc/passwd
READ hello.txt rc=0 size=15:
hello from RAM
== done ==
```

Если `ram_only(self)` вернул `-15` — iOS не дал RWX на анонимной памяти
(это и есть первый probe, см. `jb_main.c`). Если `payload DEAD err=-2xx` —
код лоадера/демона; строка причины лежит по адресу `status+16` и печатается
в лог.

## Коды ошибок (кратко)

- loader `-201..-215`: аргументы/заголовок/сегменты/span/чейнед-фиксапы/
  rebase/bind/ordinal/trie/symbol/reexport/inits/LC_MAIN;
- stage `-30..-86`, `-41` = UAF trigger отсутствует;
- root A `-100..-105`, B `-110..-119`, C `-120..-125`;
- `ram_only` `-1..-24` (`-15` = RWX protect отказан);
- демон: `-220` (slot 6), `-221` (send right), `-222` (нет порта).

## Правила безопасности

- никаких файловых дескрипторов и файловых маппингов в цепочке;
- каждая запись в kernel проверяется read-back;
- паника = ребут в сток, restore не нужен;
- кнопка volume-up не требуется (её роль нигде не используется).

## Структура

```
Launcher/        app (UI, цепочка, self-test, rpc)
jb_*.c/h         kernel-слой, root, hygiene, rollback, region builder
inmem_loader.c   freestanding mini-dyld (собирается в blob)
ramfsd.m         payload daemon (tar index + mach_msg)
gen_loader.js    __TEXT blob + entry offset из LC_SYMTAB
build.sh         сборка IPA на macOS
check_*.js       статические проверки (гоняются в CI)
fw/, ref/        дампы ядра и research-заметки (в сборку не входят)
```
