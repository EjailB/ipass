// inmem_loader.c — freestanding mini-dyld, v1 (alpha).
//
// Contract:
//   jb_loader_entry (naked): ldr x0,[sp]; bl jb_loader_work;
//                            mov x9,x0;    ldr x0,[sp]; br x9
//   jb_loader_work(args): status=JB_ST_MAP, parse payload, copy segments
//   into args->span, rebase to the span, bind/weak/lazy against the HOST's
//   dyld_all_image_infos, run __mod_init_func, return the LC_MAIN entry
//   (host VA). On failure: status.state=JB_ST_DEAD, status.error=code
//   (-201..-215), short reason at status+16, then the thread parks; the
//   app sees DEAD, calls jb_rollback, thread state is restored.
//
// Freestanding rules honoured here:
//   * no globals / no static data — everything lives on the 64 KB stack
//     or in args->{payload,span,status};
//   * no mach traps, no libc: memcpy/memset/memcmp are defined below
//     (the compiler may lower blocks/aggregates into calls to them);
//   * no switch statements — dense switches compile to jump tables of
//     absolute addresses, which die when the blob is copied to a new VA;
//   * string literals only (they sit in __TEXT,__cstring, inside the
//     extracted blob).
#include <stdint.h>
#include <stddef.h>
#include <mach-o/loader.h>      // MH_MAGIC_64, LC_*, segment/section structs
#include <mach-o/dyld_images.h> // dyld_all_image_infos + dyld_image_info
#include "jb_proto.h"

/* Darwin's <string.h> (pulled in by the mach headers) defines fortify
 * macros with these exact names. Undef them: otherwise `memcpy(...)` is
 * rewritten to __builtin___memcpy_chk (a libSystem symbol that cannot
 * exist here) and the definition below expands into garbage. */
#undef memcpy
#undef memset
#undef memcmp

#define JB_MAX_CMDS   512u
#define JB_MAX_SEGS   64u
#define JB_MAX_DYLIBS 64u
#define JB_MAX_IMAGES 8192u
#define JB_TRIE_DEPTH 128u
#define JB_MAX_INITS  512u
#define JB_MAX_BINDS  65536u

/* libc mirrors — identical signatures to <string.h> (restrict qualifiers
 * are not part of the type, so a libc prototype elsewhere is compatible).
 * The loader links with -nostdlib; if the compiler emits a call, it lands
 * here and the link stays closed. */
void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)c;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    while (n--) {
        if (*x != *y) return (int)*x - (int)*y;
        x++; y++;
    }
    return 0;
}

/* ld64 adds an implicit undefined reference to dyld_stub_binder whenever
 * lazy binding is on (the default without chained fixups), even for an
 * image with no stubs. There is no dyld here and l_stream() applies every
 * bind by hand, so the symbol is defined but never called; this only lets
 * the -nostdlib link close with -undefined error still enforced. */
void dyld_stub_binder(void)
{
    for (;;) __asm__ volatile("yield");
}

/* ---- bounds-checked readers ---------------------------------------- */
struct l_rd { const uint8_t *p, *end; int bad; };

static uint64_t l_uleb(struct l_rd *r)
{
    uint64_t v = 0;
    unsigned s = 0;
    for (;;) {
        if (r->p >= r->end || s > 63) { r->bad = 1; return 0; }
        uint8_t b = *r->p++;
        v |= (uint64_t)(b & 0x7fu) << s;
        s += 7;
        if (!(b & 0x80u)) return v;
    }
}

static int64_t l_sleb(struct l_rd *r)
{
    int64_t v = 0;
    unsigned s = 0;
    uint8_t b = 0;
    do {
        if (r->p >= r->end || s > 63) { r->bad = 1; return 0; }
        b = *r->p++;
        v |= (int64_t)(b & 0x7fu) << s;
        s += 7;
    } while (b & 0x80u);
    if ((b & 0x40u) && s < 64) v |= -(1LL << s);
    return v;
}

static const char *l_cstr(struct l_rd *r)
{
    const char *s = (const char *)r->p;
    while (r->p < r->end) if (*r->p++ == 0) return s;
    r->bad = 1;
    return "";
}

static size_t l_strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static int l_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

static const char *l_base(const char *p)   // basename (after last '/')
{
    const char *b = p;
    for (; *p; p++) if (*p == '/') b = p + 1;
    return b;
}

/* ---- context --------------------------------------------------------- */
struct l_seg { uint64_t vmaddr, vmsize, fileoff, filesize; };

struct l_ctx {
    struct jb_args *a;
    const uint8_t  *img;      // payload file (also its mach header)
    uint64_t        ilen;
    struct l_seg    seg[JB_MAX_SEGS];
    uint32_t        nseg;
    uint64_t        lo, hi;   // payload vmaddr span (guard segs excluded)
    uint64_t        base_vm;  // vmaddr of the __TEXT segment
    const char     *dylib[JB_MAX_DYLIBS];
    uint32_t        ndylib;
    uint64_t        entry_off;
    int             has_entry;
    uint64_t        reb_off, reb_len, bind_off, bind_len;
    uint64_t        weak_off, weak_len, lazy_off, lazy_len;
    uint64_t        exp_off, exp_len;
    int             has_dyld_info;
    uint64_t        self_base_rt;  // runtime address of __TEXT in the span
};

/* report + park: the app polls status, sees DEAD and rolls us back.
 * status+16..status+255 is inside the status page (one full page). */
__attribute__((noreturn))
static void l_fail(struct l_ctx *c, int code, const char *note)
{
    volatile uint32_t *st = (volatile uint32_t *)(uintptr_t)c->a->status;
    char *r = (char *)(uintptr_t)(c->a->status + 16);
    size_t i = 0;
    if (note) for (; note[i] && i < 200; i++) r[i] = note[i];
    r[i] = 0;
    st[2] = (uint32_t)code;
    __asm__ volatile("dmb ish" ::: "memory");
    st[1] = JB_ST_DEAD;
    __asm__ volatile("dmb ish" ::: "memory");
    for (;;) __asm__ volatile("yield");
}

/* ---- header parse ---------------------------------------------------- */
static int l_parse(struct l_ctx *c)
{
    if (c->ilen < sizeof(struct mach_header_64)) return -202;
    struct mach_header_64 mh;
    memcpy(&mh, c->img, sizeof mh);
    if (mh.magic != MH_MAGIC_64 || mh.ncmds > JB_MAX_CMDS) return -202;

    uint64_t off = sizeof mh;
    uint64_t lo = ~0ULL, hi = 0, base_vm = 0;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        struct load_command lc;
        if (off + 8 > c->ilen) return -202;
        memcpy(&lc, c->img + off, 8);
        if (lc.cmdsize < 8 || off + lc.cmdsize > c->ilen) return -202;

        if (lc.cmd == LC_SEGMENT_64) {
            if (lc.cmdsize < sizeof(struct segment_command_64)) return -202;
            struct segment_command_64 sc;
            memcpy(&sc, c->img + off, sizeof sc);
            struct l_seg s = { sc.vmaddr, sc.vmsize, sc.fileoff, sc.filesize };
            /* __PAGEZERO: filesize 0, initprot 0. It is a guard, not image
             * data — including it would stretch the span to 4 GB. This is
             * the exact rule jb_main.c payload_span() uses. */
            int guard = (s.filesize == 0 && sc.initprot == 0);
            if (!guard && s.vmsize) {
                if (s.vmaddr < lo) lo = s.vmaddr;
                if (s.vmaddr + s.vmsize > hi) hi = s.vmaddr + s.vmsize;
            }
            if (!guard && sc.segname[0] && !l_strcmp(sc.segname, "__TEXT"))
                base_vm = s.vmaddr;
            if (c->nseg < JB_MAX_SEGS) c->seg[c->nseg++] = s;
            else return -203;
        } else if (lc.cmd == LC_DYLD_INFO || lc.cmd == LC_DYLD_INFO_ONLY) {
            if (lc.cmdsize < sizeof(struct dyld_info_command)) return -202;
            struct dyld_info_command di;
            memcpy(&di, c->img + off, sizeof di);
            c->reb_off = di.rebase_off;   c->reb_len  = di.rebase_size;
            c->bind_off = di.bind_off;    c->bind_len = di.bind_size;
            c->weak_off = di.weak_bind_off; c->weak_len = di.weak_bind_size;
            c->lazy_off = di.lazy_bind_off; c->lazy_len = di.lazy_bind_size;
            c->exp_off = di.export_off;   c->exp_len  = di.export_size;
            c->has_dyld_info = 1;
        } else if (lc.cmd == LC_MAIN) {
            if (lc.cmdsize < sizeof(struct entry_point_command)) return -202;
            struct entry_point_command ep;
            memcpy(&ep, c->img + off, sizeof ep);
            c->entry_off = ep.entryoff;
            c->has_entry = 1;
        } else if (lc.cmd == LC_LOAD_DYLIB || lc.cmd == LC_LOAD_WEAK_DYLIB ||
                   lc.cmd == LC_REEXPORT_DYLIB || lc.cmd == LC_LOAD_UPWARD_DYLIB ||
                   lc.cmd == LC_LAZY_LOAD_DYLIB) {
            if (lc.cmdsize < sizeof(struct dylib_command)) return -202;
            struct dylib_command dc;
            memcpy(&dc, c->img + off, sizeof dc);
            if (dc.dylib.name.offset >= lc.cmdsize) return -202;
            if (c->ndylib >= JB_MAX_DYLIBS) return -203;
            c->dylib[c->ndylib++] =
                (const char *)(c->img + off + dc.dylib.name.offset);
        } else if (lc.cmd == LC_DYLD_CHAINED_FIXUPS) {
            return -205;                // payload must be -no_fixup_chains
        }
        off += lc.cmdsize;
    }
    if (lo == ~0ULL || hi <= lo || !base_vm) return -202;
    c->lo = lo;
    c->hi = hi;
    c->base_vm = base_vm;
    return 0;
}

/* ---- segment copy ---------------------------------------------------- */
static int l_copy(struct l_ctx *c)
{
    uint64_t span = c->a->span, slen = c->a->span_len;
    if (slen < c->hi - c->lo) return -204;
    for (uint32_t i = 0; i < c->nseg; i++) {
        struct l_seg *s = &c->seg[i];
        if (!s->filesize) continue;
        if (s->fileoff + s->filesize > c->ilen) return -215;
        if (s->vmaddr < c->lo || s->vmaddr + s->filesize > c->hi) return -215;
        memcpy((void *)(uintptr_t)(span + (s->vmaddr - c->lo)),
               c->img + s->fileoff, (size_t)s->filesize);
    }
    return 0;
}

/* ---- rebase ---------------------------------------------------------- */
// Advance rules follow ld64's writers (verified against the opcode table
// dyld's reader uses): DO_REBASE_* advances by 8 bytes per pointer; the
// ADD_ADDR forms then add the explicit ULEB/gap on top (the gap is the
// distance to the *next* slot, so the pointer size is not baked into it);
// ULEB_TIMES_SKIPPING advances by 8+skip every iteration.
static int l_rebase_one(struct l_ctx *c, uint32_t seg, uint64_t off)
{
    if (seg >= c->nseg) return -206;
    struct l_seg *s = &c->seg[seg];
    if (off + 8 > s->vmsize || s->vmaddr + off + 8 > c->hi) return -206;
    uint64_t *slot = (uint64_t *)(uintptr_t)(c->a->span +
                                            (s->vmaddr - c->lo) + off);
    uint64_t v = *slot;
    if (!v) return 0;                       // null slots are not rebased
    if (v < c->lo || v + 8 > c->hi) return -206;   // not an image pointer
    *slot = v + (c->a->span - c->lo);
    return 0;
}

static int l_rebase(struct l_ctx *c)
{
    if (!c->has_dyld_info || !c->reb_len) return 0;
    if (c->reb_off + c->reb_len > c->ilen) return -205;
    struct l_rd r = { c->img + c->reb_off,
                      c->img + c->reb_off + c->reb_len, 0 };
    uint32_t type = 0, seg = 0;
    uint64_t off = 0;
    while (r.p < r.end && !r.bad) {
        uint8_t op = *r.p++;
        uint8_t imm = op & 0x0fu, kind = op & 0xf0u;
        if (op == 0x00u) return 0;                       // DONE
        else if (kind == 0x10u) type = imm;
        else if (kind == 0x20u) { seg = (uint32_t)l_uleb(&r); off = l_uleb(&r); }
        else if (kind == 0x30u) off += l_uleb(&r);
        else if (kind == 0x40u) off += (uint64_t)imm * 8;
        else if (kind == 0x50u) {
            if (type != 1) return -207;                  // pointer64 only
            for (uint32_t i = 0; i < imm && !r.bad; i++) {
                if (l_rebase_one(c, seg, off)) return -206;
                off += 8;
            }
        } else if (kind == 0x60u) {
            if (type != 1) return -207;
            if (l_rebase_one(c, seg, off)) return -206;
            off += 8 + l_uleb(&r);
        } else if (kind == 0x70u) {
            uint64_t cnt = l_uleb(&r), skip = l_uleb(&r);
            if (type != 1) return -207;
            for (uint64_t i = 0; i < cnt && !r.bad; i++) {
                if (l_rebase_one(c, seg, off)) return -206;
                off += 8 + skip;
            }
        } else {
            return -206;
        }
    }
    return r.bad ? -206 : 0;
}

/* ---- symbol resolution ---------------------------------------------- */
// The payload's binds are resolved against the HOST process's own image
// list (args->dyld_info, fetched app-side via task_info(TASK_DYLD_INFO)).
// Export trie values are offsets from the image's preferred base; the
// runtime address is imageLoadAddress + value (dyld's own rule).
#ifndef LC_DYLD_EXPORTS_TRIE
#define LC_DYLD_EXPORTS_TRIE 0x80000033u
#endif

static int l_images(struct l_ctx *c, const struct dyld_image_info **arr,
                    uint32_t *n)
{
    if (!c->a->dyld_info) return -1;
    const struct dyld_all_image_infos *ai =
        (const struct dyld_all_image_infos *)(uintptr_t)c->a->dyld_info;
    if (!ai->infoArray || !ai->infoArrayCount ||
        ai->infoArrayCount > JB_MAX_IMAGES) return -1;
    *arr = ai->infoArray;
    *n = ai->infoArrayCount;
    return 0;
}

static int l_host_exp(const struct mach_header_64 *mh, const uint8_t **tp,
                      uint64_t *tlen)
{
    if (!mh || mh->magic != MH_MAGIC_64 || mh->ncmds > JB_MAX_CMDS)
        return -1;
    uint64_t off = sizeof *mh, tv = 0, eoff = 0, elen = 0;
    int have = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc =
            (const void *)((const uint8_t *)mh + off);
        if (lc->cmdsize < 8) return -1;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const void *)lc;
            if (!l_strcmp(sc->segname, "__TEXT")) tv = sc->vmaddr;
        } else if (lc->cmd == LC_DYLD_INFO || lc->cmd == LC_DYLD_INFO_ONLY) {
            const struct dyld_info_command *di = (const void *)lc;
            eoff = di->export_off;
            elen = di->export_size;
            have = 1;
        } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
            const struct linkedit_data_command *ld = (const void *)lc;
            eoff = ld->dataoff;
            elen = ld->datasize;
            have = 1;
        }
        off += lc->cmdsize;
    }
    if (!have || !elen || !tv) return -1;
    // map the file/cache offset to a runtime pointer through the segment
    // that contains it; every segment of an image shares one slide
    off = sizeof *mh;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc =
            (const void *)((const uint8_t *)mh + off);
        if (lc->cmdsize < 8) return -1;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const void *)lc;
            if (eoff >= sc->fileoff && eoff < sc->fileoff + sc->filesize) {
                *tp = (const uint8_t *)mh + (sc->vmaddr - tv) +
                      (eoff - sc->fileoff);
                *tlen = elen;
                return 0;
            }
        }
        off += lc->cmdsize;
    }
    return -1;
}

// Export trie walk: flags, terminal-size, terminal payload, children.
// Reexports return 0: the caller then falls back to a by-name search over
// every host image, which is what reexport chains resolve to anyway.
static uint64_t l_trie(const uint8_t *t, uint64_t tlen, const char *name,
                       uint64_t base_rt)
{
    uint64_t off = 0;
    const char *n = name;
    for (uint32_t depth = 0; depth < JB_TRIE_DEPTH; depth++) {
        if (off >= tlen) return 0;
        struct l_rd r = { t + off, t + tlen, 0 };
        uint64_t flags = l_uleb(&r);
        if (r.bad) return 0;
        if (flags & 0x08u) return 0;              // reexport: see above
        uint64_t term = l_uleb(&r);
        if (r.bad) return 0;
        const uint8_t *tp = r.p;
        if (term > (uint64_t)(r.end - tp)) return 0;
        if (*n == 0 && term) {
            struct l_rd tr = { tp, tp + term, 0 };
            uint64_t v = l_uleb(&tr);
            if (flags & 0x10u) v = l_uleb(&tr);   // stub+resolver: stub
            if (tr.bad) return 0;
            uint32_t kind = (uint32_t)(flags & 0x03u);
            if (kind == 0) return base_rt + v;
            if (kind == 2) return v;              // absolute
            return 0;                             // thread-local: no
        }
        struct l_rd cr = { tp + term, r.end, 0 };
        uint64_t nchild = l_uleb(&cr);
        if (cr.bad || nchild > 4096) return 0;
        size_t nl = l_strlen(n);
        uint64_t next = 0;
        for (uint64_t i = 0; i < nchild; i++) {
            const char *lab = l_cstr(&cr);
            uint64_t ch = l_uleb(&cr);
            if (cr.bad) return 0;
            size_t ll = l_strlen(lab);
            if (ll && ll <= nl && !memcmp(lab, n, ll)) {
                next = ch;
                n += ll;
                break;
            }
        }
        if (!next) return 0;
        off = next;
    }
    return 0;
}

static uint64_t l_resolve(struct l_ctx *c, uint32_t ordinal, const char *sym,
                          int *found)
{
    *found = 0;
    const struct dyld_image_info *arr = 0;
    uint32_t n = 0;
    int have = (l_images(c, &arr, &n) == 0);

    if (ordinal == 0 || ordinal > c->ndylib) {
        if (c->has_dyld_info && c->exp_len &&
            c->exp_off + c->exp_len <= c->ilen) {
            uint64_t r = l_trie(c->img + c->exp_off, c->exp_len, sym,
                                c->self_base_rt);
            if (r) { *found = 1; return r; }
        }
    } else if (have) {
        const char *want = c->dylib[ordinal - 1];
        const char *wb = l_base(want);
        for (uint32_t i = 0; i < n; i++) {
            const char *ip = arr[i].imageFilePath;
            if (!ip) continue;
            if (l_strcmp(ip, want) && l_strcmp(l_base(ip), wb)) continue;
            const uint8_t *t;
            uint64_t tl;
            if (!l_host_exp((const struct mach_header_64 *)
                            arr[i].imageLoadAddress, &t, &tl)) {
                uint64_t r = l_trie(t, tl, sym,
                                    (uint64_t)(uintptr_t)arr[i].imageLoadAddress);
                if (r) { *found = 1; return r; }
            }
        }
    }
    if (!have) return 0;
    for (uint32_t i = 0; i < n; i++) {             // reexport fallback
        const uint8_t *t;
        uint64_t tl;
        if (l_host_exp((const struct mach_header_64 *)
                       arr[i].imageLoadAddress, &t, &tl)) continue;
        uint64_t r = l_trie(t, tl, sym,
                            (uint64_t)(uintptr_t)arr[i].imageLoadAddress);
        if (r) { *found = 1; return r; }
    }
    return 0;
}

/* ---- bind ------------------------------------------------------------ */
static int l_bind_one(struct l_ctx *c, uint32_t seg, uint64_t off,
                      uint32_t ordinal, const char *sym, int weak,
                      int64_t addend, uint32_t *binds)
{
    if (seg >= c->nseg) return -207;
    struct l_seg *s = &c->seg[seg];
    if (off + 8 > s->vmsize || s->vmaddr + off + 8 > c->hi) return -207;
    if (++*binds > JB_MAX_BINDS) return -207;

    int found;
    uint64_t addr = l_resolve(c, ordinal, sym, &found);
    uint64_t *slot = (uint64_t *)(uintptr_t)(c->a->span +
                                            (s->vmaddr - c->lo) + off);
    if (!found) {
        if (weak) { *slot = 0; return 0; }     // weak import: leave null
        l_fail(c, -211, sym);                  // names the symbol
    }
    *slot = addr + (uint64_t)addend;
    return 0;
}

// One interpreter for bind / weak_bind / lazy_bind: DONE resets the
// state and keeps scanning (lazy streams are a sequence of DONE-separated
// entries; the non-lazy stream's trailing padding parses as repeated
// DONE and is inert).
static int l_stream(struct l_ctx *c, uint64_t soff, uint64_t slen,
                    int weak_default, uint32_t *binds)
{
    if (!slen) return 0;
    if (soff + slen > c->ilen) return -207;
    struct l_rd r = { c->img + soff, c->img + soff + slen, 0 };
    uint32_t ordinal = 0, seg = 0;
    uint64_t off = 0;
    const char *sym = "";
    int symweak = weak_default;
    int64_t addend = 0;

    while (r.p < r.end && !r.bad) {
        uint8_t op = *r.p++;
        uint8_t imm = op & 0x0fu, kind = op & 0xf0u;
        if (op == 0x00u) {
            ordinal = 0; seg = 0; off = 0;
            sym = ""; symweak = weak_default; addend = 0;
            continue;
        } else if (kind == 0x10u) {
            ordinal = imm;
        } else if (kind == 0x20u) {
            ordinal = (uint32_t)l_uleb(&r);
        } else if (kind == 0x30u) {
            sym = l_cstr(&r);
            symweak = weak_default || (imm & 0x08u);   // BIND_SYMBOL_FLAGS_WEAK_IMPORT
        } else if (kind == 0x40u) {
            /* SET_TYPE_IMM: arm64 has exactly one bind type (pointer);
             * consume, do not branch on a value we cannot honour. */
        } else if (kind == 0x50u) {
            addend = l_sleb(&r);
        } else if (kind == 0x60u) {
            seg = (uint32_t)l_uleb(&r);
            off = l_uleb(&r);
        } else if (kind == 0x70u) {
            off += l_uleb(&r);
        } else if (kind == 0x80u) {
            if (l_bind_one(c, seg, off, ordinal, sym, symweak, addend, binds))
                return -207;
            off += 8;
        } else if (kind == 0x90u) {
            if (l_bind_one(c, seg, off, ordinal, sym, symweak, addend, binds))
                return -207;
            off += 8 + l_uleb(&r);
        } else if (kind == 0xa0u) {
            if (l_bind_one(c, seg, off, ordinal, sym, symweak, addend, binds))
                return -207;
            off += 8 + (uint64_t)imm * 8;
        } else if (kind == 0xb0u) {
            uint64_t cnt = l_uleb(&r), skip = l_uleb(&r);
            for (uint64_t i = 0; i < cnt && !r.bad; i++) {
                if (l_bind_one(c, seg, off, ordinal, sym, symweak, addend,
                               binds))
                    return -207;
                off += 8 + skip;
            }
        } else {
            return -207;
        }
        __asm__ volatile("" ::: "memory");     // keep addend/ordinal live
    }
    return r.bad ? -207 : 0;
}

static int l_bind_all(struct l_ctx *c)
{
    uint32_t binds = 0;
    if (!c->has_dyld_info) return c->ndylib ? 0 : -205;
    int rc = l_stream(c, c->bind_off, c->bind_len, 0, &binds);
    if (!rc) rc = l_stream(c, c->weak_off, c->weak_len, 1, &binds);
    if (!rc) rc = l_stream(c, c->lazy_off, c->lazy_len, 0, &binds);
    return rc;
}

/* ---- mod_init + LC_MAIN --------------------------------------------- */
static int l_inits(struct l_ctx *c)
{
    struct mach_header_64 mh;
    memcpy(&mh, c->img, sizeof mh);
    uint64_t off = sizeof mh;
    uint32_t count = 0;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        struct load_command lc;
        if (off + 8 > c->ilen) return -213;
        memcpy(&lc, c->img + off, 8);
        if (lc.cmdsize < 8 || off + lc.cmdsize > c->ilen) return -213;
        if (lc.cmd == LC_SEGMENT_64 &&
            lc.cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 sc;
            memcpy(&sc, c->img + off, sizeof sc);
            uint64_t so = off + sizeof sc;
            for (uint32_t j = 0; j < sc.nsects; j++) {
                if (so + sizeof(struct section_64) > off + lc.cmdsize)
                    return -213;
                struct section_64 s;
                memcpy(&s, c->img + so, sizeof s);
                so += sizeof s;
                if ((s.flags & 0xffu) != S_MOD_INIT_FUNC_POINTERS) continue;
                if (s.addr < c->lo || s.addr + s.size > c->hi) return -213;
                uint64_t n = s.size / 8;
                for (uint64_t k = 0; k < n; k++) {
                    if (++count > JB_MAX_INITS) return -213;
                    uint64_t p = *(uint64_t *)(uintptr_t)
                        (c->a->span + (s.addr - c->lo) + k * 8);
                    if (!p) continue;
                    void (*fn)(void *, void *, void *, void *, void *) =
                        (void (*)(void *, void *, void *, void *, void *))
                        (uintptr_t)p;
                    fn(0, 0, 0, 0, 0);   // argc/argv/envp/apple/vars: zeros
                }
            }
        }
        off += lc.cmdsize;
    }
    return 0;
}

static uint64_t l_entry(struct l_ctx *c)
{
    for (uint32_t i = 0; i < c->nseg; i++) {
        struct l_seg *s = &c->seg[i];
        if (c->entry_off >= s->fileoff &&
            c->entry_off < s->fileoff + s->filesize)
            return c->a->span + (s->vmaddr - c->lo) +
                   (c->entry_off - s->fileoff);
    }
    return 0;
}

/* ---- entry ----------------------------------------------------------- */
static uint64_t jb_loader_work(struct jb_args *a) __attribute__((used));
static uint64_t jb_loader_work(struct jb_args *a)
{
    if (!a || !a->payload || !a->status || !a->span || !a->span_len) {
        for (;;) __asm__ volatile("yield");
    }
    volatile uint32_t *st = (volatile uint32_t *)(uintptr_t)a->status;
    if (st[0] != JB_MAGIC) for (;;) __asm__ volatile("yield");
    st[1] = JB_ST_MAP;
    st[3] = 1;   // watchdog stage: parse
    __asm__ volatile("dmb ish" ::: "memory");

    struct l_ctx c;
    memset(&c, 0, sizeof c);
    c.a = a;
    c.img = (const uint8_t *)(uintptr_t)a->payload;
    c.ilen = a->payload_len;

    int rc = l_parse(&c);
    if (rc) l_fail(&c, rc, "hdr");
    c.self_base_rt = a->span + (c.base_vm - c.lo);
    st[3] = 2;   // copy
    rc = l_copy(&c);
    if (rc) l_fail(&c, rc, "seg");
    st[3] = 3;   // rebase
    rc = l_rebase(&c);
    if (rc) l_fail(&c, rc, "reb");
    st[3] = 4;   // bind
    rc = l_bind_all(&c);
    if (rc) l_fail(&c, rc, "bind");
    st[3] = 5;   // inits
    rc = l_inits(&c);
    if (rc) l_fail(&c, rc, "ini");
    if (!c.has_entry) l_fail(&c, -214, "main");
    uint64_t e = l_entry(&c);
    if (!e) l_fail(&c, -214, "ent");
    st[3] = 6;   // jumping to payload entry

    __asm__ volatile("dmb ish" ::: "memory");
    return e;
}

__attribute__((naked, noreturn)) void jb_loader_entry(void)
{
    __asm__ volatile(
        "ldr x0, [sp]\n"
        "bl  _jb_loader_work\n"
        "mov x9, x0\n"
        "ldr x0, [sp]\n"
        "br  x9\n");
}

