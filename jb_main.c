// jb_main.c — v2: region builder + victim hijack + status-page handshake.
// Layout in host: [loader][payload][args][status page][stack].
// The victim's [sp] points at a word holding &args: no x0 setter exists
// on opaque arm64e thread state, so the loader reads args from [sp]
// itself (naked first instruction: ldr x0, [sp]; b real_entry).
//
// BUILD NOTE: the launcher target must be arm64 ONLY (not arm64e).
// arm_thread_state64_t is opaque under arm64e and the direct __pc/__sp
// writes below will not compile — that is deliberate: a raw pc into an
// arm64e-signed world is exactly the mistake this contract forbids.
//
// Every failure AFTER jb_hijack_arm() goes through jb_rollback():
// thread state byte-for-byte back, region freed, host resumes clean.
#include <mach/mach.h>
#include <mach/task_info.h>     // task_dyld_info_data_t (host's dyld list)
#include <mach/thread_status.h>
#include <string.h>
#include "jb_proto.h"

// build step: loader -> flat blob (ld -r -b binary); entry offset is
// resolved from the loader's own map and emitted into jb_loader_off.h
// at build time (nm on the loader object — not a magic number).
extern const uint8_t  jb_loader_blob[];
extern const uint64_t jb_loader_blob_size;
extern const uint64_t jb_loader_entry_off;   // offset of jb_loader_entry

extern void jb_hijack_arm(task_t host, thread_act_t victim,
                          mach_vm_address_t region, mach_vm_size_t len);
extern int  jb_rollback(void);

// Self-test hook (alpha): when the app targets its OWN task, the caller
// parks a dedicated thread in mach_msg and passes its port here, so
// pick_victim() cannot grab the UI thread. self_mode also tells
// jb_ram_only not to task_suspend(host) — that would freeze the caller.
static thread_act_t g_hint_victim;
static int          g_hint_self;

void jb_ram_only_hint(thread_act_t victim, int self_mode)
{
    g_hint_victim = victim;
    g_hint_self = self_mode;
}

#define JB_STACK_LEN (64u << 10)
#define JB_PAGE      0x1000ULL

static uint64_t pg_up(uint64_t v) { return (v + (JB_PAGE - 1)) & ~(JB_PAGE - 1); }

// ---- payload header parse (app side) ---------------------------------
// jb_main must know two numbers BEFORE allocating: the vmaddr span of
// all LC_SEGMENT_64 (the in-host loader is freestanding — it cannot
// mach_vm_allocate, so the span lives INSIDE the single region and
// jb_rollback keeps covering everything with one deallocate), and the
// macho length (the tar is appended right after the macho file).
// Constants are ABI-fixed (mach-o/loader.h) and inlined as #defines so
// this file stays self-contained — no mach-o header dependency.
#define JB_MH_MAGIC_64   0xfeedfacfu   // mach-o/loader.h, arm64
#define JB_LC_SEGMENT_64 0x19u         // mach-o/loader.h
#define JB_MAX_NCMDS     512u          // unbounded-counts guard

static int payload_span(const uint8_t *p, size_t len,
                        uint64_t *lo_out, uint64_t *hi_out,
                        uint64_t *macho_len_out,
                        struct jb_payload_layout *diag)
{
    if (diag) {
        memset(diag, 0, sizeof *diag);
        diag->reason = -1;
        if (p && len >= 4) memcpy(&diag->magic, p, 4);
    }
    if (!p || len < 32) return -1;
    uint32_t magic, ncmds;
    memcpy(&magic, p, 4);
    memcpy(&ncmds, p + 16, 4);
    if (diag) diag->ncmds = ncmds;
    if (magic != JB_MH_MAGIC_64) {
        if (diag) diag->reason = -2;
        return -1;
    }
    if (ncmds > JB_MAX_NCMDS) {
        if (diag) diag->reason = -3;
        return -1;
    }

    uint64_t lo = ~0ULL, hi = 0, mend = 0;
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8 > len) {
            if (diag) diag->reason = -4;
            return -1;
        }
        uint32_t cmd, cmdsize;
        memcpy(&cmd, p + off, 4);
        memcpy(&cmdsize, p + off + 4, 4);
        if (cmdsize < 8 || off + cmdsize > len) {
            if (diag) diag->reason = -5;
            return -1;
        }
        if (cmd == JB_LC_SEGMENT_64) {
            if (cmdsize < 72) {
                if (diag) diag->reason = -6;
                return -1;
            }
            uint64_t vmaddr, vmsize, fileoff, filesize;
            uint32_t initprot;
            memcpy(&vmaddr,   p + off + 24, 8);
            memcpy(&vmsize,   p + off + 32, 8);
            memcpy(&fileoff,  p + off + 40, 8);
            memcpy(&filesize, p + off + 48, 8);
            memcpy(&initprot, p + off + 60, 4);
            // __PAGEZERO (filesize 0, initprot 0) is a guard, not image
            // data: including it would stretch the span to 4 GB and the
            // 64 MB cap below would refuse every payload. The loader
            // (inmem_loader.c) uses this exact same rule for its `lo`.
            int guard = (filesize == 0 && initprot == 0);
            if (vmsize && !guard) {
                if (vmaddr < lo) lo = vmaddr;
                if (vmaddr + vmsize > hi) hi = vmaddr + vmsize;
            }
            if (fileoff + filesize > mend) mend = fileoff + filesize;
        }
        off += cmdsize;
    }
    if (diag) {
        diag->lo        = lo;
        diag->hi        = hi;
        diag->macho_len = mend;
    }
    if (lo == ~0ULL || hi <= lo || mend == 0 || mend > len) {
        if (diag) diag->reason = -7;
        return -1;
    }
    if (diag) {
        diag->reason = 0;
        // tar follows the Mach-O; "ustar" is the magic field at +257 of
        // the first 512-byte header. A bare Mach-O (no tar) is legal
        // input to jb_ram_only, so the absence of tar is diagnostics,
        // not a parse failure.
        if (mend + 262 <= len && memcmp(p + mend + 257, "ustar", 5) == 0) {
            diag->tar_off = mend;
            diag->tar_len = len - mend;
        }
    }
    *lo_out        = lo;
    *hi_out        = hi;
    *macho_len_out = mend;
    return 0;
}

int jb_payload_layout(const void *payload, size_t len,
                      struct jb_payload_layout *out)
{
    uint64_t lo = 0, hi = 0, ml = 0;
    if (!out) return -1;
    return payload_span((const uint8_t *)payload, len,
                        &lo, &hi, &ml, out);
}

uint64_t jb_payload_macho_len(const void *payload, size_t len)
{
    uint64_t lo = 0, hi = 0, ml = 0;
    if (!payload || payload_span((const uint8_t *)payload, len,
                                 &lo, &hi, &ml, NULL))
        return 0;
    return ml;
}

// Victim pick: prefer a thread parked in shared executable memory —
// libsystem_kernel's mach_msg is SM_SHARED (file-backed dylib), the
// main binary and stacks are SM_COW. A thread blocked in mach_msg has
// a stable pc and is not mid-computation: hijacking it loses nothing.
// Fallback: first thread with a non-zero pc (v1 heuristic, kept).
static int pick_victim(task_t host, thread_act_t *out)
{
    thread_act_array_t list = NULL;
    mach_msg_type_number_t cnt = 0;
    if (task_threads(host, &list, &cnt) || !cnt) return -20;

    thread_act_t fallback = 0;
    for (mach_msg_type_number_t i = 0; i < cnt; i++) {
        arm_thread_state64_t st;
        mach_msg_type_number_t n = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(list[i], ARM_THREAD_STATE64,
                             (thread_state_t)&st, &n))
            continue;
        if (!st.__pc) continue;
        if (!fallback) fallback = list[i];

        vm_address_t addr = (vm_address_t)st.__pc;
        vm_size_t sz = 0;
        natural_t depth = 0;
        vm_region_submap_info_data_64_t ri;
        mach_msg_type_number_t ric = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = vm_region_recurse_64(host, &addr, &sz, &depth,
                                                (vm_region_recurse_info_t)&ri,
                                                &ric);
        if (kr == KERN_SUCCESS &&
            (ri.protection & VM_PROT_EXECUTE) &&
            ri.share_mode == SM_SHARED) {
            *out = list[i];              // parked in a shared lib: ideal
            vm_deallocate(mach_task_self(), (vm_address_t)list,
                          cnt * sizeof(thread_act_t));
            return 0;
        }
    }

    int rc = -21;
    if (fallback) { *out = fallback; rc = 0; }
    vm_deallocate(mach_task_self(), (vm_address_t)list,
                  cnt * sizeof(thread_act_t));
    return rc;
}

int jb_ram_only(task_t host, const void *payload, size_t payload_len,
                mach_vm_address_t *status_out)
{
    if (!host || !payload || !payload_len) return -1;
    if (payload_len > JB_MAX_IMAGE) return -2;
    if (!jb_loader_blob_size ||
        jb_loader_entry_off >= jb_loader_blob_size) return -3;

    // payload parse BEFORE any allocation: vmaddr span (loader cannot
    // mach_vm_allocate) and macho length (tar is appended after it)
    uint64_t p_lo = 0, p_hi = 0, macho_len = 0;
    if (payload_span(payload, payload_len, &p_lo, &p_hi, &macho_len, NULL))
        return -17;
    uint64_t span_len = pg_up(p_hi - p_lo);
    if (!span_len || span_len > (64ull << 20)) return -17;

    // the loader resolves the payload's binds against the HOST's dyld
    // image list; that userland address comes from task_info — fetched
    // HERE where the libc API exists, so the loader stays trap-free
    task_dyld_info_data_t tdi;
    mach_msg_type_number_t tdc = TASK_DYLD_INFO_COUNT;
    if (task_info(host, TASK_DYLD_INFO, (task_info_t)&tdi, &tdc) !=
            KERN_SUCCESS || !tdi.all_image_info_addr)
        return -16;

    // region layout — every boundary page-aligned so no straddling page
    // can be half-written if the host faults mid-copy. The payload
    // SPAN rides inside the same allocation: jb_rollback frees exactly
    // this one region, so the span dies with it (RAM-only, no orphans).
    const uint64_t loader_at  = 0;
    const uint64_t payload_at = pg_up(loader_at + jb_loader_blob_size);
    const uint64_t args_at    = pg_up(payload_at + payload_len);
    const uint64_t st_at      = pg_up(args_at + sizeof(struct jb_args));
    const uint64_t stack_at   = st_at + JB_PAGE;
    const uint64_t span_at    = pg_up(stack_at + JB_STACK_LEN);
    const uint64_t total      = span_at + span_len;

    // iOS has no mach_vm.h: vm_* is the 64-bit-safe interface on arm64.
    vm_address_t region = 0;
    if (vm_allocate(host, &region, (vm_size_t)total, VM_FLAGS_ANYWHERE))
        return -10;

    // pre-arm failures: free the region ourselves, no rollback needed
#define PREFAIL(code) do { \
        vm_deallocate(host, region, (vm_size_t)total); \
        return (code); \
    } while (0)

    if (vm_write(host, (vm_address_t)(region + loader_at),
                 (vm_offset_t)jb_loader_blob,
                 (mach_msg_type_number_t)jb_loader_blob_size))
        PREFAIL(-11);
    if (vm_write(host, (vm_address_t)(region + payload_at),
                 (vm_offset_t)payload,
                 (mach_msg_type_number_t)payload_len))
        PREFAIL(-12);

    struct jb_args a = {
        .payload     = region + payload_at,
        .payload_len = (mach_vm_size_t)payload_len,
        .status      = region + st_at,
        .span        = region + span_at,
        .span_len    = (mach_vm_size_t)span_len,
        .dyld_info   = tdi.all_image_info_addr,
        .tar         = payload_len > macho_len
                       ? region + payload_at + macho_len : 0,
        .tar_len     = payload_len > macho_len
                       ? payload_len - macho_len : 0,
        .srv_out     = region + st_at + JB_SRV_OFF,
        .self_mode   = 0,
    };
    if (vm_write(host, (vm_address_t)(region + args_at),
                 (vm_offset_t)&a, (mach_msg_type_number_t)sizeof a))
        PREFAIL(-13);

    // magic proves the page is ours: a stale or zeroed page can never
    // be mistaken for a handshake by the app's poller
    struct jb_status st = { .magic = JB_MAGIC, .state = JB_ST_EMPTY };
    if (vm_write(host, (vm_address_t)(region + st_at),
                 (vm_offset_t)&st, (mach_msg_type_number_t)sizeof st))
        PREFAIL(-14);

    // one protect for the whole allocation: the loader must EXECUTE
    // (it runs from loader_at) and the loader must WRITE (it fills the
    // span with segment copies and bind fixups). Failure here is a
    // clean PRE-arm exit — this call is the probe for "does iOS 26
    // allow RWX on a tfp-owned task's anonymous memory", and the
    // answer must never be discovered by crashing backboardd.
    if (vm_protect(host, region, (vm_size_t)total, 0,
                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE))
        PREFAIL(-15);

    // from here on: hijack armed, every exit is jb_rollback()
    // self-test: host is our own task — task_suspend(self) would freeze
    // the calling thread too, so suspend only the hinted victim.
    thread_act_t hint = g_hint_victim;
    int self = g_hint_self || (host == mach_task_self());
    g_hint_victim = 0;
    g_hint_self = 0;

    if (!self) task_suspend(host);

    thread_act_t victim = 0;
    int rc = 0;
    if (hint) victim = hint; else rc = pick_victim(host, &victim);
    if (rc) { if (!self) task_resume(host); PREFAIL(rc); }
    if (self) {
        thread_suspend(victim);
        // a thread parked in mach_msg is not stopped until it leaves the
        // kernel wait; abort the wait so it becomes state we can replace
        thread_abort_safely(victim);
    }

    jb_hijack_arm(host, victim, region, (mach_vm_size_t)total);

    arm_thread_state64_t ts;
    mach_msg_type_number_t tsn = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(victim, ARM_THREAD_STATE64,
                         (thread_state_t)&ts, &tsn)) {
        jb_rollback(); return -22;
    }

    // fresh stack inside the region; args pointer rides at [sp]
    const uint64_t sp = region + stack_at + JB_STACK_LEN - 16;
    const uint64_t entry = region + jb_loader_entry_off;
    {
        uint64_t args_word = region + args_at;
        if (vm_write(host, (vm_address_t)sp, (vm_offset_t)&args_word,
                     (mach_msg_type_number_t)sizeof args_word)) {
            jb_rollback(); return -23;
        }
    }

    ts.__sp = sp;
    ts.__pc = entry;
    if (thread_set_state(victim, ARM_THREAD_STATE64,
                         (thread_state_t)&ts, tsn)) {
        jb_rollback(); return -24;
    }

    if (self) thread_resume(victim); else task_resume(host);

    if (status_out) *status_out = region + st_at;
    return 0;   // thread runs the loader; status page carries the rest
}
