// jb_uaf.c — kernel read/write layer. Two CVEs are in play:
//   CVE-2026-64747  AppleAVE2 overflow -> kernel write primitive (fixed 26.6)
//   CVE-2026-86916  XNU UAF           -> kernel R/W            (fixed 26.7)
// Both are live on 26.1. STATUS (2026-12-12): no weaponized public
// exploit exists for either; the 64747 public PoC is reachability +
// analytically proven overflow math. So jb_uaf_open() now runs the
// 64747 reachability probe (jb_ave2.c) and reports the exact kernel
// gate reached, but still refuses to claim a primitive that is not
// there. Its return stays -1 until a real kread/kwrite exists.
//
// FILL (how to obtain): diff kernelcache.release.iPhone12,1 23B85 against
// a 26.7.x build with Ghidra/BinDiff, locate the 86916 fix (notes list
// candidates: vm_protect_privileged_from_untrusted removal, pager
// assertions, flow_divert_pcb_handle), identify the freed object + zone +
// reuse window, then implement jb_uaf_open():
//   1. reach the primitive from the app sandbox (the CVE is app-reachable);
//   2. free the object, reclaim it with a controllable allocation;
//   3. derive kbase: jb_uaf_slide() must return the *uniform* KASLR delta
//      (23B85 unslid base is 0xfffffff00700c000, JB_SLIDE_ALIGN 0x3FFF);
//   4. expose the reclaimed window as [base, base+len) to kread/kwrite.
// Until that lands, open() returns -1, jb_stage_kernel() fails at -41
// (a clean, logged refusal — no writes, no panic risk), and the app's
// self-test path still exercises the loader + RAM daemon.
//
// Everything below is real plumbing around the missing trigger: the
// window bookkeeping and the read/write entry points are what the stage
// calls once a primitive exists. They must never be reached with the
// trigger absent, so they refuse instead of touching memory.
#include <stdint.h>
#include <stddef.h>
#include "jb_proto.h"

static int      g_open;
static uint64_t g_win_base;
static uint64_t g_win_len;
static uint64_t g_slide;

int jb_uaf_open(void)
{
    // Step 1 of the 64747 chain: prove the door is reachable on THIS
    // device. The probe is IOKit-only, sandbox-safe, and fires the
    // overflow configure only after a real session cookie exists.
    struct jb_ave2_info vi;
    int prc = jb_ave2_probe(&vi);
    jb_log("ave2: rc=%d svc=%u ver=%s open1=%x open0=%x "
           "create=%x st=%x cfg=%x",
           prc, (unsigned)vi.service_found, vi.version,
           (unsigned)vi.open_type1_kr, (unsigned)vi.open_type0_kr,
           (unsigned)vi.create_kr, (unsigned)vi.create_status,
           (unsigned)vi.configure_kr);

    // A reached user client is a door, not a key: no kread/kwrite exists
    // until the configure gate is actually crossed and a primitive is
    // built on top. Refuse cleanly, leave no partial state behind.
    g_open = 0;
    g_win_base = 0;
    g_win_len = 0;
    g_slide = 0;
    return -1;
}

void jb_uaf_close(void)
{
    g_open = 0;
    g_win_base = 0;
    g_win_len = 0;
}

int jb_uaf_window(uint64_t *base, uint64_t *len)
{
    if (!g_open || !g_win_base || !g_win_len) return -1;
    if (base) *base = g_win_base;
    if (len) *len = g_win_len;
    return 0;
}

int jb_uaf_kread(uint64_t addr, void *buf, size_t len)
{
    // The read primitive is the reclaimed window itself; with the trigger
    // FILLed there is no window to read through. Refuse (never trap).
    (void)addr; (void)buf; (void)len;
    return g_open ? -1 : -1;
}

int jb_uaf_kwrite(uint64_t addr, const void *buf, size_t len)
{
    (void)addr; (void)buf; (void)len;
    return g_open ? -1 : -1;
}

uint64_t jb_uaf_slide(void)
{
    return g_slide;
}
