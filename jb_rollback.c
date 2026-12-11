// jb_rollback.c — the undo half of the hijack. jb_hijack_arm() runs
// BEFORE jb_main touches the victim thread: it snapshots host, victim,
// region and the victim's ORIGINAL thread state into file-static
// storage. From that moment every failure path in jb_main is a single
// jb_rollback() call, and rollback puts the world back byte-for-byte:
//
//   1. victim thread state -> exact snapshot (pc, sp, all regs)
//   2. region deallocated in the host (loader/payload/args/status/stack)
//   3. host task resumed (jb_main suspends before arming)
//   4. snapshot cleared — a second rollback is a no-op, never a double
//      restore of stale state
//
// Zero flash writes by construction: everything undone here was RAM.
#include <mach/mach.h>
#include <mach/thread_status.h>
#include <string.h>
#include "jb_proto.h"

static struct {
    int               armed;
    task_t            host;
    thread_act_t      victim;
    mach_vm_address_t region;
    mach_vm_size_t    len;
    arm_thread_state64_t orig;      // victim state BEFORE any change
    mach_msg_type_number_t orig_n;
} g_snap;

// called by jb_main BEFORE thread_get_state/thread_set_state: the
// state read here is by definition the pristine one
void jb_hijack_arm(task_t host, thread_act_t victim,
                   mach_vm_address_t region, mach_vm_size_t len)
{
    memset(&g_snap, 0, sizeof g_snap);

    g_snap.host   = host;
    g_snap.victim = victim;
    g_snap.region = region;
    g_snap.len    = len;
    g_snap.orig_n = ARM_THREAD_STATE64_COUNT;

    // if the snapshot read fails the hijack must not proceed — clear
    // armed so jb_rollback() refuses instead of restoring garbage
    if (thread_get_state(victim, ARM_THREAD_STATE64,
                         (thread_state_t)&g_snap.orig, &g_snap.orig_n)) {
        memset(&g_snap, 0, sizeof g_snap);
        return;
    }
    g_snap.armed = 1;
}

int jb_rollback(void)
{
    if (!g_snap.armed) return -50;      // nothing to undo (or arm failed)

    // 1. thread state first: while the host is suspended the victim
    //    cannot run, so restoring pc/sp before freeing the region means
    //    it can never execute into a half-freed mapping
    thread_set_state(g_snap.victim, ARM_THREAD_STATE64,
                     (thread_state_t)&g_snap.orig, g_snap.orig_n);

    // 2. region — every byte of the injection disappears
    if (g_snap.region && g_snap.len)
        vm_deallocate(g_snap.host, (vm_address_t)g_snap.region,
                      (vm_size_t)g_snap.len);

    // 3. resume last: until here the host could not observe anything
    task_resume(g_snap.host);

    memset(&g_snap, 0, sizeof g_snap);  // 4. one-shot: idempotent
    return 0;
}
