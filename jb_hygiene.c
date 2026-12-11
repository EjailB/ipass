// jb_hygiene.c — RAM-only helpers. Every allocation here is anonymous
// private memory (MAP_ANON|MAP_PRIVATE): no fd, no path, no flash write
// possible. Shared mappings are deliberately absent from this file — they
// are one bug away from a flash write, and this project does not ship that
// bug. jb_log goes to stderr only: no files, no unified logging (which
// would touch the datastore on disk).
#include <mach/mach.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "jb_proto.h"

// page-granular: mach_vm_write copies in page units downstream, and a
// non-page size would make jb_free's length argument drift
#define JB_ALIGN 4096u

static size_t round_up(size_t n)
{
    return (n + (JB_ALIGN - 1)) & ~(size_t)(JB_ALIGN - 1);
}

void *jb_alloc(size_t n)
{
    if (!n) return NULL;
    size_t sz = round_up(n);
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                   MAP_ANON | MAP_PRIVATE, -1, 0);
    return (p == MAP_FAILED) ? NULL : p;
}

void jb_free(void *p, size_t n)
{
    if (!p || !n) return;
    munmap(p, round_up(n));
}

// ---- status page handshake -------------------------------------------
// The page lives in HOST RAM (mach_vm_* through the host task port).
// magic is the proof it is ours: a stale or zeroed page can never be
// mistaken for a handshake. Every set is read back and compared —
// a write that did not land is a failed handshake, not "probably fine".
// iOS has no mach_vm.h: the vm_* family is the 64-bit-safe interface there
// (vm_address_t/vm_size_t are 64-bit on arm64), so these are the calls.
int jb_status_set(task_t host, mach_vm_address_t status,
                  uint32_t state, uint32_t error, uint32_t nodes)
{
    if (!host || !status) return -1;
    struct jb_status s = {
        .magic  = JB_MAGIC,
        .state  = state,
        .error  = error,
        .nodes  = nodes,
    };
    if (vm_write(host, (vm_address_t)status, (vm_offset_t)&s,
                 (mach_msg_type_number_t)sizeof s))
        return -2;

    struct jb_status back;
    vm_size_t got = 0;
    if (vm_read_overwrite(host, (vm_address_t)status, sizeof back,
                          (vm_address_t)&back, &got) ||
        got != sizeof back)
        return -3;
    if (memcmp(&back, &s, sizeof s) != 0) return -4;
    return 0;
}

int jb_status_get(task_t host, mach_vm_address_t status,
                  struct jb_status *out)
{
    if (!host || !status || !out) return -1;
    struct jb_status s;
    vm_size_t got = 0;
    if (vm_read_overwrite(host, (vm_address_t)status, sizeof s,
                          (vm_address_t)&s, &got) ||
        got != sizeof s)
        return -2;
    if (s.magic != JB_MAGIC) return -3;   // not ours: stale or zeroed
    *out = s;
    return 0;
}

// stderr only — no files, ever. Deliberately not snprintf-to-buffer
// first: this runs pre-root and post-root alike, and stderr in the
// launcher app is the one log sink that cannot touch flash here.
void jb_log(const char *fmt, ...)
{
    if (!fmt) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}
