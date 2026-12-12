// ramfsd.m — payload RAM file daemon (pure C; build with `-x c` so no
// ObjC runtime is pulled in). Runs inside the host process on the hijacked
// thread, after inmem_loader.c has mapped this image into args->span.
//
// Lifecycle: INDEX (walk the embedded tar, args->tar) -> READY (mach port
// allocated in the host + published on task special port JB_SLOT_SRV).
// The app polls the status page, then task_get_special_port(host,
// JB_SLOT_SRV) and speaks jb_req_hdr/jb_rep_hdr over mach_msg.
//
// Status/error stores are plain (we ARE the task); reply path is a
// mach_msg SEND to the explicit reply port descriptor the client passed.
#include <mach/mach.h>
#include <string.h>
#include "jb_proto.h"

#define JB_REP_INLINE 4096u
#define JB_MAX_NODES  256u

struct jb_node {
    char name[128];
    uint64_t off;      // absolute offset of data inside the tar blob
    uint64_t size;
};

static struct jb_node g_node[JB_MAX_NODES];
static uint32_t g_nodes;
static const uint8_t *g_tar;
static mach_port_t g_srv;
static volatile uint32_t *g_status;
static uint8_t g_rep[sizeof(struct jb_rep_hdr) + JB_REP_INLINE]
    __attribute__((aligned(8)));

/* ---- tar (ustar) ----------------------------------------------------- */
static uint64_t tar_octal(const uint8_t *p, size_t n)
{
    uint64_t v = 0;
    size_t i = 0;
    while (i < n && p[i] == ' ') i++;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++)
        v = v * 8 + (uint64_t)(p[i] - '0');
    return v;
}

static void index_tar(const uint8_t *tar, uint64_t len)
{
    uint64_t off = 0;
    while (off + 512 <= len && g_nodes < JB_MAX_NODES) {
        const uint8_t *h = tar + off;
        int empty = 1;
        for (size_t i = 0; i < 512; i++) if (h[i]) { empty = 0; break; }
        if (empty) break;                       // end-of-archive marker
        uint64_t size = tar_octal(h + 124, 12);
        char type = (char)h[156];
        uint64_t data = off + 512;
        if (type == '0' || type == 0) {
            struct jb_node *n = &g_node[g_nodes];
            size_t i = 0;
            for (; i < sizeof n->name - 1 && h[i]; i++)
                n->name[i] = (char)h[i];
            n->name[i] = 0;
            n->off = data;
            n->size = size;
            if (n->name[0] && data + size <= len) g_nodes++;
        }
        off = data + ((size + 511) & ~511ULL);
    }
}

static const char *norm(const char *p)
{
    while (*p == '/') p++;
    if (p[0] == '.' && p[1] == '/') p += 2;
    while (*p == '/') p++;
    return p;
}

static struct jb_node *node_find(const char *path)
{
    const char *want = norm(path);
    for (uint32_t i = 0; i < g_nodes; i++) {
        const char *a = g_node[i].name;
        if (!strcmp(a, want)) return &g_node[i];
        if (a[0] == '.' && a[1] == '/' && !strcmp(a + 2, want))
            return &g_node[i];
    }
    return 0;
}

/* ---- reply ----------------------------------------------------------- */
static void reply(kern_return_t status, uint64_t total, const void *data,
                  uint32_t n, mach_port_t rp, int once)
{
    if (!rp) return;
    struct jb_rep_hdr *h = (struct jb_rep_hdr *)(void *)g_rep;
    uint8_t *dst = (uint8_t *)h + sizeof *h;
    if (n > JB_REP_INLINE) n = JB_REP_INLINE;
    memset(h, 0, sizeof *h);
    // A classic request hands us a send-once receipt; consuming it with
    // MOVE_SEND_ONCE is what frees the caller's reply port. A complex
    // request (fallback path) hands us a full send right instead.
    h->head.msgh_bits = MACH_MSGH_BITS(once ? MACH_MSG_TYPE_MOVE_SEND_ONCE
                                            : MACH_MSG_TYPE_MOVE_SEND, 0);
    h->head.msgh_remote_port = rp;
    h->status = status;
    h->total = total;
    h->data_len = n;
    if (n && data && data != dst) memcpy(dst, data, n);
    h->head.msgh_size = (mach_msg_size_t)((sizeof *h + n + 3u) & ~3u);
    // mach_msg_trap_send() rejects send sizes that are not 4-aligned
    // (mach_msg.c: (send_msg_size & 3) -> MACH_SEND_MSG_TOO_SMALL). The
    // LISTDIR reply was sizeof *h + 21 = 69 bytes, so the kernel dropped
    // the reply while the client kept waiting: reply_kr=10000008 with
    // served=1. Pad to 4 now. The buffer is sized for the max inline
    // case, padding is just unused tail.
    mach_msg_return_t mr = mach_msg(&h->head, MACH_SEND_MSG, h->head.msgh_size,
                                    0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE,
                                    MACH_PORT_NULL);
    // Publish transport progress: the client prints these after the call,
    // so served=0 means the request never reached us and served=1 with a
    // non-zero reply_kr means our answer never left.
    if (g_status) {
        g_status[JB_SERVED_OFF / 4] += 1;
        g_status[JB_REPLY_KR_OFF / 4] = (uint32_t)mr;
        __asm__ volatile("dmb ish" ::: "memory");
    }
}

/* ---- server ---------------------------------------------------------- */
static void serve(void)
{
    union { struct jb_req_hdr q; uint8_t raw[1024]; } u;
    for (;;) {
        memset(&u, 0, sizeof u);
        if (mach_msg(&u.q.head, MACH_RCV_MSG, 0, sizeof u, g_srv,
                     MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) != MACH_MSG_SUCCESS)
            continue;

        // A non-complex request carries the reply port in msgh_local_port:
        // the kernel's copyout maps the sender's local right there
        // (ipc_kmsg_copyout_header). A complex request carries it in the
        // explicit descriptor instead.
        mach_port_t rp;
        int once = 0;
        if (u.q.head.msgh_bits & MACH_MSGH_BITS_COMPLEX) {
            rp = u.q.reply.name;
        } else {
            rp = u.q.head.msgh_local_port;
            once = 1;
        }
        if (u.q.path_len >= sizeof u.q.path) {
            if (rp) mach_port_deallocate(mach_task_self(), rp);
            continue;
        }
        u.q.path[u.q.path_len] = 0;

        if (u.q.op == JB_OP_READ) {
            struct jb_node *nd = node_find(u.q.path);
            if (!nd) { reply(KERN_INVALID_ARGUMENT, 0, 0, 0, rp, once); continue; }
            uint64_t off = u.q.offset, len = u.q.len;
            if (off > nd->size) off = nd->size;
            if (len > nd->size - off) len = nd->size - off;
            reply(KERN_SUCCESS, nd->size,
                  (const void *)(uintptr_t)(g_tar + nd->off + off),
                  (uint32_t)len, rp, once);
        } else if (u.q.op == JB_OP_STAT) {
            struct jb_node *nd = node_find(u.q.path);
            reply(nd ? KERN_SUCCESS : KERN_INVALID_ARGUMENT,
                  nd ? nd->size : 0, 0, 0, rp, once);
        } else if (u.q.op == JB_OP_LISTDIR) {
            char *out = (char *)g_rep + sizeof(struct jb_rep_hdr);
            uint32_t used = 0;
            const char *pre = norm(u.q.path);
            size_t pl = strlen(pre);
            if (pl && pre[pl - 1] == '/') pl--;
            for (uint32_t i = 0; i < g_nodes && used + 160 < JB_REP_INLINE; i++) {
                const char *nm = g_node[i].name;
                if (pl && strncmp(nm, pre, pl)) continue;
                const char *rest = nm + (pl ? pl : 0);
                while (*rest == '/') rest++;
                size_t rl = strlen(rest);
                if (!rl) continue;
                memcpy(out + used, rest, rl);
                used += (uint32_t)rl;
                out[used++] = '\n';
            }
            reply(KERN_SUCCESS, used, out, used, rp, once);
        } else {
            reply(KERN_INVALID_ARGUMENT, 0, 0, 0, rp, once);
        }
    }
}

__attribute__((noreturn))
static void payload_dead(volatile uint32_t *st, uint32_t code)
{
    st[2] = code;
    __asm__ volatile("dmb ish" ::: "memory");
    st[1] = JB_ST_DEAD;
    __asm__ volatile("dmb ish" ::: "memory");
    for (;;) __asm__ volatile("yield");
}

// Non-static on purpose: the alpha self-test links this file into the
// launcher and calls it directly (signed code, no RWX, no hijack). The
// loader path still enters through jb_payload_start below.
void jb_payload_work(struct jb_args *a) __attribute__((used));
void jb_payload_work(struct jb_args *a)
{
    if (!a || !a->status || a->status == 0)
        for (;;) __asm__ volatile("yield");
    volatile uint32_t *st = (volatile uint32_t *)(uintptr_t)a->status;
    if (st[0] != JB_MAGIC) for (;;) __asm__ volatile("yield");
    g_status = st;

    st[1] = JB_ST_INDEX;
    __asm__ volatile("dmb ish" ::: "memory");
    if (a->tar && a->tar_len) {
        g_tar = (const uint8_t *)(uintptr_t)a->tar;
        index_tar(g_tar, a->tar_len);
    }

    mach_port_t rcv = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &rcv)
            != KERN_SUCCESS)
        payload_dead(st, 0xFFFFFF22u);          // -222: no port
    if (mach_port_insert_right(mach_task_self(), rcv, rcv,
                               MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS)
        payload_dead(st, 0xFFFFFF23u);          // -221: no send right
    // Publish the name first: in the self-test the app shares our port
    // namespace and can use it even when slot 6 is refused. Cross-task
    // this cell is written but the app ignores it (foreign namespace).
    if (a->srv_out)
        *(volatile uint32_t *)(uintptr_t)a->srv_out = (uint32_t)rcv;
    if (a->self_mode) {
        // Same task: the published name is a usable send right, and slot
        // 6 (TASK_PAGED_LEDGER_PORT) is left untouched on purpose.
    } else if (task_set_special_port(mach_task_self(), JB_SLOT_SRV, rcv)
                   != KERN_SUCCESS) {
        payload_dead(st, 0xFFFFFF24u);          // -220: slot refused
    }
    g_srv = rcv;

    st[3] = g_nodes;
    __asm__ volatile("dmb ish" ::: "memory");
    st[1] = JB_ST_READY;
    __asm__ volatile("dmb ish" ::: "memory");
    serve();
    for (;;) __asm__ volatile("yield");
}

__attribute__((naked, noreturn)) void jb_payload_start(void)
{
    __asm__ volatile(
        "ldr x0, [sp]\n"
        "b   _jb_payload_work\n");
}
