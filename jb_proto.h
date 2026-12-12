// jb_proto.h — v2. A port name copied through mach_vm_write is just an
// integer: meaningless in the target's namespace. Fixed — the daemon
// allocates its receive right inside the host itself, and the only
// shared state at handshake time is a status page in host RAM. Ports
// travel later only via task_set_special_port() (kernel does the right
// copyout) — that lands with the tweak-injection piece.
#ifndef JB_PROTO_H
#define JB_PROTO_H

#include <mach/mach.h>
#include <stddef.h>
#include <stdint.h>

#define JB_SLOT_SRV 6   // reserved: srv send right -> injected clients
// Self-test handshake slot: a 4-byte cell inside the status page (past
// the 16-byte status struct + note area) where the daemon publishes its
// receive-port NAME. Only meaningful when app and daemon share a task
// namespace (self-test); cross-task it is written but ignored.
#define JB_SRV_OFF  256u
// Transport counters live at the end of the same status page (past the
// dead-note area, before JB_SRV_OFF). The daemon bumps them around every
// reply, so a silent RPC can be split into "request never arrived" vs
// "reply never got out" without another guess.
#define JB_SERVED_OFF   240u
#define JB_REPLY_KR_OFF 244u

struct jb_args {
    mach_vm_address_t payload;     // thin arm64 Mach-O in host memory
    mach_vm_size_t    payload_len; // total: macho + appended tar
    mach_vm_address_t status;      // struct jb_status, host memory
    // v2.1: everything the freestanding loader would otherwise need a
    // mach trap for. jb_main (app side, has libc) pre-computes these;
    // the loader in the host does pure memory work only.
    mach_vm_address_t span;        // pre-allocated segment span (host)
    mach_vm_size_t    span_len;    // page-rounded [lo..hi) of payload
    uint64_t          dyld_info;   // host's dyld_all_image_infos (user VA)
    mach_vm_address_t tar;         // tar bytes (payload + macho_len)
    mach_vm_size_t    tar_len;
    mach_vm_address_t srv_out;     // 4-byte slot: daemon's receive name
    // 1 = app and daemon share a task (alpha self-test). The daemon then
    // publishes its port name and does NOT call task_set_special_port():
    // slot 6 is TASK_PAGED_LEDGER_PORT, and replacing a ledger port is a
    // needless kernel-visible side effect when the name is enough.
    uint32_t          self_mode;
};

struct jb_status {
    uint32_t magic;    // JB_MAGIC — proves the page is ours, not stale junk
    uint32_t state;    // JB_ST_*
    uint32_t error;    // stage code when state == JB_ST_DEAD
    uint32_t nodes;    // indexed bootstrap entries
};

#define JB_MAGIC     0x4A425241u  /* "JBRA" */
#define JB_ST_EMPTY  0
#define JB_ST_MAP    1   // loader mapping the image
#define JB_ST_INDEX  2   // indexing the embedded tar
#define JB_ST_READY  3   // serving — safe to commit
#define JB_ST_DEAD   0xDEADu

#define JB_OP_READ    1
#define JB_OP_STAT    2
#define JB_OP_LISTDIR 3
#define JB_MAX_READ   (1u << 20)
#define JB_PATH_MAX   191
#define JB_MAX_IMAGE  (16u << 20)  // payload cap: thin Mach-O + embedded tar

struct jb_req_hdr {
    mach_msg_header_t head;
    // explicit reply port: the app passes a COPY_SEND right as a port
    // descriptor (MACH_MSGH_BITS_COMPLEX). Deterministic — no reliance on
    // msgh_local_port/send-once conversion rules for the reply path.
    mach_msg_body_t           body;
    mach_msg_port_descriptor_t reply;
    uint32_t op;
    uint32_t path_len;
    uint64_t offset;
    uint32_t len;
    char     path[192];
};

struct jb_rep_hdr {
    mach_msg_header_t head;
    kern_return_t status;
    uint64_t total;
    uint32_t data_len;
};

// Receive buffers must leave room for the mach_msg trailer on top of the
// largest message: the kernel writes trailer past the message and a
// buffer sized exactly to the message returns MACH_RCV_TOO_LARGE.
// mach_msg_max_trailer_t is 0x44 on arm64; 0x80 covers it with margin.
#define JB_MSG_TRAILER 0x80u

// chain state carried between jb_stage_kernel() and the rest — lives
// here (not in main.m) because jb_stage.c, jb_main.c and the app all
// touch it and a local copy would drift.
struct jb_ctx {
    task_t            host;    // victim daemon task port (v2 handshake)
    uint64_t          cred;    // p_ucred of OUR process, for jb_root_*
    mach_vm_address_t status;  // status page in host RAM
};

// RAM-only helpers (jb_hygiene.c): anonymous private pages, never a
// file-backed mapping — MAP_SHARED is one bug away from a flash write.
void *jb_alloc(size_t n);
void  jb_free(void *p, size_t n);

// ---- PAC (single definition: jb_stage.c, jb_root.c, jb_cred.c all
// follow pointers; two copies of this logic is how they drift) --------
// iOS kernel VAs are 48-bit CANONICAL: bits [63:48] are the sign
// extension of bit 47 (evidence: task pointer 0xfffffe198005da88
// printed by a real 23B85 panic log). A PAC'd copy may carry a
// discriminator above bit 47. Strip keeps [47:0] and SIGN-EXTENDS —
// never zero the top, or every kernel pointer loses its 0xffff and
// becomes non-canonical garbage. READS only: a stripped value written
// back will not authenticate.
static inline uint64_t jb_pac_strip(uint64_t p)
{
    return (uint64_t)((int64_t)(p << 16) >> 16);
}

static inline int jb_is_kptr(uint64_t p)
{
    return (p >> 48) == 0xffff;
}

// ---- stage (jb_stage.c) ---------------------------------------------
int      jb_stage_kernel(struct jb_ctx *c);
int      kread(uint64_t addr, void *buf, size_t len);
int      kwrite(uint64_t addr, const void *buf, size_t len);
int      raw_kread(uint64_t addr, void *buf, size_t len);
int      raw_kwrite(uint64_t addr, const void *buf, size_t len);
uint64_t jb_stage_allproc(void);              // slid, valid after stage
uint64_t jb_stage_proc_ro(uint64_t proc);     // two-hop read, 0 = fail
uint64_t jb_stage_cred_slot(uint64_t proc);   // raw p_ucred slot addr
uint64_t jb_stage_proc_of_pid(int pid);       // 0 = not found
int      jb_stage_cred_get(uint64_t proc, uint64_t *cred_out); // signed
int      jb_stage_cred_set(uint64_t proc, uint64_t cred);      // verbatim
// post-root: mint the host daemon task port. NO integer patching —
// run it AFTER jb_root(), the uid gate passes as root. Codes:
// -79 stage not ready, -80 no host by name, -81 null port,
// -82 task_for_pid kr (device probe: EPERM = sandbox/AMFI),
// -83 pid_for_task mismatch
int      jb_stage_host_port(task_t *out);

// ---- region builder (jb_main.c) -------------------------------------
int jb_ram_only(task_t host, const void *payload, size_t payload_len,
                mach_vm_address_t *status_out);
// self-test hook: preferred hijack victim + "host is us" mode (skips
// task_suspend(host), suspends only the victim thread).
void jb_ram_only_hint(thread_act_t victim, int self_mode);

// ---- freestanding loader (inmem_loader.c) ---------------------------
// Both entries use the loader ABI: the args word sits at [sp] and each
// entry reloads it itself (jb_loader_entry also returns the payload's
// LC_MAIN entry in x0 and branches with x0 = args).
void jb_loader_entry(void);    // naked; entry ABI: args word at [sp]
void jb_payload_start(void);   // payload entry (ramfsd.m), same ABI
// Direct (in-process) daemon entry: used by the alpha self-test, which
// links ramfsd.m into the launcher instead of executing it from RWX
// memory. Never returns (serve loop).
void jb_payload_work(struct jb_args *args);
// LC_SEGMENT-derived length of the thin Mach-O inside payload.bin (0 on
// parse failure). Exposed so the self-test can find the appended tar
// without duplicating jb_main's parser.
uint64_t jb_payload_macho_len(const void *payload, size_t len);

// Full payload layout, including failure diagnostics. The self-test uses
// this instead of guessing: `reason` says where the parse stopped and
// `magic`/`ncmds` come straight from the file, so a wrong payload.bin on
// the device is visible on screen instead of a bare "parse failed".
struct jb_payload_layout {
    uint32_t magic;      // first 4 bytes (0xfeedfacf for thin arm64)
    uint32_t ncmds;
    uint64_t lo;         // lowest segment vmaddr (PAGEZERO excluded)
    uint64_t hi;         // highest segment vmaddr+vmsize
    uint64_t macho_len;  // end of last segment (fileoff+filesize)
    uint64_t tar_off;    // macho_len if "ustar" sits there, else 0
    uint64_t tar_len;
    int32_t  reason;     // 0 ok; -1 short; -2 magic; -3 ncmds;
                         // -4 truncated; -5 cmdsize; -6 segment; -7 span
};
int jb_payload_layout(const void *payload, size_t len,
                      struct jb_payload_layout *out);

// ---- UAF layer (jb_uaf.c) — CVE-2026-86916 --------------------------
// FILL: the trigger itself. No public PoC exists (the burrejak22 repo is
// analysis-only — verified 2026-12-09). How to obtain: BinDiff/Ghidra
// 23B85 vs 26.7.x kernelcache on the 86916 fix, identify the freed
// object and its zone, then implement jb_uaf_open() on top of it.
// Until then open() returns -1 and the chain reports -41 cleanly.
// AppleAVE2 reachability probe (CVE-2026-64747). Fills the struct below
// and returns 0 if the probe ran (whether or not the service answered).
// This is a door test, not a kernel primitive: create/configure results
// are diagnostics, not kread/kwrite.
struct jb_ave2_info {
    uint32_t service_found;
    uint32_t open_type1_kr;
    uint32_t open_type0_kr;
    uint32_t conn;
    uint32_t create_kr;
    uint32_t create_status;
    uint64_t session;
    uint32_t configure_kr;
    uint32_t configure_status;
    char     version[16];
};
int      jb_ave2_probe(struct jb_ave2_info *info);
// Last probe result (NULL before the first probe). Lets the launcher show
// the AppleAVE2 gates on screen instead of stderr only.
const struct jb_ave2_info *jb_ave2_last(void);

// Minimal IOKit surface map: which user clients a sandboxed sideloaded
// app can actually open on this build. AppleAVE2 answers NotPermitted
// (0xe00002e2); this shows whether the wall is AVE2-specific or the
// sandbox denies the whole IOKit plane. Type 0 only.
#define JB_IOKIT_MAX 10
struct jb_iokit_entry {
    char     name[32];
    uint32_t found;
    uint32_t open_kr[4];   // user-client type 0..3; 0xffffffff = not tried
    uint32_t open_type;    // first type that opened; 0xffffffff = none
};
struct jb_iokit_info {
    uint32_t count;
    struct jb_iokit_entry e[JB_IOKIT_MAX];
};
int jb_iokit_probe(struct jb_iokit_info *info);

// IORegistry class scan: the real class names of the media/GPU/ANE
// services on this build. Guessing names is what left AppleAVD at
// kIOReturnUnsupported; this reads what the kernel actually publishes
// (IOObjectGetClass) and tries one type-0 open per unique class.
#define JB_IOKIT_CLASSES 24
struct jb_iokit_class {
    char     name[48];
    uint32_t open_kr;
};
struct jb_iokit_classes {
    uint32_t total;   // services visited
    uint32_t count;   // unique interesting classes
    struct jb_iokit_class c[JB_IOKIT_CLASSES];
};
int jb_iokit_classes(struct jb_iokit_classes *out);

int      jb_uaf_open(void);
void     jb_uaf_close(void);
int      jb_uaf_window(uint64_t *base, uint64_t *len);
int      jb_uaf_kread(uint64_t addr, void *buf, size_t len);
int      jb_uaf_kwrite(uint64_t addr, const void *buf, size_t len);
uint64_t jb_uaf_slide(void);

// ---- hijack + rollback (jb_rollback.c) ------------------------------
// jb_hijack_arm snapshots host/victim/region/original thread state;
// jb_rollback puts EVERYTHING back: thread state byte-for-byte, region
// deallocated, host resumed. Called by jb_main on every post-arm exit.
void jb_hijack_arm(task_t host, thread_act_t victim,
                   mach_vm_address_t region, mach_vm_size_t len);
int  jb_rollback(void);

// ---- root (jb_root.c) -----------------------------------------------
// run order: jb_root_cred (A) -> jb_root_swap (B) -> jb_root_flags (C)
int jb_root(struct jb_ctx *c);
int jb_root_cred(struct jb_ctx *c);   // A: six 501 dwords -> 0
int jb_root_swap(struct jb_ctx *c);   // B: init's signed p_ucred, verbatim
int jb_root_flags(struct jb_ctx *c);  // C: integer AMFI/proc flags (FILL)

struct jb_aks_info {
    uint32_t resolve_ok;   // IOConnectCallMethod resolvable
    uint32_t se_key_ok;    // SE key created and signed
    uint32_t capture_done; // interpose saw a nonzero ACM handle
    uint32_t conn;
    uint32_t probe_kr;     // last probe kern_return
    uint32_t outsz;        // last probe output size
    uint32_t outsz_max;    // largest output size seen in the sweep
    uint32_t kptrs;        // kernel pointers seen (all selectors)
    uint32_t first_sel;    // first selector that leaked
    uint32_t kr_ok;        // sweep: selectors answered KERN_SUCCESS
    uint32_t kr_iokit;     // sweep: selectors answered 0xe00002xx
    uint32_t kr_fail;      // sweep: selectors answered KERN_FAILURE
    uint32_t kr_other;     // sweep: selectors answered anything else
    uint32_t kr_last;      // sweep: last selector's code
    uint32_t sel_changed;  // sweep: selectors that touched the output
    // v16: which selectors answered KERN_SUCCESS and what the "other"
    // codes were — `kr ok=2` needs names, not just a count.
    uint32_t okcnt;
    uint32_t othercnt;
    struct aks_selrec { uint32_t sel; uint32_t kr; uint32_t used; uint64_t scal; }
        okrec[32], other[16];
    uint64_t slide;        // KASLR slide if computed, else 0
    char     handle_hex[40];
};
// capture gates (jb_aks.c) + SE trigger (jb_aks_se.m)
void jb_aks_arm(void);
void jb_aks_disarm(void);
int  jb_aks_capture_done(void);
uint32_t jb_aks_cap_conn(void);
void jb_aks_cap_handle(uint8_t out[16]);
int  jb_aks_se_trigger(void);
int  jb_aks_probe(struct jb_aks_info *info);

// ---- hygiene (jb_hygiene.c) -----------------------------------------
int  jb_status_set(task_t host, mach_vm_address_t status,
                   uint32_t state, uint32_t error, uint32_t nodes);
int  jb_status_get(task_t host, mach_vm_address_t status,
                   struct jb_status *out);   // magic-checked
void jb_log(const char *fmt, ...);           // stderr, no files

#endif // JB_PROTO_H
