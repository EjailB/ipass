// main.m — launcher app (alpha). Three phases, all logged on screen:
//   1. kernel chain: jb_stage_kernel -> jb_root -> jb_stage_host_port ->
//      jb_ram_only(host). With the 86916 trigger FILLed this stops at
//      stage's -41 (clean refusal, nothing written).
//   2. self-test path (no kernel exploit needed): run the SAME loader +
//      RAM daemon in OUR OWN task, served over the JB_SLOT_SRV special
//      port. This exercises RWX protect (-15 probe), segment mapping,
//      rebase/bind against the app's own dyld images, mod_inits and the
//      mach_msg file server — 90% of the engine, zero kernel risk (a
//      failure here is an app crash, never a panic).
//   3. report: status page, daemon errors, directory listing.
//
// The launcher target is arm64 ONLY (jb_main.c writes arm64 thread state
// directly; arm64e's opaque struct must not compile here).
#import <UIKit/UIKit.h>
#import <pthread.h>
#import <dispatch/dispatch.h>
#include <mach/thread_status.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include "jb_proto.h"

static UITextView *g_log;
static int g_ran;
static char g_logf[1024];
static pthread_mutex_t g_logmtx = PTHREAD_MUTEX_INITIALIZER;

static void tlog(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    // persist: the screen dies with a crash, the file survives it
    pthread_mutex_lock(&g_logmtx);
    if (g_logf[0]) {
        FILE *f = fopen(g_logf, "a");
        if (f) {
            fwrite(buf, 1, strlen(buf), f);
            fflush(f);
            fsync(fileno(f));
            fclose(f);
        }
    }
    pthread_mutex_unlock(&g_logmtx);
    NSString *s = [NSString stringWithUTF8String:buf];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!g_log) return;
        g_log.text = [g_log.text stringByAppendingString:s];
        [g_log scrollRangeToVisible:NSMakeRange(g_log.text.length, 0)];
    });
}

/* ---- auto log upload ------------------------------------------------ */
// After the run, push the persistent log file to paste.rs so the user
// never has to transcribe the screen: the returned paste URL is printed
// as the last line. Pure HTTPS POST of the log body; nothing else leaves
// the device.
static void upload_log(void)
{
    if (!g_logf[0]) return;
    // https://paste.rs/ assembled from pieces: the literal "//" inside a
    // string trips the // comment stripper in check_balance.js (it eats
    // the closing quote and the rest of the line).
    static const char kUrl[] = "https:" "/" "/paste.rs/";
    static const char kPost[] = "POST";
    static const char kTxt[] = "text/plain";
    static const char kCtype[] = "Content-Type";
    static const char kFail[] = "upload: failed: %s\n";
    static const char kEmpty[] = "upload: empty reply\n";

    NSString *path = [NSString stringWithUTF8String:g_logf];
    NSData *body = [NSData dataWithContentsOfFile:path];
    if (!body.length) {
        tlog("upload: log empty\n");
        return;
    }
    NSURL *url = [NSURL URLWithString:
                  [NSString stringWithUTF8String:kUrl]];
    NSMutableURLRequest *req =
        [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = [NSString stringWithUTF8String:kPost];
    [req setValue:[NSString stringWithUTF8String:kTxt]
        forHTTPHeaderField:[NSString stringWithUTF8String:kCtype]];
    req.HTTPBody = body;

    NSURLSession *sess = [NSURLSession sharedSession];
    NSURLSessionDataTask *task = [sess dataTaskWithRequest:req
                                         completionHandler:^(NSData *data,
                                                             NSURLResponse *resp,
                                                             NSError *err) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (err) {
                tlog(kFail, err.localizedDescription.UTF8String);
                return;
            }
            NSString *urlStr = data.length
                ? [[NSString alloc] initWithData:data
                                        encoding:NSUTF8StringEncoding]
                : nil;
            if (urlStr.length) {
                static const char kLog[] = "LOG: %s\n";
                NSString *trim =
                    [urlStr stringByTrimmingCharactersInSet:
                        [NSCharacterSet
                            whitespaceAndNewlineCharacterSet]];
                tlog(kLog, trim.UTF8String);
            } else {
                tlog(kEmpty);
            }
        });
    }];
    [task resume];
}

/* ---- mach error names ------------------------------------------------ */
// The raw mach_msg code is the only useful signal when a call fails; the
// old transport returned KERN_FAILURE (5) for every send error, so a
// descriptor rejection and a dead port looked identical on screen.
static const char *mach_err_name(int rc)
{
    switch (rc) {
    case 0:                         return "ok";
    case MACH_SEND_INVALID_DATA:    return "SEND_INVALID_DATA";
    case MACH_SEND_INVALID_DEST:    return "SEND_INVALID_DEST";
    case MACH_SEND_TIMED_OUT:       return "SEND_TIMED_OUT";
    case MACH_SEND_INTERRUPTED:     return "SEND_INTERRUPTED";
    case MACH_SEND_MSG_TOO_SMALL:   return "SEND_MSG_TOO_SMALL";
    case MACH_SEND_INVALID_REPLY:   return "SEND_INVALID_REPLY";
    case MACH_SEND_INVALID_RIGHT:   return "SEND_INVALID_RIGHT";
    case MACH_SEND_INVALID_NOTIFY:  return "SEND_INVALID_NOTIFY";
    case MACH_SEND_INVALID_MEMORY:  return "SEND_INVALID_MEMORY";
    case MACH_SEND_NO_BUFFER:       return "SEND_NO_BUFFER";
    case MACH_SEND_TOO_LARGE:       return "SEND_TOO_LARGE";
    case MACH_SEND_INVALID_TYPE:    return "SEND_INVALID_TYPE";
    case MACH_SEND_INVALID_HEADER:  return "SEND_INVALID_HEADER";
    case MACH_SEND_INVALID_TRAILER: return "SEND_INVALID_TRAILER";
    case MACH_RCV_INVALID_NAME:     return "RCV_INVALID_NAME";
    case MACH_RCV_TIMED_OUT:        return "RCV_TIMED_OUT";
    case MACH_RCV_TOO_LARGE:        return "RCV_TOO_LARGE";
    case MACH_RCV_INTERRUPTED:      return "RCV_INTERRUPTED";
    case MACH_RCV_PORT_DIED:        return "RCV_PORT_DIED";
    case MACH_RCV_HEADER_ERROR:     return "RCV_HEADER_ERROR";
    case MACH_RCV_BODY_ERROR:       return "RCV_BODY_ERROR";
    default:                        return "?";
    }
}

/* ---- send side of a call --------------------------------------------- */
// Two transports, in order of convention:
//  1. explicit port descriptor: msgh_bits COMPLEX, the reply port as a
//     send right, descriptor->type = MACH_MSG_PORT_DESCRIPTOR (the KIND
//     field — putting a right type there is what returned
//     MACH_SEND_INVALID_TYPE, 0x1000000f, on device).
//  2. send-once receipt: reply port in msgh_local_port.
// Both are correct Mach; which one the kernel accepts here is exactly
// what the log reports, so a failure names both codes instead of hiding
// behind KERN_FAILURE.
static kern_return_t rpc_send(mach_port_t srv, mach_port_t rcv,
                              struct jb_req_hdr *q, int *used_desc,
                              kern_return_t *first_kr)
{
    *used_desc = 1;
    q->head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0)
                        | MACH_MSGH_BITS_COMPLEX;
    q->head.msgh_local_port  = MACH_PORT_NULL;
    q->head.msgh_remote_port = srv;
    q->head.msgh_size = (mach_msg_size_t)sizeof *q;
    q->body.msgh_descriptor_count = 1;
    q->reply.name = rcv;
    q->reply.disposition = MACH_MSG_TYPE_MAKE_SEND;
    q->reply.type = MACH_MSG_PORT_DESCRIPTOR;

    mach_msg_return_t mr = mach_msg(&q->head, MACH_SEND_MSG,
                                    q->head.msgh_size, 0,
                                    MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE,
                                    MACH_PORT_NULL);
    *first_kr = (mr == MACH_MSG_SUCCESS) ? KERN_SUCCESS : (kern_return_t)mr;
    if (mr == MACH_MSG_SUCCESS) return KERN_SUCCESS;

    *used_desc = 0;
    q->head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,
                                       MACH_MSG_TYPE_MAKE_SEND_ONCE);
    q->head.msgh_local_port = rcv;
    q->body.msgh_descriptor_count = 0;

    mr = mach_msg(&q->head, MACH_SEND_MSG, q->head.msgh_size, 0,
                  MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    return (mr == MACH_MSG_SUCCESS) ? KERN_SUCCESS : (kern_return_t)mr;
}

/* ---- one request/reply round trip ----------------------------------- */
static kern_return_t rpc(mach_port_t srv, uint32_t op, const char *path,
                         uint64_t off, uint32_t len,
                         void *out, uint32_t outcap, uint32_t *out_len,
                         uint64_t *total)
{
    if (out_len) *out_len = 0;
    if (total) *total = 0;
    // Marker first: if the app dies inside the call, the log ends here and
    // the port's actual right type says whether srv was sendable at all.
    mach_port_type_t ptype = 0;
    (void)mach_port_type(mach_task_self(), srv, &ptype);
    tlog("rpc op=%u srv=%x ptype=%x\n", op, (unsigned)srv, (unsigned)ptype);

    mach_port_t rcv = MACH_PORT_NULL;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &rcv))
        return KERN_FAILURE;

    union { mach_msg_header_t h; uint8_t raw[2048]; } *req = calloc(1, sizeof *req);
    union { struct jb_rep_hdr h;
            uint8_t raw[sizeof(struct jb_rep_hdr) + 4096 + JB_MSG_TRAILER]; } *rep
        = calloc(1, sizeof *rep);
    if (!req || !rep) {
        free(req); free(rep);
        mach_port_destroy(mach_task_self(), rcv);
        return KERN_RESOURCE_SHORTAGE;
    }

    struct jb_req_hdr *q = (struct jb_req_hdr *)(void *)req;
    q->op = op;
    q->offset = off;
    q->len = len;
    size_t pl = path ? strlen(path) : 0;
    if (pl >= sizeof q->path) pl = sizeof q->path - 1;
    memcpy(q->path, path ? path : "", pl);
    q->path_len = (uint32_t)pl;

    int used_desc = 0;
    kern_return_t first = KERN_SUCCESS;
    kern_return_t kr = rpc_send(srv, rcv, q, &used_desc, &first);
    mach_msg_return_t mr = 0;
    if (kr == KERN_SUCCESS) {
        tlog("rpc op=%u sent via %s\n", op,
             used_desc ? "descriptor" : "receipt");
        if ((mr = mach_msg(&rep->h.head, MACH_RCV_MSG, 0, sizeof *rep, rcv,
                           5000, MACH_PORT_NULL))) {
            kr = (kern_return_t)mr;
            tlog("rpc op=%u recv: %s\n", op, mach_err_name((int)mr));
        } else {
            kr = rep->h.status;
            uint32_t n = rep->h.data_len;
            if (n > 4096) n = 4096;
            if (total) *total = rep->h.total;
            if (out && outcap) {
                if (n > outcap) n = outcap;
                memcpy(out, rep->raw + sizeof rep->h, n);
            }
            if (out_len) *out_len = n;
        }
    } else {
        // Both transports refused; nothing was delivered and no reply is
        // coming. Report both codes so the next attempt is not a guess.
        tlog("rpc op=%u send failed: %s / %s\n", op,
             mach_err_name((int)first), mach_err_name((int)kr));
    }
    free(req);
    free(rep);
    mach_port_destroy(mach_task_self(), rcv);
    return kr;
}

/* ---- does mach_msg work at all in this app? --------------------------
 * No daemon, no payload, no descriptors: send one tiny message to a
 * private port in our own task and receive it. This separates "IPC is
 * unusable here" from "the daemon's reply never arrives" — the two
 * possibilities the v8/v9 logs could not tell apart. */
static void phase_mach_selftest(void)
{
    mach_port_t p = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(),
                                          MACH_PORT_RIGHT_RECEIVE, &p);
    if (kr != KERN_SUCCESS) {
        tlog("mach selftest: allocate=%d\n", (int)kr);
        return;
    }
    kr = mach_port_insert_right(mach_task_self(), p, p,
                                MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        tlog("mach selftest: insert=%d\n", (int)kr);
        mach_port_destroy(mach_task_self(), p);
        return;
    }

    struct { mach_msg_header_t h; uint32_t magic; } m;
    struct { mach_msg_header_t h; uint32_t magic; uint8_t pad[JB_MSG_TRAILER]; } r;
    memset(&m, 0, sizeof m);
    memset(&r, 0, sizeof r);
    m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    m.h.msgh_remote_port = p;
    m.h.msgh_local_port = MACH_PORT_NULL;
    m.h.msgh_id = 0x4a42;
    m.h.msgh_size = (mach_msg_size_t)sizeof m;
    m.magic = 0xabcdu;

    kern_return_t s = mach_msg(&m.h, MACH_SEND_MSG, m.h.msgh_size, 0,
                               MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE,
                               MACH_PORT_NULL);
    kern_return_t g = mach_msg(&r.h, MACH_RCV_MSG, 0, sizeof r, p, 1000,
                               MACH_PORT_NULL);
    // rcv size must exceed msg + trailer or the kernel answers
    // MACH_RCV_TOO_LARGE even though the message is waiting.
    tlog("mach selftest: send=%d recv=%d magic=%x id=%x\n",
         (int)s, (int)g, r.magic, (unsigned)r.h.msgh_id);

    mach_port_destroy(mach_task_self(), p);
}

/* ---- bounded RPC: survive a stuck receive ----------------------------
 * v8 and v9 both stopped right after the send, with no recv line even
 * though the receive carries a 5 s timeout. A plain call would erase the
 * rest of the log again, so the call runs on a worker and is abandoned
 * after a deadline; the daemon counters are printed either way. */
struct rpc_job {
    mach_port_t   srv;
    uint32_t      op;
    const char   *path;
    uint64_t      off;
    uint32_t      len;
    void         *out;
    uint32_t      outcap;
    uint32_t      n;
    uint64_t      total;
    kern_return_t kr;
    volatile int  done;
};

static void *rpc_thread(void *arg)
{
    struct rpc_job *j = (struct rpc_job *)arg;
    j->kr = rpc(j->srv, j->op, j->path, j->off, j->len,
                j->out, j->outcap, &j->n, &j->total);
    __sync_synchronize();
    j->done = 1;
    return NULL;
}

// 0 = returned, 1 = still running at the deadline, -1 = thread failed.
static int rpc_bounded(struct rpc_job *j, int deadline_ms)
{
    j->done = 0;
    j->kr = KERN_FAILURE;
    j->n = 0;
    j->total = 0;
    pthread_t th;
    if (pthread_create(&th, NULL, rpc_thread, j)) return -1;
    for (int waited = 0; waited < deadline_ms; waited += 50) {
        usleep(50000);
        __sync_synchronize();
        if (j->done) return 0;
    }
    return 1;
}

/* ---- phases ---------------------------------------------------------- */
// payload.bin is a bare Mach-O and rootfs.tar is its own bundle resource.
// They cannot be shipped concatenated: the signing tool rewrites any
// Mach-O it finds, appends LC_CODE_SIGNATURE and extends __LINKEDIT over
// whatever follows, which hid the tar inside the image on the device
// (2026-12-12: macho=78128, tar=0, nodes=0). Concatenate in RAM instead,
// after signing, so the tar always starts at the real end of the image.
static NSData *load_payload(void)
{
    NSString *mp = [[NSBundle mainBundle] pathForResource:@"payload"
                                                   ofType:@"bin"];
    if (!mp) { tlog("payload.bin missing\n"); return nil; }
    NSData *m = [NSData dataWithContentsOfFile:mp];
    if (!m) { tlog("payload.bin unreadable\n"); return nil; }
    tlog("payload.bin: %lu bytes\n", (unsigned long)m.length);

    NSString *tp = [[NSBundle mainBundle] pathForResource:@"rootfs"
                                                   ofType:@"tar"];
    NSData *t = tp ? [NSData dataWithContentsOfFile:tp] : nil;
    if (t.length)
        tlog("rootfs.tar: %lu bytes\n", (unsigned long)t.length);
    else
        tlog("rootfs.tar: absent (macho-only payload)\n");

    NSMutableData *d = [NSMutableData dataWithData:m];
    if (t.length) [d appendData:t];
    return d;
}

static void phase_chain(NSData *payload)
{
    struct jb_ctx c;
    memset(&c, 0, sizeof c);
    int rc = jb_stage_kernel(&c);
    {
        const struct jb_ave2_info *ai = jb_ave2_last();
        if (ai)
            tlog("ave2: svc=%u ver=%s o1=%x o0=%x crt=%x st=%x cfg=%x\n",
                 (unsigned)ai->service_found, ai->version,
                 (unsigned)ai->open_type1_kr, (unsigned)ai->open_type0_kr,
                 (unsigned)ai->create_kr, (unsigned)ai->create_status,
                 (unsigned)ai->configure_kr);
    }
    tlog("stage_kernel: %d%s\n", rc, rc == -41 ? " (UAF FILL — см. jb_uaf.c)" : "");
    if (rc) return;

    rc = jb_root(&c);
    tlog("root: %d\n", rc);
    if (rc) return;

    task_t host = 0;
    rc = jb_stage_host_port(&host);
    tlog("host_port: %d\n", rc);
    if (rc) return;

    mach_vm_address_t st = 0;
    rc = jb_ram_only(host, payload.bytes, payload.length, &st);
    tlog("ram_only(host): %d\n", rc);
    if (rc) return;

    struct jb_status s;
    for (int i = 0; i < 500; i++) {
        usleep(10000);
        if (jb_status_get(host, st, &s)) continue;
        if (s.state == JB_ST_READY) {
            tlog("payload READY nodes=%u\n", s.nodes);
            break;
        }
        if (s.state == JB_ST_DEAD) {
            char why[201] = {0};
            vm_size_t got = 0;
            vm_read_overwrite(host, (vm_address_t)(st + 16), 200,
                              (vm_address_t)(uintptr_t)why, &got);
            why[200] = 0;
            tlog("payload DEAD err=%d note=%s\n", (int)(int32_t)s.error, why);
            return;
        }
    }
}

/* ---- self-test: embedded daemon, no RWX and no thread hijack ---------
 * Earlier alphas ran the loader blob from a freshly protected RWX region
 * and hijacked a parked thread. On 26.x that path either gets killed by
 * code signing or faults before the first stage marker, and the app dies
 * with it. The alpha now links ramfsd.m into the launcher and calls its
 * entry on a normal pthread: same status page, same port handshake, same
 * mach_msg protocol — but every instruction is signed bundle code.
 * The loader/hijack engine is still in the build for the root path. */
struct jb_selftest {
    struct jb_args args;
    // Full status page, like jb_ram_only allocates in the real path: the
    // transport counters sit at fixed offsets past the 16-byte status
    // struct, so a 16-byte embedded status would be an OOB write.
    uint8_t        page[4096];
};

static struct jb_selftest g_st;

static void *selftest_thread(void *arg)
{
    struct jb_selftest *s = (struct jb_selftest *)arg;
    jb_payload_work(&s->args);   // serve loop: never returns
    return NULL;
}

static void phase_selftest(NSData *payload)
{
    struct jb_payload_layout lay;
    int lrc = jb_payload_layout(payload.bytes, payload.length, &lay);
    if (lrc || !lay.macho_len || lay.macho_len > payload.length) {
        tlog("payload parse failed (rc=%d magic=%08x ncmds=%u lo=%llx "
             "hi=%llx mend=%llu len=%lu)\n",
             lrc, (unsigned)lay.magic, (unsigned)lay.ncmds,
             (unsigned long long)lay.lo, (unsigned long long)lay.hi,
             (unsigned long long)lay.macho_len,
             (unsigned long)payload.length);
        return;
    }
    uint64_t ml = lay.macho_len;
    tlog("payload macho=%llu tar=%llu (magic=%08x ncmds=%u lo=%llx "
         "hi=%llx)\n", (unsigned long long)ml,
         (unsigned long long)(payload.length - ml),
         (unsigned)lay.magic, (unsigned)lay.ncmds,
         (unsigned long long)lay.lo, (unsigned long long)lay.hi);

    memset(&g_st, 0, sizeof g_st);
    struct jb_status *sst = (struct jb_status *)(void *)g_st.page;
    sst->magic = JB_MAGIC;
    sst->state = JB_ST_EMPTY;
    g_st.args.status  = (mach_vm_address_t)(uintptr_t)g_st.page;
    g_st.args.tar     = (mach_vm_address_t)(uintptr_t)
                        ((const uint8_t *)payload.bytes + ml);
    g_st.args.tar_len = (mach_vm_size_t)(payload.length - ml);
    g_st.args.srv_out = (mach_vm_address_t)(uintptr_t)
                        (g_st.page + JB_SRV_OFF);
    g_st.args.self_mode = 1;

    pthread_t th;
    if (pthread_create(&th, NULL, selftest_thread, &g_st)) {
        tlog("daemon thread failed\n");
        return;
    }

    // 3 s is generous: indexing the ~1.4 KB tar takes microseconds.
    for (int i = 0; i < 300; i++) {
        usleep(10000);
        if (sst->state == JB_ST_READY || sst->state == JB_ST_DEAD)
            break;
    }
    tlog("daemon state=%u nodes=%u err=%d\n", sst->state, sst->nodes,
         (int)(int32_t)sst->error);
    if (sst->state != JB_ST_READY) {
        tlog("daemon not ready (magic=%08x)\n", sst->magic);
        return;
    }

    // Same task namespace: the daemon's published receive-port name is
    // directly usable. Do not read slot 6 here — it is the paged ledger
    // port, not ours, and the daemon deliberately leaves it alone.
    mach_port_t srv = MACH_PORT_NULL;
    uint32_t nm = *(volatile uint32_t *)(void *)(g_st.page + JB_SRV_OFF);
    if (nm) {
        // ramfsd inserts MAKE_SEND at the same name before publishing it,
        // so this name is already a send destination in our namespace.
        srv = (mach_port_t)nm;
    } else {
        int slot = task_get_special_port(mach_task_self(), JB_SLOT_SRV, &srv);
        if (slot || !srv) {
            tlog("no server port (slot kr=%d, name empty)\n", slot);
            return;
        }
    }

    static char ls[4097];
    static char first[160];
    static struct rpc_job job;
    memset(ls, 0, sizeof ls);
    memset(&job, 0, sizeof job);
    job.srv = srv;
    job.op = JB_OP_LISTDIR;
    job.path = "/";
    job.out = ls;
    job.outcap = 4096;

    int stuck = rpc_bounded(&job, 8000);
    if (stuck < 0)
        tlog("LISTDIR thread failed\n");
    else if (stuck)
        tlog("LISTDIR HANG: worker still inside rpc after 8 s\n");
    else
        tlog("LISTDIR rc=%d:\n%.*s", (int)job.kr, (int)job.n, ls);

    __sync_synchronize();
    uint32_t served = *(volatile uint32_t *)(void *)(g_st.page + JB_SERVED_OFF);
    uint32_t rkr = *(volatile uint32_t *)(void *)(g_st.page + JB_REPLY_KR_OFF);
    tlog("daemon served=%u reply_kr=%x\n", served, (unsigned)rkr);

    if (!stuck && job.n >= 2) {
        uint32_t k = 0;
        while (k < job.n - 1 && ls[k] != '\n' && k < sizeof first - 1) {
            first[k] = ls[k];
            k++;
        }
        first[k] = 0;
        memset(&job, 0, sizeof job);
        job.srv = srv;
        job.op = JB_OP_READ;
        job.path = first;
        job.len = 64;
        job.out = ls;
        job.outcap = 4096;
        stuck = rpc_bounded(&job, 8000);
        if (stuck)
            tlog("READ %.40s HANG: no return in 8 s\n", first);
        else
            tlog("READ %.40s rc=%d size=%llu:\n%.*s\n", first, (int)job.kr,
                 (unsigned long long)job.total, (int)job.n, ls);
    }
}

/* ---- IOKit surface map ----------------------------------------------
 * Last on purpose: the payload self-test above is safe (in-process signed
 * daemon), while an open on a foreign user client is the one call here
 * that could, in the worst case, take the machine down. Run it after the
 * safe diagnostics so a panic cannot erase them. */
static void phase_surface(void)
{
    struct jb_iokit_info ii;
    if (jb_iokit_probe(&ii) != 0) return;
    for (uint32_t i = 0; i < ii.count; i++)
        tlog("iok: %-22s found=%u t0=%x t1=%x t2=%x t3=%x hit=%x\n",
             ii.e[i].name, (unsigned)ii.e[i].found,
             (unsigned)ii.e[i].open_kr[0], (unsigned)ii.e[i].open_kr[1],
             (unsigned)ii.e[i].open_kr[2], (unsigned)ii.e[i].open_kr[3],
             (unsigned)ii.e[i].open_type);
}

static void phase_classes(void)
{
    struct jb_iokit_classes cc;
    if (jb_iokit_classes(&cc) != 0) return;
    tlog("ioks: scanned=%u interesting=%u\n", cc.total, cc.count);
    for (uint32_t i = 0; i < cc.count; i++)
        tlog("iokc: %-24s open=%x\n", cc.c[i].name,
             (unsigned)cc.c[i].open_kr);
}

static void phase_aks(NSData *payload)
{
    (void)payload;
    struct jb_aks_info ai;
    int rc = jb_aks_probe(&ai);
    tlog("aks: rc=%d resolve=%u se_key=%u capture=%u conn=%x handle=%s\n",
         rc, (unsigned)ai.resolve_ok, (unsigned)ai.se_key_ok,
         (unsigned)ai.capture_done, (unsigned)ai.conn, ai.handle_hex);
    tlog("aks: first_sel=%u kptrs=%u outsz=%u outsz_max=%u "
         "sel_changed=%u probe_kr=%x slide=%llx\n",
         (unsigned)ai.first_sel, (unsigned)ai.kptrs, (unsigned)ai.outsz,
         (unsigned)ai.outsz_max, (unsigned)ai.sel_changed,
         (unsigned)ai.probe_kr, (unsigned long long)ai.slide);
    tlog("aks: kr ok=%u iokit=%u fail=%u other=%u last=%x\n",
         (unsigned)ai.kr_ok, (unsigned)ai.kr_iokit, (unsigned)ai.kr_fail,
         (unsigned)ai.kr_other, (unsigned)ai.kr_last);
    for (uint32_t i = 0; i < ai.okcnt; i++)
        tlog("aks: OK sel=%u used=%u scal=%llx\n", (unsigned)ai.okrec[i].sel,
             (unsigned)ai.okrec[i].used,
             (unsigned long long)ai.okrec[i].scal);
    for (uint32_t i = 0; i < ai.othercnt; i++)
        tlog("aks: OTH sel=%u kr=%x used=%u\n",
             (unsigned)ai.other[i].sel, (unsigned)ai.other[i].kr,
             (unsigned)ai.other[i].used);
}

static void run_all(void)
{
    if (g_ran) return;
    g_ran = 1;
    tlog("== run %s ==\n", __DATE__ " " __TIME__);
    NSData *payload = load_payload();
    if (!payload) return;
    phase_mach_selftest();
    phase_chain(payload);
    phase_selftest(payload);
    phase_aks(payload);
    phase_classes();
    phase_surface();
    tlog("== done ==\n");
    upload_log();
}

/* ---- UI -------------------------------------------------------------- */
@interface AppDelegate : UIResponder <UIApplicationDelegate>
@end

static UIWindow *g_win;

@implementation AppDelegate
- (BOOL)application:(UIApplication *)app
    didFinishLaunchingWithOptions:(NSDictionary *)opts
{
    (void)opts;

    // persistent breadcrumb: a crash kills the screen, not this file
    NSString *doc = [NSSearchPathForDirectoriesInDomains(
                        NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *lf = [doc stringByAppendingPathComponent:@"run.log"];
    strncpy(g_logf, [lf fileSystemRepresentation], sizeof g_logf - 1);
    g_logf[sizeof g_logf - 1] = 0;
    NSString *prev = [NSString stringWithContentsOfFile:lf
                                               encoding:NSUTF8StringEncoding
                                                  error:NULL];
    if (prev.length > 4000)
        prev = [prev substringFromIndex:prev.length - 4000];
    [[NSFileManager defaultManager] removeItemAtPath:lf error:NULL];

    g_win = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    UIViewController *vc = [UIViewController new];
    vc.view.backgroundColor = [UIColor blackColor];

    g_log = [[UITextView alloc] initWithFrame:vc.view.bounds];
    g_log.autoresizingMask = UIViewAutoresizingFlexibleWidth |
                             UIViewAutoresizingFlexibleHeight;
    g_log.backgroundColor = [UIColor blackColor];
    g_log.textColor = [UIColor greenColor];
    g_log.font = [UIFont fontWithName:@"Menlo" size:11];
    g_log.editable = NO;
    NSMutableString *head = [NSMutableString stringWithString:@"jb alpha\n"];
    if (prev.length)
        [head appendFormat:@"PREV RUN:\n%@\n----\n", prev];
    g_log.text = head;
    [vc.view addSubview:g_log];

    g_win.rootViewController = vc;
    [g_win makeKeyAndVisible];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        run_all();
    });
    return YES;
}
@end

int main(int argc, char **argv)
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, @"AppDelegate");
    }
}
