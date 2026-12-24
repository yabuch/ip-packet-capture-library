/* TCP stream reassembly and message framing, with bounded memory.
 *
 * Each direction of a flow is put back in sequence order and cut into messages
 * by the protocol's `frame` function. The usual case, a whole message in one
 * in-order segment, is parsed in place without copying. */
#include "internal.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_MESSAGE  (256u << 10)
#define MAX_OOO      (256u << 10)     /* out-of-order bytes per direction */
#define MAX_OOO_SEGS 256
#define MAX_PENDING  (512u << 10)     /* raw frames kept until a flow is recognised */
#define GAP_ACKED_NS 200000000ull     /* receiver has the bytes, we never will */
#define GAP_MAX_NS   5000000000ull

typedef struct seg { struct seg *next; uint32_t seq, len; uint8_t data[]; } seg;
typedef struct raw { struct raw *next; uint64_t ts; uint32_t caplen, wirelen; uint8_t data[]; } raw;

typedef struct {
    uint8_t *buf;            /* start of an unfinished message */
    uint32_t len, cap, want; /* want: don't reparse before this many bytes */
    uint32_t next;           /* next expected sequence number */
    uint32_t isn, fin_seq;
    uint32_t ooo_bytes, ooo_n;
    seg     *ooo;            /* sorted by sequence number */
    uint64_t gap_ts;         /* when the current gap appeared */
    bool     known, has_isn, fin;
} direction;

typedef struct { uint8_t a[16], b[16]; uint16_t pa, pb; uint32_t ver; } flow_key;

typedef struct flow {
    flow_key     key;
    struct flow *chain, *newer, *older;
    uint32_t     hash;
    uint8_t      proto;      /* index + 1; 0 = not recognised yet */
    bool         mismatch;   /* unrecognised, and some data fits no protocol */
    int          link;
    uint64_t     ts;
    raw         *pend, **pend_tail;
    uint32_t     pend_n, pend_bytes;
    direction    dir[2];
} flow;

typedef struct { flow *newest, *oldest; uint32_t n; } lru;

struct pc_tcp {
    flow   *slab, *free, **bucket;
    uint32_t mask, max, fresh; /* fresh: slab entries never used so far */
    size_t  bytes, limit;
    uint64_t seed;
    lru     list[2];         /* [0] unrecognised, [1] recognised */
    /* packet being processed */
    const pc_packet *cur;
    flow   *cur_flow;
    int     cur_dir;
    bool    accepted;
};

pc_tcp *pc_tcp_new(uint32_t max_flows, size_t limit)
{
    pc_tcp *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    t->max = max_flows ? max_flows : 16384;
    if (t->max < 16) t->max = 16;
    if (t->max > 1u << 24) t->max = 1u << 24;
    t->limit = limit ? limit : (size_t)64 << 20;
    uint32_t n = 16;
    while (n < t->max) n *= 2;
    t->mask = n - 1;
    t->bucket = calloc(n, sizeof *t->bucket);
    t->slab = calloc(t->max, sizeof *t->slab); /* pages are touched on demand */
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    t->seed = ((uint64_t)now.tv_nsec << 32 ^ (uint64_t)now.tv_sec ^ (uintptr_t)t) *
              0x9e3779b97f4a7c15ull;
    if (!t->bucket || !t->slab) { pc_tcp_free(t); return NULL; }
    return t;
}

/* ---- Flow table --------------------------------------------------------- */

static uint32_t hash_key(const pc_tcp *t, const flow_key *k)
{
    uint64_t w[5], h = t->seed;
    memcpy(w, k, sizeof w);
    for (int i = 0; i < 5; i++) {
        h = (h ^ w[i]) * 0x9e3779b97f4a7c15ull;
        h ^= h >> 32;
    }
    return (uint32_t)h;
}

static void unlink_lru(pc_tcp *t, flow *f)
{
    lru *l = &t->list[f->proto != 0];
    *(f->newer ? &f->newer->older : &l->newest) = f->older;
    *(f->older ? &f->older->newer : &l->oldest) = f->newer;
    l->n--;
}
static void link_lru(pc_tcp *t, flow *f)
{
    lru *l = &t->list[f->proto != 0];
    f->newer = NULL;
    f->older = l->newest;
    *(l->newest ? &l->newest->newer : &l->oldest) = f;
    l->newest = f;
    l->n++;
}

static void drop_buf(pc_tcp *t, direction *d)
{
    t->bytes -= d->cap;
    free(d->buf);
    d->buf = NULL;
    d->len = d->cap = d->want = 0;
}
static void pop_ooo(pc_tcp *t, direction *d)
{
    seg *s = d->ooo;
    d->ooo = s->next;
    d->ooo_bytes -= s->len;
    d->ooo_n--;
    t->bytes -= sizeof *s + s->len;
    free(s);
}

/* Resolve the packets held back while the flow was unrecognised. */
static void settle_pending(pc_engine *e, flow *f, bool accept)
{
    pc_tcp *t = e->tcp;
    *(accept ? &e->st.matched : &e->st.ignored) += f->pend_n;
    for (raw *r = f->pend, *next; r; r = next) {
        next = r->next;
        if (accept) {
            pc_packet p = { .ts_ns = r->ts, .link_type = f->link, .frame = r->data,
                            .caplen = r->caplen, .wirelen = r->wirelen,
                            .proto = e->protos[f->proto - 1].def.name };
            pc_ring_push(e->ring, &p);
        }
        t->bytes -= sizeof *r + r->caplen;
        free(r);
    }
    f->pend = NULL;
    f->pend_tail = &f->pend;
    f->pend_n = f->pend_bytes = 0;
}

static void destroy(pc_engine *e, flow *f)
{
    pc_tcp *t = e->tcp;
    settle_pending(e, f, false);
    for (int i = 0; i < 2; i++) {
        drop_buf(t, &f->dir[i]);
        while (f->dir[i].ooo) pop_ooo(t, &f->dir[i]);
    }
    unlink_lru(t, f);
    flow **pp = &t->bucket[f->hash & t->mask];
    while (*pp != f) pp = &(*pp)->chain;
    *pp = f->chain;
    if (t->cur_flow == f) t->cur_flow = NULL;
    f->chain = t->free;
    t->free = f;
}

static void finish(pc_engine *e, flow *f);

/* Unrecognised flows go first, so a SYN flood can't push out real ones. */
static void evict(pc_engine *e)
{
    pc_tcp *t = e->tcp;
    flow *f = t->list[0].oldest ? t->list[0].oldest : t->list[1].oldest;
    finish(e, f);
}

static flow *create(pc_engine *e, const flow_key *k, uint32_t h, const pc_packet *p)
{
    pc_tcp *t = e->tcp;
    if (t->list[0].n >= t->max / 4) finish(e, t->list[0].oldest);
    else if (t->list[0].n + t->list[1].n >= t->max) evict(e);
    flow *f = t->free;
    if (f) t->free = f->chain;
    else f = &t->slab[t->fresh++];
    memset(f, 0, sizeof *f);
    f->key = *k;
    f->hash = h;
    f->link = p->link_type;
    f->pend_tail = &f->pend;
    f->chain = t->bucket[h & t->mask];
    t->bucket[h & t->mask] = f;
    link_lru(t, f);
    return f;
}

void pc_tcp_free(pc_tcp *t)
{
    if (!t) return;
    for (int l = 0; l < 2; l++)
        for (flow *f = t->list[l].newest; f; f = f->older) {
            for (int i = 0; i < 2; i++) {
                free(f->dir[i].buf);
                while (f->dir[i].ooo) pop_ooo(t, &f->dir[i]);
            }
            for (raw *r = f->pend, *n; r; r = n) { n = r->next; free(r); }
        }
    free(t->bucket);
    free(t->slab);
    free(t);
}

/* ---- Messages ----------------------------------------------------------- */

static void recognise(pc_engine *e, flow *f, size_t proto)
{
    pc_tcp *t = e->tcp;
    if (f->proto) return;
    unlink_lru(t, f);
    f->proto = (uint8_t)(proto + 1);
    link_lru(t, f);
    if (t->cur_flow == f && f->pend_n) t->accepted = true;
    settle_pending(e, f, true);
}

/* Dissect data[0..len) as one message of protocol `proto`, and deliver it. */
static bool message(pc_engine *e, flow *f, int di, size_t proto, const uint8_t *data,
                    size_t len, uint32_t seq, unsigned flags)
{
    pc_tcp *t = e->tcp;
    pc_packet p;
    if (t->cur_flow == f && t->cur_dir == di) {
        p = *t->cur;
    } else { /* flushed later, without a packet of its own */
        p = (pc_packet){ .ts_ns = f->ts, .link_type = f->link, .transport = PC_TCP,
                         .ip_version = (uint8_t)f->key.ver };
        memcpy(p.src, di ? f->key.b : f->key.a, 16);
        memcpy(p.dst, di ? f->key.a : f->key.b, 16);
        p.sport = di ? f->key.pb : f->key.pa;
        p.dport = di ? f->key.pa : f->key.pb;
    }
    p.payload = data;
    p.payload_len = len;
    p.tcp_seq = seq;
    p.flags = (p.flags & ~(unsigned)PC_F_TRUNCATED) | flags;
    if (!pc_dissect(e, proto, &p)) return false;
    recognise(e, f, proto);
    pc_deliver(e, &p);
    return true;
}

static bool candidate(const pc_engine *e, const flow *f, size_t i)
{
    const pc_enabled *x = &e->protos[i];
    if (!x->def.frame) return false;
    if (f->proto) return f->proto == i + 1;
    return pc_wanted(x, PC_TCP, f->key.pa, f->key.pb);
}

/* Give up on the unfinished message: deliver what there is, marked truncated. */
static void flush_partial(pc_engine *e, flow *f, int di)
{
    direction *d = &f->dir[di];
    for (size_t i = 0; d->len && i < e->nprotos; i++)
        if (candidate(e, f, i) &&
            message(e, f, di, i, d->buf, d->len, d->next - d->len, PC_F_TRUNCATED))
            break;
    drop_buf(e->tcp, d);
}

/* Cut as many messages as possible from data; returns the bytes used up.
 * The first `old` bytes came from earlier segments. */
static size_t parse(pc_engine *e, flow *f, int di, const uint8_t *data, size_t len,
                    size_t old, uint32_t seq)
{
    direction *d = &f->dir[di];
    size_t pos = 0;
    d->want = 0;
    while (pos < len) {
        size_t rem = len - pos, used = 0, wait_skip = SIZE_MAX, want = SIZE_MAX;
        for (size_t i = 0; i < e->nprotos && !used; i++) {
            size_t skip = 0;
            if (!candidate(e, f, i)) continue;
            long n = e->protos[i].def.frame(data + pos, rem, &skip);
            if (n < 0 || n > (long)MAX_MESSAGE || skip > rem) continue;
            if (n == 0 || (size_t)n > rem - skip) { /* plausible, needs more */
                if (skip < wait_skip) wait_skip = skip;
                if ((size_t)n < want) want = (size_t)n;
            } else if (message(e, f, di, i, data + pos + skip, (size_t)n,
                               seq + (uint32_t)(pos + skip),
                               pos + skip < old ? PC_F_REASSEMBLED : 0)) {
                used = skip + (size_t)n;
            }
        }
        if (used) { pos += used; continue; }
        if (wait_skip != SIZE_MAX) {
            d->want = (uint32_t)want;
            return pos + wait_skip;
        }
        /* Not at a message boundary: look for the next one. */
        if (!f->proto) f->mismatch = true;
        if (!f->proto || !e->protos[f->proto - 1].def.resync) return len;
        size_t off = e->protos[f->proto - 1].def.resync(data + pos, rem);
        if (off == 0 || off >= rem) return len;
        pos += off;
    }
    return len;
}

/* Append in-order data to the stream. */
static void consume(pc_engine *e, flow *f, int di, const uint8_t *data, uint32_t len)
{
    pc_tcp *t = e->tcp;
    direction *d = &f->dir[di];
    uint32_t old = d->len, need = old + len;
    d->next += len;
    if (!old) {
        size_t used = parse(e, f, di, data, len, 0, d->next - len);
        data += used;
        len -= (uint32_t)used;
        if (!len) return;
        need = len;
    }
    if (need > d->cap) {
        uint32_t cap = d->cap * 2 > need ? d->cap * 2 : need;
        uint8_t *n = realloc(d->buf, cap);
        if (!n) { drop_buf(t, d); return; }
        t->bytes += cap - d->cap;
        d->buf = n;
        d->cap = cap;
    }
    memcpy(d->buf + d->len, data, len);
    d->len = need;
    if (!old || d->len < d->want) return;
    size_t used = parse(e, f, di, d->buf, d->len, old, d->next - d->len);
    d->len -= (uint32_t)used;
    if (!d->len || d->len > MAX_MESSAGE) drop_buf(t, d);
    else if (used) memmove(d->buf, d->buf + used, d->len);
}

/* ---- Sequencing --------------------------------------------------------- */

static void drain(pc_engine *e, flow *f, int di)
{
    direction *d = &f->dir[di];
    while (d->ooo) {
        seg *s = d->ooo;
        int32_t behind = (int32_t)(d->next - s->seq);
        if (behind < 0) return;
        if ((uint32_t)behind < s->len)
            consume(e, f, di, s->data + behind, s->len - (uint32_t)behind);
        pop_ooo(e->tcp, d);
    }
}

/* The missing bytes are not coming: continue after them. */
static void skip_gap(pc_engine *e, flow *f, int di, uint64_t now)
{
    direction *d = &f->dir[di];
    e->st.tcp_gaps++;
    flush_partial(e, f, di);
    d->next = d->ooo->seq;
    drain(e, f, di);
    d->gap_ts = now;
}

static void hold(pc_engine *e, flow *f, int di, uint32_t seq, const uint8_t *data,
                 uint32_t len, uint64_t now)
{
    direction *d = &f->dir[di];
    if (!d->ooo) d->gap_ts = now;
    seg **pp = &d->ooo;
    while (*pp && (int32_t)((*pp)->seq - seq) < 0) pp = &(*pp)->next;
    if (*pp && (*pp)->seq == seq && (*pp)->len >= len) return; /* duplicate */
    seg *s = malloc(sizeof *s + len);
    if (!s) return;
    s->seq = seq;
    s->len = len;
    memcpy(s->data, data, len);
    s->next = *pp;
    *pp = s;
    d->ooo_bytes += len;
    d->ooo_n++;
    e->tcp->bytes += sizeof *s + len;
    while (d->ooo_bytes > MAX_OOO || d->ooo_n > MAX_OOO_SEGS) skip_gap(e, f, di, now);
}

static bool older(uint64_t since, uint64_t now, uint64_t ns)
{
    return now > since && now - since > ns;
}

static void segment(pc_engine *e, flow *f, int di, const pc_packet *p, uint32_t seq)
{
    pc_tcp *t = e->tcp;
    direction *d = &f->dir[di];
    const uint8_t *data = p->payload;
    uint32_t len = (uint32_t)p->payload_len;

    if (!d->known) { d->known = true; d->next = seq; }
    int32_t ahead = (int32_t)(seq - d->next);
    if (ahead < -(1 << 20) || ahead > 1 << 24) { /* long outage: start over */
        while (d->ooo) skip_gap(e, f, di, p->ts_ns);
        flush_partial(e, f, di);
        e->st.tcp_gaps++;
        d->next = seq;
        ahead = 0;
    }
    if (ahead > 0) {
        hold(e, f, di, seq, data, len, p->ts_ns);
    } else {
        uint32_t seen = (uint32_t)-ahead;
        if (seen < len) {
            consume(e, f, di, data + seen, len - seen);
            if (p->flags & PC_F_TRUNCATED) { /* the snap length cut this segment */
                flush_partial(e, f, di);
                while (d->ooo) pop_ooo(t, d);
                d->known = false;
                return;
            }
            drain(e, f, di);
        }
    }
    if (d->ooo && older(d->gap_ts, p->ts_ns, GAP_MAX_NS)) skip_gap(e, f, di, p->ts_ns);
}

/* Deliver everything still held for a flow, then forget it. */
static void finish(pc_engine *e, flow *f)
{
    for (int i = 0; i < 2; i++) {
        while (f->dir[i].ooo) skip_gap(e, f, i, f->ts);
        flush_partial(e, f, i);
    }
    destroy(e, f);
}

void pc_tcp_flush(pc_engine *e)
{
    pc_tcp *t = e->tcp;
    t->cur_flow = NULL;
    while (t->list[1].oldest) finish(e, t->list[1].oldest);
    while (t->list[0].oldest) finish(e, t->list[0].oldest);
}

/* ---- Entry point -------------------------------------------------------- */

static void hold_back(pc_engine *e, flow *f, const pc_packet *p)
{
    f->pend_n++;
    if (!e->ring || f->pend_bytes + p->caplen > MAX_PENDING) return;
    raw *r = malloc(sizeof *r + p->caplen);
    if (!r) return;
    r->next = NULL;
    r->ts = p->ts_ns;
    r->caplen = p->caplen;
    r->wirelen = p->wirelen;
    memcpy(r->data, p->frame, p->caplen);
    *f->pend_tail = r;
    f->pend_tail = &r->next;
    f->pend_bytes += p->caplen;
    e->tcp->bytes += sizeof *r + p->caplen;
}

static bool idle(const direction *d) { return !d->len && !d->ooo; }
static bool closed(const direction *d)
{
    return d->fin && (!d->known || (int32_t)(d->next - d->fin_seq) >= 0);
}

bool pc_tcp_packet(pc_engine *e, pc_packet *p)
{
    pc_tcp *t = e->tcp;
    bool syn = p->tcp_flags & 2, rst = p->tcp_flags & 4, ack = p->tcp_flags & 16;
    bool framed = false, wanted = false;

    for (size_t i = 0; i < e->nprotos; i++)
        if (pc_wanted(&e->protos[i], PC_TCP, p->sport, p->dport)) {
            wanted = true;
            framed |= e->protos[i].def.frame != NULL;
        }
    if (!wanted) { e->st.ignored++; return false; }

    t->cur_flow = NULL;
    while (t->bytes > t->limit) evict(e);

    flow_key k;
    memset(&k, 0, sizeof k);
    int c = memcmp(p->src, p->dst, 16);
    int di = !(c < 0 || (c == 0 && p->sport <= p->dport));
    memcpy(k.a, di ? p->dst : p->src, 16);
    memcpy(k.b, di ? p->src : p->dst, 16);
    k.pa = di ? p->dport : p->sport;
    k.pb = di ? p->sport : p->dport;
    k.ver = p->ip_version;
    uint32_t h = hash_key(t, &k), seq = p->tcp_seq + syn;
    flow *f = t->bucket[h & t->mask];
    while (f && (f->hash != h || memcmp(&f->key, &k, sizeof k))) f = f->chain;

    if (f && (rst || (syn && !ack && !(f->dir[di].has_isn && f->dir[di].isn == seq)))) {
        finish(e, f); /* closed, or the ports are being reused */
        f = NULL;
    }
    if (rst) { e->st.ignored++; return false; }
    if (!f && syn && framed) f = create(e, &k, h, p);
    if (f && syn && !f->dir[di].known) {
        direction *d = &f->dir[di];
        d->known = d->has_isn = true;
        d->next = d->isn = seq;
    }
    if (!f && !p->payload_len) { e->st.ignored++; return false; }
    if (f) {
        if (t->list[f->proto != 0].newest != f) { unlink_lru(t, f); link_lru(t, f); }
        f->ts = p->ts_ns;
    }
    t->cur = p;
    t->cur_flow = f;
    t->cur_dir = di;
    t->accepted = false;

    if (!p->payload_len) {
        e->st.ignored++;
    } else {
        if (f && f->proto) {
            p->proto = e->protos[f->proto - 1].def.name;
            pc_accept(e, p);
            t->accepted = true;
        }
        /* Protocols without framing see each segment on its own. */
        for (size_t i = 0; i < e->nprotos; i++) {
            const pc_enabled *x = &e->protos[i];
            if (x->def.frame || !pc_wanted(x, PC_TCP, p->sport, p->dport)) continue;
            if (f && f->proto && f->proto != i + 1) continue;
            bool hit = pc_dissect(e, i, p);
            if (!hit && !(f && f->proto)) continue;
            if (!t->accepted) {
                if (!f) f = create(e, &k, h, p);
                recognise(e, f, i);
                pc_accept(e, p);
            }
            if (!hit) { p->flags |= PC_F_CONTINUATION; p->info = NULL; }
            pc_deliver(e, p);
            return true;
        }
        if (!f) { /* cheap signature check before spending any state on it */
            bool maybe = false;
            for (size_t i = 0; i < e->nprotos && !maybe; i++) {
                size_t skip = 0;
                const pc_enabled *x = &e->protos[i];
                maybe = x->def.frame && pc_wanted(x, PC_TCP, p->sport, p->dport) &&
                        x->def.frame(p->payload, p->payload_len, &skip) >= 0 &&
                        skip < p->payload_len;
            }
            if (!maybe) { e->st.ignored++; return false; }
            f = t->cur_flow = create(e, &k, h, p);
            f->ts = p->ts_ns;
        }
        if (!f->proto) hold_back(e, f, p);
        segment(e, f, di, p, seq);
    }

    /* The receiver acknowledged bytes we are still missing: they were lost
     * between the wire and us, so no retransmission will bring them. */
    direction *o = &f->dir[!di];
    if (ack && o->ooo && (int32_t)(p->tcp_ack - o->next) > 0 &&
        older(o->gap_ts, p->ts_ns, GAP_ACKED_NS))
        skip_gap(e, f, !di, p->ts_ns);

    if (p->tcp_flags & 1) {
        f->dir[di].fin = true;
        f->dir[di].fin_seq = seq + (uint32_t)p->payload_len;
    }
    bool accepted = t->accepted;
    if (closed(&f->dir[0]) && closed(&f->dir[1])) finish(e, f);
    else if (!f->proto && f->mismatch && idle(&f->dir[0]) && idle(&f->dir[1]))
        destroy(e, f); /* some other protocol */
    return accepted;
}
