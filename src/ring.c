/* Byte ring of variable-length packets; the oldest are evicted when full. */
#include "internal.h"
#include <errno.h>
#include <pcap/pcap.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct pc_ring {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    size_t   cap, tail, used, count;
    uint64_t overwritten;
    uint8_t *buf;
};

pc_ring *pc_ring_new(size_t bytes)
{
    pc_ring *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->buf = malloc(bytes);
    if (!r->buf) { free(r); return NULL; }
    r->cap = bytes;
    pthread_mutex_init(&r->mu, NULL);
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(&r->cv, &a);
    pthread_condattr_destroy(&a);
    return r;
}

void pc_ring_free(pc_ring *r)
{
    if (!r) return;
    pthread_cond_destroy(&r->cv);
    pthread_mutex_destroy(&r->mu);
    free(r->buf);
    free(r);
}

static void put(pc_ring *r, const void *src, size_t n)
{
    size_t at = (r->tail + r->used) % r->cap;
    size_t first = n < r->cap - at ? n : r->cap - at;
    memcpy(r->buf + at, src, first);
    memcpy(r->buf, (const uint8_t *)src + first, n - first);
    r->used += n;
}

/* Copy out of a ring buffer starting `off` bytes after `tail`. */
static void peek(const uint8_t *buf, size_t cap, size_t tail, size_t off, void *dst, size_t n)
{
    size_t at = (tail + off) % cap;
    size_t first = n < cap - at ? n : cap - at;
    memcpy(dst, buf + at, first);
    memcpy((uint8_t *)dst + first, buf, n - first);
}

static void drop_oldest(pc_ring *r, const pc_record *rec)
{
    size_t n = sizeof *rec + rec->caplen;
    r->tail = (r->tail + n) % r->cap;
    r->used -= n;
    r->count--;
}

void pc_ring_push(pc_ring *r, const pc_packet *p)
{
    pc_record rec, old;
    memset(&rec, 0, sizeof rec);
    rec.ts_ns = p->ts_ns;
    rec.caplen = p->caplen;
    rec.wirelen = p->wirelen;
    rec.link_type = p->link_type;
    rec.proto = p->proto;
    size_t need = sizeof rec + p->caplen;

    pthread_mutex_lock(&r->mu);
    if (need > r->cap) {
        r->overwritten++; /* can never fit: counts as lost */
    } else {
        while (r->cap - r->used < need) {
            peek(r->buf, r->cap, r->tail, 0, &old, sizeof old);
            drop_oldest(r, &old);
            r->overwritten++;
        }
        put(r, &rec, sizeof rec);
        put(r, p->frame, p->caplen);
        r->count++;
        pthread_cond_signal(&r->cv);
    }
    pthread_mutex_unlock(&r->mu);
}

int pc_ring_pop(pc_ring *r, pc_record *rec, uint8_t *buf, size_t cap, int timeout_ms)
{
    struct timespec dl;
    int rc = 0;
    if (timeout_ms > 0) {
        clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_sec += timeout_ms / 1000;
        dl.tv_nsec += (long)(timeout_ms % 1000) * 1000000;
        if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; }
    }
    pthread_mutex_lock(&r->mu);
    while (!r->count && timeout_ms) {
        if (timeout_ms < 0) pthread_cond_wait(&r->cv, &r->mu);
        else if (pthread_cond_timedwait(&r->cv, &r->mu, &dl) == ETIMEDOUT) break;
    }
    if (r->count) {
        peek(r->buf, r->cap, r->tail, 0, rec, sizeof *rec);
        if (rec->caplen > cap) {
            rc = -1;
        } else {
            peek(r->buf, r->cap, r->tail, sizeof *rec, buf, rec->caplen);
            drop_oldest(r, rec);
            rc = 1;
        }
    }
    pthread_mutex_unlock(&r->mu);
    return rc;
}

long pc_ring_save(pc_ring *r, const char *path)
{
    /* Snapshot under the lock, write without it, so capture never waits on disk. */
    uint8_t *snap = malloc(r->cap), *pkt = NULL;
    if (!snap) return -1;
    pthread_mutex_lock(&r->mu);
    size_t tail = r->tail, count = r->count, off = 0;
    peek(r->buf, r->cap, tail, 0, snap, r->used);
    pthread_mutex_unlock(&r->mu);

    long written = -1;
    pcap_t *dead = NULL;
    pcap_dumper_t *out = NULL;
    pc_record rec;
    int link = DLT_EN10MB;
    if (count) { memcpy(&rec, snap, sizeof rec); link = rec.link_type; }

    dead = pcap_open_dead_with_tstamp_precision(link, 262144, PCAP_TSTAMP_PRECISION_NANO);
    if (!dead || !(out = pcap_dump_open(dead, path))) goto done;
    written = 0;
    for (size_t i = 0; i < count; i++) {
        memcpy(&rec, snap + off, sizeof rec);
        pkt = snap + off + sizeof rec;
        off += sizeof rec + rec.caplen;
        if (rec.link_type != link) continue; /* pcap holds a single link type */
        struct pcap_pkthdr h = { .caplen = rec.caplen, .len = rec.wirelen };
        h.ts.tv_sec = (time_t)(rec.ts_ns / 1000000000);
        h.ts.tv_usec = (suseconds_t)(rec.ts_ns % 1000000000); /* ns in this mode */
        pcap_dump((u_char *)out, &h, pkt);
        written++;
    }
    if (pcap_dump_flush(out) || ferror(pcap_dump_file(out))) written = -1;
done:
    if (out) pcap_dump_close(out);
    if (dead) pcap_close(dead);
    free(snap);
    return written;
}

size_t pc_ring_count(pc_ring *r)
{
    pthread_mutex_lock(&r->mu);
    size_t n = r->count;
    pthread_mutex_unlock(&r->mu);
    return n;
}

uint64_t pc_ring_overwritten(pc_ring *r)
{
    pthread_mutex_lock(&r->mu);
    uint64_t n = r->overwritten;
    pthread_mutex_unlock(&r->mu);
    return n;
}
