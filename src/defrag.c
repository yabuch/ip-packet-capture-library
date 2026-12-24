/* IPv4/IPv6 fragment reassembly with bounded memory. Large SIP INVITEs over
 * UDP are routinely fragmented, and only the first fragment carries ports. */
#include "internal.h"
#include <stdlib.h>
#include <string.h>

#define SLOTS      256            /* at most 256 * 64 KiB = 16 MiB */
#define MAX_PIECES 64
#define MAX_HDR    256
#define TIMEOUT_NS 30000000000ull

typedef struct {
    uint8_t  ver, next, src[16], dst[16];
    uint32_t id;
    uint8_t *data;
    size_t   cap, have, total;    /* total 0 = last fragment not seen yet */
    size_t   hdr_len, ip_off, nh_off; /* hdr_len 0 = first not seen yet */
    uint8_t  hdr[MAX_HDR];
    unsigned npieces;
    struct { uint32_t off, len; } piece[MAX_PIECES];
} slot;

/* Lookups touch only the two compact arrays; slots are ~1 KiB each, and every
 * fragment on the wire is looked up, so scanning them directly would be slow. */
struct pc_defrag {
    uint32_t hash[SLOTS]; /* 0 = free */
    uint64_t ts[SLOTS];
    slot     s[SLOTS];
};

pc_defrag *pc_defrag_new(void) { return calloc(1, sizeof(pc_defrag)); }

static void reset(pc_defrag *d, slot *s)
{
    free(s->data);
    memset(s, 0, sizeof *s);
    d->hash[s - d->s] = 0;
}

void pc_defrag_free(pc_defrag *d)
{
    if (!d) return;
    for (int i = 0; i < SLOTS; i++) free(d->s[i].data);
    free(d);
}

static uint32_t hash_key(const pc_packet *p, const pc_frag *f)
{
    uint32_t h = f->id * 2654435761u ^ p->ip_version;
    for (int i = 0; i < 16; i += 4)
        h = (h ^ rd32(p->src + i) ^ rd32(p->dst + i) * 31u) * 2654435761u;
    return h | 1; /* never 0 */
}

/* Matching slot, else a free one, else the oldest one (evicted). */
static slot *find(pc_defrag *d, const pc_packet *p, const pc_frag *f)
{
    uint32_t h = hash_key(p, f);
    int best = 0;
    for (int i = 0; i < SLOTS; i++) {
        slot *s = &d->s[i];
        if (d->hash[i] == h && s->id == f->id && s->ver == p->ip_version &&
            (s->ver == 6 || s->next == f->next) &&
            !memcmp(s->src, p->src, 16) && !memcmp(s->dst, p->dst, 16)) {
            if (p->ts_ns <= d->ts[i] || p->ts_ns - d->ts[i] <= TIMEOUT_NS) return s;
            reset(d, s); /* stale: the ID has been reused */
        }
        if (d->hash[best] && (!d->hash[i] || d->ts[i] < d->ts[best])) best = i;
    }
    slot *s = &d->s[best];
    reset(d, s);
    d->hash[best] = h;
    d->ts[best] = p->ts_ns;
    s->ver = p->ip_version;
    s->next = f->next;
    s->id = f->id;
    memcpy(s->src, p->src, 16);
    memcpy(s->dst, p->dst, 16);
    return s;
}

static uint8_t *rebuild(const slot *s, uint32_t *len)
{
    /* The rebuilt datagram must still fit a 16-bit IP length field. */
    if (s->hdr_len - s->ip_off - (s->ver == 6 ? 40 : 0) + s->total > 65535) return NULL;
    uint8_t *f = malloc(s->hdr_len + s->total);
    if (!f) return NULL;
    memcpy(f, s->hdr, s->hdr_len);
    memcpy(f + s->hdr_len, s->data, s->total);
    uint8_t *ip = f + s->ip_off;
    size_t ihl = s->hdr_len - s->ip_off;
    if (s->ver == 4) {
        wr16(ip + 2, ihl + s->total);
        wr16(ip + 6, 0);
        wr16(ip + 10, 0);
        uint32_t sum = 0;
        for (size_t i = 0; i < ihl; i += 2) sum += rd16(ip + i);
        while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
        wr16(ip + 10, ~sum & 0xffff);
    } else {
        wr16(ip + 4, ihl - 40 + s->total);
        f[s->nh_off] = s->next;
    }
    *len = (uint32_t)(s->hdr_len + s->total);
    return f;
}

uint8_t *pc_defrag_add(pc_defrag *d, const pc_packet *p, const pc_frag *f, uint32_t *len)
{
    size_t end = f->offset + f->data_len;
    if (!f->data_len || end > 65535 || (f->more && f->data_len % 8)) return NULL;

    slot *s = find(d, p, f);
    for (unsigned i = 0; i < s->npieces; i++) {
        uint32_t o = s->piece[i].off, l = s->piece[i].len;
        if (o == f->offset && l == f->data_len) return NULL; /* duplicate */
        if (f->offset < o + l && o < end) goto bad;          /* overlap: hostile */
    }
    if (s->npieces == MAX_PIECES) goto bad;
    if (s->total && end > s->total) goto bad;
    if (!f->more) {
        if (s->total) goto bad;
        for (unsigned i = 0; i < s->npieces; i++)
            if (s->piece[i].off + s->piece[i].len > end) goto bad;
        s->total = end;
    }
    if (end > s->cap) {
        uint8_t *n = realloc(s->data, end);
        if (!n) goto bad;
        s->data = n;
        s->cap = end;
    }
    memcpy(s->data + f->offset, p->frame + f->data_off, f->data_len);
    s->piece[s->npieces].off = f->offset;
    s->piece[s->npieces++].len = (uint32_t)f->data_len;
    s->have += f->data_len;
    if (f->offset == 0) {
        if (f->hdr_len > MAX_HDR) goto bad;
        memcpy(s->hdr, p->frame, f->hdr_len);
        s->hdr_len = f->hdr_len;
        s->ip_off = f->ip_off;
        s->nh_off = f->nh_off;
        s->next = f->next;
    }
    /* No overlaps are stored, so the byte count alone proves completeness. */
    if (s->total && s->have == s->total) {
        uint8_t *out = rebuild(s, len);
        reset(d, s);
        return out;
    }
    return NULL;
bad:
    reset(d, s);
    return NULL;
}
