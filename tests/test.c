#include "frames.h"
#include "protocap.h"
#include <pcap/pcap.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
#define E DLT_EN10MB
static bool eq(pc_str s, const char *l) { return s.len == strlen(l) && !memcmp(s.ptr, l, s.len); }

static int calls;
static unsigned last_flags;
static void check_invite(const pc_packet *p, void *u)
{
    (void)u;
    const pc_sip_info *s = p->info;
    calls++;
    last_flags = p->flags;
    CHECK(s && s->is_request && s->complete);
    CHECK(eq(s->method, "INVITE") && eq(s->uri, "sip:bob@example.com"));
    CHECK(eq(s->call_id, "call-1@10.0.0.1") && eq(s->from_tag, "abc") && !s->to_tag.len);
    CHECK(s->cseq == 7 && eq(s->cseq_method, "INVITE"));
    CHECK(eq(pc_sip_header(s, "via", 1), "SIP/2.0/UDP 10.0.0.9"));
    CHECK(eq(pc_sip_header(s, "Subject", 0), "folded\r\n  value"));
    CHECK(!pc_sip_header(s, "Via", 2).ptr);
    CHECK(s->nmedia == 2 && s->media[0].port == 4000 && eq(s->media[0].addr, "10.0.0.1"));
    CHECK(s->media[1].port == 4002 && eq(s->media[1].addr, "9.9.9.9"));
}
static void note(const pc_packet *p, void *u) { (void)u; calls++; last_flags = p->flags; }

static pc_engine *engine(size_t ring, const char *proto, uint16_t port, pc_callback cb)
{
    pc_config c = { .ring_bytes = ring };
    pc_engine *e = pc_new(&c);
    CHECK(e && !pc_enable(e, proto, port == 1 ? NULL : &port, port != 1));
    pc_on_packet(e, cb, NULL);
    calls = 0;
    return e;
}
static bool feed(pc_engine *e, const uint8_t *f, uint32_t n) { return pc_feed(e, E, 1000000000, f, n, n); }

/* Split a frame into IP fragments of `step` bytes and feed them in reverse. */
static bool mutate;
static int feed_frags(pc_engine *e, const uint8_t *f, uint32_t n, int ver, size_t step)
{
    size_t h = 14 + (ver == 4 ? 20 : 40), data = n - h, parts = (data + step - 1) / step;
    int hits = 0;
    for (size_t i = parts; i-- > 0;) {
        size_t off = i * step, len = off + step > data ? data - off : step;
        bool more = i + 1 < parts;
        uint8_t g[2048];
        memcpy(g, f, h);
        size_t at = h;
        if (ver == 4) {
            w16(g + 16, 20 + len);
            w16(g + 20, off / 8 | (more ? 0x2000 : 0));
        } else {
            g[20] = 44;
            w16(g + 18, 8 + len);
            memset(g + h, 0, 8);
            g[h] = 17; w16(g + h + 2, off | more); g[h + 7] = 9;
            at += 8;
        }
        memcpy(g + at, f + h + off, len);
        if (mutate) {
            if (rand() % 8 == 0) g[(size_t)rand() % (at + len)] = (uint8_t)rand();
            if (rand() % 16 == 0) continue; /* lost */
        }
        /* exact-size heap copy, so the sanitizer sees any over-read */
        uint8_t *x = malloc(at + len);
        memcpy(x, g, at + len);
        hits += feed(e, x, (uint32_t)(at + len));
        free(x);
    }
    return hits;
}

static void test_sip(void)
{
    uint8_t f[2048], v[2048];
    pc_engine *e = engine(0, "sip", 1, check_invite);
    for (int ver = 4; ver <= 6; ver += 2) {
        uint32_t n = mk(f, ver, 17, 5060, 5060, INVITE, sizeof INVITE - 1);
        CHECK(feed(e, f, n));
        memset(f + n, 0, 9); /* Ethernet padding must not leak into the body */
        CHECK(feed(e, f, n + 9));
        memcpy(v, f, 12); /* VLAN tag */
        memcpy(v + 12, "\x81\0\0\5", 4);
        memcpy(v + 16, f + 12, n - 12);
        CHECK(feed(e, v, n + 4));
        CHECK(feed_frags(e, f, n, ver, 200) == 1);
        CHECK(last_flags == PC_F_REASSEMBLED);
    }
    CHECK(calls == 8);

    pc_on_packet(e, note, NULL);
    const char *ok = "SIP/2.0 180 Ringing\r\nCall-ID: x\r\n\r\n";
    CHECK(feed(e, f, mk(f, 4, 17, 5060, 40000, ok, strlen(ok))));
    /* right port, wrong content; right content, wrong port */
    CHECK(!feed(e, f, mk(f, 4, 17, 5060, 5060, "\r\n\r\n", 4)));
    CHECK(!feed(e, f, mk(f, 4, 17, 5060, 5060, "GET / HTTP/1.1\r\n\r\n", 18)));
    CHECK(!feed(e, f, mk(f, 4, 17, 5999, 5998, INVITE, sizeof INVITE - 1)));
    pc_free(e);

    e = engine(0, "sip", PC_ANY_PORT, check_invite);
    CHECK(feed(e, f, mk(f, 4, 17, 5999, 5998, INVITE, sizeof INVITE - 1)));
    pc_free(e);
}

static void dns_cb(const pc_packet *p, void *u)
{
    (void)u;
    const pc_dns_info *d = p->info;
    calls++;
    CHECK(!strcmp(d->qname, "example.com") && d->qtype == 1 && d->id == 0x1234 && !d->is_response);
}
static const char DNSQ[] = "\x12\x34\1\0\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0\1";

/* ---- TCP ---- */

/* dir 0: client:9000 -> server:port. dir 1: the reverse. */
static uint16_t tcp_port = 5060, client = 9000;
static uint64_t clk;
static bool tcp(pc_engine *e, int dir, uint8_t fl, uint32_t seq, uint32_t ack, const void *d, size_t n)
{
    static uint8_t f[70000];
    uint32_t len = mk(f, 4, 6, dir ? tcp_port : client, dir ? client : tcp_port, d, n);
    if (dir) { f[14 + 15] = 2; f[14 + 19] = 1; }
    uint8_t *t = f + 34;
    w16(t + 4, seq >> 16); w16(t + 6, seq & 0xffff);
    w16(t + 8, ack >> 16); w16(t + 10, ack & 0xffff);
    t[13] = fl;
    uint8_t *x = malloc(len);
    memcpy(x, f, len);
    bool r = pc_feed(e, E, clk += 1000, x, len, len);
    free(x);
    return r;
}
enum { FIN = 1, SYN = 2, RST = 4, ACK = 16 };

/* Messages carry their index in Call-ID and a body derived from it. */
static size_t mkmsg(char *b, int i, size_t body)
{
    int h = sprintf(b, "%sMESSAGE sip:a SIP/2.0\r\nCall-ID: %d\r\nl: %zu\r\n\r\n",
                    i % 5 == 0 ? "\r\n\r\n" : "", i, body);
    for (size_t k = 0; k < body; k++) b[(size_t)h + k] = (char)(k % 40 == 39 ? '\n' : 'a' + (i + (int)k) % 26);
    return (size_t)h + body;
}
static int next_id[2], partials;
static uint32_t isn[2];
static size_t sizes[64];
static void check_msg(const pc_packet *p, void *u)
{
    (void)u;
    const pc_sip_info *s = p->info;
    int dir = p->sport == tcp_port;
    CHECK(s);
    if (p->flags & PC_F_TRUNCATED) { CHECK(!s->complete); partials++; return; }
    CHECK(s->complete);
    int id = atoi(s->call_id.ptr);
    CHECK(id >= next_id[dir]);
    next_id[dir] = id + 1;
    CHECK(s->body.len == sizes[id]);
    for (size_t k = 0; k < s->body.len; k++)
        CHECK(s->body.ptr[k] == (char)(k % 40 == 39 ? '\n' : 'a' + (id + (int)k) % 26));
    calls++;
}

/* Random streams, segmented, reordered, duplicated and overlapping. */
static void test_tcp_random(void)
{
    static char st[2][64 * 9000];
    srand(7);
    for (int round = 0; round < 3000; round++) {
        size_t len[2] = { 0, 0 };
        int n = 1 + rand() % 12;
        pc_engine *e = engine(1 << 20, "sip", rand() % 2 ? 1 : PC_ANY_PORT, check_msg);
        for (int i = 0; i < n; i++) sizes[i] = rand() % 4 ? (size_t)rand() % 300 : (size_t)rand() % 8000;
        for (int d = 0; d < 2; d++) {
            for (int i = 0; i < n; i++) len[d] += mkmsg(st[d] + len[d], i, sizes[i]);
            isn[d] = rand() % 2 ? 0xffffffffu - (uint32_t)(rand() % 3000) : (uint32_t)rand();
            next_id[d] = 0;
        }
        tcp(e, 0, SYN, isn[0] - 1, 0, "", 0);
        tcp(e, 1, SYN | ACK, isn[1] - 1, isn[0], "", 0);
        static struct { int d; size_t off, len; } sg[20000], x;
        int k = 0;
        size_t mss = rand() % 5 ? 200 + (size_t)rand() % 1300 : 20 + (size_t)rand() % 30;
        size_t at[2] = { 0, 0 };
        while (at[0] < len[0] || at[1] < len[1]) {
            int d = at[0] >= len[0] ? 1 : at[1] >= len[1] ? 0 : rand() % 2;
            size_t l = 1 + (size_t)rand() % mss;
            if (l > len[d] - at[d]) l = len[d] - at[d];
            sg[k].d = d; sg[k].off = at[d]; sg[k++].len = l;
            at[d] += l;
            if (rand() % 6 == 0) { /* retransmission, not on the same boundaries */
                size_t b = (size_t)rand() % (at[d] < 500 ? at[d] : 500);
                sg[k].d = d; sg[k].off = at[d] - b - 1; sg[k++].len = b + 1;
            }
        }
        for (int i = 0; i + 1 < k; i++) { /* local reordering */
            int o = i + rand() % 4;
            if (o < k && rand() % 3 == 0) { x = sg[i]; sg[i] = sg[o]; sg[o] = x; }
        }
        for (int i = 0; i < k; i++)
            tcp(e, sg[i].d, ACK, isn[sg[i].d] + (uint32_t)sg[i].off, 0, st[sg[i].d] + sg[i].off, sg[i].len);
        CHECK(calls == 2 * n && !partials);
        pc_stats s;
        pc_get_stats(e, &s);
        CHECK(s.tcp_gaps == 0 && s.messages == (uint64_t)(2 * n));
        /* every data segment is in the ring, even those before recognition */
        CHECK(s.matched == (uint64_t)k && s.ignored == 2);
        CHECK(s.ring_overwritten || pc_ring_count(pc_get_ring(e)) == (size_t)k);
        pc_free(e);
    }
}

static void test_tcp_loss(void)
{
    char m[4][2000];
    size_t n[4];
    pc_stats s;
    for (int i = 0; i < 4; i++) n[i] = mkmsg(m[i], i, sizes[i] = 1000);
    next_id[0] = next_id[1] = partials = 0;
    pc_engine *e = engine(1 << 16, "sip", 1, check_msg);
    uint32_t q = 100;
    CHECK(tcp(e, 0, ACK, q, 0, m[0], n[0]) && calls == 1);
    q += (uint32_t)n[0];
    /* message 1 loses its second half, 2 follows in the same segment as 1's tail */
    CHECK(tcp(e, 0, ACK, q, 0, m[1], 500));
    CHECK(tcp(e, 0, ACK, q + (uint32_t)n[1], 0, m[2], n[2]) && calls == 1); /* held */
    tcp(e, 1, ACK, 1, q + 5000, "", 0);
    CHECK(calls == 1); /* could still be reordering */
    clk += 300000000;
    tcp(e, 1, ACK, 1, q + 5000, "", 0); /* acknowledged: not coming */
    CHECK(calls == 2 && partials == 1);
    q += (uint32_t)(n[1] + n[2]);
    /* lost again; this time resynchronise in the middle of a segment */
    char mix[4000];
    memcpy(mix, m[1] + 700, n[1] - 700);
    memcpy(mix + n[1] - 700, m[3], n[3]);
    CHECK(tcp(e, 0, ACK, q + 9999, 0, mix, n[1] - 700 + n[3]) && calls == 2);
    tcp(e, 0, FIN | ACK, q + 9999 + (uint32_t)(n[1] - 700 + n[3]), 0, "", 0);
    pc_get_stats(e, &s);
    CHECK(s.tcp_gaps == 1);
    tcp(e, 1, RST, 1, 0, "", 0); /* closing delivers what is held */
    CHECK(calls == 3 && partials == 1);
    /* a new connection on the same ports starts clean */
    next_id[0] = 0;
    CHECK(!tcp(e, 0, ACK, 7, 0, "tail", 4));
    CHECK(!tcp(e, 0, SYN, 77, 0, "", 0));
    CHECK(tcp(e, 0, ACK, 78, 0, m[0], n[0]) && calls == 4);
    pc_free(e);

    /* port 5060 but not SIP */
    e = engine(0, "sip", 1, check_msg);
    tcp(e, 0, SYN, 0, 0, "", 0);
    CHECK(!tcp(e, 0, ACK, 1, 0, "GET / HTTP/1.1\r\n\r\n", 18));
    CHECK(!tcp(e, 0, ACK, 19, 0, "\x16\x03\x01zzzz", 7) && !calls);
    pc_free(e);

    /* A SYN flood must not push out an established flow, and memory is capped. */
    pc_config c = { .max_flows = 64, .tcp_memory = 100000 };
    e = pc_new(&c);
    CHECK(!pc_enable(e, "sip", NULL, 0));
    pc_on_packet(e, check_msg, NULL);
    calls = next_id[0] = 0;
    CHECK(tcp(e, 0, ACK, 1, 0, m[0], n[0]));
    CHECK(tcp(e, 0, ACK, 1 + (uint32_t)n[0], 0, m[1], 600));
    for (int i = 0; i < 50000; i++) {
        client = (uint16_t)(10000 + i);
        tcp(e, 0, SYN, 1, 0, "", 0);
    }
    client = 9000;
    CHECK(tcp(e, 0, ACK, 601 + (uint32_t)n[0], 0, m[1] + 600, n[1] - 600) && calls == 2);
    pc_free(e);

    /* DNS over TCP, split inside the length prefix */
    e = engine(0, "dns", 1, dns_cb);
    tcp_port = 53;
    char q2[64] = { 0, sizeof DNSQ - 1 };
    memcpy(q2 + 2, DNSQ, sizeof DNSQ - 1);
    tcp(e, 0, ACK, 1, 0, q2, 1);
    tcp(e, 0, ACK, 2, 0, q2 + 1, 12);
    CHECK(!calls && tcp(e, 0, ACK, 14, 0, q2 + 13, sizeof DNSQ + 1 - 13) && calls == 1);
    pc_free(e);
    tcp_port = 5060;
}

/* A protocol without `frame` still works segment by segment. */
static bool magic(const pc_packet *p, void *i);
static void test_tcp_unframed(void)
{
    static const pc_proto custom = { .name = "magic", .transports = PC_TCP, .dissect = magic };
    pc_engine *e = pc_new(NULL);
    CHECK(!pc_enable_proto(e, &custom, &tcp_port, 1));
    pc_on_packet(e, note, NULL);
    calls = 0;
    CHECK(!tcp(e, 0, ACK, 1, 0, "tail", 4));
    CHECK(tcp(e, 0, ACK, 5, 0, "MAGC", 4) && !last_flags);
    CHECK(tcp(e, 0, ACK, 9, 0, "tail", 4) && last_flags == PC_F_CONTINUATION);
    client++;
    CHECK(!tcp(e, 0, ACK, 9, 0, "tail", 4) && calls == 2);
    client--;
    pc_free(e);
}

/* Mutated, lossy streams on a few ports with tiny limits. */
static void test_tcp_fuzz(void)
{
    static char st[40000];
    pc_config c = { .ring_bytes = 100000, .max_flows = 16, .tcp_memory = 30000 };
    pc_engine *e = pc_new(&c);
    pc_stats s;
    CHECK(!pc_enable(e, "sip", &(uint16_t){ PC_ANY_PORT }, 1) &&
          !pc_enable(e, "dns", &(uint16_t){ PC_ANY_PORT }, 1));
    pc_on_packet(e, note, NULL);
    uint32_t at[8] = { 0 };
    size_t len = 0;
    for (int i = 0; len < 30000; i++) len += mkmsg(st + len, i, (size_t)rand() % 900);
    for (int i = 0; i < 400000; i++) {
        int f = rand() % 8;
        client = (uint16_t)(9000 + f);
        char d[1500];
        size_t n = (size_t)rand() % sizeof d, off = at[f] % 28000;
        memcpy(d, st + off, n);
        for (int k = rand() % 40 ? 0 : 5; k; k--) d[(size_t)rand() % sizeof d] = (char)rand();
        uint8_t fl = rand() % 50 ? ACK : (uint8_t)rand();
        uint32_t seq = at[f] + (rand() % 1000 ? 0 : (uint32_t)rand() * 2u);
        if (rand() % 20) tcp(e, rand() % 40 == 0, fl, seq, (uint32_t)rand(), d, n);
        if (rand() % 8) at[f] = off + n >= 28000 ? at[f] + 28000 - (uint32_t)off : at[f] + (uint32_t)n;
        clk += (uint64_t)(rand() % 20000000);
    }
    client = 9000;
    pc_get_stats(e, &s);
    printf("tcp fuzz: %d messages, %d gaps, %d matched, %d ignored\n", (int)s.messages,
           (int)s.tcp_gaps, (int)s.matched, (int)s.ignored);
    CHECK(s.messages > 10000 && s.tcp_gaps > 100);
    pc_free(e);
}

static bool magic(const pc_packet *p, void *i)
{
    (void)i;
    return p->payload_len >= 4 && !memcmp(p->payload, "MAGC", 4);
}

static void test_dns_and_custom(void)
{
    uint8_t f[2048];
    uint16_t port = 777;
    static const pc_proto custom = { .name = "magic", .transports = PC_UDP, .dissect = magic };
    pc_engine *e = engine(0, "dns", 1, dns_cb);
    CHECK(feed(e, f, mk(f, 4, 17, 999, 53, DNSQ, sizeof DNSQ - 1)));
    CHECK(!feed(e, f, mk(f, 4, 17, 5060, 5060, INVITE, sizeof INVITE - 1)));
    CHECK(pc_enable(e, "dns", NULL, 0) == -1 && pc_enable(e, "nope", NULL, 0) == -1);
    CHECK(pc_enable_proto(e, &custom, NULL, 0) == -1); /* no ports */
    CHECK(pc_enable_proto(e, &custom, &port, 1) == 0);
    pc_on_packet(e, note, NULL);
    CHECK(feed(e, f, mk(f, 4, 17, 1, 777, "MAGC!", 5)));
    CHECK(!feed(e, f, mk(f, 4, 6, 1, 777, "MAGC!", 5)));
    pc_free(e);
}

static void *reader(void *r)
{
    pc_record rec;
    uint8_t buf[2048];
    long n = 0;
    while (pc_ring_pop(r, &rec, buf, sizeof buf, 300) == 1) {
        CHECK(rec.caplen == 14 + 28 + sizeof INVITE - 1);
        CHECK(!memcmp(buf + 42, INVITE, sizeof INVITE - 1) && !strcmp(rec.proto, "sip"));
        n++;
    }
    return (void *)n;
}

static void test_ring(void)
{
    uint8_t f[2048], b[2048];
    pc_record rec;
    pc_stats st;
    pc_engine *e = engine(5000, "sip", 1, NULL);
    pc_ring *r = pc_get_ring(e);
    uint32_t n = mk(f, 4, 17, 5060, 5060, INVITE, sizeof INVITE - 1);
    for (int i = 0; i < 100; i++) CHECK(pc_feed(e, E, (uint64_t)i, f, n, n));
    size_t left = pc_ring_count(r);
    pc_get_stats(e, &st);
    CHECK(left > 2 && left < 10 && st.ring_overwritten == 100 - left);

    char path[] = "/tmp/protocapXXXXXX", eb[PCAP_ERRBUF_SIZE];
    close(mkstemp(path));
    CHECK(pc_ring_save(r, path) == (long)left && pc_ring_count(r) == left);
    CHECK(pc_ring_save(r, "/nonexistent/x") == -1);
    pc_engine *e2 = engine(0, "sip", 1, check_invite); /* round trip */
    CHECK(!pc_open_file(e2, path) && !pc_run(e2, 0) && calls == (int)left);
    pc_free(e2);
    e2 = engine(0, "sip", 1, note);
    CHECK(!pc_open_file(e2, path) && !pc_run(e2, 2) && calls == 2);
    CHECK(!pc_run(e2, 0) && calls == (int)left); /* resumes */
    pc_free(e2);
    (void)eb;
    unlink(path);

    CHECK(pc_ring_pop(r, &rec, b, 10, 0) == -1 && rec.caplen == n);
    CHECK(pc_ring_pop(r, &rec, b, sizeof b, 0) == 1 && rec.ts_ns == 100 - left);
    CHECK(!memcmp(b, f, n));
    while (pc_ring_pop(r, &rec, b, sizeof b, 0) == 1) {}
    CHECK(rec.ts_ns == 99 && pc_ring_pop(r, &rec, b, sizeof b, 20) == 0);

    pthread_t t;
    void *got;
    uint64_t lost0 = st.ring_overwritten;
    pthread_create(&t, NULL, reader, r);
    for (int i = 0; i < 20000; i++) feed(e, f, n);
    pthread_join(t, &got);
    pc_get_stats(e, &st);
    CHECK((uint64_t)(long)got + st.ring_overwritten - lost0 == 20000);
    pc_free(e);
}

/* Mutated frames of every kind must never read out of bounds. */
static void test_fuzz(void)
{
    static const int links[] = { DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2, DLT_RAW, DLT_NULL };
    uint8_t f[2048];
    pc_engine *e = engine(20000, "sip", PC_ANY_PORT, note);
    CHECK(!pc_enable(e, "dns", &(uint16_t){ PC_ANY_PORT }, 1));
    srand(1);
    for (int i = 0; i < 1000000; i++) {
        bool dns = rand() % 3 == 0;
        int ver = rand() % 2 ? 4 : 6;
        uint32_t n = mk(f, ver, rand() % 2 ? 17 : 6, 1, 2,
                        dns ? DNSQ : INVITE, dns ? sizeof DNSQ - 1 : sizeof INVITE - 1);
        if (rand() % 4 == 0) { /* fragment-looking */
            if (ver == 4) w16(f + 20, (size_t)(rand() % 40) | (rand() % 2 ? 0x2000 : 0));
            else { f[20] = 44; f[54] = 17; w16(f + 56, (size_t)(rand() % 40) << 3 | rand() % 2); }
        }
        for (int k = rand() % 6; k; k--) f[(uint32_t)rand() % (rand() % 2 ? 90 : n)] = (uint8_t)rand();
        if (rand() % 2) n = (uint32_t)rand() % (n + 1);
        int link = rand() % 3 ? 0 : rand() % 5;
        uint32_t skip = link >= 3 && n > 14 ? 14 : 0;
        uint8_t *x = malloc(n - skip + !(n - skip));
        memcpy(x, f + skip, n - skip);
        pc_feed(e, links[link], (uint64_t)i * 1000000, x, n - skip, n - skip + (uint32_t)(rand() % 3));
        free(x);
    }
    mutate = true;
    for (int i = 0; i < 100000; i++) {
        int ver = rand() % 2 ? 4 : 6;
        uint32_t n = mk(f, ver, 17, 1, 2, INVITE, sizeof INVITE - 1);
        w16(f + 18, (size_t)rand());
        if (ver == 6) w16(f + 18, n - 54), f[30] = (uint8_t)rand();
        feed_frags(e, f, n, ver, 8 * (size_t)(5 + rand() % 60));
    }
    mutate = false;
    pc_stats s;
    pc_get_stats(e, &s);
    printf("fuzz: %llu frames, %d matched, %d reassembled\n", (unsigned long long)s.seen, (int)s.matched, (int)s.reassembled);
    CHECK(s.matched > 1000 && s.reassembled > 1000);
    pc_free(e);
}

/* A file that ends in mid-message still yields the partial message. */
static void test_eof(void)
{
    char m[2000], path[] = "/tmp/protocapXXXXXX";
    size_t n = mkmsg(m, 0, 1000);
    pc_engine *e = engine(1 << 16, "sip", 1, check_msg);
    next_id[0] = partials = 0;
    sizes[0] = 1000;
    CHECK(tcp(e, 0, ACK, 1, 0, m, n));
    CHECK(tcp(e, 0, ACK, 1 + (uint32_t)n, 0, m, 700) && calls == 1);
    close(mkstemp(path));
    CHECK(pc_ring_save(pc_get_ring(e), path) == 2);
    pc_free(e);
    e = engine(0, "sip", 1, check_msg);
    next_id[0] = 0;
    CHECK(!pc_open_file(e, path) && !pc_run(e, 0) && calls == 1 && partials == 1);
    pc_free(e);
    unlink(path);
}

/* The kernel filter may only drop what dissect() would reject anyway: run the
 * same frames with the filter (from a file) and without it (pc_feed). */
static void test_signature_filter(void)
{
    static const char *const good[] = { "INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS",
        "PRACK", "SUBSCRIBE", "NOTIFY", "PUBLISH", "INFO", "REFER", "MESSAGE", "UPDATE", "KDMQ", "SERVICE" };
    char path[] = "/tmp/protocapXXXXXX", m[200];
    uint16_t any = PC_ANY_PORT;
    pc_engine *raw = engine(0, "sip", PC_ANY_PORT, note), *flt = engine(0, "sip", PC_ANY_PORT, note);
    CHECK(!pc_enable(raw, "dns", &any, 1) && !pc_enable(flt, "dns", &any, 1));
    static const pc_proto custom = { .name = "magic", .transports = PC_UDP, .dissect = magic };
    CHECK(!pc_enable_proto(raw, &custom, &(uint16_t){ 777 }, 1) && !pc_enable_proto(flt, &custom, &(uint16_t){ 777 }, 1));
    close(mkstemp(path));
    pcap_t *dead = pcap_open_dead(DLT_EN10MB, 65535);
    pcap_dumper_t *out = pcap_dump_open(dead, path);
    CHECK(out);
    int sent = 0, want = 0;
    srand(3);
    for (int i = 0; i < 60000; i++) {
        uint8_t f[600];
        size_t n;
        int kind = i % 6, ver = rand() % 2 ? 4 : 6;
        uint16_t port = 4444;
        if (kind == 0)
            n = (size_t)sprintf(m, "%s%s sip:a SIP/2.0\r\ni: 1\r\n\r\n", rand() % 4 ? "" : "\r\n", good[rand() % 16]);
        else if (kind == 1) n = (size_t)sprintf(m, "SIP/2.0 200 OK\r\n\r\n");
        else if (kind == 2) { memcpy(m, DNSQ, n = sizeof DNSQ - 1); m[0] = (char)rand(); }
        else if (kind == 3) { memcpy(m, "MAGC", n = 4); port = 777; } /* shorter than other signatures reach */
        else { n = (size_t)rand() % 180; for (size_t k = 0; k < n; k++) m[k] = (char)rand(); if (n) m[0] = (char)0x80; }
        want += kind < 4;
        uint32_t len = mk(f, ver, 17, 3333, port, m, n);
        if (rand() % 3 == 0) { /* VLAN tag */
            memmove(f + 16, f + 12, len - 12);
            memcpy(f + 12, "\x81\0\0\5", 4);
            len += 4;
        }
        struct pcap_pkthdr h = { .caplen = len, .len = len };
        pcap_dump((u_char *)out, &h, f);
        feed(raw, f, len);
        sent++;
    }
    pcap_dump_close(out);
    pcap_close(dead);
    CHECK(!pc_open_file(flt, path) && !pc_run(flt, 0));
    pc_stats a, b;
    pc_get_stats(raw, &a);
    pc_get_stats(flt, &b);
    printf("signature filter: %d sent, %d valid, %d matched, %d false positives\n",
           sent, want, (int)b.matched, (int)b.ignored);
    CHECK(a.matched == (uint64_t)want && b.matched == a.matched && b.ignored < 100);
    pc_free(raw);
    pc_free(flt);
    unlink(path);
}

int main(int argc, char **argv)
{
    int part = argc > 1 ? atoi(argv[1]) : 7;
    if (part & 1) { test_sip(); test_dns_and_custom(); test_tcp_loss(); test_tcp_unframed(); test_eof(); test_signature_filter(); test_tcp_fuzz(); }
    if (part & 2) test_tcp_random();
    if (part & 4) { test_ring(); test_fuzz(); }
    printf("tests passed (part %d)\n", part);
    return 0;
}
