/* Userspace cost per packet, on one core, without the kernel's share. */
#include "frames.h"
#include "protocap.h"
#include <pcap/pcap.h>
#include <stdio.h>
#include <sys/resource.h>
#include <time.h>

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static uint16_t port = 5060;
static void run(const char *name, size_t ring, const uint8_t *f, uint32_t n)
{
    pc_config c = { .ring_bytes = ring };
    pc_engine *e = pc_new(&c);
    pc_enable(e, "sip", &port, 1);
    const int N = 5000000;
    double t = now();
    for (int i = 0; i < N; i++) pc_feed(e, DLT_EN10MB, (uint64_t)i * 1000, f, n, n);
    t = now() - t;
    printf("%-34s %7.0f ns/packet  %6.2f M packets/s\n", name, t * 1e9 / N, N / t / 1e6);
    pc_free(e);
}
/* One INVITE cut into `parts` TCP segments; reports the cost per message. */
static void run_tcp(const char *name, int parts, size_t ring)
{
    pc_config c = { .ring_bytes = ring };
    pc_engine *e = pc_new(&c);
    pc_enable(e, "sip", &port, 1);
    uint8_t f[4][2048];
    uint32_t n[4], seq = 0;
    size_t len = sizeof INVITE - 1, step = len / (size_t)parts, off[4];
    for (int i = 0; i < parts; i++) {
        off[i] = (size_t)i * step;
        n[i] = mk(f[i], 4, 6, 5060, 5060, INVITE + off[i], i + 1 < parts ? step : len - off[i]);
    }
    const int N = 2000000;
    double t = now();
    for (int k = 0; k < N; k++, seq += (uint32_t)len)
        for (int i = 0; i < parts; i++) {
            uint32_t s = seq + (uint32_t)off[i];
            w16(f[i] + 38, s >> 16);
            w16(f[i] + 40, s & 0xffff);
            pc_feed(e, DLT_EN10MB, (uint64_t)k * 1000, f[i], n[i], n[i]);
        }
    t = now() - t;
    pc_stats st;
    pc_get_stats(e, &st);
    if (st.messages != (uint64_t)N) puts("WRONG MESSAGE COUNT");
    printf("%-34s %7.0f ns/message %6.2f M messages/s\n", name, t * 1e9 / N, N / t / 1e6);
    pc_free(e);
}
int main(void)
{
    uint8_t f[2048];
    uint32_t n = mk(f, 4, 17, 5060, 5060, INVITE, sizeof INVITE - 1);
    run("SIP INVITE+SDP, full parse", 0, f, n);
    run("SIP INVITE+SDP, parse + 16M ring", 16 << 20, f, n);
    n = mk(f, 4, 17, 5060, 5060, "\0\1\2\3\4\5\6\7", 8);
    run("junk on port 5060, rejected", 0, f, n);
    n = mk(f, 4, 17, 4000, 4002, INVITE, 200);
    run("other port, rejected", 0, f, n);
    w16(f + 20, 0x2000 | 30); /* never completes */
    run("unrelated IP fragment", 0, f, n);
    run_tcp("SIP over TCP, 1 segment + ring", 1, 16 << 20);
    run_tcp("SIP over TCP, 3 segments + ring", 3, 16 << 20);
    puts("signature only (any port):");
    port = PC_ANY_PORT;
    static uint8_t rtp[160] = { 0x80, 0, 1, 2 };
    n = mk(f, 4, 17, 4000, 4002, rtp, sizeof rtp);
    run("  RTP/UDP, rejected", 0, f, n);
    n = mk(f, 4, 6, 4000, 443, "\x17\3\3\1\1 encrypted application data", 32);
    run("  TLS/TCP, rejected", 0, f, n);
    n = mk(f, 4, 6, 4000, 80, "GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n", 37);
    run("  HTTP/TCP, rejected", 0, f, n);
    struct rusage r;
    getrusage(RUSAGE_SELF, &r);
    printf("peak memory (incl. 16 MiB ring)    %ld KiB\n", r.ru_maxrss);
    return 0;
}
