/* protocap - command-line front end and usage example. */
#include "protocap.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static pc_engine *engine;
static void on_signal(int s) { (void)s; pc_stop(engine); }

/* Network data may contain terminal escape sequences: print only plain bytes. */
static void show(const char *label, pc_str s)
{
    if (!s.len) return;
    printf("    %-11s", label);
    for (size_t i = 0; i < s.len; i++)
        putchar(s.ptr[i] >= 32 && s.ptr[i] < 127 ? s.ptr[i] : '.');
    putchar('\n');
}

static void on_packet(const pc_packet *p, void *user)
{
    (void)user;
    char a[64], b[64], when[32];
    time_t sec = (time_t)(p->ts_ns / 1000000000);
    struct tm tm;
    strftime(when, sizeof when, "%H:%M:%S", localtime_r(&sec, &tm));
    printf("%s.%06u %s/%s %s -> %s%s%s\n", when, (unsigned)(p->ts_ns % 1000000000 / 1000),
           p->proto, p->transport == PC_UDP ? "udp" : "tcp",
           pc_format_addr(p, true, a, sizeof a), pc_format_addr(p, false, b, sizeof b),
           p->flags & PC_F_REASSEMBLED ? " [reassembled]" : "",
           p->flags & PC_F_CONTINUATION ? " [continuation]" : "");
    if (p->info && !strcmp(p->proto, "sip")) {
        const pc_sip_info *s = p->info;
        if (s->is_request) { show("method", s->method); show("uri", s->uri); }
        else { printf("    %-11s%d\n", "status", s->status); show("reason", s->reason); }
        show("call-id", s->call_id);
        show("from", s->from);
        show("to", s->to);
        show("user-agent", s->user_agent);
        for (size_t i = 0; i < s->nmedia; i++) {
            show("media", s->media[i].type);
            show("  address", s->media[i].addr);
            printf("    %-11s%u\n", "  port", s->media[i].port);
        }
        if (!s->complete) puts("    (message incomplete: data is missing)");
    } else if (p->info && !strcmp(p->proto, "dns")) {
        const pc_dns_info *d = p->info;
        printf("    %s %s type=%u rcode=%u answers=%u\n", d->is_response ? "response" : "query",
               d->qname, d->qtype, d->rcode, d->answers);
    }
    fflush(stdout);
}

static int usage(void)
{
    fputs("usage: protocap (-i interface | -r in.pcap) -p proto[:port,port|:any] [-p ...]\n"
          "                [-w out.pcap] [-b ring_MiB] [-n count] [-P] [-q]\n"
          "  -w  save the ring (most recent packets) to a file on exit\n"
          "  -b  ring size, default 16 MiB    -P  promiscuous    -q  don't print packets\n"
          "  example: protocap -i eth0 -p sip:5060,5080 -w calls.pcap\n", stderr);
    return 2;
}

static int enable(pc_engine *e, char *spec)
{
    uint16_t ports[64];
    size_t n = 0;
    char *list = strchr(spec, ':');
    if (list) {
        *list++ = 0;
        for (char *save, *t = strtok_r(list, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
            char *end;
            long v = strcmp(t, "any") ? strtol(t, &end, 10) : PC_ANY_PORT;
            if ((strcmp(t, "any") && (*end || v < 1 || v > 65535)) || n == 64) {
                fprintf(stderr, "protocap: bad port '%s'\n", t);
                return -1;
            }
            ports[n++] = (uint16_t)v;
        }
        if (!n) { fputs("protocap: empty port list\n", stderr); return -1; }
    }
    if (pc_enable(e, spec, ports, n)) {
        fprintf(stderr, "protocap: %s\n", pc_error(e));
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *dev = NULL, *in = NULL, *out = NULL;
    char *specs[16];
    int nspecs = 0, c, rc = 0;
    long mib = 16;
    uint64_t count = 0;
    bool quiet = false, promisc = false;

    while ((c = getopt(argc, argv, "i:r:p:w:b:n:Pq")) != -1) switch (c) {
        case 'i': dev = optarg; break;
        case 'r': in = optarg; break;
        case 'w': out = optarg; break;
        case 'p': if (nspecs == 16) return usage(); specs[nspecs++] = optarg; break;
        case 'b': mib = atol(optarg); break;
        case 'n': count = strtoull(optarg, NULL, 10); break;
        case 'P': promisc = true; break;
        case 'q': quiet = true; break;
        default: return usage();
    }
    if (!dev == !in || !nspecs || mib < 1 || mib > 65536 || optind != argc) return usage();

    pc_config cfg = { .ring_bytes = out ? (size_t)mib << 20 : 0, .promiscuous = promisc };
    engine = pc_new(&cfg);
    if (!engine) { fputs("protocap: out of memory\n", stderr); return 1; }
    for (int i = 0; i < nspecs; i++)
        if (enable(engine, specs[i])) { pc_free(engine); return 2; }
    if (!quiet) pc_on_packet(engine, on_packet, NULL);

    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    if ((dev ? pc_open_live(engine, dev) : pc_open_file(engine, in)) || pc_run(engine, count)) {
        fprintf(stderr, "protocap: %s\n", pc_error(engine));
        rc = 1;
    }
    if (out && !rc) {
        long n = pc_ring_save(pc_get_ring(engine), out);
        if (n < 0) { fprintf(stderr, "protocap: cannot write %s\n", out); rc = 1; }
        else fprintf(stderr, "saved %ld packets to %s\n", n, out);
    }
    pc_stats s;
    pc_get_stats(engine, &s);
    fprintf(stderr, "matched %llu, ignored %llu, reassembled %llu, messages %llu, tcp gaps %llu, ring overwritten %llu, kernel dropped %llu\n",
            (unsigned long long)s.matched, (unsigned long long)s.ignored,
            (unsigned long long)s.reassembled, (unsigned long long)s.messages,
            (unsigned long long)s.tcp_gaps, (unsigned long long)s.ring_overwritten,
            (unsigned long long)s.kernel_dropped);
    pc_free(engine);
    return rc;
}
