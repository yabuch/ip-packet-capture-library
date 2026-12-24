/* Engine: protocol table, kernel filter, capture loop, packet dispatch. */
#include "internal.h"
#include <arpa/inet.h>
#include <errno.h>
#include <pcap/pcap.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#ifdef __linux__
#include <linux/if_packet.h>
#include <sys/socket.h>
#endif

static int fail(pc_engine *e, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->err, sizeof e->err, fmt, ap);
    va_end(ap);
    return -1;
}

pc_engine *pc_new(const pc_config *cfg)
{
    pc_engine *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    if (cfg) e->cfg = *cfg;
    atomic_init(&e->stop, false);
    e->defrag = pc_defrag_new();
    e->tcp = pc_tcp_new(e->cfg.max_flows, e->cfg.tcp_memory);
    if (e->cfg.ring_bytes) e->ring = pc_ring_new(e->cfg.ring_bytes);
    if (!e->defrag || !e->tcp || (e->cfg.ring_bytes && !e->ring)) {
        pc_free(e);
        return NULL;
    }
    return e;
}

void pc_free(pc_engine *e)
{
    if (!e) return;
    if (e->pcap) pcap_close(e->pcap);
    pc_defrag_free(e->defrag);
    pc_ring_free(e->ring);
    pc_tcp_free(e->tcp);
    free(e->info);
    free(e);
}

const char *pc_error(const pc_engine *e) { return e->err; }
pc_ring *pc_get_ring(pc_engine *e) { return e->ring; }
void pc_stop(pc_engine *e) { atomic_store(&e->stop, true); }
void pc_on_packet(pc_engine *e, pc_callback cb, void *user) { e->cb = cb; e->user = user; }

int pc_enable_proto(pc_engine *e, const pc_proto *p, const uint16_t *ports, size_t nports)
{
    if (e->pcap) return fail(e, "enable protocols before opening a capture");
    if (e->nprotos == PC_MAX_PROTOS) return fail(e, "too many protocols (max %d)", PC_MAX_PROTOS);
    if (!p->name || !p->dissect || !(p->transports & (PC_TCP | PC_UDP)))
        return fail(e, "protocol needs a name, a transport and a dissect function");
    if (!nports) { ports = p->ports; nports = p->nports; }
    if (!nports || nports > PC_MAX_PORTS)
        return fail(e, "%s: needs 1 to %d ports", p->name, PC_MAX_PORTS);
    for (size_t i = 0; i < e->nprotos; i++)
        if (!strcasecmp(e->protos[i].def.name, p->name))
            return fail(e, "%s is already enabled", p->name);
    if (p->info_size > e->info_cap) {
        void *n = realloc(e->info, p->info_size);
        if (!n) return fail(e, "out of memory");
        e->info = n;
        e->info_cap = p->info_size;
    }
    pc_enabled *x = &e->protos[e->nprotos++];
    x->def = *p;
    x->nports = nports;
    for (size_t i = 0; i < nports; i++) {
        x->ports[i] = ports[i];
        if (ports[i] == PC_ANY_PORT) x->any_port = true;
    }
    return 0;
}

int pc_enable(pc_engine *e, const char *name, const uint16_t *ports, size_t nports)
{
    static const pc_proto *const builtin[] = { &pc_proto_sip, &pc_proto_dns };
    for (size_t i = 0; i < sizeof builtin / sizeof *builtin; i++)
        if (!strcasecmp(builtin[i]->name, name))
            return pc_enable_proto(e, builtin[i], ports, nports);
    return fail(e, "unknown protocol '%s'", name);
}

/* ---- Packet path -------------------------------------------------------- */

bool pc_wanted(const pc_enabled *x, unsigned transport, uint16_t a, uint16_t b)
{
    if (!(x->def.transports & transport)) return false;
    if (x->any_port) return true;
    for (size_t i = 0; i < x->nports; i++)
        if (x->ports[i] == a || x->ports[i] == b) return true;
    return false;
}

bool pc_dissect(pc_engine *e, size_t i, pc_packet *p)
{
    const pc_proto *d = &e->protos[i].def;
    if (e->info) memset(e->info, 0, e->info_cap);
    if (!d->dissect(p, e->info)) return false;
    p->proto = d->name;
    p->info = d->info_size ? e->info : NULL;
    return true;
}

void pc_accept(pc_engine *e, const pc_packet *p)
{
    e->st.matched++;
    if (e->ring) pc_ring_push(e->ring, p);
}

void pc_deliver(pc_engine *e, const pc_packet *p)
{
    if (!(p->flags & PC_F_CONTINUATION)) e->st.messages++;
    if (e->cb) e->cb(p, e->user);
}

static bool datagram(pc_engine *e, pc_packet *p)
{
    for (size_t i = 0; p->payload_len && i < e->nprotos; i++)
        if (pc_wanted(&e->protos[i], PC_UDP, p->sport, p->dport) && pc_dissect(e, i, p)) {
            pc_accept(e, p);
            pc_deliver(e, p);
            return true;
        }
    e->st.ignored++;
    return false;
}

bool pc_feed(pc_engine *e, int link, uint64_t ts, const uint8_t *frame,
             uint32_t caplen, uint32_t wirelen)
{
    pc_packet p = { .ts_ns = ts, .link_type = link, .frame = frame,
                    .caplen = caplen, .wirelen = wirelen };
    pc_frag fr;
    uint8_t *whole = NULL;

    e->st.seen++;
    pc_decode_result r = pc_decode(&p, &fr);
    if (r == DEC_FRAGMENT) {
        uint32_t len;
        e->st.fragments++;
        whole = pc_defrag_add(e->defrag, &p, &fr, &len);
        if (!whole) return false;
        e->st.reassembled++;
        p = (pc_packet){ .ts_ns = ts, .link_type = link, .frame = whole, .caplen = len,
                         .wirelen = len, .flags = PC_F_REASSEMBLED };
        r = pc_decode(&p, &fr);
    }
    bool ok = false;
    if (r != DEC_OK) e->st.ignored++;
    else ok = p.transport == PC_TCP ? pc_tcp_packet(e, &p) : datagram(e, &p);
    free(whole);
    return ok;
}

/* ---- Kernel filter ------------------------------------------------------ */

/* Signature test for UDP on any port. libpcap's udp[] is IPv4-only, so IPv6 is
 * spelled out. The length guard matters: a load past the end of the packet
 * makes the kernel reject it outright, skipping the remaining alternatives. */
static void add_signatures(FILE *o, const pc_proto *d)
{
    for (size_t i = 0; i < d->nudp_signatures; i++) {
        const pc_signature *g = &d->udp_signatures[i];
        unsigned at = 8u + g->offset;
        fprintf(o, " or (udp[4:2] >= %u and udp[%u:4] & 0x%x = 0x%x)",
                at + 4, at, g->mask, g->value);
        fprintf(o, " or (ip6[6] = 17 and ip6[44:2] >= %u and ip6[%u:4] & 0x%x = 0x%x)",
                at + 4, 40 + at, g->mask, g->value);
    }
}

/* Ports are filtered in the kernel so unrelated traffic is never copied to us.
 * Non-first fragments have no ports, so all of them must be let through. */
static char *build_filter(const pc_engine *e, bool vlan)
{
    char *base = NULL, *full = NULL;
    size_t n;
    FILE *o = open_memstream(&base, &n);
    if (!o) return NULL;
    fputs("(ip[6:2] & 0x1fff != 0) or (ip6[6] = 44)", o);
    for (size_t i = 0; i < e->nprotos; i++) {
        const pc_enabled *x = &e->protos[i];
        for (int t = PC_TCP; t <= PC_UDP; t++) {
            const char *tn = t == PC_TCP ? "tcp" : "udp";
            if (!(x->def.transports & (unsigned)t)) continue;
            if (x->any_port && t == PC_UDP && x->def.nudp_signatures) continue;
            if (x->any_port) { fprintf(o, " or %s", tn); continue; }
            for (size_t k = 0; k < x->nports; k++)
                fprintf(o, " or %s port %u", tn, x->ports[k]);
        }
    }
    for (size_t i = 0; i < e->nprotos; i++)
        if (e->protos[i].any_port && e->protos[i].def.transports & PC_UDP)
            add_signatures(o, &e->protos[i].def);
    if (fclose(o)) { free(base); return NULL; }
    if (!vlan) return base;
    /* "vlan" shifts all later offsets, so the tagged variant must come last. */
    o = open_memstream(&full, &n);
    if (o) {
        fprintf(o, "(%s) or (vlan and (%s))", base, base);
        if (fclose(o)) { free(full); full = NULL; }
    }
    free(base);
    return full;
}

static int set_filter(pc_engine *e)
{
    struct bpf_program prog;
    for (int vlan = 1; vlan >= 0; vlan--) { /* not every link type knows vlan */
        char *s = build_filter(e, vlan);
        if (!s) return fail(e, "out of memory");
        int rc = pcap_compile(e->pcap, &prog, s, 1, PCAP_NETMASK_UNKNOWN);
        free(s);
        if (rc == 0) {
            rc = pcap_setfilter(e->pcap, &prog);
            pcap_freecode(&prog);
            if (rc == 0) return 0;
        }
    }
    return fail(e, "filter: %s", pcap_geterr(e->pcap));
}

static int finish_open(pc_engine *e, bool live)
{
    e->live = live;
    e->nano = pcap_get_tstamp_precision(e->pcap) == PCAP_TSTAMP_PRECISION_NANO;
    e->link = pcap_datalink(e->pcap);
    switch (e->link) {
    case DLT_EN10MB: case DLT_LINUX_SLL: case DLT_RAW: case DLT_NULL: case DLT_LOOP:
#ifdef DLT_LINUX_SLL2
    case DLT_LINUX_SLL2:
#endif
        if (set_filter(e) == 0) return 0;
        break;
    default:
        fail(e, "unsupported link type %d", e->link);
    }
    pcap_close(e->pcap);
    e->pcap = NULL;
    return -1;
}

static int can_open(pc_engine *e)
{
    if (e->pcap) return fail(e, "a capture is already open");
    if (!e->nprotos) return fail(e, "no protocol enabled");
    return 0;
}

int pc_open_file(pc_engine *e, const char *path)
{
    char eb[PCAP_ERRBUF_SIZE] = "";
    if (can_open(e)) return -1;
    e->pcap = pcap_open_offline_with_tstamp_precision(path, PCAP_TSTAMP_PRECISION_NANO, eb);
    if (!e->pcap) return fail(e, "%s", eb);
    return finish_open(e, false);
}

static int join_fanout(pc_engine *e)
{
#ifdef __linux__
    /* Fragments carry no ports to hash on, so have the kernel join them first. */
    int v = e->cfg.fanout_group |
            (PACKET_FANOUT_HASH | PACKET_FANOUT_FLAG_DEFRAG) << 16;
    if (setsockopt(pcap_fileno(e->pcap), SOL_PACKET, PACKET_FANOUT, &v, sizeof v) == 0) return 0;
    return fail(e, "fanout: %s", strerror(errno));
#else
    return fail(e, "fanout is only available on Linux");
#endif
}

int pc_open_live(pc_engine *e, const char *ifname)
{
    char eb[PCAP_ERRBUF_SIZE] = "";
    if (can_open(e)) return -1;
    pcap_t *p = pcap_create(ifname, eb);
    if (!p) return fail(e, "%s", eb);
    pcap_set_snaplen(p, 262144);
    pcap_set_promisc(p, e->cfg.promiscuous);
    pcap_set_timeout(p, 100);
    pcap_set_buffer_size(p, e->cfg.kernel_buffer > 0 ? e->cfg.kernel_buffer : 4 << 20);
    pcap_set_tstamp_precision(p, PCAP_TSTAMP_PRECISION_NANO); /* best effort */
    int rc = pcap_activate(p);
    if (rc < 0) {
        fail(e, "%s: %s (%s)", ifname, pcap_statustostr(rc), pcap_geterr(p));
        pcap_close(p);
        return -1;
    }
    if (pcap_setnonblock(p, 1, eb) < 0) {
        pcap_close(p);
        return fail(e, "%s", eb);
    }
    e->pcap = p;
    if (finish_open(e, true)) return -1;
    if (e->cfg.fanout_group && join_fanout(e)) {
        pcap_close(p);
        e->pcap = NULL;
        return -1;
    }
    return 0;
}

static void on_frame(u_char *u, const struct pcap_pkthdr *h, const u_char *bytes)
{
    pc_engine *e = (pc_engine *)u;
    uint64_t ns = (uint64_t)h->ts.tv_sec * 1000000000u +
                  (uint64_t)h->ts.tv_usec * (e->nano ? 1u : 1000u);
    pc_feed(e, e->link, ns, bytes, h->caplen, h->len);
    if ((e->stop_at && e->st.messages >= e->stop_at) || atomic_load(&e->stop))
        pcap_breakloop(e->pcap);
}

int pc_run(pc_engine *e, uint64_t max)
{
    if (!e->pcap) return fail(e, "no capture is open");
    e->stop_at = max ? e->st.messages + max : 0;
    while (!atomic_load(&e->stop)) {
        int n = pcap_dispatch(e->pcap, 256, on_frame, (u_char *)e);
        if (n == PCAP_ERROR_BREAK) break;
        if (n < 0) return fail(e, "%s", pcap_geterr(e->pcap));
        if (n == 0) {
            if (!e->live) { /* end of file: nothing more will complete */
                pc_tcp_flush(e);
                break;
            }
            struct pollfd pf = { .fd = pcap_get_selectable_fd(e->pcap), .events = POLLIN };
            poll(&pf, 1, 100); /* the timeout bounds how long pc_stop() takes */
        }
    }
    atomic_store(&e->stop, false);
    return 0;
}

void pc_get_stats(pc_engine *e, pc_stats *out)
{
    struct pcap_stat ps;
    *out = e->st;
    if (e->ring) out->ring_overwritten = pc_ring_overwritten(e->ring);
    if (e->pcap && e->live && pcap_stats(e->pcap, &ps) == 0)
        out->kernel_dropped = (uint64_t)ps.ps_drop + ps.ps_ifdrop;
}

const char *pc_format_addr(const pc_packet *p, bool source, char *buf, size_t len)
{
    char ip[INET6_ADDRSTRLEN] = "?";
    bool v6 = p->ip_version == 6;
    inet_ntop(v6 ? AF_INET6 : AF_INET, source ? p->src : p->dst, ip, sizeof ip);
    snprintf(buf, len, v6 ? "[%s]:%u" : "%s:%u", ip, source ? p->sport : p->dport);
    return buf;
}
