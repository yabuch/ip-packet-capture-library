/* protocap - capture only the protocols you enable, ignore everything else. */
#ifndef PROTOCAP_H
#define PROTOCAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Decoded packet ---------------------------------------------------- */

enum { PC_TCP = 1, PC_UDP = 2 };

enum {
    PC_F_TRUNCATED    = 1, /* payload cut short: snap length, or lost TCP data */
    PC_F_REASSEMBLED  = 2, /* rebuilt from IP fragments or several TCP segments */
    PC_F_CONTINUATION = 4  /* later TCP segment, for protocols without `frame`; info is NULL */
};

/* Non-owning, NOT NUL-terminated view into packet memory. Print with
 * printf("%.*s", (int)s.len, s.ptr) - the bytes are untrusted network data. */
typedef struct { const char *ptr; size_t len; } pc_str;

/* All pointers are valid only during the callback that receives them.
 * For TCP protocols with a `frame` function there is one callback per message:
 * `payload` is the whole message, wherever it was split; `frame` is the segment
 * that completed it (NULL if delivered late, e.g. at end of capture). */
typedef struct {
    uint64_t       ts_ns;       /* nanoseconds since the epoch */
    int            link_type;   /* libpcap DLT_ value */
    const uint8_t *frame;       /* whole frame, link header included */
    uint32_t       caplen, wirelen;
    uint8_t        ip_version;  /* 4 or 6 */
    uint8_t        src[16], dst[16]; /* IPv4 uses the first 4 bytes */
    uint8_t        transport;   /* PC_TCP or PC_UDP */
    uint8_t        tcp_flags;
    uint16_t       sport, dport;
    uint32_t       tcp_seq, tcp_ack; /* seq of the first payload byte */
    const uint8_t *payload;     /* application data */
    size_t         payload_len;
    unsigned       flags;       /* PC_F_* */
    const char    *proto;       /* name of the matching protocol */
    const void    *info;        /* that protocol's info struct, or NULL */
} pc_packet;

/* ---- Protocol plug-ins -------------------------------------------------- */

#define PC_ANY_PORT 0 /* as a port: match on content alone, on every port */

/* Matches when (big-endian 32-bit word at payload + offset) & mask == value. */
typedef struct { uint8_t offset; uint32_t mask, value; } pc_signature;

typedef struct {
    const char     *name;
    unsigned        transports;   /* PC_TCP | PC_UDP */
    const uint16_t *ports;        /* defaults, if the caller gives none */
    size_t          nports;
    size_t          info_size;    /* size of the info struct (may be 0) */
    /* Return true only if the payload really is this protocol. `info` is
     * zeroed first and may point into pkt->payload. */
    bool          (*dissect)(const pc_packet *pkt, void *info);
    /* Optional, enables TCP stream reassembly. Given stream data starting where
     * a message should start, return the message's length (may exceed len: you
     * are called again once it is all there), 0 if more data is needed to tell,
     * or -1 if this isn't the protocol. Set *skip to drop leading filler. */
    long          (*frame)(const uint8_t *data, size_t len, size_t *skip);
    /* Optional: after data loss, return the offset (> 0) of the next message
     * start, or len if none. Without it, segment starts are tried. */
    size_t        (*resync)(const uint8_t *data, size_t len);
    /* Optional: UDP signatures checked inside the kernel when PC_ANY_PORT is
     * used. A packet matching none of them is dropped before dissect() sees it,
     * so they may be loose but must never exclude a valid message. */
    const pc_signature *udp_signatures;
    size_t              nudp_signatures;
} pc_proto;

extern const pc_proto pc_proto_sip; /* info: pc_sip_info */
extern const pc_proto pc_proto_dns; /* info: pc_dns_info */

/* ---- SIP ---------------------------------------------------------------- */

#define PC_SIP_MAX_MEDIA 8
typedef struct { pc_str type, addr, profile; uint16_t port; } pc_sdp_media;

typedef struct {
    bool     is_request;
    pc_str   method, uri;         /* requests */
    int      status;              /* responses */
    pc_str   reason;
    pc_str   call_id, from, to, from_tag, to_tag;
    pc_str   via, contact, user_agent, content_type; /* first occurrence */
    uint32_t cseq;
    pc_str   cseq_method;
    pc_str   headers;             /* raw header block, for pc_sip_header() */
    pc_str   body;
    bool     complete;            /* all headers and the whole body present */
    size_t       nmedia;          /* from SDP */
    pc_sdp_media media[PC_SIP_MAX_MEDIA];
} pc_sip_info;

/* nth (from 0) occurrence of a header, case-insensitive, compact forms
 * included. Returns {NULL,0} when absent. */
pc_str pc_sip_header(const pc_sip_info *sip, const char *name, unsigned nth);

/* ---- DNS ---------------------------------------------------------------- */

typedef struct {
    uint16_t id, qtype, qclass, answers;
    bool     is_response;
    uint8_t  opcode, rcode;
    char     qname[256];          /* first question; odd bytes become '?' */
} pc_dns_info;

/* ---- Packet ring -------------------------------------------------------- */

/* Fixed-size, thread-safe. When full, the oldest packets are overwritten.
 * Holds packets as captured: TCP segments stay separate, IP fragments are joined. */
typedef struct pc_ring pc_ring;

typedef struct {
    uint64_t    ts_ns;
    uint32_t    caplen, wirelen;
    int         link_type;
    const char *proto;
} pc_record;

/* Remove the oldest packet, waiting up to timeout_ms (0 = don't wait, -1 =
 * forever). Returns 1 on success, 0 on timeout, -1 if `buf` is too small (the
 * packet stays queued and rec->caplen says how much is needed). */
int  pc_ring_pop(pc_ring *r, pc_record *rec, uint8_t *buf, size_t cap, int timeout_ms);
/* Write the current contents to a pcap file without removing them.
 * Returns the number of packets written, or -1. */
long pc_ring_save(pc_ring *r, const char *path);
size_t pc_ring_count(pc_ring *r);

/* ---- Engine ------------------------------------------------------------- */

typedef struct pc_engine pc_engine;
typedef void (*pc_callback)(const pc_packet *pkt, void *user);

typedef struct {
    size_t ring_bytes;      /* 0 = no ring */
    int    kernel_buffer;   /* bytes; 0 = 4 MiB */
    bool   promiscuous;
    /* Linux multi-core capture: run one engine per thread, all with the same
     * nonzero group; the kernel splits traffic between them, keeping both
     * directions of a flow together. 0 = off. */
    uint16_t fanout_group;
    size_t   tcp_memory;    /* cap on TCP reassembly buffers; 0 = 64 MiB */
    uint32_t max_flows;     /* TCP connections tracked at once; 0 = 16384 */
} pc_config;

typedef struct {
    uint64_t seen;          /* frames that got past the kernel filter */
    uint64_t matched;       /* packets accepted (and put in the ring) */
    uint64_t messages;      /* protocol messages delivered */
    uint64_t ignored;       /* everything else, incl. undecodable frames */
    uint64_t fragments;     /* IP fragments consumed */
    uint64_t reassembled;   /* datagrams rebuilt from them */
    uint64_t tcp_gaps;      /* TCP data that was lost and skipped */
    uint64_t ring_overwritten;
    uint64_t kernel_dropped; /* lost before reaching us (live capture only) */
} pc_stats;

pc_engine  *pc_new(const pc_config *cfg);   /* cfg may be NULL */
void        pc_free(pc_engine *e);
const char *pc_error(const pc_engine *e);

/* Enable a protocol; call before pc_open_*. With nports == 0 the protocol's
 * default ports are used. Return 0, or -1 (see pc_error). */
int  pc_enable(pc_engine *e, const char *builtin, const uint16_t *ports, size_t nports);
int  pc_enable_proto(pc_engine *e, const pc_proto *p, const uint16_t *ports, size_t nports);
void pc_on_packet(pc_engine *e, pc_callback cb, void *user);

int  pc_open_live(pc_engine *e, const char *interface);
int  pc_open_file(pc_engine *e, const char *path);
/* Capture until EOF, pc_stop(), or max messages (0 = unlimited). Blocks.
 * Returns 0, or -1 on error. */
int  pc_run(pc_engine *e, uint64_t max);
void pc_stop(pc_engine *e); /* safe from other threads and signal handlers */

/* Feed one frame from your own source instead of pc_open + pc_run.
 * Returns true if it (or the datagram it completed) matched. The first TCP
 * segments of a flow may only be accepted later, once it is recognised. */
bool pc_feed(pc_engine *e, int link_type, uint64_t ts_ns,
             const uint8_t *frame, uint32_t caplen, uint32_t wirelen);

pc_ring *pc_get_ring(pc_engine *e); /* NULL if ring_bytes was 0 */
/* Call from the capture thread, or after pc_run() has returned. */
void     pc_get_stats(pc_engine *e, pc_stats *out);

/* Format "1.2.3.4:5060" / "[::1]:5060". Returns buf (64 bytes is enough). */
const char *pc_format_addr(const pc_packet *p, bool source, char *buf, size_t len);

#ifdef __cplusplus
}
#endif
#endif
