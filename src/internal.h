#ifndef PC_INTERNAL_H
#define PC_INTERNAL_H
#include "protocap.h"
#include <pcap/pcap.h>
#include <stdatomic.h>

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static inline void wr16(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

/* Where the IP fragment sits in the frame (offsets from frame start). */
typedef struct {
    size_t   ip_off;    /* IP header */
    size_t   hdr_len;   /* bytes before the fragment header (v6) / data (v4) */
    size_t   nh_off;    /* v6: next-header byte that says "fragment" */
    size_t   data_off, data_len;
    uint32_t id, offset;
    uint8_t  next;      /* protocol carried by the fragmented datagram */
    bool     more;
} pc_frag;

typedef enum { DEC_IGNORE, DEC_OK, DEC_FRAGMENT } pc_decode_result;
/* p->frame, caplen, wirelen and link_type must be set. */
pc_decode_result pc_decode(pc_packet *p, pc_frag *frag);

typedef struct pc_defrag pc_defrag;
pc_defrag *pc_defrag_new(void);
void       pc_defrag_free(pc_defrag *d);
/* Returns a rebuilt, malloc'd frame once complete, else NULL. */
uint8_t   *pc_defrag_add(pc_defrag *d, const pc_packet *p, const pc_frag *f, uint32_t *len);

pc_ring *pc_ring_new(size_t bytes);
void     pc_ring_free(pc_ring *r);
void     pc_ring_push(pc_ring *r, const pc_packet *p);
uint64_t pc_ring_overwritten(pc_ring *r);

typedef struct pc_tcp pc_tcp;
pc_tcp *pc_tcp_new(uint32_t max_flows, size_t limit);
void    pc_tcp_free(pc_tcp *t);
bool    pc_tcp_packet(pc_engine *e, pc_packet *p); /* true if accepted */
void    pc_tcp_flush(pc_engine *e); /* deliver whatever is still incomplete */

#define PC_MAX_PROTOS 16
#define PC_MAX_PORTS  64

typedef struct {
    pc_proto def;
    uint16_t ports[PC_MAX_PORTS];
    size_t   nports;
    bool     any_port;
} pc_enabled;

struct pc_engine {
    pc_config   cfg;
    pc_enabled  protos[PC_MAX_PROTOS];
    size_t      nprotos;
    void       *info;
    size_t      info_cap;
    pc_callback cb;
    void       *user;
    pcap_t     *pcap;
    bool        live, nano;
    int         link;
    pc_defrag  *defrag;
    pc_tcp     *tcp;
    pc_ring    *ring;
    pc_stats    st;
    uint64_t    stop_at; /* st.messages value to stop at; 0 = never */
    atomic_bool stop;
    char        err[512];
};

bool pc_wanted(const pc_enabled *x, unsigned transport, uint16_t a, uint16_t b);
bool pc_dissect(pc_engine *e, size_t proto, pc_packet *p); /* sets proto and info */
void pc_accept(pc_engine *e, const pc_packet *p);  /* count + ring */
void pc_deliver(pc_engine *e, const pc_packet *p); /* callback */
#endif
