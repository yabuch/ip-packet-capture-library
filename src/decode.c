/* Link, IP and transport decoding. Every length is checked against caplen. */
#include "internal.h"
#include <pcap/pcap.h>
#include <string.h>

static bool link_header(const pc_packet *p, size_t *off, uint16_t *type)
{
    const uint8_t *f = p->frame;
    size_t n = p->caplen;

    switch (p->link_type) {
    case DLT_EN10MB:
        if (n < 14) return false;
        *type = rd16(f + 12); *off = 14;
        break;
    case DLT_LINUX_SLL:
        if (n < 16) return false;
        *type = rd16(f + 14); *off = 16;
        break;
#ifdef DLT_LINUX_SLL2
    case DLT_LINUX_SLL2:
        if (n < 20) return false;
        *type = rd16(f); *off = 20;
        break;
#endif
    case DLT_NULL:
    case DLT_LOOP: /* address-family values vary by OS: trust the IP version */
    case DLT_RAW:
        *off = p->link_type == DLT_RAW ? 0 : 4;
        if (n <= *off) return false;
        *type = f[*off] >> 4 == 4 ? 0x0800 : f[*off] >> 4 == 6 ? 0x86dd : 0;
        break;
    default:
        return false;
    }
    /* 802.1Q / QinQ tags */
    for (int i = 0; i < 4 && (*type == 0x8100 || *type == 0x88a8 || *type == 0x9100); i++) {
        if (n < *off + 4) return false;
        *type = rd16(f + *off + 2);
        *off += 4;
    }
    return true;
}

static pc_decode_result transport(pc_packet *p, uint8_t proto, size_t off, size_t end)
{
    const uint8_t *t = p->frame + off;
    size_t cap_end = end < p->caplen ? end : p->caplen;
    size_t hl;

    if (cap_end < off) return DEC_IGNORE;
    size_t n = cap_end - off;

    if (proto == 17) {
        if (n < 8) return DEC_IGNORE;
        hl = 8;
        p->transport = PC_UDP;
        size_t ulen = rd16(t + 4);
        if (ulen >= 8 && off + ulen < end) {
            end = off + ulen;
            if (cap_end > end) cap_end = end;
        }
    } else if (proto == 6) {
        if (n < 20) return DEC_IGNORE;
        hl = (size_t)(t[12] >> 4) * 4;
        if (hl < 20 || hl > n) return DEC_IGNORE;
        p->transport = PC_TCP;
        p->tcp_seq = rd32(t + 4);
        p->tcp_ack = rd32(t + 8);
        p->tcp_flags = t[13];
    } else {
        return DEC_IGNORE;
    }
    p->sport = rd16(t);
    p->dport = rd16(t + 2);
    p->payload = t + hl;
    p->payload_len = cap_end - off - hl;
    if (cap_end < end) p->flags |= PC_F_TRUNCATED;
    return DEC_OK;
}

static pc_decode_result ipv4(pc_packet *p, size_t off, pc_frag *fr)
{
    const uint8_t *h = p->frame + off;
    if (p->caplen < off + 20 || h[0] >> 4 != 4) return DEC_IGNORE;
    size_t ihl = (size_t)(h[0] & 15) * 4, tot = rd16(h + 2);
    if (ihl < 20 || p->caplen < off + ihl) return DEC_IGNORE;
    /* total length 0 = segmentation offload; use what we have */
    size_t end = tot ? off + tot : p->wirelen;
    if (end < off + ihl) return DEC_IGNORE;

    p->ip_version = 4;
    memcpy(p->src, h + 12, 4);
    memcpy(p->dst, h + 16, 4);

    uint16_t ff = rd16(h + 6);
    if (ff & 0x3fff) {
        if (end > p->caplen) return DEC_IGNORE; /* can't rebuild a cut fragment */
        *fr = (pc_frag){ .ip_off = off, .hdr_len = off + ihl, .data_off = off + ihl,
                         .data_len = end - off - ihl, .id = rd16(h + 4),
                         .offset = (uint32_t)(ff & 0x1fff) * 8, .next = h[9],
                         .more = ff & 0x2000 };
        return DEC_FRAGMENT;
    }
    return transport(p, h[9], off + ihl, end);
}

static pc_decode_result ipv6(pc_packet *p, size_t off, pc_frag *fr)
{
    const uint8_t *f = p->frame;
    if (p->caplen < off + 40 || f[off] >> 4 != 6) return DEC_IGNORE;
    size_t plen = rd16(f + off + 4);
    size_t end = plen ? off + 40 + plen : p->wirelen;
    size_t nh_off = off + 6, cur = off + 40;

    p->ip_version = 6;
    memcpy(p->src, f + off + 8, 16);
    memcpy(p->dst, f + off + 24, 16);

    for (int i = 0; i < 8; i++) {
        uint8_t nh = f[nh_off];
        size_t len;
        if (nh == 6 || nh == 17) return transport(p, nh, cur, end);
        if (p->caplen < cur + 8 || end < cur + 8) return DEC_IGNORE;
        switch (nh) {
        case 0: case 43: case 60: len = ((size_t)f[cur + 1] + 1) * 8; break;
        case 51:                  len = ((size_t)f[cur + 1] + 2) * 4; break;
        case 44: {
            uint16_t ff = rd16(f + cur + 2);
            if (!(ff & 0xfff9)) { len = 8; break; } /* atomic fragment */
            if (end > p->caplen) return DEC_IGNORE;
            *fr = (pc_frag){ .ip_off = off, .hdr_len = cur, .nh_off = nh_off,
                             .data_off = cur + 8, .data_len = end - cur - 8,
                             .id = rd32(f + cur + 4), .offset = ff & 0xfff8,
                             .next = f[cur], .more = ff & 1 };
            return DEC_FRAGMENT;
        }
        default: return DEC_IGNORE;
        }
        nh_off = cur;
        cur += len;
        if (cur > p->caplen) return DEC_IGNORE;
    }
    return DEC_IGNORE;
}

pc_decode_result pc_decode(pc_packet *p, pc_frag *frag)
{
    size_t off = 0;
    uint16_t type = 0;
    if (!link_header(p, &off, &type)) return DEC_IGNORE;
    if (type == 0x0800) return ipv4(p, off, frag);
    if (type == 0x86dd) return ipv6(p, off, frag);
    return DEC_IGNORE;
}
