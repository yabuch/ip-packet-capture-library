/* DNS header and first question (RFC 1035). */
#include "internal.h"

static bool dissect(const pc_packet *p, void *out)
{
    pc_dns_info *d = out;
    const uint8_t *m = p->payload;
    size_t n = p->payload_len, pos = 12, o = 0;

    if (p->transport == PC_TCP) { /* two-byte length prefix */
        if (n < 2 || rd16(m) < 12) return false;
        m += 2;
        n -= 2;
    }
    if (n < 12 || (m[3] & 0x40)) return false; /* reserved Z bit must be 0 */
    d->id = rd16(m);
    d->is_response = m[2] & 0x80;
    d->opcode = (m[2] >> 3) & 15;
    d->rcode = m[3] & 15;
    d->answers = rd16(m + 6);
    if (d->opcode > 6 || rd16(m + 4) != 1) return false; /* one question in practice */
    if (!d->is_response && (d->rcode || (d->opcode == 0 && d->answers))) return false;

    for (;;) {
        if (pos >= n) return false;
        size_t l = m[pos++];
        if (!l) break;
        if (l > 63 || pos + l > n || o + l + 1 >= sizeof d->qname) return false;
        if (o) d->qname[o++] = '.';
        for (size_t i = 0; i < l; i++) {
            uint8_t c = m[pos + i];
            d->qname[o++] = c > 32 && c < 127 ? (char)c : '?';
        }
        pos += l;
    }
    if (!o) d->qname[o++] = '.';
    d->qname[o] = 0;
    if (pos + 4 > n) return false;
    d->qtype = rd16(m + pos);
    d->qclass = rd16(m + pos + 2);
    return true;
}

static long frame(const uint8_t *m, size_t n, size_t *skip)
{
    (void)skip;
    if (n >= 2 && rd16(m) < 17) return -1; /* header + smallest question */
    if (n < 8) return 0;
    if ((m[5] & 0x40) || ((m[4] >> 3) & 15) > 6 || rd16(m + 6) != 1) return -1;
    return 2 + (long)rd16(m);
}

/* Reserved bit clear, exactly one question: as dissect() requires. */
static const pc_signature signature = { 2, 0x0040ffff, 0x00000001 };

static const uint16_t ports[] = { 53 };
const pc_proto pc_proto_dns = { "dns", PC_UDP | PC_TCP, ports, 1, sizeof(pc_dns_info), dissect,
                               frame, NULL, &signature, 1 };
