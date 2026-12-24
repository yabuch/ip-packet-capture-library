/* Helpers that build test frames. */
#include <stdint.h>
#include <string.h>
static inline void w16(uint8_t *p, size_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

static const char INVITE[] =
    "INVITE sip:bob@example.com SIP/2.0\r\n"
    "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n"
    "Via: SIP/2.0/UDP 10.0.0.9\r\n"
    "f: \"A;tag=no\" <sip:alice@example.com;tag=wrong>;x=1;tag=abc\r\n"
    "To: <sip:bob@example.com>\r\n"
    "i: call-1@10.0.0.1\r\n"
    "CSeq: 7 INVITE\r\n"
    "Subject: folded\r\n  value\r\n"
    "Content-Type: application/sdp\r\n"
    "Content-Length: 128\r\n\r\n"
    "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n"
    "m=audio 4000 RTP/AVP 0\r\nm=video 4002 RTP/AVP 96\r\nc=IN IP4 9.9.9.9\r\n";

/* Ethernet + IPv4 or IPv6 + UDP/TCP. Returns the frame length. */
static inline uint32_t mk(uint8_t *f, int ver, int proto, uint16_t sp, uint16_t dp,
                          const void *data, size_t n)
{
    size_t thl = proto == 17 ? 8 : 20, ipl = ver == 4 ? 20 : 40;
    memset(f, 0, 14 + ipl + thl);
    w16(f + 12, ver == 4 ? 0x0800 : 0x86dd);
    uint8_t *ip = f + 14, *t = ip + ipl;
    if (ver == 4) {
        ip[0] = 0x45; w16(ip + 2, 20 + thl + n); w16(ip + 4, 77);
        ip[8] = 64; ip[9] = (uint8_t)proto;
        memcpy(ip + 12, "\x0a\0\0\1\x0a\0\0\2", 8);
    } else {
        ip[0] = 0x60; w16(ip + 4, thl + n); ip[6] = (uint8_t)proto; ip[7] = 64;
        ip[23] = 1; ip[39] = 2;
    }
    w16(t, sp); w16(t + 2, dp);
    if (proto == 17) w16(t + 4, 8 + n); else { t[12] = 0x50; t[13] = 0x18; }
    memcpy(t + thl, data, n);
    return (uint32_t)(14 + ipl + thl + n);
}
