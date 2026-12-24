/* SIP (RFC 3261) message parser with basic SDP. Zero-copy. */
#include "internal.h"
#include <string.h>
#include <strings.h>

static bool ieq(pc_str s, const char *lit)
{
    size_t n = strlen(lit); /* ASCII only, unlike the locale-aware strcasecmp */
    if (s.len != n) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char a = (unsigned char)s.ptr[i], b = (unsigned char)lit[i];
        if (a != b && ((a ^ b) != 0x20 || (a | 0x20) < 'a' || (a | 0x20) > 'z')) return false;
    }
    return true;
}
static bool istarts(pc_str s, const char *lit)
{
    size_t n = strlen(lit);
    return s.len >= n && !strncasecmp(s.ptr, lit, n);
}
static bool blank(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static pc_str trim(pc_str s)
{
    while (s.len && blank(s.ptr[0])) s.ptr++, s.len--;
    while (s.len && blank(s.ptr[s.len - 1])) s.len--;
    return s;
}
static pc_str cut(pc_str *rest, char sep) /* split off everything up to sep */
{
    pc_str a = *rest;
    const char *c = rest->len ? memchr(rest->ptr, sep, rest->len) : NULL;
    if (c) {
        a.len = (size_t)(c - a.ptr);
        rest->len -= a.len + 1;
        rest->ptr = c + 1;
    } else {
        rest->ptr += rest->len;
        rest->len = 0;
    }
    return a;
}
/* Digits only; false on empty, junk or overflow. */
static bool number(pc_str s, uint32_t *out)
{
    uint64_t v = 0;
    if (!s.len) return false;
    for (size_t i = 0; i < s.len; i++) {
        if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
        v = v * 10 + (uint64_t)(s.ptr[i] - '0');
        if (v > UINT32_MAX) return false;
    }
    *out = (uint32_t)v;
    return true;
}

/* Next header, joining folded continuation lines. False at the end; if that is
 * the empty line before the body, *blank_line is set to it. */
static bool next_header(pc_str *rest, pc_str *name, pc_str *value, const char **blank_line)
{
    while (rest->len) {
        pc_str line = cut(rest, '\n');
        if (!line.len || (line.len == 1 && line.ptr[0] == '\r')) {
            *blank_line = line.ptr;
            return false;
        }
        while (rest->len && (rest->ptr[0] == ' ' || rest->ptr[0] == '\t')) {
            pc_str more = cut(rest, '\n');
            line.len = (size_t)(more.ptr + more.len - line.ptr);
        }
        if (!memchr(line.ptr, ':', line.len)) continue; /* malformed: skip */
        *name = trim(cut(&line, ':'));
        *value = trim(line);
        return true;
    }
    return false;
}

static const struct { const char *full; char compact; } compact_forms[] = {
    { "Call-ID", 'i' }, { "From", 'f' }, { "To", 't' }, { "Via", 'v' },
    { "Contact", 'm' }, { "Content-Type", 'c' }, { "Content-Length", 'l' },
    { "Content-Encoding", 'e' }, { "Subject", 's' }, { "Supported", 'k' },
    { "Refer-To", 'r' }, { "Referred-By", 'b' }, { "Event", 'o' },
    { "Allow-Events", 'u' }, { "Session-Expires", 'x' },
};

typedef enum { H_OTHER, H_CALL_ID, H_FROM, H_TO, H_VIA, H_CONTACT, H_USER_AGENT,
               H_CONTENT_TYPE, H_CONTENT_LENGTH, H_CSEQ } header_id;

/* Hot path: the length picks at most two candidates to compare. */
static header_id identify(pc_str n)
{
    switch (n.len) {
    case 1:
        switch (n.ptr[0] | 0x20) {
        case 'i': return H_CALL_ID;
        case 'f': return H_FROM;
        case 't': return H_TO;
        case 'v': return H_VIA;
        case 'm': return H_CONTACT;
        case 'c': return H_CONTENT_TYPE;
        case 'l': return H_CONTENT_LENGTH;
        default:  return H_OTHER;
        }
    case 2:  return ieq(n, "To") ? H_TO : H_OTHER;
    case 3:  return ieq(n, "Via") ? H_VIA : H_OTHER;
    case 4:  return ieq(n, "From") ? H_FROM : ieq(n, "CSeq") ? H_CSEQ : H_OTHER;
    case 7:  return ieq(n, "Call-ID") ? H_CALL_ID : ieq(n, "Contact") ? H_CONTACT : H_OTHER;
    case 10: return ieq(n, "User-Agent") ? H_USER_AGENT : H_OTHER;
    case 12: return ieq(n, "Content-Type") ? H_CONTENT_TYPE : H_OTHER;
    case 14: return ieq(n, "Content-Length") ? H_CONTENT_LENGTH : H_OTHER;
    default: return H_OTHER;
    }
}

pc_str pc_sip_header(const pc_sip_info *sip, const char *name, unsigned nth)
{
    pc_str rest = sip->headers, n, v;
    const char *end;
    char compact = 0;
    for (size_t i = 0; i < sizeof compact_forms / sizeof *compact_forms; i++)
        if (!strcasecmp(name, compact_forms[i].full)) compact = compact_forms[i].compact;
    while (next_header(&rest, &n, &v, &end)) {
        bool hit = ieq(n, name) || (compact && n.len == 1 && (n.ptr[0] | 0x20) == compact);
        if (hit && nth-- == 0) return v;
    }
    return (pc_str){ 0 };
}

/* ;tag= among the header parameters, i.e. after any "<uri>". */
static pc_str get_tag(pc_str v)
{
    bool quoted = false;
    size_t start = 0;
    for (size_t i = 0; i < v.len; i++) {
        if (v.ptr[i] == '\\' && quoted) i++;
        else if (v.ptr[i] == '"') quoted = !quoted;
        else if (v.ptr[i] == '>' && !quoted) { start = i; break; }
    }
    v.ptr += start;
    v.len -= start;
    cut(&v, ';');
    while (v.len) {
        pc_str par = cut(&v, ';'), key = trim(cut(&par, '='));
        if (ieq(key, "tag")) return trim(par);
    }
    return (pc_str){ 0 };
}

static void parse_sdp(pc_sip_info *s)
{
    pc_str rest = s->body, session = { 0 };
    pc_sdp_media *m = NULL;
    bool skipping = false; /* past the media limit */
    while (rest.len) {
        pc_str l = trim(cut(&rest, '\n'));
        if (istarts(l, "c=")) {
            cut(&l, ' ');
            cut(&l, ' ');
            pc_str a = cut(&l, '/'); /* drop multicast TTL */
            if (m) m->addr = a;
            else if (!skipping) session = a;
        } else if (istarts(l, "m=")) {
            uint32_t port = 0;
            m = NULL;
            skipping = s->nmedia == PC_SIP_MAX_MEDIA;
            if (skipping) continue;
            l.ptr += 2;
            l.len -= 2;
            m = &s->media[s->nmedia++];
            m->type = cut(&l, ' ');
            pc_str ports = cut(&l, ' ');
            if (number(cut(&ports, '/'), &port) && port <= 65535) m->port = (uint16_t)port;
            m->profile = cut(&l, ' ');
            m->addr = session;
        }
    }
}

static bool token_char(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           (c && strchr("-.!%*_+`'~", c));
}

static bool start_line(pc_str l, pc_sip_info *s)
{
    uint32_t code;
    if (l.len && l.ptr[l.len - 1] == '\r') l.len--;
    if (istarts(l, "SIP/2.0 ")) {
        cut(&l, ' ');
        pc_str c = cut(&l, ' ');
        if (c.len != 3 || !number(c, &code) || code < 100 || code > 699) return false;
        s->status = (int)code;
        s->reason = l;
        return true;
    }
    s->is_request = true;
    s->method = cut(&l, ' ');
    s->uri = cut(&l, ' ');
    if (!s->method.len || s->method.len > 32 || !s->uri.len || !ieq(l, "SIP/2.0")) return false;
    for (size_t i = 0; i < s->method.len; i++) {
        if (!token_char(s->method.ptr[i])) return false;
    }
    return true;
}

static bool dissect(const pc_packet *p, void *out)
{
    pc_sip_info *s = out;
    pc_str rest = { (const char *)p->payload, p->payload_len };
    while (rest.len && (rest.ptr[0] == '\r' || rest.ptr[0] == '\n')) rest.ptr++, rest.len--;
    if (!rest.len || !memchr(rest.ptr, '\n', rest.len)) return false;
    if (!start_line(cut(&rest, '\n'), s)) return false;

    pc_str n, v, clen = { 0 };
    const char *end = NULL;
    s->headers = rest;
    while (next_header(&rest, &n, &v, &end)) {
        pc_str *dst = NULL;
        switch (identify(n)) {
        case H_CALL_ID:        dst = &s->call_id; break;
        case H_FROM:           dst = &s->from; break;
        case H_TO:             dst = &s->to; break;
        case H_VIA:            dst = &s->via; break;
        case H_CONTACT:        dst = &s->contact; break;
        case H_USER_AGENT:     dst = &s->user_agent; break;
        case H_CONTENT_TYPE:   dst = &s->content_type; break;
        case H_CONTENT_LENGTH: dst = &clen; break;
        case H_CSEQ:
            if (!s->cseq_method.ptr) {
                number(cut(&v, ' '), &s->cseq);
                s->cseq_method = trim(v);
            }
            break;
        case H_OTHER: break;
        }
        if (dst && !dst->ptr) *dst = v; /* keep the first occurrence */
    }
    if (end) {
        s->headers.len = (size_t)(end - s->headers.ptr);
        s->body = rest;
    }
    s->from_tag = get_tag(s->from);
    s->to_tag = get_tag(s->to);

    uint32_t want;
    s->complete = end && !(p->flags & PC_F_TRUNCATED);
    if (number(clen, &want)) {
        if (want <= s->body.len) s->body.len = want;
        else s->complete = false;
    }
    if (istarts(s->content_type, "application/sdp")) parse_sdp(s);
    return true;
}

#define MAX_HEADERS 65536

/* Could an unfinished first line still become a SIP start line? */
static bool plausible(pc_str l)
{
    static const char resp[] = "SIP/2.0 ";
    size_t n = l.len < 8 ? l.len : 8;
    if (!strncasecmp(l.ptr, resp, n)) return true;
    for (size_t i = 0; i < l.len; i++) {
        if (l.ptr[i] == ' ') return i > 0 && l.len < 8192;
        if (i == 32 || !token_char(l.ptr[i])) return false;
    }
    return true;
}

static long frame(const uint8_t *data, size_t len, size_t *skip)
{
    pc_str rest = { (const char *)data, len }, n, v;
    pc_sip_info line;
    const char *end = NULL;
    uint32_t body = 0;

    /* empty lines between messages are keep-alives */
    while (rest.len && (rest.ptr[0] == '\r' || rest.ptr[0] == '\n')) rest.ptr++, rest.len--;
    *skip = len - rest.len;
    if (!rest.len) return 0;
    const char *start = rest.ptr;
    size_t avail = rest.len;
    if (!memchr(rest.ptr, '\n', rest.len)) return plausible(rest) ? 0 : -1;
    if (!start_line(cut(&rest, '\n'), &line)) return -1;
    while (next_header(&rest, &n, &v, &end))
        if (identify(n) == H_CONTENT_LENGTH) number(v, &body);
    if (!end) return avail > MAX_HEADERS ? -1 : 0;
    if (body > INT32_MAX / 2) return -1;
    return (long)(rest.ptr - start) + (long)body;
}

static size_t resync(const uint8_t *data, size_t len)
{
    pc_str rest = { (const char *)data, len };
    pc_sip_info line;
    cut(&rest, '\n');
    while (rest.len) {
        const char *at = rest.ptr;
        pc_str l = cut(&rest, '\n');
        if (l.ptr + l.len < (const char *)data + len && start_line(l, &line))
            return (size_t)(at - (const char *)data);
    }
    return len;
}

/* Any method starting with four capitals passes (0x40-0x5f in every byte), so
 * extension methods need no list; dissect() does the exact check. */
static const pc_signature signatures[] = {
    { 0, 0xe0e0e0e0, 0x40404040 },
    { 0, 0xffffffff, 0x41434b20 }, /* "ACK " */
    { 0, 0xffffffff, 0x42594520 }, /* "BYE " */
    { 0, 0xffffffff, 0x5349502f }, /* "SIP/" */
    { 0, 0xffff0000, 0x0d0a0000 }, /* leading empty line */
};

static const uint16_t ports[] = { 5060 };
const pc_proto pc_proto_sip = { "sip", PC_UDP | PC_TCP, ports, 1, sizeof(pc_sip_info), dissect,
                               frame, resync, signatures,
                               sizeof signatures / sizeof *signatures };
