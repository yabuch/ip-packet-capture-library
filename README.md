# protocap

A small C library that captures only the protocols you enable. Everything else
is ignored, most of it inside the kernel, before it costs you anything.

```sh
sudo apt install libpcap-dev
make            # build/libprotocap.{a,so} and build/protocap
make test       # unit tests + fuzzing under sanitizers
make bench
sudo make test-live   # real capture on loopback
sudo build/protocap -i eth0 -p sip:5060,5080 -w calls.pcap
```

## Example

```c
#include <protocap.h>
#include <stdio.h>

static void on_sip(const pc_packet *p, void *user)
{
    const pc_sip_info *s = p->info;
    char from[64];
    (void)user;
    if (s && s->is_request)
        printf("%s %.*s call-id=%.*s\n", pc_format_addr(p, true, from, sizeof from),
               (int)s->method.len, s->method.ptr, (int)s->call_id.len, s->call_id.ptr);
}

int main(void)
{
    pc_config cfg = { .ring_bytes = 16 << 20 };
    pc_engine *e = pc_new(&cfg);
    pc_enable(e, "sip", NULL, 0);          /* default port 5060 */
    pc_on_packet(e, on_sip, NULL);
    if (pc_open_live(e, "eth0") || pc_run(e, 0))
        fprintf(stderr, "%s\n", pc_error(e));
    pc_ring_save(pc_get_ring(e), "recent.pcap");
    pc_free(e);
}
```

Link with `-lprotocap -lpcap -pthread`. The full API is in `include/protocap.h`.

## How a packet is handled

1. A BPF filter built from the enabled ports drops unrelated traffic in the kernel.
2. IPv4/IPv6 fragments are reassembled.
3. The content is checked against the protocol's signature: being on port 5060
   is not enough to be SIP.
4. TCP streams are put back in order and cut into messages, so there is one
   callback per message however it was segmented. If data is lost, the partial
   message is delivered (`PC_F_TRUNCATED`) and parsing resumes at the next one.
5. Matches go into the ring (oldest overwritten when full) and to your callback.
   Another thread can consume the ring with `pc_ring_pop()`.

`PC_ANY_PORT` (`-p sip:any`) finds a protocol on any port by content alone. For
UDP, the protocol's `udp_signatures` are checked in the kernel, so unrelated
packets are still dropped there. TCP can't be filtered this way, because later
segments of a message carry no signature: all TCP traffic reaches userspace.

To use several cores, run one engine per thread with the same `fanout_group`.

To add a protocol, fill in a `pc_proto` with a `dissect` function and pass it to
`pc_enable_proto()`; `src/proto_dns.c` is a short example. Add a `frame` function
to get TCP reassembly.

TCP state is bounded by `max_flows` and `tcp_memory`; under pressure, connections
not yet recognised as a wanted protocol are dropped first.

## Limits

- Encrypted SIP (TLS, port 5061) can't be read.
- TCP messages over 256 KiB are not reassembled.
- The ring stores TCP segments as captured, not reassembled messages.
- TCP handshakes and bare ACKs are not captured, as they carry no protocol data.
- Tunnelled traffic (GRE, VXLAN, GTP) is not unwrapped.
- Only the ports, not RTP media itself, are extracted from SDP.

## License

MIT, see [LICENSE](LICENSE).
