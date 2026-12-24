"""Real capture on loopback: SIP mixed with a flood of other traffic."""
import re, os, signal, socket, struct, subprocess, sys, tempfile, time
exe = sys.argv[1]
out = tempfile.mktemp(suffix=".pcap")
p = subprocess.Popen([exe, "-i", "lo", "-p", sys.argv[2], "-w", out],
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
import atexit; atexit.register(lambda: p.poll() is None and p.kill())
time.sleep(1)
assert p.poll() is None, p.stderr.read()
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s6.bind(("::1", 0))
except OSError:
    s6 = None; print("no IPv6 here: skipping the live IPv6 check")
sip = lambda i, pad=0: (f"OPTIONS sip:x@h SIP/2.0\r\nCall-ID: id{i}\r\nX-Pad: {'a'*pad}\r\n"
                        "Content-Length: 0\r\n\r\n").encode()
FLOOD = 200000
for i in range(FLOOD):
    s4.sendto(b"noise" * 40, ("127.0.0.1", 4000))
    if i % 1000 == 0: s4.sendto(sip(i), ("127.0.0.1", 5060))
s4.sendto(b"not sip", ("127.0.0.1", 5060))
if s6: s6.sendto(sip("v6"), ("::1", 5060))
# lo's 64K MTU never fragments, so send hand-made fragments, last one first
raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
msg = sip("big", 3000)
dgram = struct.pack("!HHHH", 5060, 5060, 8 + len(msg), 0) + msg
for off in reversed(range(0, len(dgram), 1400)):
    part = dgram[off:off + 1400]
    ff = off // 8 | (0x2000 if off + 1400 < len(dgram) else 0)
    raw.sendto(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(part), 4242, ff, 64, 17, 0,
               socket.inet_aton("127.0.0.1"), socket.inet_aton("127.0.0.1")) + part, ("127.0.0.1", 0))
# real TCP: a dribbled message, two in one write, and one of 100 KB
srv = socket.create_server(("127.0.0.1", 5060)); cl = socket.create_connection(("127.0.0.1", 5060)); con, _ = srv.accept()
cl.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
tmsg = lambda i, n: f"MESSAGE sip:x SIP/2.0\r\nCall-ID: tcp{i}\r\nContent-Length: {n}\r\n\r\n".encode() + b"b" * n
for j in range(0, len(tmsg(1, 90)), 7): cl.sendall(tmsg(1, 90)[j:j+7])
cl.sendall(tmsg(2, 10) + tmsg(3, 10))
import threading
rd = threading.Thread(target=lambda: [None for _ in iter(lambda: con.recv(65536), b"")]); rd.start()
cl.sendall(tmsg(4, 100000)); con.sendall(tmsg(5, 0)); cl.recv(999); cl.close(); rd.join(); con.close()
time.sleep(0.5)
cpu = sum(map(int, open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()[11:13])) / os.sysconf("SC_CLK_TCK")
t = time.time(); p.send_signal(signal.SIGINT)
so, se = p.communicate(timeout=5)
print(se.strip())
print(f"noise packets sent: {FLOOD}; capture process CPU: {cpu:.2f}s; stop took {time.time()-t:.2f}s")
m = re.search(r"matched (\d+), ignored (\d+), reassembled (\d+)", se)
matched, ignored, reas = map(int, m.groups())
ids = set(re.findall(r"call-id\s+(\S+)", so))
tcp_ids = {i for i in ids if i.startswith('idtcp') or i.startswith('tcp')}
assert tcp_ids == {f'tcp{i}' for i in range(1, 6)}, tcp_ids
assert 'incomplete' not in so
ids -= tcp_ids
assert len(ids) == 201 + bool(s6), len(ids)
assert "id0" in ids and (not s6 or "idv6" in ids) and "idbig" in ids
assert reas == 1
assert ignored < 60, "noise leaked past the kernel filter"
assert so.count("sip/udp") == 201 + bool(s6) and so.count("sip/tcp") == 5
os.unlink(out)
print("live test passed")
