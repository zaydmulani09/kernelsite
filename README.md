# kernelsite

![demo](docs/demo.gif)

kernelsite serves a static website from a BPF program attached to a network
interface. The program does the TCP work itself: it answers SYNs with
SYN cookies, parses the HTTP request, sends the response in window-paced
segments with correct checksums, handles ACKs, retransmissions and FIN, and
throws idle connections away with a BPF timer. The files live in BPF maps.

After `kernelsite deploy ./site --dev eth0` the loader pins everything to
bpffs and exits. `ps` shows no server, `ss -ltn` shows no listening socket,
and `curl` from another machine or network namespace still gets the page.

The demo above is a real recording (`docs/demo.sh`, also in
`docs/demo.cast` and `docs/demo.mp4`).

## Install

Needs Linux 6.6 or newer (for tcx links), root, clang with the BPF target,
libbpf headers and Go 1.26.

```
sudo apt-get install -y clang llvm libbpf-dev
make
sudo cp kernelsite /usr/local/bin/
```

`make` compiles `bpf/kernelsite.bpf.c` and embeds the object in a single
static Go binary.

## Usage

```
usage:
  kernelsite deploy <site-dir> --dev IFACE [--netns NAME] [--ip ADDR] [--port 80] [--max-conns 65536] [--idle 60s] [--xdp]
  kernelsite undeploy --dev IFACE [--netns NAME]
  kernelsite status --dev IFACE [--netns NAME]
  kernelsite list
```

Deploy a directory to an interface inside a network namespace:

```
# kernelsite deploy ./site --dev ks-s0 --netns ks-srv
deployed 4 files (258.5 KiB) as 5 routes on ks-s0, *:80 via tcx ingress
kernel memory: 594.0 KiB content pages, 33237 checksum units, conn table 65536 slots
pinned at /sys/fs/bpf/kernelsite/ks-srv_ks-s0, loader exiting after 83ms
# pkill -x kernelsite; ps -e -o comm | grep -c kernelsite
0
# ip netns exec ks-srv ss -ltnp
State     Recv-Q     Send-Q          Local Address:Port           Peer Address:Port     Process
# ip netns exec ks-cli curl -sI http://10.77.0.1/img/mandelbrot.png
HTTP/1.1 200 OK
Server: kernelsite
Content-Type: image/png
Content-Length: 262999
ETag: "a6bdb7006930fb8e"
Connection: keep-alive
```

Status reads the pinned maps and exits (the two outputs below come from
two separate runs; the counters are from the end of the demo, after a
300,000 request ab run):

```
# kernelsite status --dev ks-s0 --netns ks-srv | head -9
link 396  program 3337  attached to ks-s0
routes (5):
  /                                       632 bytes
  /about.html                             697 bytes
  /img/mandelbrot.png                  262999 bytes
  /index.html                             632 bytes
  /style.css                              340 bytes
open connections: 0
counters:
# kernelsite status --dev ks-s0 --netns ks-srv | tail -17
counters:
  syn                53
  connections        53
  requests           300003
  status_200         300002
  status_404         1
  status_4xx_other   0
  head               0
  segments           300183
  payload_bytes      234864183
  retransmits        0
  rst_sent           0
  closed             53
  idle_gc            0
  bad_cookie         0
  xdp_synack         0
  xdp_drop           0
```

Undeploy removes the pins, which detaches the program. The kernel's own
stack then answers with a reset because nothing listens:

```
# kernelsite undeploy --dev ks-s0 --netns ks-srv
undeployed ks-s0
# ip netns exec ks-cli curl -s -m2 http://10.77.0.1/; echo "curl exit $?"
curl exit 7
```

Run kernelsite from the host and pass `--netns`. Under `ip netns exec` the
tool refuses to deploy, because that command gives the process a private
mount namespace and the pins would disappear when it exits.

Running deploy again on the same interface replaces the site.

Routes: every regular file becomes `/path/to/file` (percent encoded), and an
`index.html` also answers `/` or `/dir/` and `/dir`. Dot files are skipped.
A `404.html` in the site root becomes the 404 body.

`--xdp` adds an XDP program in front of the tc program that answers SYNs
with `XDP_TX` and drops handshake ACKs before an skb is allocated. On a veth
pair, `XDP_TX` only works when the peer has NAPI enabled (for example
`ethtool -K <peer> gro on`); physical NICs do not need this.

## How it works

Everything runs in two programs in `bpf/kernelsite.bpf.c`.

**Hook.** The main program is attached with a tcx ingress link. Packets that
are not TCP to the configured port pass through untouched. Packets for the
site never reach the socket layer: the program either drops them or turns
them into the reply.

**Handshake without state.** A SYN gets a SYN-ACK whose sequence number is a
SipHash of the 4-tuple, the client ISN and a 68 second time slot, keyed with
a random secret chosen at deploy time. The low 7 bits encode the client MSS
class and window scale. Nothing is stored. The third handshake ACK is
dropped. When the request arrives, the cookie is checked against the
acknowledgment number and only then a connection record is created in a hash
map with a fixed size (`--max-conns`). Data that arrives with a bad cookie
gets a RST.

**Request parsing.** The payload is copied into a per-CPU scratch map and
scanned byte by byte inside `bpf_loop`. The parser handles the method,
path, query string, HTTP/1.0 and 1.1, a `Connection` header in any case, and
requests split over several segments. GET and HEAD are served, other methods
get 405, garbage gets 400, unknown paths get 404. The path is used directly
as the key of a hash map of routes.

**Response data.** At deploy time every file is rendered twice as a complete
HTTP response (keep-alive and close variants) and stored in a blob made of
64 KiB pages in an array map. Each page also carries the first 2 KiB of the
next page, so any segment can be copied from a single map value. Alongside
the blob, the loader stores a prefix sum of the one's complement checksum
for every 16 byte unit. The checksum of any segment payload is then two map
lookups and a subtraction, instead of summing 1.4 KB per packet.

**Sending.** XDP can only send one packet per received packet. The tc
program instead rewrites the incoming skb into segment N with
`bpf_skb_change_tail` and `bpf_skb_store_bytes`, sends a copy out of the same
interface with `bpf_clone_redirect`, and repeats, up to 32 segments per
incoming packet. The amount sent is limited by the client's receive window
(with window scaling) and a small Reno style congestion window. Every output
packet is a clone and the original skb is dropped. This matters: reusing the
client's own skb keeps its socket reference alive inside the client's
out-of-order queue, which made Linux refuse to retransmit (it shows up as
`TCPSpuriousRtxHostQueues`) and stalled transfers under loss.

**Loss recovery without a timer.** BPF timers cannot send packets, so the
server has no retransmission timer of its own. It borrows the client's
instead. For responses longer than one segment the request itself stays
unacknowledged until the client has acknowledged the whole response. If any
data or the FIN is lost, the client's RTO retransmits the request, and the
program treats that duplicate request as its own timeout and resends from
the last acknowledged byte. Duplicate ACKs trigger a fast retransmit. For
single segment responses the request is acknowledged in the response, so
clients that use Nagle (ab) are not held back.

**Closing and cleanup.** `Connection: close` responses carry FIN on the last
segment. Client FINs are acknowledged, half closed clients still get their
response, and the record is deleted when both sides are done. Each record
owns a `bpf_timer` that deletes it after `--idle` without traffic, so dead
clients cannot fill the table. The timers keep running after the loader
exits because the maps are pinned.

**Concurrency.** Each connection record has a `bpf_spin_lock`. The program
takes the lock, updates sequence state and computes a send plan, releases
the lock, and only then builds packets.

## Tests

`tests/test_kernelsite.py` creates two network namespaces joined by a veth
pair, deploys a site with the demo files plus a 1.3 MB random file, an empty
file, a file with a space in its name, a nested index and an odd length file,
and then checks, against real programs:

- no kernelsite process and no listening socket after deploy
- every file byte for byte (sha256) with curl, the 1.3 MB file with wget
- `/`, `/docs/`, query strings
- HEAD, 404, 405 for POST, 400 for garbage and for HTTP/9.9
- HTTP/1.0 close, HTTP/1.0 keep-alive, two requests on one HTTP/1.1 socket
- a request split into four segments sent 50 ms apart
- python requests with a keep-alive session over six URLs
- ab with and without keep-alive (5000 requests, 0 failures), hey with 20000
  keep-alive requests and 400 big image downloads on fresh connections
- 8 parallel downloads of the 1.3 MB file
- a tcpdump capture with checksum verification showing no incorrect TCP or
  IP checksums (client checksum offload is turned off so the client kernel
  verifies every segment as well)
- 12 downloads of the image with a BPF program dropping 2 percent of packets
  in both directions on the client side
- a forged ACK with a payload and a wrong cookie gets a RST and creates no
  state
- idle connection garbage collection with `--idle 2s`
- XDP mode (5000 new connections)
- redeploy with new content, and undeploy

```
$ make test
...
Ran 21 tests in 10.5s
OK
```

The suite was run several times in a row without failures. `go test` covers
route building and checks the prefix checksums against direct computation
for every segment size.

## Measured results

`tests/bench.sh` runs nginx (4 workers, sendfile, `access_log off`) in the
same server namespace on port 8080 with the same files, and the clients in
the client namespace. Median of 3 runs, on a shared 4 core VM where other
jobs were running (load average around 3 to 5), so treat the numbers as
rough:

| test | kernelsite | nginx |
|---|---|---|
| hey, 50 conns, keep-alive, 632 B page, req/s | 101,040 | 58,554 |
| hey, 50 conns, new connection per request, req/s | 38,024 | 17,740 |
| hey, keep-alive, p99 latency ms | 5.1 | 7.4 |
| ab -k, 50 conns, 632 B page, req/s | 258,820 | 130,156 |
| ab, 50 conns, HTTP/1.0 close, req/s | 63,542 | 24,695 |
| hey, 20 conns, 257 KiB image, req/s | 6,239 | 17,112 |

The single ab run in the demo recording gave 301,667 req/s for kernelsite
and 89,723 req/s for nginx. For small responses kernelsite does about 2 to
2.6 times the requests of nginx here. hey and ab run on the same cores and are a large part of the
cost, so these are not the server's limits. For the 257 KiB image nginx is
about 2.7 times faster: it hands 64 KiB TSO segments to the veth device,
while kernelsite builds and frees one skb per 1456 byte segment (a profile
shows skb allocation and freeing above the BPF program itself). The XDP
front end did not change the numbers measurably on veth.

Other measurements from the test runs: a 257 KiB download completes in
about 0.7 ms, 184 segments with every checksum correct. With 5 percent loss
in both directions, 79 of 80 downloads finished (median 0.4 s, 90th
percentile 3.6 s) and one did not finish within 30 s, because recovery waits
for the client's backed off RTO.

## Limits

- IPv4 only, no IP options, MTU sized segments (no TSO), segments capped at
  2 KiB, so jumbo frames are not used.
- No server side retransmission timer. Recovery relies on the client's
  retransmitted request and duplicate ACKs, which is slow under heavy loss
  (see above). No SACK and no timestamps are negotiated.
- No TLS, no HTTP/2, no Range or conditional requests, no compression.
  Pipelined requests are not answered until the client retransmits them.
- Request headers are limited to 8 KiB and paths to 127 bytes. Headers other
  than `Connection` are ignored.
- On veth, if the client's own TCP offload hands over packets with partial
  checksums, kernelsite still writes full checksums and the peer accepts
  them; forwarding those replies further through a router in the same host
  could break checksums. Real NIC traffic is not affected.
- Content is static. Changing it means deploying again, which drops open
  connections.
- `--xdp` on veth needs NAPI on the peer, see above.

## Related work

- [zeroserve](https://github.com/losfair/zeroserve) is a userspace web
  server built on io_uring that can be scripted with eBPF run in userspace.
  The kernel TCP stack and a process do the serving.
- [XLB (arXiv 2602.09473)](https://arxiv.org/abs/2602.09473) does load
  balancing with XDP but keeps the kernel's TCP stack for the connection.
- [Katran](https://github.com/facebookincubator/katran) is an XDP layer 4
  load balancer: it forwards packets, it does not terminate TCP.
- [Gcore's regex filtering in XDP](https://gcore.com/blog/how-we-use-regular-expressions-in-xdp-for-packet-filtering/)
  and [DeepMatch](https://ic.ese.upenn.edu/abstracts/deepmatch_conext2020.html)
  inspect payloads in the data path to filter packets, without answering
  them.
- [TUX](https://en.wikipedia.org/wiki/TUX_web_server) was an in-kernel web
  server for Linux 2.4 written as a kernel module on top of the normal TCP
  stack.

## License

MIT, see [LICENSE](LICENSE).
