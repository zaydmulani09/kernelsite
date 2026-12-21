#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define STRIDE 65536
#define OVERLAP 2048
#define UNIT 16
#define MAXSEG 2048
#define BURST 32
#define PATHMAX 128
#define REQBUF 2048
#define HDRMAX 8192
#define CSMOD 65535
#define BV(x) asm volatile("" : "+r"(x))

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

#define ST_IDLE 0
#define ST_SEND 1

enum {
	S_SYN,
	S_CONN,
	S_REQ,
	S_200,
	S_404,
	S_ERR,
	S_HEAD,
	S_SEGS,
	S_BYTES,
	S_RETX,
	S_RST,
	S_CLOSED,
	S_IDLE_GC,
	S_COOKIE_BAD,
	S_XDP_SYN,
	S_XDP_DROP,
	S_MAX,
};

const volatile __u32 cfg_ip = 0;
const volatile __u16 cfg_port = 80;
const volatile __u16 cfg_mss = 1460;
const volatile __u64 cfg_k0 = 0;
const volatile __u64 cfg_k1 = 0;
const volatile __u64 cfg_idle_ns = 60000000000ULL;

struct page {
	__u8 b[STRIDE + OVERLAP];
};

struct resp {
	__u64 off;
	__u32 len;
	__u32 hdr;
	__u32 hsum;
	__u32 status;
};

struct file {
	struct resp r[2];
};

struct pathkey {
	char p[PATHMAX];
};

struct ckey {
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
};

struct pstate {
	__u8 phase;
	__u8 method;
	__u8 bad;
	__u8 ver;
	__u8 crlf;
	__u8 hm;
	__u8 vc;
	__u8 vk;
	__u8 cclose;
	__u8 cka;
	__u8 inval;
	__u8 toklen;
	__u8 inq;
	__u8 pad;
	__u16 plen;
	__u32 total;
	char tok[8];
	struct pathkey path;
};

struct conn {
	struct bpf_spin_lock lock;
	struct bpf_timer timer;
	__u64 last;
	__u64 stream;
	__u32 base;
	__u32 rcv_nxt;
	__u32 req_seq;
	__u32 len;
	__u32 una;
	__u32 nxt;
	__u32 hi;
	__u32 cwnd;
	__u32 ssthresh;
	__u32 hsum;
	__u16 seg;
	__u8 state;
	__u8 close;
	__u8 head;
	__u8 dup;
	__u8 fin_rcvd;
	__u8 fin_sent;
	__u8 ws;
	struct pstate ps;
};

struct hdr {
	__u8 dst[6];
	__u8 src[6];
	__u16 proto;
	__u8 vihl;
	__u8 tos;
	__u16 tot;
	__u16 id;
	__u16 frag;
	__u8 ttl;
	__u8 ipproto;
	__u16 icsum;
	__u32 sa;
	__u32 da;
	__u16 sp;
	__u16 dp;
	__u32 seq;
	__u32 ack;
	__u8 off;
	__u8 flags;
	__u16 win;
	__u16 tcsum;
	__u16 urg;
	__u32 opt;
	__u32 opt2;
} __attribute__((packed));

struct scratch {
	__u8 buf[REQBUF];
	struct pstate ps;
	__u32 omss;
	__s32 ows;
	struct hdr h;
};

struct pkt {
	__u8 smac[6];
	__u8 dmac[6];
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
	__u32 seq;
	__u32 ack;
	__u32 win;
	__u32 flags;
	__u32 doff;
	__u32 plen;
	__u32 poff;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct page);
} ks_blob SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} ks_csum SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct pathkey);
	__type(value, struct file);
} ks_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, struct file);
} ks_special SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, struct ckey);
	__type(value, struct conn);
} ks_conns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} ks_scratch SEC(".maps");

struct zconn {
	__u8 b[sizeof(struct conn)];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct zconn);
} ks_tmpl SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, S_MAX);
	__type(key, __u32);
	__type(value, __u64);
} ks_stats SEC(".maps");

static __always_inline void stat(__u32 k, __u64 v)
{
	__u64 *p = bpf_map_lookup_elem(&ks_stats, &k);
	if (p)
		*p += v;
}

static __always_inline __u32 fold(__u64 s)
{
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return (__u32)s;
}

#define ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND                                                     \
	do {                                                         \
		v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
		v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2;                \
		v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0;                \
		v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32); \
	} while (0)

static __always_inline __u64 siphash3(__u64 m0, __u64 m1, __u64 m2)
{
	__u64 v0 = cfg_k0 ^ 0x736f6d6570736575ULL;
	__u64 v1 = cfg_k1 ^ 0x646f72616e646f6dULL;
	__u64 v2 = cfg_k0 ^ 0x6c7967656e657261ULL;
	__u64 v3 = cfg_k1 ^ 0x7465646279746573ULL;
	__u64 b = 24ULL << 56;

	v3 ^= m0; SIPROUND; SIPROUND; v0 ^= m0;
	v3 ^= m1; SIPROUND; SIPROUND; v0 ^= m1;
	v3 ^= m2; SIPROUND; SIPROUND; v0 ^= m2;
	v3 ^= b; SIPROUND; SIPROUND; v0 ^= b;
	v2 ^= 0xff;
	SIPROUND; SIPROUND; SIPROUND; SIPROUND;
	return v0 ^ v1 ^ v2 ^ v3;
}

static const __u16 msstab[8] = { 536, 1200, 1300, 1380, 1400, 1440, 1460, 8960 };

static __always_inline __u32 cookie_hash(struct pkt *p, __u32 cisn, __u64 t)
{
	__u64 m0 = (__u64)p->saddr | ((__u64)p->daddr << 32);
	__u64 m1 = (__u64)p->sport | ((__u64)p->dport << 16) | ((__u64)cisn << 32);
	__u64 h = siphash3(m0, m1, t);
	return (__u32)(h ^ (h >> 32)) & ~0x7fU;
}

static __always_inline __u64 cookie_time(void)
{
	return bpf_ktime_get_ns() >> 36;
}

static __always_inline int cookie_check(struct pkt *p, __u32 cookie, __u32 cisn)
{
	__u64 t = cookie_time();
	__u32 want = cookie & ~0x7fU;
	if (cookie_hash(p, cisn, t) == want || cookie_hash(p, cisn, t - 1) == want)
		return cookie & 0x7f;
	return -1;
}

static __always_inline __u32 seg_for(__u32 idx)
{
	__u32 m = msstab[idx & 7];
	if (m > cfg_mss)
		m = cfg_mss;
	if (m > MAXSEG)
		m = MAXSEG;
	return m & ~(UNIT - 1);
}

struct sarg {
	__u64 goff;
	__u32 seq;
	__u32 ack;
	__u32 flags;
	__u32 len;
	__u32 hs;
	__u32 use_hs;
	__u32 synmss;
	__u32 pad;
};

static __always_inline void fill_hdr(struct hdr *hp, struct pkt *p, __u32 seq, __u32 ack, __u32 flags, __u32 len,
				     __u32 psum, __u32 synmss)
{
	__u32 thl = synmss ? ((synmss & 0x10000) ? 28 : 24) : 20;
	__u32 tot = 20 + thl + len;
	__u64 sum = 0;
	__u16 *w;
	__u32 i;

	__builtin_memset(hp, 0, sizeof(*hp));
	__builtin_memcpy(hp->dst, p->smac, 6);
	__builtin_memcpy(hp->src, p->dmac, 6);
	hp->proto = bpf_htons(ETH_P_IP);
	hp->vihl = 0x45;
	hp->tot = bpf_htons(tot);
	hp->frag = bpf_htons(0x4000);
	hp->ttl = 64;
	hp->ipproto = IPPROTO_TCP;
	hp->sa = p->daddr;
	hp->da = p->saddr;
	hp->sp = p->dport;
	hp->dp = p->sport;
	hp->seq = bpf_htonl(seq);
	hp->ack = bpf_htonl(ack);
	hp->off = (thl / 4) << 4;
	hp->flags = flags;
	hp->win = bpf_htons(65535);
	if (synmss)
		hp->opt = bpf_htonl(0x02040000 | (synmss & 0xffff));
	if (synmss & 0x10000)
		hp->opt2 = bpf_htonl(0x01030300);

	w = (__u16 *)((__u8 *)hp + 14);
	for (i = 0; i < 10; i++)
		sum += w[i];
	hp->icsum = ~fold(sum) & 0xffff;

	sum = (p->saddr & 0xffff) + (p->saddr >> 16) + (p->daddr & 0xffff) + (p->daddr >> 16);
	sum += bpf_htons(IPPROTO_TCP) + bpf_htons(thl + len);
	w = (__u16 *)((__u8 *)hp + 34);
	for (i = 0; i < 14; i++) {
		if (i >= thl / 2)
			break;
		sum += w[i];
	}
	sum += psum;
	hp->tcsum = ~fold(sum) & 0xffff;

}

__noinline int send_seg(struct __sk_buff *skb, struct pkt *p, struct sarg *g)
{
	__u32 thl, tot, seq, ack, flags, len, hs, use_hs, synmss, zero = 0;
	__u64 goff;
	__u32 psum = 0;
	struct scratch *s;
	struct hdr *h;

	if (!p || !g)
		return -1;
	s = bpf_map_lookup_elem(&ks_scratch, &zero);
	if (!s)
		return -1;
	h = &s->h;
	seq = g->seq;
	ack = g->ack;
	flags = g->flags;
	goff = g->goff;
	len = g->len;
	hs = g->hs;
	use_hs = g->use_hs;
	synmss = g->synmss;
	if (len > MAXSEG)
		return -1;
	thl = synmss ? ((synmss & 0x10000) ? 28 : 24) : 20;
	tot = 20 + thl + len;
	if (bpf_skb_change_tail(skb, 14 + tot, 0))
		return -1;

	if (len) {
		if (use_hs) {
			psum = hs;
		} else {
			__u32 a = goff / UNIT;
			__u32 b = (goff + len + UNIT - 1) / UNIT;
			__u32 *pa = bpf_map_lookup_elem(&ks_csum, &a);
			__u32 *pb = bpf_map_lookup_elem(&ks_csum, &b);
			if (!pa || !pb)
				return -1;
			psum = (*pb + CSMOD - *pa) % CSMOD;
		}
	}

	fill_hdr(h, p, seq, ack, flags, len, psum, synmss);

	if (thl == 28) {
		if (bpf_skb_store_bytes(skb, 0, h, 62, 0))
			return -1;
	} else if (thl == 24) {
		if (bpf_skb_store_bytes(skb, 0, h, 58, 0))
			return -1;
	} else {
		if (bpf_skb_store_bytes(skb, 0, h, 54, 0))
			return -1;
	}

	if (len) {
		__u32 pg = goff >> 16;
		__u32 in = goff & (STRIDE - 1);
		struct page *pp = bpf_map_lookup_elem(&ks_blob, &pg);
		if (!pp)
			return -1;
		if (len == 0 || len > MAXSEG)
			return -1;
		if (bpf_skb_store_bytes(skb, 54, pp->b + in, len, 0))
			return -1;
	}
	bpf_csum_level(skb, BPF_CSUM_LEVEL_RESET);
	return 0;
}

static __always_inline __u8 lower(__u8 c)
{
	if (c >= 'A' && c <= 'Z')
		return c + 32;
	return c;
}

static const char hname[12] = "connection:";
static const char vclose[6] = "close";
static const char vka[11] = "keep-alive";

struct pctx {
	struct scratch *s;
	__u32 n;
	__u32 end;
};

static long pstep(__u32 i, void *arg)
{
	struct pctx *x = arg;
	struct scratch *s = x->s;
	struct pstate *ps;
	__u8 c, lc;
	__u64 j = i;

	if (!s || i >= REQBUF)
		return 1;
	BV(j);
	j &= REQBUF - 1;
	ps = &s->ps;
	c = s->buf[j];
	ps->total++;
	if (ps->total > HDRMAX) {
		ps->bad = 1;
		ps->phase = 4;
		x->end = i + 1;
		return 1;
	}

	if (ps->phase == 0) {
		if (c == ' ') {
			if (ps->toklen == 3 && ps->tok[0] == 'G' && ps->tok[1] == 'E' && ps->tok[2] == 'T')
				ps->method = 1;
			else if (ps->toklen == 4 && ps->tok[0] == 'H' && ps->tok[1] == 'E' && ps->tok[2] == 'A' &&
				 ps->tok[3] == 'D')
				ps->method = 2;
			else if (ps->toklen > 0)
				ps->method = 3;
			else
				ps->bad = 1;
			ps->phase = 1;
			ps->toklen = 0;
		} else if (c == '\r' || c == '\n') {
			ps->bad = 1;
			ps->phase = 3;
			ps->crlf = c == '\r' ? 1 : 2;
		} else if (ps->toklen < 8) {
			ps->tok[ps->toklen & 7] = c;
			ps->toklen++;
		} else {
			ps->method = 3;
		}
		return 0;
	}

	if (ps->phase == 1) {
		if (c == ' ') {
			ps->phase = 2;
			ps->toklen = 0;
		} else if (c == '\r' || c == '\n') {
			ps->bad = 1;
			ps->phase = 3;
			ps->crlf = c == '\r' ? 1 : 2;
		} else if (c == '?' || c == '#') {
			ps->inq = 1;
		} else if (!ps->inq) {
			if (ps->plen < PATHMAX - 1) {
				ps->path.p[ps->plen & (PATHMAX - 1)] = c;
				ps->plen++;
			} else {
				ps->inq = 2;
			}
		}
		return 0;
	}

	if (ps->phase == 2) {
		if (c == '\r' || c == '\n') {
			if (ps->toklen == 8 && ps->tok[0] == 'H' && ps->tok[1] == 'T' && ps->tok[2] == 'T' &&
			    ps->tok[3] == 'P' && ps->tok[4] == '/' && ps->tok[5] == '1' && ps->tok[6] == '.') {
				ps->ver = ps->tok[7] == '0' ? 0 : 1;
			} else {
				ps->bad = 1;
			}
			ps->phase = 3;
			ps->crlf = c == '\r' ? 1 : 2;
			ps->hm = 0;
		} else if (ps->toklen < 8) {
			ps->tok[ps->toklen & 7] = c;
			ps->toklen++;
		} else {
			ps->bad = 1;
		}
		return 0;
	}

	if (ps->phase != 3)
		return 1;

	if (c == '\r') {
		ps->crlf = ps->crlf == 2 ? 3 : 1;
		ps->inval = 0;
		return 0;
	}
	if (c == '\n') {
		if (ps->crlf == 3 || ps->crlf == 2) {
			ps->phase = 4;
			x->end = i + 1;
			return 1;
		}
		ps->crlf = 2;
		ps->hm = 0;
		ps->inval = 0;
		return 0;
	}
	ps->crlf = 0;
	lc = lower(c);
	if (ps->inval) {
		if ((c == ' ' || c == '\t') && ps->vc == 0 && ps->vk == 0)
			return 0;
		if (ps->vc < 5) {
			if (lc == vclose[ps->vc & 7]) {
				ps->vc++;
				if (ps->vc == 5)
					ps->cclose = 1;
			} else {
				ps->vc = 0xff;
			}
		}
		if (ps->vk < 10) {
			if (lc == vka[ps->vk & 15]) {
				ps->vk++;
				if (ps->vk == 10)
					ps->cka = 1;
			} else {
				ps->vk = 0xff;
			}
		}
		if (c == ',') {
			ps->vc = 0;
			ps->vk = 0;
		}
		return 0;
	}
	if (ps->hm < 11) {
		if (lc == hname[ps->hm & 15]) {
			ps->hm++;
			if (ps->hm == 11) {
				ps->inval = 1;
				ps->vc = 0;
				ps->vk = 0;
			}
		} else {
			ps->hm = 0xff;
		}
	}
	return 0;
}

static __always_inline int load_pkt(struct __sk_buff *skb, struct pkt *p)
{
	struct hdr h;

	if (bpf_skb_load_bytes(skb, 0, &h, 54))
		return -1;
	if (h.proto != bpf_htons(ETH_P_IP) || h.vihl != 0x45 || h.ipproto != IPPROTO_TCP)
		return -1;
	if (h.dp != bpf_htons(cfg_port))
		return -1;
	if (cfg_ip && h.da != cfg_ip)
		return -1;
	if (h.frag & bpf_htons(0x3fff))
		return -1;
	__builtin_memcpy(p->smac, h.src, 6);
	__builtin_memcpy(p->dmac, h.dst, 6);
	p->saddr = h.sa;
	p->daddr = h.da;
	p->sport = h.sp;
	p->dport = h.dp;
	p->seq = bpf_ntohl(h.seq);
	p->ack = bpf_ntohl(h.ack);
	p->win = bpf_ntohs(h.win);
	p->flags = h.flags;
	p->doff = (h.off >> 4) * 4;
	if (p->doff < 20)
		return -2;
	{
		__u32 tot = bpf_ntohs(h.tot);
		if (tot < 20 + p->doff)
			return -2;
		p->plen = tot - 20 - p->doff;
	}
	p->poff = 34 + p->doff;
	return 0;
}

struct octx {
	struct scratch *s;
	__u32 i;
	__u32 n;
};

static long ostep(__u32 k, void *arg)
{
	struct octx *x = arg;
	struct scratch *s = x->s;
	__u32 i = x->i;
	__u8 kind, l;

	if (!s || i >= x->n || i >= 38)
		return 1;
	kind = s->buf[i & 63];
	if (kind == 0)
		return 1;
	if (kind == 1) {
		x->i = i + 1;
		return 0;
	}
	l = s->buf[(i + 1) & 63];
	if (kind == 2 && l == 4)
		s->omss = ((__u32)s->buf[(i + 2) & 63] << 8) | s->buf[(i + 3) & 63];
	if (kind == 3 && l == 3)
		s->ows = s->buf[(i + 2) & 63];
	if (l < 2)
		return 1;
	x->i = i + l;
	return 0;
}

static __always_inline __u32 run_opts(struct scratch *s, __u32 n, int *ws)
{
	struct octx x = {};

	s->omss = 536;
	s->ows = -1;
	x.s = s;
	x.n = n;
	bpf_loop(20, ostep, &x, 0);
	*ws = s->ows;
	return s->omss;
}

static __always_inline __u32 parse_mss(struct __sk_buff *skb, struct pkt *p, int *ws)
{
	__u32 zero = 0;
	struct scratch *s = bpf_map_lookup_elem(&ks_scratch, &zero);
	__u64 n = p->doff;

	if (!s || n <= 20 || n > 60)
		return 536;
	n -= 20;
	BV(n);
	if (n == 0 || n > 40)
		return 536;
	if (bpf_skb_load_bytes(skb, 54, s->buf, n) < 0)
		return 536;
	return run_opts(s, n, ws);
}

static int idle_cb(void *map, struct ckey *k, struct conn *c)
{
	__u64 now = bpf_ktime_get_ns();
	if (now - c->last > cfg_idle_ns) {
		bpf_map_delete_elem(map, k);
		stat(S_IDLE_GC, 1);
		return 0;
	}
	bpf_timer_start(&c->timer, cfg_idle_ns, 0);
	return 0;
}

struct plan {
	__u64 stream;
	__u32 base;
	__u32 s0;
	__u32 n;
	__u32 seg;
	__u32 len;
	__u32 ackv;
	__u32 ackend;
	__u32 hs;
	__u8 close;
	__u8 head;
	__u8 fin_only;
	__u8 ctl;
	__u32 ctl_seq;
	__u32 ctl_ack;
	__u32 ctl_flags;
	__u8 del;
	__u8 retx;
};

static __always_inline int stateless_reply(struct __sk_buff *skb, struct pkt *p, __u32 seq, __u32 ack, __u32 flags)
{
	struct sarg g = { .seq = seq, .ack = ack, .flags = flags };
	if (send_seg(skb, p, &g) == 0)
		bpf_clone_redirect(skb, skb->ifindex, 0);
	return TC_ACT_SHOT;
}

SEC("tc")
int ks_ingress(struct __sk_buff *skb)
{
	struct pkt p = {};
	struct ckey key = {};
	struct conn *c;
	struct plan pl = {};
	struct resp r = {};
	struct scratch *s = NULL;
	__u32 zero = 0;
	__u32 snap_rcv = 0;
	int parsed = 0, have_resp = 0, partial = 0, committed = 0, dupreq = 0, just_done = 0;
	__u32 ka = 0;
	__u64 now;
	int rc;

	if (skb->protocol != bpf_htons(ETH_P_IP))
		return TC_ACT_OK;
	rc = load_pkt(skb, &p);
	if (rc == -1)
		return TC_ACT_OK;
	if (rc < 0)
		return TC_ACT_SHOT;

	key.saddr = p.saddr;
	key.daddr = p.daddr;
	key.sport = p.sport;
	key.dport = p.dport;

	if (p.flags & F_RST) {
		if (bpf_map_delete_elem(&ks_conns, &key) == 0)
			stat(S_CLOSED, 1);
		return TC_ACT_SHOT;
	}

	if (p.flags & F_SYN) {
		__u32 mss, idx = 0, cookie, opt;
		int k, ws = -1;
		if (p.flags & F_ACK)
			return TC_ACT_SHOT;
		mss = parse_mss(skb, &p, &ws);
		for (k = 7; k >= 0; k--) {
			if (msstab[k] <= mss) {
				idx = k;
				break;
			}
		}
		bpf_map_delete_elem(&ks_conns, &key);
		opt = cfg_mss;
		if (ws >= 0) {
			idx |= ((ws > 14 ? 14 : ws) + 1) << 3;
			opt |= 0x10000;
		}
		cookie = cookie_hash(&p, p.seq, cookie_time()) | idx;
		stat(S_SYN, 1);
		struct sarg g = { .seq = cookie, .ack = p.seq + 1, .flags = F_SYN | F_ACK, .synmss = opt };
		if (send_seg(skb, &p, &g) == 0)
			bpf_clone_redirect(skb, skb->ifindex, 0);
		return TC_ACT_SHOT;
	}

	if (!(p.flags & F_ACK))
		return TC_ACT_SHOT;

	now = bpf_ktime_get_ns();
	c = bpf_map_lookup_elem(&ks_conns, &key);
	if (!c) {
		struct zconn *t;
		int idx;
		if (p.plen == 0) {
			if (p.flags & F_FIN)
				return stateless_reply(skb, &p, p.ack, p.seq + 1, F_ACK);
			return TC_ACT_SHOT;
		}
		idx = cookie_check(&p, p.ack - 1, p.seq - 1);
		if (idx < 0) {
			stat(S_COOKIE_BAD, 1);
			stat(S_RST, 1);
			return stateless_reply(skb, &p, p.ack, 0, F_RST);
		}
		t = bpf_map_lookup_elem(&ks_tmpl, &zero);
		if (!t)
			return TC_ACT_SHOT;
		if (bpf_map_update_elem(&ks_conns, &key, t, BPF_NOEXIST) == 0) {
			c = bpf_map_lookup_elem(&ks_conns, &key);
			if (!c)
				return TC_ACT_SHOT;
			stat(S_CONN, 1);
			bpf_timer_init(&c->timer, &ks_conns, 1);
			bpf_timer_set_callback(&c->timer, idle_cb);
			bpf_timer_start(&c->timer, cfg_idle_ns, 0);
		} else {
			c = bpf_map_lookup_elem(&ks_conns, &key);
			if (!c)
				return TC_ACT_SHOT;
		}
		bpf_spin_lock(&c->lock);
		if (c->seg == 0) {
			c->base = p.ack;
			c->rcv_nxt = p.seq;
			c->seg = seg_for(idx);
			c->ws = (idx >> 3) ? (idx >> 3) - 1 : 0;
			c->cwnd = 10 * c->seg;
			c->ssthresh = 1 << 20;
			c->last = now;
			c->state = ST_IDLE;
		}
		bpf_spin_unlock(&c->lock);
	}

	if (p.plen > 0) {
		s = bpf_map_lookup_elem(&ks_scratch, &zero);
		if (!s)
			return TC_ACT_SHOT;
		bpf_spin_lock(&c->lock);
		snap_rcv = c->rcv_nxt;
		s->ps = c->ps;
		bpf_spin_unlock(&c->lock);
		if (p.seq == snap_rcv) {
			struct pctx x = {};
			__u32 n = p.plen;
			if (n > REQBUF)
				n = REQBUF;
			if (n > 0 && bpf_skb_load_bytes(skb, p.poff, s->buf, n) == 0) {
				x.s = s;
				x.n = n;
				if (s->ps.phase < 4)
					bpf_loop(n, pstep, &x, 0);
				parsed = 1;
				if (s->ps.phase < 4 && p.plen > REQBUF) {
					s->ps.bad = 1;
					s->ps.phase = 4;
				}
				if (s->ps.phase == 4) {
					struct file *f = NULL;
					__u32 sk;
					if (s->ps.ver)
						ka = !s->ps.cclose;
					else
						ka = s->ps.cka;
					if (s->ps.bad || s->ps.method == 0) {
						sk = 2;
						f = bpf_map_lookup_elem(&ks_special, &sk);
						ka = 0;
					} else if (s->ps.method == 3) {
						sk = 1;
						f = bpf_map_lookup_elem(&ks_special, &sk);
						ka = 0;
					} else {
						if (s->ps.inq != 2)
							f = bpf_map_lookup_elem(&ks_files, &s->ps.path);
						if (!f) {
							sk = 0;
							f = bpf_map_lookup_elem(&ks_special, &sk);
						}
					}
					if (!f)
						return TC_ACT_SHOT;
					r = f->r[ka & 1];
					have_resp = 1;
				} else {
					partial = 1;
				}
			}
		}
	}

	bpf_spin_lock(&c->lock);
	c->last = now;

	if (c->state == ST_SEND) {
		__u32 a = p.ack - c->base;
		__u32 maxv = c->hi + (c->fin_sent ? 1 : 0);
		if (a <= maxv) {
			if (a > c->una) {
				__u32 acked = a - c->una;
				if (c->close && c->len > c->seg && c->una < c->len + 1 && a >= c->len + 1)
					just_done = 1;
				c->una = a;
				c->dup = 0;
				if (c->cwnd < c->ssthresh)
					c->cwnd += acked;
				else
					c->cwnd += (c->seg * c->seg) / (c->cwnd ? c->cwnd : 1) + 1;
				if (c->cwnd > (1 << 20))
					c->cwnd = 1 << 20;
				if (c->nxt < c->una)
					c->nxt = c->una > c->len ? c->len : c->una;
			} else if (a == c->una && p.plen == 0 && !(p.flags & F_FIN) && c->una < c->hi) {
				__u32 thresh = c->hi >= c->len ? 1 : 3;
				c->dup++;
				if (c->dup == thresh) {
					__u32 flight = c->hi - c->una;
					c->ssthresh = flight / 2 > 2 * c->seg ? flight / 2 : 2 * c->seg;
					c->cwnd = c->ssthresh;
					c->nxt = c->una & ~(UNIT - 1);
					c->fin_sent = 0;
					pl.retx = 1;
				}
			}
		}
		if (c->una >= c->len && !c->close) {
			if (c->len > c->seg && p.plen == 0) {
				pl.ctl = 1;
				pl.ctl_seq = c->base + c->len;
				pl.ctl_ack = c->rcv_nxt;
				pl.ctl_flags = F_ACK;
			}
			c->base += c->len;
			c->state = ST_IDLE;
			c->len = 0;
			c->una = 0;
			c->nxt = 0;
			c->hi = 0;
			c->dup = 0;
			__builtin_memset(&c->ps, 0, sizeof(c->ps));
		}
	}

	if (p.plen > 0) {
		if (c->state == ST_IDLE && parsed && p.seq == snap_rcv && c->rcv_nxt == snap_rcv) {
			c->rcv_nxt = p.seq + p.plen;
			if (have_resp) {
				__builtin_memset(&c->ps, 0, sizeof(c->ps));
				c->req_seq = p.seq;
				c->stream = r.off;
				c->head = s && s->ps.method == 2;
				c->len = c->head ? r.hdr : r.len;
				c->hsum = r.hsum;
				c->close = ka ? 0 : 1;
				c->state = ST_SEND;
				committed = 1;
				c->una = 0;
				c->nxt = 0;
				c->hi = 0;
				c->dup = 0;
				c->fin_sent = 0;
				pl.ctl = 0;
			} else if (partial && s) {
				c->ps = s->ps;
				pl.ctl = 1;
				pl.ctl_seq = c->base;
				pl.ctl_ack = c->rcv_nxt;
				pl.ctl_flags = F_ACK;
			}
		} else if (c->state == ST_SEND && p.seq == c->req_seq) {
			__u32 flight = c->hi - c->una;
			c->ssthresh = flight / 2 > 2 * c->seg ? flight / 2 : 2 * c->seg;
			c->cwnd = 4 * c->seg;
			c->nxt = c->una & ~(UNIT - 1);
			if (c->nxt > c->len)
				c->nxt = c->len;
			c->fin_sent = 0;
			pl.retx = 1;
			dupreq = 1;
		} else if (c->state == ST_IDLE && (__s32)(p.seq - c->rcv_nxt) < 0) {
			pl.ctl = 1;
			pl.ctl_seq = c->base;
			pl.ctl_ack = c->rcv_nxt;
			pl.ctl_flags = F_ACK;
		}
	}

	if (p.flags & F_FIN) {
		__u32 fseq = p.seq + p.plen;
		if (fseq == c->rcv_nxt && !c->fin_rcvd) {
			c->rcv_nxt++;
			c->fin_rcvd = 1;
			if (c->state == ST_IDLE) {
				c->req_seq = c->rcv_nxt;
				c->len = 0;
				c->una = 0;
				c->nxt = 0;
				c->hi = 0;
				c->head = 0;
				c->state = ST_SEND;
				c->fin_sent = 0;
				pl.ctl = 0;
			}
			c->close = 1;
		} else if (c->fin_rcvd && fseq + 1 == c->rcv_nxt && c->state == ST_IDLE) {
			pl.ctl = 1;
			pl.ctl_seq = c->base;
			pl.ctl_ack = c->rcv_nxt;
			pl.ctl_flags = F_ACK;
		}
	}

	if (c->state == ST_SEND) {
		if (c->close && c->una >= c->len + 1) {
			if (c->fin_rcvd) {
				pl.del = 1;
				if (p.flags & F_FIN) {
					pl.ctl = 1;
					pl.ctl_seq = c->base + c->len + 1;
					pl.ctl_ack = c->rcv_nxt;
					pl.ctl_flags = F_ACK;
				}
			} else if (dupreq || just_done) {
				pl.ctl = 1;
				pl.ctl_seq = c->base + c->len + 1;
				pl.ctl_ack = c->rcv_nxt;
				pl.ctl_flags = F_ACK;
				pl.retx = 0;
			}
		} else {
			__u32 rwnd = p.win << (c->ws & 15);
			__u32 lim = c->una + (rwnd < c->cwnd ? rwnd : c->cwnd);
			__u32 n = 0, rem, avail, sg = c->seg ? c->seg : UNIT;
			if (c->nxt < c->len) {
				rem = c->len - c->nxt;
				avail = lim > c->nxt ? lim - c->nxt : 0;
				if (rem <= avail)
					n = (rem + sg - 1) / sg;
				else
					n = avail / sg;
				if (n == 0 && c->una == c->nxt)
					n = 1;
				if (n > BURST)
					n = BURST;
			}
			pl.stream = c->stream;
			pl.base = c->base;
			pl.s0 = c->nxt;
			pl.n = n;
			pl.seg = c->seg;
			pl.len = c->len;
			pl.ackv = c->req_seq;
			pl.ackend = c->len > c->seg ? c->req_seq : c->rcv_nxt;
			pl.hs = c->hsum;
			pl.close = c->close;
			pl.head = c->head;
			if (n) {
				__u32 adv = n * c->seg;
				if (adv > c->len - c->nxt)
					adv = c->len - c->nxt;
				c->nxt += adv;
				if (c->nxt > c->hi)
					c->hi = c->nxt;
			}
			if (c->close && c->nxt >= c->len && !c->fin_sent) {
				c->fin_sent = 1;
				if (n == 0)
					pl.fin_only = 1;
			}
		}
	}
	bpf_spin_unlock(&c->lock);

	if (pl.retx)
		stat(S_RETX, 1);
	if (committed) {
		stat(S_REQ, 1);
		if (r.status == 200)
			stat(S_200, 1);
		else if (r.status == 404)
			stat(S_404, 1);
		else
			stat(S_ERR, 1);
		if (pl.head)
			stat(S_HEAD, 1);
	}
	if (pl.del) {
		if (bpf_map_delete_elem(&ks_conns, &key) == 0)
			stat(S_CLOSED, 1);
	}

	{
		__u32 i, sent = 0, bytes = 0;
		for (i = 0; i < BURST; i++) {
			__u32 off, len, fl, ackv;
			if (i >= pl.n)
				break;
			off = pl.s0 + i * pl.seg;
			if (off >= pl.len)
				break;
			len = pl.len - off;
			if (len > pl.seg)
				len = pl.seg;
			fl = F_ACK;
			ackv = pl.ackv;
			if (off + len >= pl.len) {
				fl |= F_PSH;
				ackv = pl.ackend;
				if (pl.close)
					fl |= F_FIN;
			}
			struct sarg g = { .seq = pl.base + off, .ack = ackv, .flags = fl, .goff = pl.stream + off,
					  .len = len, .hs = pl.hs, .use_hs = pl.head };
			if (send_seg(skb, &p, &g))
				break;
			bpf_clone_redirect(skb, skb->ifindex, 0);
			sent++;
			bytes += len;
		}
		stat(S_SEGS, sent);
		stat(S_BYTES, bytes);
		if (pl.fin_only) {
			struct sarg g = { .seq = pl.base + pl.len, .ack = pl.ackend, .flags = F_ACK | F_FIN };
			if (send_seg(skb, &p, &g) == 0)
				bpf_clone_redirect(skb, skb->ifindex, 0);
		}
		if (pl.ctl) {
			struct sarg g = { .seq = pl.ctl_seq, .ack = pl.ctl_ack, .flags = pl.ctl_flags };
			if (send_seg(skb, &p, &g) == 0)
				bpf_clone_redirect(skb, skb->ifindex, 0);
		}
	}
	return TC_ACT_SHOT;
}

SEC("xdp")
int ks_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct hdr *h = data;
	struct hdr out;
	struct pkt p = {};
	struct ckey key = {};
	__u32 doff, tot, plen, flags, mss = 536, idx = 0, cookie, opt;
	int ws = -1;
	int k, delta;

	if ((void *)h + 54 > end)
		return XDP_PASS;
	if (h->proto != bpf_htons(ETH_P_IP) || h->vihl != 0x45 || h->ipproto != IPPROTO_TCP)
		return XDP_PASS;
	if (h->dp != bpf_htons(cfg_port))
		return XDP_PASS;
	if (cfg_ip && h->da != cfg_ip)
		return XDP_PASS;
	if (h->frag & bpf_htons(0x3fff))
		return XDP_PASS;
	doff = (h->off >> 4) * 4;
	tot = bpf_ntohs(h->tot);
	if (doff < 20 || tot < 20 + doff)
		return XDP_PASS;
	plen = tot - 20 - doff;
	flags = h->flags & (F_SYN | F_ACK | F_RST | F_FIN);

	__builtin_memcpy(p.smac, h->src, 6);
	__builtin_memcpy(p.dmac, h->dst, 6);
	p.saddr = h->sa;
	p.daddr = h->da;
	p.sport = h->sp;
	p.dport = h->dp;
	p.seq = bpf_ntohl(h->seq);

	if (flags == F_ACK && plen == 0) {
		key.saddr = p.saddr;
		key.daddr = p.daddr;
		key.sport = p.sport;
		key.dport = p.dport;
		if (!bpf_map_lookup_elem(&ks_conns, &key)) {
			stat(S_XDP_DROP, 1);
			return XDP_DROP;
		}
		return XDP_PASS;
	}
	if (flags != F_SYN)
		return XDP_PASS;

	{
		__u32 zero = 0;
		struct scratch *sc = bpf_map_lookup_elem(&ks_scratch, &zero);
		__u64 n = doff;
		if (sc && n > 20 && n <= 60) {
			n -= 20;
			BV(n);
			if (n > 0 && n <= 40 && bpf_xdp_load_bytes(ctx, 54, sc->buf, n) == 0)
				mss = run_opts(sc, n, &ws);
		}
	}
	for (k = 7; k >= 0; k--) {
		if (msstab[k] <= mss) {
			idx = k;
			break;
		}
	}
	opt = cfg_mss;
	if (ws >= 0) {
		idx |= ((ws > 14 ? 14 : ws) + 1) << 3;
		opt |= 0x10000;
	}
	cookie = cookie_hash(&p, p.seq, cookie_time()) | idx;
	fill_hdr(&out, &p, cookie, p.seq + 1, F_SYN | F_ACK, 0, 0, opt);
	if (opt & 0x10000)
		delta = 62 - (int)((long)end - (long)data);
	else
		delta = 58 - (int)((long)end - (long)data);
	if (bpf_xdp_adjust_tail(ctx, delta))
		return XDP_PASS;
	data = (void *)(long)ctx->data;
	end = (void *)(long)ctx->data_end;
	if (data + 62 > end) {
		if (data + 58 > end || (opt & 0x10000))
			return XDP_DROP;
		__builtin_memcpy(data, &out, 58);
	} else {
		__builtin_memcpy(data, &out, 62);
	}
	stat(S_XDP_SYN, 1);
	return XDP_TX;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
