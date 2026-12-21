#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>

#ifndef LOSS
#define LOSS 3
#endif

SEC("tc")
int lossy(struct __sk_buff *skb)
{
	if (bpf_get_prandom_u32() % 100 < LOSS)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
