struct xdp_md;

__attribute__((section("xdp"), used)) int xdp_pass(struct xdp_md *ctx)
{
	return 2;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
