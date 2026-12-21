#!/bin/sh
set -e
SRV=${KS_SRV:-ks-srv}
CLI=${KS_CLI:-ks-cli}
SDEV=${KS_SDEV:-ks-s0}
CDEV=${KS_CDEV:-ks-c0}
SIP=${KS_SIP:-10.77.0.1}
CIP=${KS_CIP:-10.77.0.2}
case "$1" in
up)
	ip netns add "$SRV"
	ip netns add "$CLI"
	ip link add "$SDEV" type veth peer name "$CDEV"
	ip link set "$SDEV" netns "$SRV"
	ip link set "$CDEV" netns "$CLI"
	ip -n "$SRV" addr add "$SIP/24" dev "$SDEV"
	ip -n "$CLI" addr add "$CIP/24" dev "$CDEV"
	ip -n "$SRV" link set lo up
	ip -n "$CLI" link set lo up
	ip -n "$SRV" link set "$SDEV" up
	ip -n "$CLI" link set "$CDEV" up
	;;
down)
	ip netns del "$SRV" 2>/dev/null || true
	ip netns del "$CLI" 2>/dev/null || true
	;;
*)
	echo "usage: $0 up|down" >&2
	exit 2
	;;
esac
