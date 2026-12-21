#!/bin/sh
set -e
cd "$(dirname "$0")/.."
ROOT=$PWD
HEY=${HEY:-$(command -v hey || echo "$HOME/go/bin/hey")}
RUNS=${RUNS:-3}
export KS_SRV=ks-bsrv KS_CLI=ks-bcli KS_SDEV=ks-bs0 KS_CDEV=ks-bc0 KS_SIP=10.77.2.1 KS_CIP=10.77.2.2
NG=$(mktemp -d /tmp/ks-bench-nginx.XXXXXX)

cleanup() {
	[ -f "$NG/nginx.pid" ] && kill "$(cat "$NG/nginx.pid")" 2>/dev/null || true
	./kernelsite undeploy --dev $KS_SDEV --netns $KS_SRV >/dev/null 2>&1 || true
	./tests/netns.sh down
	rm -rf "$NG"
}
trap cleanup EXIT

./tests/netns.sh down
./tests/netns.sh up
ip netns exec $KS_CLI ethtool -K $KS_CDEV gro on >/dev/null
./kernelsite deploy ./site --dev $KS_SDEV --netns $KS_SRV ${XDP:+--xdp} >/dev/null
sed -e "s#SITE_ROOT#$ROOT/site#" -e "s#/tmp/ks-nginx#$NG#g" tests/nginx.conf > "$NG/nginx.conf"
mkdir -p "$NG/body"
ip netns exec $KS_SRV nginx -c "$NG/nginx.conf"
sleep 0.5

C="ip netns exec $KS_CLI"
median() { sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }

hey_rps() { $C "$HEY" "$@" | awk '/Requests\/sec/ {print $2}'; }
hey_p99() { $C "$HEY" "$@" | awk '/99%/ {print $3*1000}'; }
ab_rps() { $C ab "$@" 2>/dev/null | awk '/Requests per second/ {print $4}'; }

row() {
	name=$1
	shift
	for target in kernel nginx; do
		if [ $target = kernel ]; then base=http://$KS_SIP; else base=http://$KS_SIP:8080; fi
		vals=""
		for i in $(seq 1 $RUNS); do
			v=$(eval "$(echo "$@" | sed "s#BASE#$base#g")")
			vals="$vals $v"
		done
		eval "$target=$(echo $vals | tr ' ' '\n' | median)"
	done
	printf "| %s | %s | %s |\n" "$name" "$kernel" "$nginx"
}

echo "| test (median of $RUNS runs) | kernelsite | nginx |"
echo "|---|---|---|"
row "hey, 50 conns, keep-alive, 632 B page, req/s" hey_rps -n 200000 -c 50 BASE/
row "hey, 50 conns, new connection per request, req/s" hey_rps -n 50000 -c 50 -disable-keepalive BASE/
row "hey, keep-alive, p99 latency ms" hey_p99 -n 200000 -c 50 BASE/
row "ab -k, 50 conns, 632 B page, req/s" ab_rps -k -n 300000 -c 50 BASE/
row "ab, 50 conns, HTTP/1.0 close, req/s" ab_rps -n 50000 -c 50 BASE/
row "hey, 20 conns, 257 KiB image, req/s" hey_rps -n 4000 -c 20 BASE/img/mandelbrot.png
