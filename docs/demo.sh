#!/bin/bash
cd "$(dirname "$0")/.."
ROOT=$PWD
BIN=/tmp/ks-demo-bin
mkdir -p $BIN /tmp/ks-demo-nginx
ln -sf "$ROOT/kernelsite" $BIN/kernelsite
for p in /usr/lib/linux-tools-*/bpftool; do ln -sf "$p" $BIN/bpftool; done
export PATH=$BIN:$PATH
sed -e "s#SITE_ROOT#$ROOT/site#" -e "s#/tmp/ks-nginx#/tmp/ks-demo-nginx#g" tests/nginx.conf > /tmp/ks-demo-nginx/nginx.conf
./tests/netns.sh down
./tests/netns.sh up
clear

type_cmd() {
	printf '\033[1;32m#\033[0m '
	local s="$1"
	for ((i = 0; i < ${#s}; i++)); do
		printf '%s' "${s:i:1}"
		sleep 0.025
	done
	printf '\n'
	eval "$1"
	sleep "${2:-1.2}"
}

say() {
	printf '\033[1;36m%s\033[0m\n' "$1"
	sleep 0.8
}

say "a 258 KiB website, served by the kernel with no process running"
type_cmd "find site -type f | xargs ls -l | awk '{print \$5, \$9}'"
type_cmd "kernelsite deploy ./site --dev ks-s0 --netns ks-srv" 1.8
type_cmd "pkill -x kernelsite; ps -e -o comm | grep -c kernelsite"
type_cmd "ip netns exec ks-srv ss -ltnp"
type_cmd "bpftool prog show name ks_ingress | head -2" 2.5
clear
say "the client lives in another network namespace"
type_cmd "ip netns exec ks-cli curl -si http://10.77.0.1/ | head -14" 2
type_cmd "ip netns exec ks-cli curl -s -o /tmp/m.png http://10.77.0.1/img/mandelbrot.png; sha256sum /tmp/m.png site/img/mandelbrot.png" 1.5
type_cmd "chafa --size 80x16 --symbols block /tmp/m.png" 3
type_cmd "ip netns exec ks-cli curl -s -o /dev/null -w '%{http_code}\n' http://10.77.0.1/missing"
sleep 1
clear
say "load test: ab, 50 keep-alive clients, 300k requests"
type_cmd "ip netns exec ks-cli ab -k -q -n 300000 -c 50 http://10.77.0.1/ | grep -E 'Failed|Requests per'" 1.5
say "same files from nginx in the same namespace, for comparison"
type_cmd "ip netns exec ks-srv nginx -c /tmp/ks-demo-nginx/nginx.conf"
type_cmd "ip netns exec ks-cli ab -k -q -n 300000 -c 50 http://10.77.0.1:8080/ | grep -E 'Failed|Requests per'" 1.5
type_cmd "kernelsite status --dev ks-s0 --netns ks-srv | tail -17" 3
type_cmd "kernelsite undeploy --dev ks-s0 --netns ks-srv" 2

kill "$(cat /tmp/ks-demo-nginx/nginx.pid)" 2>/dev/null
./tests/netns.sh down
rm -rf $BIN /tmp/ks-demo-nginx /tmp/m.png
