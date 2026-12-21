import glob
import hashlib
import os
import random
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "kernelsite")
SRV = "ks-tsrv"
CLI = "ks-tcli"
SDEV = "ks-ts0"
CDEV = "ks-tc0"
SIP = "10.77.1.1"
CIP = "10.77.1.2"
OUT = os.path.join(ROOT, "tests", "out")
HEY = os.environ.get("KS_HEY") or shutil.which("hey") or os.path.expanduser("~/go/bin/hey")


def bpftool():
    for p in sorted(glob.glob("/usr/lib/linux-tools-*/bpftool"), reverse=True) + ["/usr/sbin/bpftool", "/usr/local/sbin/bpftool"]:
        if os.path.exists(p) and subprocess.run([p, "version"], capture_output=True).returncode == 0:
            return p
    return "bpftool"


def run(*args, check=True, timeout=120, input=None):
    p = subprocess.run(list(args), capture_output=True, timeout=timeout, input=input)
    if check and p.returncode != 0:
        raise AssertionError("%s failed (%d): %s %s" % (" ".join(args), p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")))
    return p


def cli(*args, **kw):
    return run("ip", "netns", "exec", CLI, *args, **kw)


def srv(*args, **kw):
    return run("ip", "netns", "exec", SRV, *args, **kw)


def ks(*args, **kw):
    return run(BIN, *args, **kw)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def netns_up():
    netns_down()
    env = dict(os.environ, KS_SRV=SRV, KS_CLI=CLI, KS_SDEV=SDEV, KS_CDEV=CDEV, KS_SIP=SIP, KS_CIP=CIP)
    subprocess.run([os.path.join(ROOT, "tests", "netns.sh"), "up"], check=True, env=env)
    cli("ethtool", "-K", CDEV, "tx", "off")


def netns_down():
    for ns in (SRV, CLI):
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)


def make_site(dir):
    shutil.copytree(os.path.join(ROOT, "site"), dir, dirs_exist_ok=True)
    r = random.Random(42)
    with open(os.path.join(dir, "big.bin"), "wb") as f:
        f.write(bytes(r.getrandbits(8) for _ in range(1_300_001)))
    with open(os.path.join(dir, "empty.txt"), "wb") as f:
        pass
    with open(os.path.join(dir, "notes with space.txt"), "w") as f:
        f.write("spaces are percent encoded\n")
    os.makedirs(os.path.join(dir, "docs"), exist_ok=True)
    with open(os.path.join(dir, "docs", "index.html"), "w") as f:
        f.write("<p>docs index</p>\n")
    with open(os.path.join(dir, "odd.txt"), "w") as f:
        f.write("x" * 1457)


def files_in(dir):
    out = {}
    for base, _, names in os.walk(dir):
        for n in names:
            p = os.path.join(base, n)
            rel = os.path.relpath(p, dir)
            with open(p, "rb") as f:
                out[rel] = f.read()
    return out


def curl_get(path, *extra, timeout=30):
    p = cli("curl", "-s", "-g", "-m", str(timeout), "-o", "-", *extra, "http://%s%s" % (SIP, path), timeout=timeout + 10)
    return p.stdout


def raw(req_parts, delay=0.0, timeout=5, read_all=True):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout)
    s.connect((SIP, 80))
    for part in req_parts:
        s.sendall(part)
        if delay:
            time.sleep(delay)
    data = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
            if not read_all:
                break
    except socket.timeout:
        pass
    s.close()
    return data


def in_cli(fn, *args):
    import ctypes
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    me = os.open("/proc/self/ns/net", os.O_RDONLY)
    target = os.open("/run/netns/" + CLI, os.O_RDONLY)
    try:
        if libc.setns(target, 0x40000000) != 0:
            raise OSError(ctypes.get_errno(), "setns")
        return fn(*args)
    finally:
        libc.setns(me, 0x40000000)
        os.close(me)
        os.close(target)


def stats():
    out = ks("status", "--dev", SDEV, "--netns", SRV).stdout.decode()
    d = {}
    for m in re.finditer(r"^\s+(\w+)\s+(\d+)$", out, re.M):
        d[m.group(1)] = int(m.group(2))
    m = re.search(r"open connections: (\d+)", out)
    d["open"] = int(m.group(1))
    return d


class KernelSite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(OUT, exist_ok=True)
        cls.tmp = tempfile.mkdtemp(prefix="ks-test-")
        cls.site = os.path.join(cls.tmp, "site")
        make_site(cls.site)
        cls.files = files_in(cls.site)
        netns_up()
        cls.deploy()

    @classmethod
    def deploy(cls, *extra):
        ks("deploy", cls.site, "--dev", SDEV, "--netns", SRV, *extra)

    @classmethod
    def tearDownClass(cls):
        subprocess.run([BIN, "undeploy", "--dev", SDEV, "--netns", SRV], capture_output=True)
        netns_down()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_00_no_process_no_listener(self):
        self.assertEqual(run("pgrep", "-x", "kernelsite", check=False).returncode, 1)
        listeners = srv("ss", "-Hltn").stdout.decode().strip()
        self.assertEqual(listeners, "")
        st = ks("status", "--dev", SDEV, "--netns", SRV).stdout.decode()
        self.assertRegex(st, r"link \d+  program \d+  attached to " + SDEV)
        bt = bpftool()
        if subprocess.run([bt, "version"], capture_output=True).returncode == 0:
            self.assertIn("ks_ingress", run(bt, "prog", "show").stdout.decode())

    def test_01_every_file_sha256(self):
        for rel, data in sorted(self.files.items()):
            path = "/" + "/".join(p.replace(" ", "%20") for p in rel.split(os.sep))
            got = curl_get(path)
            self.assertEqual(sha(got), sha(data), rel)

    def test_02_index_routes(self):
        index = self.files["index.html"]
        self.assertEqual(curl_get("/"), index)
        self.assertEqual(curl_get("/docs/"), self.files[os.path.join("docs", "index.html")])
        self.assertEqual(curl_get("/index.html?v=3#top"), index)

    def test_03_large_file_wget(self):
        out = os.path.join(OUT, "wget-big.bin")
        cli("wget", "-q", "-O", out, "http://%s/big.bin" % SIP, timeout=60)
        with open(out, "rb") as f:
            self.assertEqual(sha(f.read()), sha(self.files["big.bin"]))
        os.remove(out)

    def test_04_head(self):
        h = cli("curl", "-s", "-I", "http://%s/img/mandelbrot.png" % SIP).stdout.decode()
        self.assertIn("HTTP/1.1 200 OK", h)
        self.assertIn("Content-Length: %d" % len(self.files[os.path.join("img", "mandelbrot.png")]), h)
        self.assertIn("Content-Type: image/png", h)
        body = in_cli(raw, [b"HEAD /style.css HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"])
        self.assertTrue(body.endswith(b"\r\n\r\n"), body)

    def test_05_not_found(self):
        p = cli("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://%s/nope.html" % SIP)
        self.assertEqual(p.stdout, b"404")
        body = curl_get("/nope.html")
        self.assertIn(b"404", body)

    def test_06_method_not_allowed_and_bad_request(self):
        r = in_cli(raw, [b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"])
        self.assertTrue(r.startswith(b"HTTP/1.1 405 Method Not Allowed\r\n"), r[:60])
        self.assertIn(b"Allow: GET, HEAD", r)
        r = in_cli(raw, [b"GARBAGE\r\n\r\n"])
        self.assertTrue(r.startswith(b"HTTP/1.1 400 Bad Request\r\n"), r[:60])
        r = in_cli(raw, [b"GET / HTTP/9.9\r\n\r\n"])
        self.assertTrue(r.startswith(b"HTTP/1.1 400"), r[:60])

    def test_07_http10_closes_and_11_keeps_alive(self):
        r = in_cli(raw, [b"GET /style.css HTTP/1.0\r\n\r\n"], 0, 5)
        self.assertIn(b"Connection: close", r)
        self.assertTrue(r.endswith(self.files["style.css"]))
        r = in_cli(raw, [b"GET /style.css HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n"], 0, 1, False)
        self.assertIn(b"Connection: keep-alive", r)

        def two():
            s = socket.create_connection((SIP, 80), timeout=5)
            out = []
            for path in ("/style.css", "/about.html"):
                s.sendall(("GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % path).encode())
                buf = b""
                while b"\r\n\r\n" not in buf:
                    buf += s.recv(65536)
                head, body = buf.split(b"\r\n\r\n", 1)
                n = int(re.search(rb"Content-Length: (\d+)", head).group(1))
                while len(body) < n:
                    body += s.recv(65536)
                out.append(body)
            s.close()
            return out
        a, b = in_cli(two)
        self.assertEqual(a, self.files["style.css"])
        self.assertEqual(b, self.files["about.html"])

    def test_08_split_request(self):
        r = in_cli(raw, [b"GET /ab", b"out.html HTTP/1.1\r\nHo", b"st: x\r\nConnection: cl", b"ose\r\n\r\n"], 0.05)
        self.assertTrue(r.startswith(b"HTTP/1.1 200 OK"), r[:40])
        self.assertTrue(r.endswith(self.files["about.html"]))

    def test_09_python_requests_session(self):
        code = (
            "import requests,hashlib,sys\n"
            "s=requests.Session()\n"
            "for p in sys.argv[1:]:\n"
            "    r=s.get('http://%s'+p,timeout=10)\n"
            "    print(r.status_code,hashlib.sha256(r.content).hexdigest())\n" % SIP
        )
        paths = ["/", "/style.css", "/big.bin", "/img/mandelbrot.png", "/empty.txt", "/missing"]
        out = cli("python3", "-c", code, *paths, timeout=60).stdout.decode().split("\n")
        want = [self.files["index.html"], self.files["style.css"], self.files["big.bin"], self.files[os.path.join("img", "mandelbrot.png")], b""]
        for line, data in zip(out, want):
            self.assertEqual(line, "200 " + sha(data))
        self.assertTrue(out[5].startswith("404 "))

    def test_10_ab(self):
        for extra in ([], ["-k"]):
            out = cli("ab", *extra, "-n", "5000", "-c", "20", "http://%s/index.html" % SIP, timeout=120).stdout.decode()
            self.assertIn("Complete requests:      5000", out)
            self.assertIn("Failed requests:        0", out)
            self.assertNotIn("Non-2xx", out)

    def test_11_hey_concurrent(self):
        out = cli(HEY, "-n", "20000", "-c", "50", "http://%s/" % SIP, timeout=120).stdout.decode()
        self.assertIn("[200]\t20000 responses", out)
        out = cli(HEY, "-n", "400", "-c", "20", "-disable-keepalive", "http://%s/img/mandelbrot.png" % SIP, timeout=120).stdout.decode()
        self.assertIn("[200]\t400 responses", out)

    def test_12_parallel_big_downloads(self):
        procs = []
        for i in range(8):
            out = os.path.join(OUT, "par%d.bin" % i)
            procs.append((out, subprocess.Popen(["ip", "netns", "exec", CLI, "curl", "-s", "-m", "60", "-o", out, "http://%s/big.bin" % SIP])))
        for out, p in procs:
            self.assertEqual(p.wait(), 0)
            with open(out, "rb") as f:
                self.assertEqual(sha(f.read()), sha(self.files["big.bin"]))
            os.remove(out)

    def test_13_checksums_on_wire(self):
        pcap = os.path.join(OUT, "wire.pcap")
        cap = subprocess.Popen(["ip", "netns", "exec", CLI, "tcpdump", "-i", CDEV, "-nn", "-U", "-w", pcap, "tcp port 80"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        curl_get("/img/mandelbrot.png")
        curl_get("/odd.txt")
        curl_get("/missing")
        cli("curl", "-s", "-I", "http://%s/" % SIP)
        time.sleep(0.5)
        cap.terminate()
        cap.wait()
        text = run("tcpdump", "-nn", "-vv", "-r", pcap).stdout.decode()
        server = [l for l in text.split("\n") if "%s.80 >" % SIP in l]
        self.assertGreater(len(server), 150)
        self.assertNotIn("incorrect", text)
        self.assertGreaterEqual(text.count("cksum"), len(server))
        os.remove(pcap)

    def test_14_loss_recovery(self):
        obj = os.path.join(OUT, "lossy.o")
        run("clang", "-O2", "-target", "bpf", "-DLOSS=2", "-I/usr/include/%s-linux-gnu" % os.uname().machine, "-c", os.path.join(ROOT, "tests", "lossy.bpf.c"), "-o", obj)
        cli("tc", "qdisc", "add", "dev", CDEV, "clsact")
        try:
            cli("tc", "filter", "add", "dev", CDEV, "ingress", "bpf", "direct-action", "obj", obj, "sec", "tc")
            cli("tc", "filter", "add", "dev", CDEV, "egress", "bpf", "direct-action", "obj", obj, "sec", "tc")
            before = stats()["retransmits"]
            want = sha(self.files[os.path.join("img", "mandelbrot.png")])
            for i in range(12):
                self.assertEqual(sha(curl_get("/img/mandelbrot.png", timeout=60)), want)
            self.assertGreater(stats()["retransmits"], before)
        finally:
            cli("tc", "qdisc", "del", "dev", CDEV, "clsact", check=False)

    def test_15_status_counters(self):
        d = stats()
        self.assertGreater(d["requests"], 1000)
        self.assertGreater(d["status_404"], 0)
        self.assertGreater(d["head"], 0)
        self.assertGreater(d["segments"], d["requests"])
        self.assertLessEqual(d["bad_cookie"], 3)

    def test_16_forged_ack_gets_reset(self):
        def forge():
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            import struct
            sport = 40000 + random.randint(0, 999)
            payload = b"GET / HTTP/1.1\r\n\r\n"
            hdr = struct.pack("!HHIIBBHHH", sport, 80, 1000, 12345, 5 << 4, 0x18, 65535, 0, 0)
            src = socket.inet_aton(CIP)
            dst = socket.inet_aton(SIP)
            pseudo = src + dst + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
            data = pseudo + hdr + payload
            if len(data) % 2:
                data += b"\0"
            tot = sum(struct.unpack("!%dH" % (len(data) // 2), data))
            while tot >> 16:
                tot = (tot & 0xffff) + (tot >> 16)
            hdr = hdr[:16] + struct.pack("!H", ~tot & 0xffff) + hdr[18:]
            r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            r.settimeout(2)
            s.sendto(hdr + payload, (SIP, 0))
            end = time.time() + 2
            got = None
            while time.time() < end:
                try:
                    pkt = r.recv(2048)
                except socket.timeout:
                    break
                ihl = (pkt[0] & 15) * 4
                sp, dp = struct.unpack("!HH", pkt[ihl:ihl + 4])
                if sp == 80 and dp == sport:
                    got = pkt[ihl + 13]
                    break
            s.close()
            r.close()
            return got
        before = stats()
        flags = in_cli(forge)
        after = stats()
        self.assertIsNotNone(flags)
        self.assertTrue(flags & 0x04)
        self.assertEqual(after["bad_cookie"], before["bad_cookie"] + 1)
        self.assertEqual(after["connections"], before["connections"])

    def test_17_idle_gc(self):
        type(self).deploy("--idle", "2s")
        try:
            def hold():
                s = socket.create_connection((SIP, 80), timeout=5)
                s.sendall(b"GET / HTTP/1.1\r\n")
                time.sleep(0.3)
                n1 = stats()["open"]
                time.sleep(5)
                n2 = stats()["open"]
                s.close()
                return n1, n2
            n1, n2 = in_cli(hold)
            self.assertEqual(n1, 1)
            self.assertEqual(n2, 0)
            self.assertGreaterEqual(stats()["idle_gc"], 1)
        finally:
            type(self).deploy()

    def test_18_xdp_mode(self):
        cli("ethtool", "-K", CDEV, "gro", "on")
        obj = os.path.join(self.tmp, "xdp_pass.o")
        run("clang", "-O2", "-g", "-target", "bpf", "-c", os.path.join(ROOT, "tests", "xdp_pass.bpf.c"), "-o", obj)
        cli("ip", "link", "set", "dev", CDEV, "xdpdrv", "obj", obj, "sec", "xdp")
        type(self).deploy("--xdp")
        try:
            for rel in ("index.html", "big.bin", os.path.join("img", "mandelbrot.png")):
                path = "/" + rel.replace(os.sep, "/")
                self.assertEqual(sha(curl_get(path)), sha(self.files[rel]))
            out = cli(HEY, "-n", "5000", "-c", "20", "-disable-keepalive", "http://%s/" % SIP, timeout=120).stdout.decode()
            self.assertIn("[200]\t5000 responses", out)
            d = stats()
            self.assertGreaterEqual(d["xdp_synack"], 5000)
            self.assertEqual(d["syn"], 0)
        finally:
            type(self).deploy()
            cli("ip", "link", "set", "dev", CDEV, "xdpdrv", "off")
            cli("ethtool", "-K", CDEV, "gro", "off")

    def test_19_redeploy_new_content(self):
        new = os.path.join(self.tmp, "site2")
        os.makedirs(new)
        with open(os.path.join(new, "index.html"), "w") as f:
            f.write("<h1>version two</h1>\n")
        ks("deploy", new, "--dev", SDEV, "--netns", SRV)
        try:
            self.assertEqual(curl_get("/"), b"<h1>version two</h1>\n")
            p = cli("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://%s/style.css" % SIP)
            self.assertEqual(p.stdout, b"404")
        finally:
            type(self).deploy()
        self.assertEqual(curl_get("/style.css"), self.files["style.css"])

    def test_20_undeploy(self):
        ks("undeploy", "--dev", SDEV, "--netns", SRV)
        try:
            self.assertFalse(os.path.exists("/sys/fs/bpf/kernelsite/%s_%s" % (SRV, SDEV)))
            p = cli("curl", "-s", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}", "http://%s/" % SIP, check=False)
            self.assertEqual(p.returncode, 7)
            self.assertEqual(p.stdout, b"000")
        finally:
            type(self).deploy()
        self.assertEqual(curl_get("/"), self.files["index.html"])


if __name__ == "__main__":
    unittest.main()
