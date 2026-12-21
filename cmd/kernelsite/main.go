package main

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:embed kernelsite.bpf.o
var bpfObj []byte

const pinRoot = "/sys/fs/bpf/kernelsite"

var statNames = []string{
	"syn", "connections", "requests", "status_200", "status_404", "status_4xx_other",
	"head", "segments", "payload_bytes", "retransmits", "rst_sent", "closed",
	"idle_gc", "bad_cookie", "xdp_synack", "xdp_drop",
}

var pinnedMaps = []string{"ks_files", "ks_special", "ks_conns", "ks_stats", "ks_blob", "ks_csum"}

type opts struct {
	dev      string
	netns    string
	ip       string
	port     int
	maxConns int
	idle     time.Duration
	xdp      bool
	args     []string
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  kernelsite deploy <site-dir> --dev IFACE [--netns NAME] [--ip ADDR] [--port 80] [--max-conns 65536] [--idle 60s] [--xdp]
  kernelsite undeploy --dev IFACE [--netns NAME]
  kernelsite status --dev IFACE [--netns NAME]
  kernelsite list`)
	os.Exit(2)
}

func parseOpts(argv []string) opts {
	o := opts{port: 80, maxConns: 65536, idle: 60 * time.Second}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		val := func() string {
			if i+1 >= len(argv) {
				fmt.Fprintf(os.Stderr, "missing value for %s\n", a)
				os.Exit(2)
			}
			i++
			return argv[i]
		}
		var err error
		switch a {
		case "--dev", "-d":
			o.dev = val()
		case "--netns", "-n":
			o.netns = val()
		case "--ip":
			o.ip = val()
		case "--port", "-p":
			o.port, err = strconv.Atoi(val())
		case "--max-conns":
			o.maxConns, err = strconv.Atoi(val())
		case "--idle":
			o.idle, err = time.ParseDuration(val())
		case "--xdp":
			o.xdp = true
		case "-h", "--help":
			usage()
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(os.Stderr, "unknown flag %s\n", a)
				os.Exit(2)
			}
			o.args = append(o.args, a)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "bad value for %s: %v\n", a, err)
			os.Exit(2)
		}
	}
	return o
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	o := parseOpts(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "deploy":
		err = deploy(o)
	case "undeploy":
		err = undeploy(o)
	case "status":
		err = status(o)
	case "list":
		err = list()
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelsite:", err)
		os.Exit(1)
	}
}

func pinDir(o opts) string {
	ns := o.netns
	if ns == "" {
		ns = "host"
	}
	return filepath.Join(pinRoot, ns+"_"+o.dev)
}

func enterNetns(name string) error {
	if name == "" {
		return nil
	}
	runtime.LockOSThread()
	f, err := os.Open(filepath.Join("/run/netns", name))
	if err != nil {
		return fmt.Errorf("netns %s: %w", name, err)
	}
	defer f.Close()
	if err := unix.Setns(int(f.Fd()), unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("setns %s: %w", name, err)
	}
	return nil
}

func ensureBpffs() error {
	if name := namedNetns(); name != "" {
		return fmt.Errorf("running inside netns %s (ip netns exec), where pins would vanish on exit; run kernelsite on the host and pass --netns %s instead", name, name)
	}
	var st unix.Statfs_t
	if err := unix.Statfs("/sys/fs/bpf", &st); err == nil && st.Type == unix.BPF_FS_MAGIC {
		return os.MkdirAll(pinRoot, 0o700)
	}
	if err := os.MkdirAll("/sys/fs/bpf", 0o755); err != nil {
		return err
	}
	if err := unix.Mount("bpf", "/sys/fs/bpf", "bpf", 0, ""); err != nil {
		return fmt.Errorf("mount bpffs: %w", err)
	}
	return os.MkdirAll(pinRoot, 0o700)
}

func namedNetns() string {
	var self unix.Stat_t
	if unix.Stat("/proc/self/ns/net", &self) != nil {
		return ""
	}
	ents, err := os.ReadDir("/run/netns")
	if err != nil {
		return ""
	}
	for _, e := range ents {
		var st unix.Stat_t
		if unix.Stat(filepath.Join("/run/netns", e.Name()), &st) == nil && st.Ino == self.Ino && st.Dev == self.Dev {
			return e.Name()
		}
	}
	return ""
}

func removePins(dir string) error {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.Name() == "link" || e.Name() == "xdp_link" {
			if l, err := link.LoadPinnedLink(filepath.Join(dir, e.Name()), nil); err == nil {
				l.Unpin()
				l.Close()
				continue
			}
		}
		os.Remove(filepath.Join(dir, e.Name()))
	}
	return os.Remove(dir)
}

func deploy(o opts) error {
	if len(o.args) != 1 || o.dev == "" {
		usage()
	}
	if o.port < 1 || o.port > 65535 {
		return fmt.Errorf("bad port %d", o.port)
	}
	if o.maxConns < 1 {
		return fmt.Errorf("bad --max-conns")
	}
	start := time.Now()
	site, err := BuildSite(o.args[0])
	if err != nil {
		return err
	}
	if err := ensureBpffs(); err != nil {
		return err
	}
	if err := enterNetns(o.netns); err != nil {
		return err
	}
	iface, err := net.InterfaceByName(o.dev)
	if err != nil {
		return fmt.Errorf("interface %s: %w", o.dev, err)
	}
	var ip uint32
	if o.ip != "" {
		a := net.ParseIP(o.ip).To4()
		if a == nil {
			return fmt.Errorf("bad --ip %s", o.ip)
		}
		ip = binary.LittleEndian.Uint32(a)
	}
	mss := iface.MTU - 40
	if mss > 2048 {
		mss = 2048
	}
	if mss < 536 {
		return fmt.Errorf("mtu %d too small", iface.MTU)
	}
	var key [16]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObj))
	if err != nil {
		return err
	}
	pages := site.Pages()
	prefix := site.Prefix()
	spec.Maps["ks_blob"].MaxEntries = uint32(len(pages))
	spec.Maps["ks_csum"].MaxEntries = uint32(len(prefix))
	nf := len(site.Entries)
	if nf < 1 {
		nf = 1
	}
	spec.Maps["ks_files"].MaxEntries = uint32(nf)
	spec.Maps["ks_conns"].MaxEntries = uint32(o.maxConns)
	set := func(name string, v any) error {
		vs, ok := spec.Variables[name]
		if !ok {
			return fmt.Errorf("missing variable %s", name)
		}
		return vs.Set(v)
	}
	for _, kv := range []struct {
		n string
		v any
	}{
		{"cfg_ip", ip},
		{"cfg_port", uint16(o.port)},
		{"cfg_mss", uint16(mss)},
		{"cfg_k0", binary.LittleEndian.Uint64(key[:8])},
		{"cfg_k1", binary.LittleEndian.Uint64(key[8:])},
		{"cfg_idle_ns", uint64(o.idle.Nanoseconds())},
	} {
		if err := set(kv.n, kv.v); err != nil {
			return err
		}
	}
	if !o.xdp {
		delete(spec.Programs, "ks_xdp")
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			log := ve.Log
			if len(log) > 6 {
				log = log[len(log)-6:]
			}
			for i, l := range log {
				if len(l) > 160 {
					log[i] = l[:160] + "..."
				}
			}
			return fmt.Errorf("verifier rejected the program: %s\n%s", ve.Cause, strings.Join(log, "\n"))
		}
		return err
	}
	defer coll.Close()

	for i, p := range pages {
		if err := coll.Maps["ks_blob"].Put(uint32(i), p); err != nil {
			return fmt.Errorf("blob page %d: %w", i, err)
		}
	}
	idx := make([]uint32, len(prefix))
	for i := range idx {
		idx[i] = uint32(i)
	}
	if _, err := coll.Maps["ks_csum"].BatchUpdate(idx, prefix, nil); err != nil {
		for i, v := range prefix {
			if err := coll.Maps["ks_csum"].Put(uint32(i), v); err != nil {
				return err
			}
		}
	}
	for _, e := range site.Entries {
		if err := coll.Maps["ks_files"].Put(pathKey(e.Key), e.File); err != nil {
			return fmt.Errorf("file %s: %w", e.Key, err)
		}
	}
	for i, f := range site.Special {
		if err := coll.Maps["ks_special"].Put(uint32(i), f); err != nil {
			return err
		}
	}

	dir := pinDir(o)
	if err := removePins(dir); err != nil {
		return fmt.Errorf("remove old deployment: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tl, err := link.AttachTCX(link.TCXOptions{Interface: iface.Index, Program: coll.Programs["ks_ingress"], Attach: ebpf.AttachTCXIngress})
	if err != nil {
		os.Remove(dir)
		return fmt.Errorf("attach tcx ingress on %s: %w", o.dev, err)
	}
	if err := tl.Pin(filepath.Join(dir, "link")); err != nil {
		tl.Close()
		return err
	}
	tl.Close()
	if o.xdp {
		xl, err := link.AttachXDP(link.XDPOptions{Program: coll.Programs["ks_xdp"], Interface: iface.Index})
		if err != nil {
			removePins(dir)
			return fmt.Errorf("attach xdp on %s: %w", o.dev, err)
		}
		if err := xl.Pin(filepath.Join(dir, "xdp_link")); err != nil {
			xl.Close()
			return err
		}
		xl.Close()
	}
	for _, m := range pinnedMaps {
		if err := coll.Maps[m].Pin(filepath.Join(dir, m)); err != nil {
			return err
		}
	}
	files := map[string]bool{}
	var total int
	for _, e := range site.Entries {
		if !files[e.Src] {
			files[e.Src] = true
			total += e.Size
		}
	}
	mode := "tcx ingress"
	if o.xdp {
		mode = "xdp + tcx ingress"
	}
	listen := "*"
	if o.ip != "" {
		listen = o.ip
	}
	fmt.Printf("deployed %d files (%s) as %d routes on %s, %s:%d via %s\n", len(files), human(total), len(site.Entries), o.dev, listen, o.port, mode)
	fmt.Printf("kernel memory: %s content pages, %d checksum units, conn table %d slots\n", human(len(pages)*pageSize), len(prefix), o.maxConns)
	fmt.Printf("pinned at %s, loader exiting after %s\n", dir, time.Since(start).Round(time.Millisecond))
	return nil
}

func undeploy(o opts) error {
	if o.dev == "" {
		usage()
	}
	dir := pinDir(o)
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("nothing deployed on %s", o.dev)
	}
	if err := removePins(dir); err != nil {
		return err
	}
	fmt.Printf("undeployed %s\n", o.dev)
	return nil
}

func human(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func status(o opts) error {
	if o.dev == "" {
		usage()
	}
	dir := pinDir(o)
	stats, err := ebpf.LoadPinnedMap(filepath.Join(dir, "ks_stats"), nil)
	if err != nil {
		return fmt.Errorf("nothing deployed on %s", o.dev)
	}
	defer stats.Close()
	files, err := ebpf.LoadPinnedMap(filepath.Join(dir, "ks_files"), nil)
	if err != nil {
		return err
	}
	defer files.Close()
	conns, err := ebpf.LoadPinnedMap(filepath.Join(dir, "ks_conns"), nil)
	if err != nil {
		return err
	}
	defer conns.Close()
	l, err := link.LoadPinnedLink(filepath.Join(dir, "link"), nil)
	if err == nil {
		if info, err := l.Info(); err == nil {
			fmt.Printf("link %d  program %d  attached to %s\n", info.ID, info.Program, o.dev)
		}
		l.Close()
	}
	type row struct {
		k    string
		size uint32
	}
	var rows []row
	var k [pathMax]byte
	var f File
	it := files.Iterate()
	for it.Next(&k, &f) {
		name := string(bytes.TrimRight(k[:], "\x00"))
		rows = append(rows, row{name, f.R[1].Len - f.R[1].Hdr})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].k < rows[j].k })
	fmt.Printf("routes (%d):\n", len(rows))
	for _, r := range rows {
		fmt.Printf("  %-32s %10d bytes\n", r.k, r.size)
	}
	var ck [12]byte
	var cv []byte
	n := 0
	ci := conns.Iterate()
	for ci.Next(&ck, &cv) {
		n++
	}
	fmt.Printf("open connections: %d\n", n)
	fmt.Println("counters:")
	for i, name := range statNames {
		var per []uint64
		if err := stats.Lookup(uint32(i), &per); err != nil {
			return err
		}
		var sum uint64
		for _, v := range per {
			sum += v
		}
		fmt.Printf("  %-18s %d\n", name, sum)
	}
	return nil
}

func list() error {
	ents, err := os.ReadDir(pinRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range ents {
		fmt.Println(filepath.Join(pinRoot, e.Name()))
	}
	return nil
}
