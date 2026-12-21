package main

import (
	"bytes"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSite(t *testing.T) string {
	dir := t.TempDir()
	r := rand.New(rand.NewSource(1))
	big := make([]byte, 300001)
	r.Read(big)
	files := map[string][]byte{
		"index.html":         []byte("<h1>hi</h1>\n"),
		"a b.txt":            []byte("space\n"),
		"docs/index.html":    []byte("docs\n"),
		"img/big.bin":        big,
		"empty.txt":          {},
		".hidden/secret.txt": []byte("no"),
	}
	for name, data := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRoutes(t *testing.T) {
	s, err := BuildSite(writeSite(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range s.Entries {
		got[e.Key] = true
	}
	for _, k := range []string{"/", "/index.html", "/a%20b.txt", "/docs/", "/docs", "/docs/index.html", "/img/big.bin", "/empty.txt"} {
		if !got[k] {
			t.Errorf("missing route %s", k)
		}
	}
	if got["/.hidden/secret.txt"] {
		t.Error("hidden file was published")
	}
}

func TestStreamsAndChecksums(t *testing.T) {
	s, err := BuildSite(writeSite(t))
	if err != nil {
		t.Fatal(err)
	}
	prefix := s.Prefix()
	pages := s.Pages()
	for _, e := range s.Entries {
		for i, resp := range e.File.R {
			if resp.Off%unit != 0 {
				t.Fatalf("%s stream not aligned", e.Key)
			}
			stream := s.Blob[resp.Off : resp.Off+uint64(resp.Len)]
			head := string(stream[:resp.Hdr])
			if !strings.HasPrefix(head, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(head, "\r\n\r\n") {
				t.Fatalf("bad header %q", head)
			}
			if i == 1 && !strings.Contains(head, "Connection: keep-alive") {
				t.Fatal("keep-alive variant missing header")
			}
			if i == 0 && !strings.Contains(head, "Connection: close") {
				t.Fatal("close variant missing header")
			}
			if uint64(resp.HSum) != csum16(stream[:resp.Hdr]) {
				t.Fatal("head checksum mismatch")
			}
			for _, seg := range []uint32{528, 1184, 1456, 2048} {
				for off := uint32(0); off < resp.Len; off += seg {
					n := seg
					if off+n > resp.Len {
						n = resp.Len - off
					}
					g := resp.Off + uint64(off)
					a := g / unit
					b := (g + uint64(n) + unit - 1) / unit
					fromPrefix := (uint64(prefix[b]) + csmod - uint64(prefix[a])) % csmod
					if fromPrefix != csum16(s.Blob[g:g+uint64(n)]) {
						t.Fatalf("%s seg %d off %d checksum mismatch", e.Key, seg, off)
					}
					page := pages[g/stride]
					in := g % stride
					if !bytes.Equal(page[in:in+uint64(n)], s.Blob[g:g+uint64(n)]) {
						t.Fatalf("%s page copy mismatch at %d", e.Key, g)
					}
				}
			}
		}
	}
}

func TestSpecial(t *testing.T) {
	s, err := BuildSite(writeSite(t))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"HTTP/1.1 404 Not Found", "HTTP/1.1 405 Method Not Allowed", "HTTP/1.1 400 Bad Request"}
	for i, f := range s.Special {
		h := string(s.Blob[f.R[0].Off : f.R[0].Off+uint64(f.R[0].Hdr)])
		if !strings.HasPrefix(h, want[i]) {
			t.Errorf("special %d: %q", i, h)
		}
	}
}
