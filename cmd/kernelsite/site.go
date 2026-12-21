package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	stride   = 65536
	overlap  = 2048
	unit     = 16
	pathMax  = 128
	csmod    = 65535
	maxHdr   = 512
	pageSize = stride + overlap
)

type Resp struct {
	Off    uint64
	Len    uint32
	Hdr    uint32
	HSum   uint32
	Status uint32
}

type File struct {
	R [2]Resp
}

type Entry struct {
	Key  string
	File File
	Src  string
	Size int
	Type string
}

type Site struct {
	Blob    []byte
	Entries []Entry
	Special [3]File
}

var mimeTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".htm":   "text/html; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".json":  "application/json",
	".txt":   "text/plain; charset=utf-8",
	".md":    "text/markdown; charset=utf-8",
	".xml":   "application/xml",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".gif":   "image/gif",
	".webp":  "image/webp",
	".avif":  "image/avif",
	".ico":   "image/x-icon",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".ttf":   "font/ttf",
	".wasm":  "application/wasm",
	".pdf":   "application/pdf",
	".mp4":   "video/mp4",
	".webm":  "video/webm",
	".mp3":   "audio/mpeg",
	".wav":   "audio/wav",
	".zip":   "application/zip",
	".gz":    "application/gzip",
}

func contentType(name string) string {
	if t, ok := mimeTypes[strings.ToLower(filepath.Ext(name))]; ok {
		return t
	}
	return "application/octet-stream"
}

func csum16(b []byte) uint64 {
	var s uint64
	n := len(b)
	for i := 0; i+1 < n; i += 2 {
		s += uint64(binary.LittleEndian.Uint16(b[i:]))
	}
	if n%2 == 1 {
		s += uint64(b[n-1])
	}
	return s % csmod
}

func (s *Site) addStream(b []byte) uint64 {
	for len(s.Blob)%unit != 0 {
		s.Blob = append(s.Blob, 0)
	}
	off := uint64(len(s.Blob))
	s.Blob = append(s.Blob, b...)
	for len(s.Blob)%unit != 0 {
		s.Blob = append(s.Blob, 0)
	}
	return off
}

func header(status int, reason, ctype string, length int, etag string, keep bool, extra string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, reason)
	b.WriteString("Server: kernelsite\r\n")
	fmt.Fprintf(&b, "Content-Type: %s\r\n", ctype)
	fmt.Fprintf(&b, "Content-Length: %d\r\n", length)
	if etag != "" {
		fmt.Fprintf(&b, "ETag: \"%s\"\r\n", etag)
	}
	b.WriteString(extra)
	if keep {
		b.WriteString("Connection: keep-alive\r\n")
	} else {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

func (s *Site) response(status int, reason, ctype string, body []byte, etag, extra string) (File, error) {
	var f File
	for i, keep := range []bool{false, true} {
		h := header(status, reason, ctype, len(body), etag, keep, extra)
		if len(h) > maxHdr {
			return f, fmt.Errorf("response header too long (%d bytes)", len(h))
		}
		full := append(append([]byte{}, h...), body...)
		off := s.addStream(full)
		f.R[i] = Resp{Off: off, Len: uint32(len(full)), Hdr: uint32(len(h)), HSum: uint32(csum16(h)), Status: uint32(status)}
	}
	return f, nil
}

func escapePath(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "/" + strings.Join(parts, "/")
}

func BuildSite(dir string) (*Site, error) {
	st, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	var rels []string
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if p != dir && strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			rels = append(rels, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(rels)
	s := &Site{}
	notFound := []byte("<!doctype html>\n<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><p>served by kernelsite</p></body></html>\n")
	keys := map[string]bool{}
	for _, rel := range rels {
		data, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil {
			return nil, err
		}
		if rel == "404.html" {
			notFound = data
		}
		sum := sha256.Sum256(data)
		ct := contentType(rel)
		f, err := s.response(200, "OK", ct, data, fmt.Sprintf("%x", sum[:8]), "")
		if err != nil {
			return nil, err
		}
		ks := []string{escapePath(rel)}
		if path.Base(rel) == "index.html" {
			d := path.Dir(rel)
			if d == "." {
				ks = append(ks, "/")
			} else {
				ks = append(ks, escapePath(d)+"/", escapePath(d))
			}
		}
		for _, k := range ks {
			if len(k) >= pathMax {
				return nil, fmt.Errorf("path too long for kernel key (max %d bytes): %s", pathMax-1, k)
			}
			if keys[k] {
				continue
			}
			keys[k] = true
			s.Entries = append(s.Entries, Entry{Key: k, File: f, Src: rel, Size: len(data), Type: ct})
		}
	}
	nf, err := s.response(404, "Not Found", "text/html; charset=utf-8", notFound, "", "")
	if err != nil {
		return nil, err
	}
	bad, err := s.response(405, "Method Not Allowed", "text/plain; charset=utf-8", []byte("405 Method Not Allowed\n"), "", "Allow: GET, HEAD\r\n")
	if err != nil {
		return nil, err
	}
	malformed, err := s.response(400, "Bad Request", "text/plain; charset=utf-8", []byte("400 Bad Request\n"), "", "")
	if err != nil {
		return nil, err
	}
	s.Special = [3]File{nf, bad, malformed}
	return s, nil
}

func (s *Site) Pages() [][]byte {
	n := (len(s.Blob) + stride - 1) / stride
	if n == 0 {
		n = 1
	}
	pages := make([][]byte, n)
	for i := range pages {
		p := make([]byte, pageSize)
		start := i * stride
		if start < len(s.Blob) {
			end := start + pageSize
			if end > len(s.Blob) {
				end = len(s.Blob)
			}
			copy(p, s.Blob[start:end])
		}
		pages[i] = p
	}
	return pages
}

func (s *Site) Prefix() []uint32 {
	units := (len(s.Blob) + unit - 1) / unit
	p := make([]uint32, units+2)
	var acc uint64
	for i := 0; i < units; i++ {
		start := i * unit
		end := start + unit
		if end > len(s.Blob) {
			end = len(s.Blob)
		}
		acc = (acc + csum16(s.Blob[start:end])) % csmod
		p[i+1] = uint32(acc)
	}
	p[units+1] = uint32(acc)
	return p
}

func pathKey(k string) [pathMax]byte {
	var b [pathMax]byte
	copy(b[:], k)
	return b
}
