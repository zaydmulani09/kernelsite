CLANG ?= clang
BPF_CFLAGS = -O2 -g -target bpf -Wall -Wno-unused-function -I/usr/include/$(shell uname -m)-linux-gnu

all: kernelsite

cmd/kernelsite/kernelsite.bpf.o: bpf/kernelsite.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

kernelsite: cmd/kernelsite/kernelsite.bpf.o $(wildcard cmd/kernelsite/*.go)
	CGO_ENABLED=0 go build -trimpath -o $@ ./cmd/kernelsite

test: kernelsite
	go test ./cmd/...
	python3 -m unittest -v tests/test_kernelsite.py

clean:
	rm -f kernelsite cmd/kernelsite/kernelsite.bpf.o

.PHONY: all test clean
