BINARY  := bpftop
MODULE  := github.com/bpftop/bpftop
HEADERS := $(CURDIR)/headers

.PHONY: all generate build clean

all: generate build

generate: headers/vmlinux.h
	cd modules/exec && go generate ./...

headers/vmlinux.h:
	@echo "Generating vmlinux.h from running kernel BTF..."
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

build:
	go build -o $(BINARY) .

clean:
	rm -f $(BINARY) modules/exec/exec_bpf*.go modules/exec/exec_bpf*.o

run: build
	sudo ./$(BINARY)
