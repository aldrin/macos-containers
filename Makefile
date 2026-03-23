KSOURCE ?= https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.19.9.tar.xz
KIMAGE  ?= kernel-build:0.1
CPUS    ?= 8
MEMORY  ?= 16g

CURDIR := $(shell pwd)

source.tar.xz:
	curl -SsL -o source.tar.xz $(KSOURCE)

image:
	container build . -f Containerfile -t $(KIMAGE)

build: source.tar.xz image
	container run \
		--cpus $(CPUS) \
		--rm \
		--memory $(MEMORY) \
		-v $(CURDIR):/kernel \
		--cwd /kernel \
		$(KIMAGE) \
		./build.sh
	@ls -lh vmlinux

install: vmlinux
	container system kernel set --binary vmlinux --force

test: install image
	container run --rm -v $(CURDIR):/kernel --cwd /kernel $(KIMAGE) \
		sh -c 'gcc -static -o test-bin test.c && ./test-bin'

reset:
	container system kernel set --recommended

clean:
	rm -f source.tar.xz vmlinux

.PHONY: image build install test reset clean
