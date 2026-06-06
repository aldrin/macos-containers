# Leave KSOURCE empty to fetch the latest upstream stable kernel, resolved
# from kernel.org when the tarball is downloaded. Set KSOURCE=<url> to pin a
# specific release instead.
KSOURCE ?=
KIMAGE  ?= kernel-build:0.1
CPUS    ?= 8
MEMORY  ?= 16g

# kernel.org release signing keys. Stable tarballs are signed by Greg
# Kroah-Hartman or Sasha Levin; mainline by Linus Torvalds. Full fingerprints
# are pinned so a hostile keyserver cannot substitute a different key — only a
# signature from one of these exact keys is accepted.
KERNEL_KEYS := \
	ABAF11C65A2970B130ABE3C479BE3E4300411886 \
	647F28654894E3BD457199BE38DBBDC86092693E \
	E27E5D8A3403A2EF66873BBCDEA66FF797772CDC
KEYSERVER   ?= hkps://keyserver.ubuntu.com

CURDIR := $(shell pwd)

# Resolve the version lazily, inside the recipe, so plain `make`/`make clean`
# never touch the network. `make clean build` deletes this file first, so the
# latest stable release is fetched fresh every time. The tarball is verified
# against the pinned kernel.org PGP keys before it is accepted; a bad or
# missing signature aborts the build and discards the download.
source.tar.xz:
	@set -e; \
	if [ -n "$(KSOURCE)" ]; then \
		url="$(KSOURCE)"; \
		echo "Fetching pinned kernel: $$url"; \
	else \
		ver=$$(curl -SsfL https://www.kernel.org/releases.json \
			| jq -r '.latest_stable.version'); \
		[ -n "$$ver" ] && [ "$$ver" != null ] || { echo "could not resolve latest stable kernel from kernel.org" >&2; exit 1; }; \
		url="https://cdn.kernel.org/pub/linux/kernel/v$${ver%%.*}.x/linux-$${ver}.tar.xz"; \
		echo "Latest stable kernel: $$ver"; \
		echo "Fetching $$url"; \
	fi; \
	curl -SsfL -o source.tar.xz "$$url"; \
	curl -SsfL -o source.tar.sign "$${url%.xz}.sign"; \
	echo "Verifying PGP signature against pinned kernel.org keys"; \
	GNUPGHOME=$$(mktemp -d); export GNUPGHOME; \
	trap 'rm -rf "$$GNUPGHOME" source.tar.sign' EXIT; \
	gpg --batch --quiet --keyserver $(KEYSERVER) --recv-keys $(KERNEL_KEYS); \
	if xz -dc source.tar.xz | gpg --batch --verify source.tar.sign - ; then \
		echo "Signature OK"; \
	else \
		echo "SIGNATURE VERIFICATION FAILED -- discarding download" >&2; \
		rm -f source.tar.xz; \
		exit 1; \
	fi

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

test: build install image
	container run --rm --cap-add CAP_BPF -v $(CURDIR):/kernel --cwd /kernel $(KIMAGE) \
		sh -c 'gcc -static -o test-bin test.c && ./test-bin'

reset:
	container system kernel set --recommended

clean:
	rm -f source.tar.xz source.tar.sign vmlinux

.PHONY: image build install test reset clean
