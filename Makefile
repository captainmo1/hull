GO     ?= go
ROOTFS ?= $(CURDIR)/rootfs
# Use sudo only when we aren't root already.
SUDO   ?= $(shell [ "$$(id -u)" = 0 ] || echo sudo)

.PHONY: build test lint rootfs rootfs-alpine integration clean

build:
	$(GO) build -o bin/hull ./cmd/hull

test:
	$(GO) test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || { echo "these files need gofmt:"; gofmt -l .; exit 1; }
	$(GO) vet ./...

# A tiny rootfs from the host's static busybox. Works offline.
rootfs:
	scripts/busybox-rootfs.sh $(ROOTFS)

# The official Alpine Linux minirootfs (downloads about 4 MB).
rootfs-alpine:
	scripts/alpine-rootfs.sh $(ROOTFS)

# Integration tests start real containers, so they need root. We compile
# everything as the normal user and run only the finished binaries with
# sudo, so the Go toolchain and its caches never run as root.
integration: build
	$(GO) test -c -tags integration -o bin/integration.test ./internal/container
	cd internal/container && $(SUDO) HULL_BINARY=$(CURDIR)/bin/hull HULL_TEST_ROOTFS=$(ROOTFS) \
		$(CURDIR)/bin/integration.test -test.v -test.run '^(TestContainer|TestCgroups)$$'

clean:
	rm -rf bin rootfs
