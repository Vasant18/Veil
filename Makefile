# VEIL: build, test and package.
#
#   make build     the data plane (target/release/veil) and bin/veilcp, bin/veilctl
#   make test      every test suite that needs no network or model key
#   make vet       clippy (warnings are errors), go vet, gofmt check
#   make dist      tarballs and SHA256SUMS in dist/
#   make docker    the veil and veilcp images, tagged with VERSION
#   make assistant builds bin/veil-assistant (needs WAYNE cloned next to this repository)
#
# VERSION, COMMIT and DATE are stamped into every binary (--version).

VERSION ?= 0.1.0
COMMIT  ?= $(shell git rev-parse --short=9 HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%d)
LDFLAGS  = -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
GO_PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
HOST_OS   := $(shell uname -s | tr A-Z a-z)
HOST_ARCH := $(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')

export VEIL_COMMIT := $(COMMIT)
export VEIL_BUILD_DATE := $(DATE)

.PHONY: build test vet dist docker assistant clean

build:
	cargo build --release -p veil
	mkdir -p bin
	cd controlplane && go build -trimpath -ldflags "$(LDFLAGS)" -o ../bin/veilcp ./cmd/veilcp
	cd controlplane && go build -trimpath -ldflags "$(LDFLAGS)" -o ../bin/veilctl ./cmd/veilctl

assistant:
	mkdir -p bin
	cd assistant && go build -trimpath -ldflags "$(LDFLAGS)" -o ../bin/veil-assistant ./cmd/veil-assistant

test:
	cargo test --workspace
	cd controlplane && go test -race ./...

vet:
	cargo clippy --workspace --all-targets -- -D warnings
	cd controlplane && go vet ./... && test -z "$$(gofmt -l .)"

dist: dist-go dist-veil-host dist-veil-linux-arm64 pack
	cd dist && shasum -a 256 *.tar.gz > SHA256SUMS
	@echo; cat dist/SHA256SUMS

# veilcp and veilctl for every platform: plain Go cross-compiles.
dist-go:
	rm -rf dist && mkdir -p dist/stage
	for p in $(GO_PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; d=dist/stage/$$os-$$arch; mkdir -p $$d; \
	  (cd controlplane && CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o ../$$d/veilcp ./cmd/veilcp) || exit 1; \
	  (cd controlplane && CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o ../$$d/veilctl ./cmd/veilctl) || exit 1; \
	done

# The data plane for the machine you are on.
dist-veil-host:
	cargo build --release -p veil
	cp target/release/veil dist/stage/$(HOST_OS)-$(HOST_ARCH)/veil

# The data plane for linux/arm64, built in Docker. For linux/amd64 run the same with
# `--platform linux/amd64` on an amd64 host (it is slow under emulation on an
# Apple-silicon machine) and copy the file to dist/stage/linux-amd64/veil before `make pack`.
dist-veil-linux-arm64:
	docker build --platform linux/arm64 --target veil-binary \
	  --build-arg VEIL_COMMIT=$(COMMIT) --build-arg VEIL_BUILD_DATE=$(DATE) \
	  --output type=local,dest=dist/stage/_veil-linux-arm64 .
	cp dist/stage/_veil-linux-arm64/veil dist/stage/linux-arm64/veil

# One tarball a platform. Without the data plane binary it holds the control
# plane and veilctl only, and is named for that.
pack:
	for d in dist/stage/*-*; do \
	  n=$$(basename $$d); case $$n in _*) continue;; esac; \
	  what=veil; [ -f $$d/veil ] || what=veil-controlplane; \
	  cp LICENSE README.md CHANGELOG.md $$d/ && cp -r examples $$d/examples && rm -rf $$d/examples/demo; \
	  tar -C dist/stage -czf dist/$$what-$(VERSION)-$$n.tar.gz $$n; \
	done

docker:
	docker build --target veil   -t veil:$(VERSION)   --build-arg VEIL_COMMIT=$(COMMIT) --build-arg VEIL_BUILD_DATE=$(DATE) .
	docker build --target veilcp -t veilcp:$(VERSION) --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) .

clean:
	rm -rf bin dist
