# VEIL: build, test and package.
#
#   make build     the data plane (target/release/veil) and bin/veilcp, bin/veilctl
#   make test      every test suite that needs no network or model key
#   make vet       clippy (warnings are errors), go vet, gofmt check
#   make dist      release tarballs and SHA256SUMS in dist/ (see below)
#   make docker    the veil and veilcp images, tagged with VERSION
#   make assistant builds bin/veil-assistant
#
# VERSION, COMMIT and DATE are stamped into every binary (--version).
#
# `make dist` makes eight tarballs, named <name>-v<VERSION>-<os>-<arch>.tar.gz:
#   veil-v0.1.2-darwin-arm64.tar.gz    veil-controlplane-v0.1.2-darwin-arm64.tar.gz
#   veil-v0.1.2-darwin-amd64.tar.gz    veil-controlplane-v0.1.2-darwin-amd64.tar.gz
#   veil-v0.1.2-linux-arm64.tar.gz     veil-controlplane-v0.1.2-linux-arm64.tar.gz
#   veil-v0.1.2-linux-amd64.tar.gz     veil-controlplane-v0.1.2-linux-amd64.tar.gz
# The veil tarball holds the data plane; the veil-controlplane tarball holds veilcp
# and veilctl. Run it on an Apple-silicon Mac with Rust (the x86_64-apple-darwin
# target is added for you), Go and Docker. The linux/amd64 data plane builds in Docker
# under emulation, which is slow; `make dist-veil-linux-amd64` does just that one, and
# `make pack` then packs whatever is in dist/stage.

VERSION ?= 0.1.2
COMMIT  ?= $(shell git rev-parse --short=9 HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%d)
LDFLAGS  = -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
GO_PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
DARWIN_TRIPLE_arm64 = aarch64-apple-darwin
DARWIN_TRIPLE_amd64 = x86_64-apple-darwin

export VEIL_COMMIT := $(COMMIT)
export VEIL_BUILD_DATE := $(DATE)

.NOTPARALLEL:
.PHONY: build test vet dist docker assistant clean pack dist-go \
  dist-veil-darwin-arm64 dist-veil-darwin-amd64 dist-veil-linux-arm64 dist-veil-linux-amd64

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

dist: dist-go dist-veil-darwin-arm64 dist-veil-darwin-amd64 dist-veil-linux-arm64 dist-veil-linux-amd64 pack
	cd dist && shasum -a 256 *.tar.gz > SHA256SUMS
	@echo; cat dist/SHA256SUMS

# veilcp and veilctl for every platform: plain Go cross-compiles. This starts dist/ afresh.
dist-go:
	rm -rf dist
	mkdir -p dist/stage
	for p in $(GO_PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; d=dist/stage/$$os-$$arch; mkdir -p $$d; \
	  (cd controlplane && CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o ../$$d/veilcp ./cmd/veilcp) || exit 1; \
	  (cd controlplane && CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o ../$$d/veilctl ./cmd/veilctl) || exit 1; \
	done

# Paths on the build machine stay out of the released binaries.
RUST_REMAP = --remap-path-prefix=$(or $(CARGO_HOME),$(HOME)/.cargo)=/cargo --remap-path-prefix=$(HOME)/.rustup=/rustup --remap-path-prefix=$(CURDIR)=/veil

# The data plane for macOS, cross-compiled by Rust. The Apple SDK is needed, so run
# these on a Mac.
dist-veil-darwin-arm64 dist-veil-darwin-amd64: dist-veil-darwin-%:
	rustup target add $(DARWIN_TRIPLE_$*)
	RUSTFLAGS="$(RUSTFLAGS) $(RUST_REMAP)" CFLAGS="$(CFLAGS) -ffile-prefix-map=$(HOME)=/build" \
	  cargo build --release -p veil --target $(DARWIN_TRIPLE_$*)
	mkdir -p dist/stage/darwin-$*
	cp target/$(DARWIN_TRIPLE_$*)/release/veil dist/stage/darwin-$*/veil

# The data plane for Linux, built in Docker for the platform. For linux/amd64 on an
# Apple-silicon machine this runs under emulation and is slow; on an amd64 host it is not.
dist-veil-linux-arm64 dist-veil-linux-amd64: dist-veil-linux-%:
	docker build --platform linux/$* --target veil-binary \
	  --build-arg VEIL_COMMIT=$(COMMIT) --build-arg VEIL_BUILD_DATE=$(DATE) \
	  --output type=local,dest=dist/stage/_veil-linux-$* .
	mkdir -p dist/stage/linux-$*
	cp dist/stage/_veil-linux-$*/veil dist/stage/linux-$*/veil

# Archives name root as the owner, not the account that built them.
TAR_OWNER := $(shell tar --version 2>/dev/null | grep -q GNU && echo --owner=root:0 --group=root:0 || echo --uid 0 --gid 0 --uname root --gname root --no-xattrs --no-mac-metadata)

# Two tarballs a platform: the data plane, and the control plane with veilctl. Each
# holds the licence, the README, the changelog and the examples (not the demo).
pack:
	rm -rf dist/pack
	mkdir -p dist/pack
	for d in dist/stage/*-*; do \
	  n=$$(basename $$d); case $$n in _*) continue;; esac; \
	  for what in veil veil-controlplane; do \
	    out=$$what-v$(VERSION)-$$n; mkdir -p dist/pack/$$out/examples; \
	    if [ $$what = veil ]; then cp $$d/veil dist/pack/$$out/ || exit 1; \
	    else cp $$d/veilcp $$d/veilctl dist/pack/$$out/ || exit 1; fi; \
	    cp LICENSE README.md CHANGELOG.md dist/pack/$$out/ && cp examples/*.toml examples/*.txt dist/pack/$$out/examples/; \
	    COPYFILE_DISABLE=1 tar $(TAR_OWNER) -C dist/pack -czf dist/$$out.tar.gz $$out || exit 1; \
	  done; \
	done

docker:
	docker build --target veil   -t veil:$(VERSION)   --build-arg VEIL_COMMIT=$(COMMIT) --build-arg VEIL_BUILD_DATE=$(DATE) .
	docker build --target veilcp -t veilcp:$(VERSION) --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) .

clean:
	rm -rf bin dist
