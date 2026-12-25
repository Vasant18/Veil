# syntax=docker/dockerfile:1
#
# Images for VEIL:  veil (the data plane), veilcp (the control plane, with
# veilctl inside it for admin commands) and demo-upstream (a fake model API
# for docker-compose.yml).
#
#   docker build --target veil   -t veil:0.1.1   .
#   docker build --target veilcp -t veilcp:0.1.1 .
#
# Build for another CPU with --platform linux/amd64 (under emulation this is
# slow on an Apple-silicon machine; build on the target architecture if you can).

ARG GO_VERSION=1.27.4
ARG RUST_VERSION=1.89

FROM rust:${RUST_VERSION}-bookworm AS veil-build
ARG VEIL_COMMIT=
ARG VEIL_BUILD_DATE=
ENV VEIL_COMMIT=${VEIL_COMMIT} VEIL_BUILD_DATE=${VEIL_BUILD_DATE}
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY learn learn
COPY dataplane dataplane
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p veil && cp target/release/veil /veil

FROM golang:${GO_VERSION} AS go-build
ARG VERSION=dev
ARG COMMIT=
ARG DATE=
WORKDIR /src/controlplane
COPY controlplane/go.mod controlplane/go.sum ./
RUN go mod download
COPY controlplane ./
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/veilcp ./cmd/veilcp \
 && go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/veilctl ./cmd/veilctl
WORKDIR /src/demo
COPY examples/demo/upstream ./
RUN go build -trimpath -ldflags "-s -w" -o /out/demo-upstream . && mkdir -p /out/data

# The data plane binary alone, for `docker build --target veil-binary --output ...`.
FROM scratch AS veil-binary
COPY --from=veil-build /veil /veil

FROM gcr.io/distroless/cc-debian12:nonroot AS veil
COPY --from=veil-build /veil /usr/local/bin/veil
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/veil"]
CMD ["-c", "/etc/veil/veil.toml"]

FROM gcr.io/distroless/static-debian12:nonroot AS veilcp
COPY --from=go-build --chown=65532:65532 /out/data /data
COPY --from=go-build /out/veilcp /out/veilctl /usr/local/bin/
WORKDIR /data
VOLUME /data
EXPOSE 8790
ENTRYPOINT ["/usr/local/bin/veilcp"]
CMD ["-listen", "0.0.0.0:8790", "-db", "/data/veilcp.db", "-planes", "/etc/veilcp/planes.txt"]

FROM gcr.io/distroless/static-debian12:nonroot AS demo-upstream
COPY --from=go-build /out/demo-upstream /usr/local/bin/demo-upstream
ENTRYPOINT ["/usr/local/bin/demo-upstream"]
