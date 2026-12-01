# Everything is pinned by digest. To update, change tag and digest together.
#
#   docker build -t oci-sync .                               the platform
#   docker build -t oci-sync-p11 --target oci-sync-p11 .     only for HSMs

# --- web interface
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci
COPY web/ ./
RUN npm test && npm run build

# --- modules, once for both programs
FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS modules
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party/ third_party/
RUN go mod download && go mod verify

# --- oci-sync: one static binary
FROM modules AS build
ARG TARGETOS TARGETARCH
COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
COPY --from=web /src/internal/ui/dist/ internal/ui/dist/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/oci-sync ./cmd/oci-sync

# --- oci-sync-p11 loads a vendor's library, so it needs cgo and a C library. It is
# built for the platform that builds it.
FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build-p11
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party/ third_party/
COPY cmd/oci-sync-p11/ cmd/oci-sync-p11/
COPY internal/signing/ internal/signing/
RUN CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/oci-sync-p11 ./cmd/oci-sync-p11

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS oci-sync-p11
COPY --from=build-p11 --chown=0:0 --chmod=0555 /out/oci-sync-p11 /oci-sync-p11
USER 65532:65532
ENTRYPOINT ["/oci-sync-p11"]

# --- the default
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS oci-sync
COPY --from=build --chown=0:0 --chmod=0555 /out/oci-sync /oci-sync
USER 65532:65532
EXPOSE 8443 9090
ENTRYPOINT ["/oci-sync"]
