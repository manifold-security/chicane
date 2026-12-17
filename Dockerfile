# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:e721a25341dede69b3663852da9a94e5e0fba7441ec4408b562b50aff5a41523 AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY config/ ./config/
COPY guardapp/ ./guardapp/
COPY observability/ ./observability/
COPY processor/ ./processor/
COPY proxy/ ./proxy/
COPY webhook/ ./webhook/

# Declare without defaults so BuildKit automatically injects the target platform.
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown

RUN --mount=type=cache,id=go-build-${TARGETARCH},target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/chicane ./cmd/chicane

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

WORKDIR /app
COPY --from=builder /out/chicane /usr/local/bin/chicane
COPY policies/ /etc/chicane/policies/
COPY LICENSE NOTICE /usr/share/doc/chicane/

USER 65532:65532

EXPOSE 50051 8080 9090 8081

ENTRYPOINT ["/usr/local/bin/chicane"]
