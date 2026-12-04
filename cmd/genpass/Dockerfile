FROM golang:1.27.4 AS builder

WORKDIR /app
COPY . /app
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -gcflags=./dontoptimizeme=-N -ldflags=-s -o /app/main ./cmd/genpass && \
    find /app -exec touch --date=@0 {} \;
RUN mkdir /data

FROM ghcr.io/greboid/dockerbase/nonroot:1.20261204.0

COPY --from=builder --chown=65532:65532 /data /data

COPY --from=builder /app/main /genpass
WORKDIR /
CMD ["/genpass"]
