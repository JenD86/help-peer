FROM golang:1.27-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o storage-node .

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /build/storage-node .
RUN mkdir -p /data
ENV STORAGE_DIR=/data
ENV STORAGE_BACKEND=disk
EXPOSE 7001
ENTRYPOINT ["/app/storage-node"]
