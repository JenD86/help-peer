FROM golang:1.27-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o storage-node .

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /build/storage-node .
RUN mkdir -p /data
ENV STORAGE_DIR=/data
ENV STORAGE_BACKEND=disk
EXPOSE 7001
ENTRYPOINT ["/app/storage-node"]
